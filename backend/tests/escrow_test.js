'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const {
  createConditionalEscrow,
  finishEscrow,
  cancelEscrow,
  escrowFinishFeeDrops,
  resolveEscrowFinishFee,
} = require('../src/escrow');
const { generateConditionPair, validateFulfillment } = require('../src/condition');
const {
  extractDeliveredAmount,
  vendorBalanceDeltaFromEscrowFinish,
} = require('../src/monitor');

describe('escrowFinishFeeDrops', () => {
  it('scales the XRPL fulfillment fee with the reference fee', () => {
    // At a 10-drop reference fee: 10 * (33 + floor(bytes / 16)).
    assert.equal(escrowFinishFeeDrops('A'.repeat(32)), '340');
    assert.equal(escrowFinishFeeDrops('A'.repeat(64)), '350');
    assert.equal(escrowFinishFeeDrops('A'.repeat(64), '20'), '700');
    assert.throws(() => escrowFinishFeeDrops('not-hex'), /hexadecimal/);
    assert.throws(() => escrowFinishFeeDrops('AA', '0'), /positive integer/);
  });
});

describe('resolveEscrowFinishFee (X-2: load-aware fee with fulfillment floor)', () => {
  it('keeps the load-aware autofill fee when it is higher than the minimum', () => {
    assert.equal(resolveEscrowFinishFee('1750', '350'), '1750');
  });

  it('raises an autofill fee that is below the fulfillment minimum', () => {
    assert.equal(resolveEscrowFinishFee('12', '350'), '350');
  });

  it('refuses a fee above an explicit ceiling', () => {
    assert.equal(resolveEscrowFinishFee('900', '350', '1000'), '900');
    assert.throws(() => resolveEscrowFinishFee('5000', '350', '1000'), /exceeds the 1000-drop ceiling/);
  });

  it('rejects malformed inputs', () => {
    assert.throws(() => resolveEscrowFinishFee(undefined, '350'), /autofilledFeeDrops/);
    assert.throws(() => resolveEscrowFinishFee('10', '0'), /minFeeDrops/);
    assert.throws(() => resolveEscrowFinishFee('10', '350', 'x'), /maxFeeDrops/);
  });
});

describe('finishEscrow fee handling (offline)', () => {
  function mockClient({ baseFee = '10', loadAwareFee }) {
    const seen = { autofillInput: null, submitted: null };
    return {
      seen,
      async request(req) {
        assert.equal(req.command, 'fee');
        return { result: { drops: { base_fee: baseFee } } };
      },
      async autofill(tx) {
        seen.autofillInput = { ...tx };
        return { ...tx, Fee: loadAwareFee, Sequence: 5, LastLedgerSequence: 100 };
      },
      async submitAndWait(blob) {
        seen.submitted = xrpl.decode(blob);
        return { result: { meta: { TransactionResult: 'tesSUCCESS' } } };
      },
    };
  }

  const owner = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';

  it('lets autofill compute the fee under load (no explicit Fee is passed in)', async () => {
    const wallet = xrpl.Wallet.generate();
    const pair = generateConditionPair();
    const client = mockClient({ loadAwareFee: '3500' });
    await finishEscrow(client, wallet, { owner, offerSequence: 1, ...pair });
    assert.equal(client.seen.autofillInput.Fee, undefined);
    assert.equal(client.seen.submitted.Fee, '3500');
  });

  it('never signs below the xrpl.org fulfillment minimum', async () => {
    const wallet = xrpl.Wallet.generate();
    const pair = generateConditionPair();
    const client = mockClient({ loadAwareFee: '10' });
    await finishEscrow(client, wallet, { owner, offerSequence: 1, ...pair });
    assert.equal(client.seen.submitted.Fee, escrowFinishFeeDrops(pair.fulfillment, '10'));
  });

  it('refuses to sign when the load-aware fee exceeds maxFeeDrops', async () => {
    const wallet = xrpl.Wallet.generate();
    const pair = generateConditionPair();
    const client = mockClient({ loadAwareFee: '50000' });
    await assert.rejects(
      finishEscrow(client, wallet, { owner, offerSequence: 1, ...pair, maxFeeDrops: '10000' }),
      /ceiling/
    );
    assert.equal(client.seen.submitted, null);
  });
});

describe('createConditionalEscrow validation', () => {
  it('rejects amountDrops of "0"', async () => {
    await assert.rejects(
      async () =>
        createConditionalEscrow(null, { address: 'rDummy' }, {
          destination: 'rVendor',
          amountDrops: '0',
          cancelAfterSeconds: 60,
        }),
      /amountDrops/
    );
  });
});

describe('createConditionalEscrow CancelAfter ceiling (X-6)', () => {
  it('rejects a CancelAfter beyond the policy ceiling before touching the network', async () => {
    const { MAX_CANCEL_AFTER_SECONDS } = require('../src/escrow');
    await assert.rejects(
      createConditionalEscrow(null, { address: 'rDummy' }, {
        destination: 'rVendor',
        amountDrops: '1000',
        cancelAfterSeconds: MAX_CANCEL_AFTER_SECONDS + 1,
      }),
      /cancelAfterSeconds must be <=/
    );
  });
});

// Live XRPL Testnet suite: runs only when RUN_LIVE_TESTNET=1 (set in GitHub Actions).
const LIVE = process.env.RUN_LIVE_TESTNET === '1';

describe('escrow (testnet)', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let sender;
  let vendor;
  let finisher;

  before(async () => {
    client = await connectClient();
    [sender, vendor, finisher] = await fundTestWallets(client, 3);
  });

  after(async () => {
    if (client && client.isConnected()) {
      await client.disconnect();
    }
  });

  it('CancelAfter is Ripple epoch (not Unix)', async () => {
    const before = Math.floor(Date.now() / 1000);
    const created = await createConditionalEscrow(client, sender, {
      destination: vendor.address,
      amountDrops: '10000',
      cancelAfterSeconds: 120,
    });
    // Ripple epoch starts 2000-01-01; value must be far below Unix now
    assert.ok(created.cancelAfter < before);
    // Round-trip through xrpl helpers
    const iso = xrpl.rippleTimeToISOTime(created.cancelAfter);
    const back = xrpl.isoTimeToRippleTime(iso);
    assert.equal(back, created.cancelAfter);
  });

  it('creates conditional escrow, finishes with load-aware fee (fulfillment floor); vendor balance rises', async () => {
    const amountDrops = '100000'; // 0.1 XRP

    const created = await createConditionalEscrow(client, sender, {
      destination: vendor.address,
      amountDrops,
      cancelAfterSeconds: 600,
    });

    assert.ok(created.sequence > 0);
    assert.ok(validateFulfillment(created.fulfillment, created.condition));

    const minFee = escrowFinishFeeDrops(created.fulfillment);
    assert.ok(BigInt(minFee) >= 330n);

    const finished = await finishEscrow(client, finisher, {
      owner: sender.address,
      offerSequence: created.sequence,
      condition: created.condition,
      fulfillment: created.fulfillment,
    });

    const { engineResult } = extractDeliveredAmount(finished);
    assert.equal(engineResult, 'tesSUCCESS');

    // Fee on submitted tx should be at least the formula minimum
    const feeUsed = finished.tx_json?.Fee || finished.Fee;
    if (feeUsed != null) {
      assert.ok(BigInt(feeUsed) >= BigInt(minFee));
    }

    // Confirm vendor received funds via balance changes
    const delta = vendorBalanceDeltaFromEscrowFinish(
      { ...finished, validated: true },
      vendor.address
    );
    assert.equal(delta.engineResult, 'tesSUCCESS');
    // UNVERIFIED path becomes verified if this assertion holds on testnet
    assert.equal(delta.xrpDeltaDrops, amountDrops);
  });

  it('cancels after CancelAfter expires', async () => {
    const amountDrops = '50000';

    const created = await createConditionalEscrow(client, sender, {
      destination: vendor.address,
      amountDrops,
      cancelAfterSeconds: 5,
    });

    // Wait past CancelAfter (ledger close time can lag ~5s)
    await new Promise((r) => setTimeout(r, 20000));

    const canceled = await cancelEscrow(client, finisher, {
      owner: sender.address,
      offerSequence: created.sequence,
    });

    const { engineResult } = extractDeliveredAmount(canceled);
    assert.equal(engineResult, 'tesSUCCESS');
  });
});
