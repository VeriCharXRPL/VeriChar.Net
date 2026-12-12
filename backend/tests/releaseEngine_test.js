'use strict';

/**
 * The vendor's auto-release engine (releaseEngine.js), offline: it submits EscrowFinish
 * automatically exactly once when a gift becomes ready (charity confirmed and re-locked its
 * half), never before, records the outcome through the check route, retries transient
 * failures with backoff, stops on permanent ones, and never resubmits a closed escrow.
 * The full API path (real routes, proofs, signatures) is in helpers/donorApiSuite.js.
 */

const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const kitLib = require('../src/releaseKit');
const { createReleaseEngine, MAX_ATTEMPTS } = require('../src/releaseEngine');
const { buildAuditMemo } = require('../src/auditMemo');
const { validateFulfillment } = require('../src/condition');
const { createFakeLedger } = require('./helpers/deliveryApiSuite');
const { createFakeXrplClient } = require('./helpers/fakeXrplClient');

const NEED_ID = '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90';

describe('own-oracle auto-release engine', () => {
  const vendor = xrpl.Wallet.generate();
  const donor = xrpl.Wallet.generate();
  let vendorKey;
  let charityKey;
  let ledger;
  let client;
  let queue;
  let checks;
  let clock;
  let gift;

  async function makeGift({ ready = true, sequence = 21 } = {}) {
    const keys = { vendor: { publicKeyJwk: vendorKey.publicKeyJwk }, charity: { publicKeyJwk: charityKey.publicKeyJwk } };
    const need = { id: NEED_ID, vendorAddress: vendor.classicAddress, destinationTag: 77, totalDrops: '5000000' };
    const kit = await kitLib.createReleaseKit({ need, keys });
    const cancelAfter = xrpl.unixTimeToRippleTime(clock) + 21 * 86400;
    ledger.add({ owner: donor.classicAddress, sequence, destination: vendor.classicAddress, destinationTag: 77, amount: '5000000', condition: kit.condition, cancelAfter });
    const memo = buildAuditMemo({ event: 'vendor-pod-verified', data: { bundle: 'x' }, codeHash: 'c'.repeat(40) });
    const releasePackage = {
      version: 1, network: 'testnet', need_id: NEED_ID,
      escrow: { owner: donor.classicAddress, sequence, condition: kit.condition, destination: vendor.classicAddress, destination_tag: 77, amount_drops: '5000000', cancel_after: cancelAfter },
      unsigned_escrow_finish: { TransactionType: 'EscrowFinish', Owner: donor.classicAddress, OfferSequence: sequence, Condition: kit.condition, Memos: [memo] },
    };
    const charityHalf = ready ? await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: charityKey.privateKeyJwk, vendorKey: keys.vendor }) : null;
    return {
      condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, charityHalf,
      gift: { needId: NEED_ID, destination: vendor.classicAddress, destinationTag: 77, amountDrops: '5000000' },
      release: { state: ready ? 'ready' : 'waiting_for_charity_half', escrow: { id: `escrow-${sequence}` }, releasePackage: ready ? releasePackage : null },
    };
  }

  const api = () => ({
    releaseQueue: async (v) => { assert.equal(v, vendor.classicAddress); return { gifts: queue }; },
    checkEscrow: async (id) => { checks.push(id); return {}; },
  });
  const engineWith = (o = {}) => createReleaseEngine({ api: api(), client, wallet: vendor, vendorPrivateKeyJwk: vendorKey.privateKeyJwk, now: () => clock, ...o });

  beforeEach(async () => {
    vendorKey = vendorKey || await kitLib.generatePartyKeyPair();
    charityKey = charityKey || await kitLib.generatePartyKeyPair();
    clock = Date.now();
    ledger = createFakeLedger();
    client = createFakeXrplClient(ledger, { closeTime: () => xrpl.unixTimeToRippleTime(clock) });
    checks = [];
    gift = await makeGift();
    queue = [gift];
  });

  it('submits EscrowFinish automatically once the gift is ready, exactly once, and records it', async () => {
    const waiting = await makeGift({ ready: false, sequence: 22 });
    queue = [waiting, gift];
    const engine = engineWith();
    const results = await engine.runOnce();
    assert.deepEqual(results.map((r) => r.outcome), ['released'], 'the not-ready gift is skipped');
    assert.equal(client.submitted.length, 1);
    const tx = client.submitted[0];
    assert.deepEqual([tx.TransactionType, tx.Account, tx.OfferSequence], ['EscrowFinish', vendor.classicAddress, 21]);
    assert.ok(validateFulfillment(tx.Fulfillment, gift.condition));
    assert.deepEqual(checks, ['escrow-21']);
    assert.deepEqual((await engine.runOnce()).map((r) => r.outcome), ['already_submitted']);
    assert.equal(client.submitted.length, 1, 'never submitted twice');
  });

  it('never resubmits an escrow that is no longer on the ledger (finished elsewhere or refunded)', async () => {
    ledger.close(donor.classicAddress, 21, { state: 'released' });
    const results = await engineWith().runOnce();
    assert.deepEqual(results.map((r) => r.outcome), ['already_closed']);
    assert.equal(client.submitted.length, 0);
    assert.deepEqual(checks, ['escrow-21'], 'the outcome is still recorded');
  });

  it('retries a transient failure with backoff and reports the error', async () => {
    client.state.failNext = 'websocket closed';
    const engine = engineWith();
    const first = await engine.runOnce();
    assert.deepEqual([first[0].outcome, first[0].error], ['failed', 'websocket closed']);
    assert.equal((await engine.runOnce())[0].outcome, 'backing_off');
    clock += 31_000;
    assert.equal((await engine.runOnce())[0].outcome, 'released');
    assert.equal(client.submitted.length, 1);
  });

  it('stops on permanent failures: refund window open, a kit for another vendor, a wrong key', async () => {
    clock += 22 * 86400 * 1000;
    const refundOpen = await engineWith().runOnce();
    assert.equal(refundOpen[0].outcome, 'failed_permanently');
    assert.match(refundOpen[0].error, /refund window (is open|opens within)/);
    clock -= 22 * 86400 * 1000;

    queue = [{ ...gift, gift: { ...gift.gift, destination: donor.classicAddress } }];
    assert.equal((await engineWith().runOnce())[0].outcome, 'failed_permanently');
    queue = [gift];
    const wrongKey = await engineWith({ vendorPrivateKeyJwk: charityKey.privateKeyJwk }).runOnce();
    assert.equal(wrongKey[0].outcome, 'failed_permanently');
    assert.equal(client.submitted.length, 0);
    const engine = engineWith({ vendorPrivateKeyJwk: charityKey.privateKeyJwk });
    for (let i = 0; i < MAX_ATTEMPTS + 1; i += 1) await engine.runOnce();
    assert.equal((await engine.runOnce())[0].outcome, 'gave_up');
  });

  it('refuses to start without the vendor wallet and the vendor release private key', () => {
    assert.throws(() => createReleaseEngine({ api: api(), client, wallet: null, vendorPrivateKeyJwk: vendorKey.privateKeyJwk }), /vendor wallet/);
    assert.throws(() => createReleaseEngine({ api: api(), client, wallet: vendor, vendorPrivateKeyJwk: vendorKey.publicKeyJwk }), /private key/);
  });
});
