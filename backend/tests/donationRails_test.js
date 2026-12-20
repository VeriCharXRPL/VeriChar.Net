'use strict';

/**
 * Non-custodial multi-denomination donation rails (src/donationRails.js) and routes.
 * Unit and API tests run offline. The live XRPL Testnet test runs only when
 * RUN_LIVE_TESTNET=1, with one faucet request (tests/helpers/testnetFaucet.js):
 *   RUN_LIVE_TESTNET=1 node --test tests/donationRails_test.js
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const xrpl = require('xrpl');
const { generateConditionPair, validateFulfillment } = require('../src/condition');
const { decodeAuditMemo } = require('../src/auditMemo');
const { createApiServer } = require('../src/api');
const rails = require('../src/donationRails');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const CODE_HASH = 'cccccccccccccccccccccccccccccccccccccccc';
const NOW = Date.parse('2026-11-30T20:00:00.000Z');
const NOW_RIPPLE = xrpl.unixTimeToRippleTime(NOW);

const donor = xrpl.Wallet.generate();
const vendor = xrpl.Wallet.generate();
const issuer = xrpl.Wallet.generate();
const verichar = xrpl.Wallet.generate();
const { condition, fulfillment } = generateConditionPair();

function escrowParams(overrides = {}) {
  return {
    account: donor.address,
    destination: vendor.address,
    amountDrops: '25000000',
    condition,
    cancelAfter: NOW_RIPPLE + 7 * 86400,
    destinationTag: 4242,
    nowMs: NOW,
    ...overrides,
  };
}

function code(fn) {
  try {
    fn();
  } catch (error) {
    return error.code || error.message;
  }
  return 'no_error';
}

describe('buildXamanEscrowPayload', () => {
  it('builds a spec-shaped Xaman sign request for an unsigned conditional EscrowCreate', () => {
    const payload = rails.buildXamanEscrowPayload(escrowParams({
      finishAfter: NOW_RIPPLE + 60,
      identifier: 'need-abc123',
      returnUrl: 'https://verichar.net/donors?id={id}',
    }));
    assert.deepEqual(payload.txjson, {
      TransactionType: 'EscrowCreate',
      Account: donor.address,
      Destination: vendor.address,
      Amount: '25000000',
      Condition: condition,
      CancelAfter: NOW_RIPPLE + 7 * 86400,
      FinishAfter: NOW_RIPPLE + 60,
      DestinationTag: 4242,
    });
    assert.equal(payload.options.submit, true);
    assert.equal(payload.options.force_network, 'TESTNET');
    assert.equal(payload.options.expire, 10);
    assert.deepEqual(payload.options.return_url, {
      app: 'https://verichar.net/donors?id={id}', web: 'https://verichar.net/donors?id={id}',
    });
    assert.equal(payload.custom_meta.identifier, 'need-abc123');
    assert.equal(payload.custom_meta.blob.verichar.signed_by_verichar, false);
    assert.equal(payload.custom_meta.blob.verichar.custody, 'none');
    // Nothing signs or carries a fulfillment; NetworkID is omitted (Testnet ID 1 <= 1024).
    for (const field of ['TxnSignature', 'SigningPubKey', 'Fulfillment', 'NetworkID', 'Sequence', 'Fee']) {
      assert.equal(Object.hasOwn(payload.txjson, field), false, field);
    }
    assert.doesNotThrow(() => xrpl.validate({ ...payload.txjson }));
  });

  it('attaches one hash-only verichar/escrow-create memo when asked', () => {
    const payload = rails.buildXamanEscrowPayload(escrowParams({ memo: { codeHash: CODE_HASH } }));
    assert.equal(payload.txjson.Memos.length, 1);
    const decoded = decodeAuditMemo(payload.txjson.Memos[0]);
    assert.equal(decoded.memoType, 'verichar/escrow-create');
    assert.equal(decoded.payload.event, 'escrow-create');
    assert.equal(decoded.payload.codeHash, CODE_HASH);
    assert.match(decoded.payload.dataHash, /^[0-9a-f]{64}$/);
    assert.equal(JSON.stringify(payload).includes(fulfillment), false);
  });

  it('rejects seeds, secrets, keys, mnemonics, preimages, and fulfillments fail-closed', () => {
    for (const field of ['seed', 'secret', 'privateKey', 'private_key', 'fulfillment', 'preimage', 'mnemonic', 'secret_numbers', 'familySeed']) {
      assert.equal(code(() => rails.buildXamanEscrowPayload({ ...escrowParams(), [field]: 'x' })), 'secret_fields_not_accepted', field);
    }
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ memo: { codeHash: CODE_HASH, data: { nested: { seed: 's' } } } }))), 'secret_fields_not_accepted');
  });

  it('validates addresses, amount, condition, and time bounds', () => {
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ account: 'rNotAnAddress' }))), 'invalid_account');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ account: xrpl.classicAddressToXAddress(donor.address, false, true) }))), 'invalid_account');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ destination: donor.address }))), 'invalid_destination');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ amountDrops: '0' }))), 'invalid_amount');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ amountDrops: 25 }))), 'invalid_amount');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ amountDrops: '1.5' }))), 'invalid_amount');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ amountDrops: '100000000000000001' }))), 'invalid_amount');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ condition: 'A0' + condition.slice(2, -2) }))), 'invalid_condition');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ condition: fulfillment }))), 'invalid_condition');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ cancelAfter: undefined }))), 'invalid_cancel_after');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ cancelAfter: NOW_RIPPLE - 1 }))), 'invalid_cancel_after');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ finishAfter: NOW_RIPPLE + 8 * 86400 }))), 'invalid_finish_after');
    // X-6: CancelAfter upper bound, and FinishAfter must be in the future when set.
    const maxCancel = NOW_RIPPLE + rails.MAX_CANCEL_AFTER_SECONDS;
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ cancelAfter: maxCancel + 1 }))), 'invalid_cancel_after');
    assert.equal(rails.buildXamanEscrowPayload(escrowParams({ cancelAfter: maxCancel })).txjson.CancelAfter, maxCancel);
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ finishAfter: NOW_RIPPLE }))), 'invalid_finish_after');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ finishAfter: NOW_RIPPLE - 60 }))), 'invalid_finish_after');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ returnUrl: 'http://verichar.net' }))), 'invalid_return_url');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ identifier: 'has spaces and personal data' }))), 'invalid_identifier');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ txblob: 'ABCD' }))), 'unknown_field');
  });

  it('never lets a VeriChar-controlled address own or receive the escrow', () => {
    const controlledAddresses = new Set([verichar.address]);
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ destination: verichar.address, controlledAddresses }))), 'custodial_address_rejected');
    assert.equal(code(() => rails.buildXamanEscrowPayload(escrowParams({ account: verichar.address, controlledAddresses }))), 'custodial_address_rejected');
    assert.throws(() => rails.parseControlledAddresses('{"no":1}'), /SECURITY/);
    assert.throws(() => rails.parseControlledAddresses('["rBad"]'), /SECURITY/);
  });
});

describe('buildPathFindRequest and summarizeBridgeQuote', () => {
  const USD = { currency: 'USD', issuer: issuer.address };
  const EUR = { currency: 'EUR', issuer: issuer.address };

  it('builds ripple_path_find (WebSocket and JSON-RPC) for a token-to-XRP self-conversion', () => {
    const req = rails.buildPathFindRequest({
      sourceAccount: donor.address,
      destinationAmount: '5000000',
      sourceCurrencies: [USD],
    });
    assert.deepEqual(req.websocket, {
      command: 'ripple_path_find',
      source_account: donor.address,
      destination_account: donor.address,
      destination_amount: '5000000',
      ledger_index: 'validated',
      source_currencies: [{ currency: 'USD', issuer: issuer.address }],
    });
    const { command, ...params } = req.websocket;
    assert.equal(command, 'ripple_path_find');
    assert.deepEqual(req.json_rpc.params, [params]);
    assert.equal(req.json_rpc.method, 'ripple_path_find');
  });

  it('supports token-to-token (bridged through XRP by path finding) and 40-hex codes like RLUSD', () => {
    const RLUSD_HEX = Buffer.from('RLUSD').toString('hex').toUpperCase().padEnd(40, '0');
    const req = rails.buildPathFindRequest({
      sourceAccount: donor.address,
      destinationAccount: vendor.address,
      destinationAmount: { ...EUR, value: '12.5' },
      sourceCurrencies: [{ currency: RLUSD_HEX, issuer: issuer.address }, { currency: 'XRP' }],
    });
    assert.equal(req.websocket.source_currencies[0].currency, RLUSD_HEX);
    assert.deepEqual(req.websocket.source_currencies[1], { currency: 'XRP' });
  });

  it('enforces xrpl.org request rules', () => {
    const base = { sourceAccount: donor.address, destinationAmount: '5000000' };
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, sourceCurrencies: [USD], sendMax: { ...USD, value: '10' } })), 'invalid_path_request');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, sourceCurrencies: [{ currency: 'XRP' }] })), 'invalid_path_request');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, sendMax: '6000000' })), 'invalid_path_request');
    assert.equal(code(() => rails.buildPathFindRequest(base)), 'invalid_path_request');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, sourceCurrencies: Array(19).fill(USD) })), 'invalid_source_currencies');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, sourceCurrencies: [{ currency: 'XRP', issuer: issuer.address }] })), 'invalid_source_currencies');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, destinationAmount: { currency: 'XRP', issuer: issuer.address, value: '1' } })), 'invalid_currency');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, destinationAmount: { ...USD, value: '1.2345678901234567' } })), 'invalid_amount');
    assert.equal(code(() => rails.buildPathFindRequest({ ...base, seed: 'sXXX' })), 'secret_fields_not_accepted');
  });

  const pathResult = {
    source_account: donor.address,
    destination_account: donor.address,
    destination_amount: '5000000',
    alternatives: [{
      source_amount: { ...USD, value: '10.0000000000001' },
      paths_computed: [[{ currency: 'XRP' }]],
    }],
  };

  it('computes conservative SendMax (rounded up) for exact delivery', () => {
    const quote = rails.summarizeBridgeQuote({ result: pathResult }, { slippageBps: 100 });
    // 10.0000000000001 * 1.01 = 10.100000000000101 -> 15 significant digits, rounded up.
    assert.equal(quote.best.send_max.value, '10.1000000000002');
    assert.equal(quote.best.deliver_min, null);
    assert.equal(quote.best.bridges_through_xrp, true);
    assert.deepEqual(quote.best.unsigned_payment, {
      TransactionType: 'Payment',
      Account: donor.address,
      Destination: donor.address,
      Amount: '5000000',
      SendMax: { ...USD, value: '10.1000000000002' },
      Paths: [[{ currency: 'XRP' }]],
    });
    assert.doesNotThrow(() => xrpl.validate({ ...quote.best.unsigned_payment }));
    assert.equal(quote.signed_by_verichar, false);
  });

  it('computes DeliverMin (rounded down) with tfPartialPayment when partial delivery is allowed', () => {
    const quote = rails.summarizeBridgeQuote(pathResult, { slippageBps: 50, allowPartial: true });
    assert.equal(quote.best.deliver_min, '4975000');
    assert.equal(quote.best.unsigned_payment.Flags, rails.TF_PARTIAL_PAYMENT);
    assert.equal(quote.best.unsigned_payment.DeliverMin, '4975000');
    const tokenQuote = rails.summarizeBridgeQuote({
      source_account: donor.address,
      destination_account: vendor.address,
      destination_amount: { ...EUR, value: '3' },
      alternatives: [{ source_amount: '1000001', paths_computed: [] }],
    }, { slippageBps: 33, allowPartial: true });
    assert.equal(tokenQuote.best.send_max, '1003302'); // 1000001 * 1.0033 = 1003301.0033, rounded up
    assert.equal(tokenQuote.best.deliver_min.value, '2.9901');
    assert.equal(Object.hasOwn(tokenQuote.best.unsigned_payment, 'Paths'), false);
  });

  it('exact decimal math, bounded slippage, and empty results', () => {
    assert.equal(rails.scaleTokenValue('1e-7', 10050n, 10000n, true), '0.0000001005');
    assert.equal(rails.scaleTokenValue('999999999999999', 10001n, 10000n, true), '1000100000000000'); // 1000099999999999.9 rounded up at 15 digits
    assert.equal(code(() => rails.summarizeBridgeQuote(pathResult, { slippageBps: 501 })), 'invalid_slippage');
    assert.equal(code(() => rails.summarizeBridgeQuote(pathResult, { slippageBps: 1.5 })), 'invalid_slippage');
    assert.equal(code(() => rails.summarizeBridgeQuote({})), 'invalid_path_result');
    const none = rails.summarizeBridgeQuote({ ...pathResult, alternatives: [] });
    assert.equal(none.no_path, true);
    assert.equal(none.best, null);
  });
});

describe('buildOnRampIntent (non-custodial destination rule)', () => {
  const base = { donorAccount: donor.address, destinationWallet: donor.address };

  it('returns adapter_ready_unconfigured with no partner keys, and never a live checkout', () => {
    for (const provider of ['xaman', 'moonpay', 'coinbase']) {
      const intent = rails.buildOnRampIntent({ ...base, provider }, {});
      assert.equal(intent.status, 'adapter_ready_unconfigured', provider);
      assert.equal(intent.live_checkout, false);
      assert.equal(intent.verichar_custody, false);
      assert.equal(intent.verichar_receives_funds, false);
      assert.equal(intent.partnership, 'none_claimed');
      assert.equal(intent.destination_wallet, donor.address);
    }
  });

  it('with keys set, reports configured-but-pending, never live', () => {
    const env = { XAMAN_API_KEY: 'k', MOONPAY_PUBLISHABLE_KEY: 'pk_test_abc', COINBASE_ONRAMP_APP_ID: 'app' };
    const moon = rails.buildOnRampIntent({ ...base, provider: 'moonpay', fiatAmount: '50.00' }, env);
    assert.equal(moon.status, 'adapter_configured_pending_launch');
    assert.equal(moon.live_checkout, false);
    assert.equal(moon.signature_required, true);
    const q = new URLSearchParams(moon.unsigned_query.slice(1));
    assert.equal(q.get('walletAddress'), donor.address);
    assert.equal(q.get('currencyCode'), 'xrp');
    assert.equal(q.get('apiKey'), 'pk_test_abc');
    assert.equal(q.has('signature'), false);
    assert.equal(q.has('walletAddressTag'), false);
    const cb = rails.buildOnRampIntent({ ...base, provider: 'coinbase' }, env);
    assert.deepEqual(cb.session_token_request.body.addresses, [{ address: donor.address, blockchains: ['xrpl'] }]);
  });

  it('rejects any destination that is not the donor\'s own wallet', () => {
    assert.equal(code(() => rails.buildOnRampIntent({ provider: 'moonpay', donorAccount: donor.address, destinationWallet: vendor.address }, {})), 'non_custodial_destination_required');
    assert.equal(code(() => rails.buildOnRampIntent({ ...base, provider: 'moonpay', destinationTag: 12345 }, {})), 'non_custodial_destination_required');
    const env = { VERICHAR_CONTROLLED_ADDRESSES_JSON: JSON.stringify([verichar.address]) };
    assert.equal(code(() => rails.buildOnRampIntent({ provider: 'coinbase', donorAccount: verichar.address, destinationWallet: verichar.address }, env)), 'custodial_address_rejected');
    assert.equal(code(() => rails.buildOnRampIntent({ ...base, provider: 'paypal' }, {})), 'unknown_provider');
    assert.equal(code(() => rails.buildOnRampIntent({ ...base, provider: 'moonpay', asset: 'BTC' }, {})), 'unsupported_asset');
    assert.equal(code(() => rails.buildOnRampIntent({ ...base, provider: 'moonpay', api_secret: 'x' }, {})), 'secret_fields_not_accepted');
  });
});

describe('getDonationRailsCatalog', () => {
  it('is honest about partners, ODL, auto-bridging, and token escrow', () => {
    const catalog = rails.getDonationRailsCatalog({});
    assert.equal(catalog.network, 'testnet');
    assert.equal(catalog.live_donations, false);
    assert.equal(catalog.verichar_custody, 'none');
    const byId = Object.fromEntries(catalog.rails.map((r) => [r.id, r]));
    for (const id of ['xaman', 'moonpay', 'coinbase_onramp']) {
      assert.equal(byId[id].status, 'adapter_ready_unconfigured');
      assert.equal(byId[id].partnership, 'none_claimed');
    }
    assert.equal(byId.xrpl_native_bridge.status, 'implemented_testnet');
    assert.match(catalog.xrpl_mechanics.auto_bridging, /Payments do not auto-bridge by default/);
    assert.equal(catalog.ripple_payments_odl.verichar_status, 'not_integrated');
    assert.equal(catalog.escrow_assets.tokens_xls85.verichar_status, 'not_implemented');
    assert.match(catalog.escrow_assets.tokens_xls85.ledger_status, /2026-02-12/);
    assert.equal(JSON.stringify(catalog).includes('partner_confirmed'), false);
  });
});

describe('donation rails API routes', () => {
  let server;
  let baseUrl;
  let ledgerCalls = 0;

  before(async () => {
    server = createApiServer({
      tokenRecords: [],
      // A stand-in validated ledger: the destination exists with no RequireDest/DepositAuth flags.
      openTestnetClient: async () => {
        ledgerCalls += 1;
        return {
          request: async (req) => {
            if (req.command === 'account_info') return { result: { validated: true, account_data: { Account: req.account, Flags: 0 } } };
            throw new Error(`unexpected ${req.command}`);
          },
          disconnect: async () => {},
          isConnected: () => true,
        };
      },
      applicationStore: { listPublicCharities: async () => [] },
      codeHash: CODE_HASH,
      now: () => NOW,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: JSON.stringify([verichar.address]) },
      // This suite sends more than 20 POSTs to one server; rate limiting has its own
      // deterministic tests in mainnetHardening_test.js.
      rateLimiter: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => new Promise((resolve) => server.close(resolve)));

  const post = (p, body) => fetch(`${baseUrl}${p}`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  const body = (overrides = {}) => ({
    account: donor.address,
    destination: vendor.address,
    amount_drops: '25000000',
    condition,
    cancel_after: NOW_RIPPLE + 86400,
    destination_tag: 4242,
    ...overrides,
  });

  it('GET /v1/donation-rails returns the public catalog; other methods get 405', async () => {
    const res = await fetch(`${baseUrl}/v1/donation-rails`);
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.network, 'testnet');
    assert.equal(json.rails.length, 4);
    const wrong = await post('/v1/donation-rails', {});
    assert.equal(wrong.status, 405);
    assert.equal(wrong.headers.get('allow'), 'GET');
  });

  it('POST /v1/networks/testnet/xaman/escrow-payload builds an unsigned payload, stores and signs nothing', async () => {
    const res = await post('/v1/networks/testnet/xaman/escrow-payload', body({ audit_memo: true, identifier: 'need-1' }));
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.network, 'testnet');
    assert.equal(json.xaman_payload.txjson.TransactionType, 'EscrowCreate');
    assert.equal(json.xaman_payload.txjson.Memos.length, 1);
    assert.equal(json.xaman_payload.options.force_network, 'TESTNET');
    assert.equal(json.xaman_api_status, 'adapter_ready_unconfigured');
    assert.equal(json.signed_by_verichar, false);
    assert.equal(json.submitted_by_verichar, false);
    assert.equal(json.posted_to_xaman, false);
    assert.equal(json.stored, false);
    assert.equal(json.destination_checks.checked_on_ledger, true, 'the RequireDest check always runs');
    assert.equal(json.xaman_payload.txjson.DestinationTag, 4242);
    assert.ok(ledgerCalls >= 1);
  });

  it('requires DestinationTag >= 1 and reads the destination flags even with check_destination: false', async () => {
    for (const tag of [undefined, 0, -1, 1.5, 4294967296]) {
      const res = await post('/v1/networks/testnet/xaman/escrow-payload', body({ destination_tag: tag }));
      assert.equal(res.status, 400, String(tag));
      assert.equal((await res.json()).error, 'invalid_destination_tag');
    }
    const before = ledgerCalls;
    const res = await post('/v1/networks/testnet/xaman/escrow-payload', body({ check_destination: false, destination_tag: 1 }));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).destination_checks.checked_on_ledger, true);
    assert.equal(ledgerCalls, before + 1);
  });

  it('rejects secrets with 400 secret_fields_not_accepted', async () => {
    for (const field of ['seed', 'secret', 'fulfillment', 'preimage', 'private_key', 'mnemonic']) {
      const res = await post('/v1/networks/testnet/xaman/escrow-payload', body({ [field]: 'x' }));
      assert.equal(res.status, 400, field);
      assert.deepEqual(await res.json(), { error: 'secret_fields_not_accepted' });
    }
  });

  it('rejects bad input, unknown fields, and VeriChar-controlled destinations', async () => {
    const cases = [
      [body({ condition: 'ZZ' }), 'invalid_condition'],
      [body({ cancel_after: NOW_RIPPLE - 5 }), 'invalid_cancel_after'],
      [body({ destination: verichar.address }), 'custodial_address_rejected'],
      [body({ audit_memo: 'yes' }), 'invalid_memo'],
    ];
    for (const [payload, error] of cases) {
      const res = await post('/v1/networks/testnet/xaman/escrow-payload', payload);
      assert.equal(res.status, 400);
      assert.equal((await res.json()).error, error);
    }
    const unknown = await post('/v1/networks/testnet/xaman/escrow-payload', body({ controlledAddresses: [] }));
    assert.equal(unknown.status, 400);
    assert.deepEqual(await unknown.json(), { error: 'unknown_field', field: 'controlledAddresses' });
    const array = await post('/v1/networks/testnet/xaman/escrow-payload', [1]);
    assert.equal(array.status, 400);
    const get = await fetch(`${baseUrl}/v1/networks/testnet/xaman/escrow-payload`);
    assert.equal(get.status, 405);
  });

  it('Mainnet returns 404 network_unavailable', async () => {
    for (const network of ['mainnet', 'devnet']) {
      const res = await post(`/v1/networks/${network}/xaman/escrow-payload`, body());
      assert.equal(res.status, 404);
      assert.deepEqual(await res.json(), { error: 'network_unavailable' });
    }
  });

  it('keeps all four product doors closed (403 compliance_closed) and credentials at 405', async () => {
    const doors = [
      ['/v1/donations', 'acceptDonation'],
      ['/v1/charities/example/verify', 'markCharityVerified'],
      ['/v1/receipts', 'issueTaxReceipt'],
      ['/v1/networks/testnet/transactions', 'submitLedgerTransaction'],
    ];
    for (const [p, action] of doors) {
      const res = await post(p, {});
      assert.equal(res.status, 403, p);
      assert.deepEqual(await res.json(), { error: 'compliance_closed', action });
    }
    const creds = await post('/v1/networks/testnet/credentials', {});
    assert.equal(creds.status, 405);
  });

  it('refuses to boot with a malformed VeriChar-controlled address list', () => {
    assert.throws(() => createApiServer({ tokenRecords: [], railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: 'nope' } }), /SECURITY/);
  });
});

describe('index.html Donors rails card', () => {
  const html = fs.readFileSync(repoFile('index.html'), 'utf8');

  it('keeps the Turnstile site key and adds the card inside the single Donors tab', () => {
    assert.match(html, /<meta name="turnstile-site-key" content="0x4AAAAAAGaifTetgq1SppMC">/);
    assert.equal((html.match(/id="donors"/g) || []).length, 1);
    assert.equal((html.match(/data-v="donors"/g) || []).length, 1);
    const donors = html.slice(html.indexOf('id="donors"'), html.indexOf('id="verify"'));
    assert.match(donors, /Donate in Any Currency/);
    assert.match(donors, /Testnet \/ Adapter Ready — Partner Keys Pending/);
    assert.doesNotMatch(donors, /official partner|partnered with|powered by moonpay|powered by coinbase/i);
  });

  it('inline scripts pass node --check', () => {
    const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/ld\+json")[^>]*>([\s\S]*?)<\/script>/g)]
      .map((m) => m[1]).filter((s) => s.trim());
    assert.ok(scripts.length > 0);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verichar-inline-'));
    scripts.forEach((source, i) => {
      const file = path.join(dir, `inline-${i}.js`);
      fs.writeFileSync(file, source);
      execFileSync(process.execPath, ['--check', file]);
    });
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('donation rails on live XRPL Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  const { connectClient } = require('../src/client');
  const { fundTestWallets } = require('./helpers/testnetFaucet');
  let client;

  before(async () => { client = await connectClient(); });
  after(async () => { if (client?.isConnected()) await client.disconnect(); });

  async function submit(tx, wallet) {
    const res = await client.submitAndWait(tx, { wallet, autofill: true });
    assert.equal(res.result.meta.TransactionResult, 'tesSUCCESS', `${tx.TransactionType}`);
    return res.result;
  }

  it('token -> XRP via ripple_path_find + SendMax, then a Xaman-shaped EscrowCreate signed by the donor and finished', { timeout: 240000 }, async () => {
    // Test-only keys stand in for the donor's Xaman wallet; VeriChar code never signs.
    const [liveDonor, liveIssuer, maker, liveVendor] = await fundTestWallets(client, 4, { dropsEach: '25000000' });
    const USD = { currency: 'USD', issuer: liveIssuer.address };

    await submit({ TransactionType: 'AccountSet', Account: liveIssuer.address, SetFlag: xrpl.AccountSetAsfFlags.asfDefaultRipple }, liveIssuer);
    for (const holder of [liveDonor, maker]) {
      await submit({ TransactionType: 'TrustSet', Account: holder.address, LimitAmount: { ...USD, value: '100000' } }, holder);
    }
    await submit({ TransactionType: 'Payment', Account: liveIssuer.address, Destination: liveDonor.address, Amount: { ...USD, value: '100' } }, liveIssuer);
    // Maker sells 10 XRP for 20 USD on the open DEX.
    await submit({ TransactionType: 'OfferCreate', Account: maker.address, TakerGets: '10000000', TakerPays: { ...USD, value: '20' } }, maker);

    const { raw, quote } = await rails.fetchTestnetPathQuote(client, {
      sourceAccount: liveDonor.address,
      destinationAmount: '5000000',
      sourceCurrencies: [USD],
    }, { slippageBps: 100 });
    assert.ok(raw.alternatives.length >= 1, 'Testnet path finding found a USD -> XRP path');
    assert.equal(quote.best.bridges_through_xrp, true);
    assert.equal(quote.best.source_amount.currency, 'USD');
    assert.ok(Number(quote.best.source_amount.value) >= 10 && Number(quote.best.source_amount.value) < 10.01);

    const xrpBefore = BigInt(await client.getXrpBalance(liveDonor.address).then((v) => xrpl.xrpToDrops(v)));
    const pay = await submit(quote.best.unsigned_payment, liveDonor);
    assert.equal(pay.meta.delivered_amount, '5000000');
    const xrpAfter = BigInt(await client.getXrpBalance(liveDonor.address).then((v) => xrpl.xrpToDrops(v)));
    assert.ok(xrpAfter > xrpBefore, 'donor wallet received XRP from its own USD');

    const ledgerTime = (await client.request({ command: 'ledger', ledger_index: 'validated' })).result.ledger.close_time;
    const pair = generateConditionPair();
    const payload = rails.buildXamanEscrowPayload({
      account: liveDonor.address,
      destination: liveVendor.address,
      amountDrops: '5000000',
      condition: pair.condition,
      cancelAfter: ledgerTime + 3600,
      destinationTag: 4242, // every gift names its need by a DestinationTag (1..4294967295)
      memo: { codeHash: CODE_HASH },
      nowMs: xrpl.rippleTimeToUnixTime(ledgerTime),
    });
    const created = await submit({ ...payload.txjson }, liveDonor); // the donor's own signature
    const sequence = created.tx_json?.Sequence ?? created.Sequence;
    const entry = await client.request({ command: 'ledger_entry', escrow: { owner: liveDonor.address, seq: sequence }, ledger_index: 'validated' });
    assert.equal(entry.result.node.Amount, '5000000');
    assert.equal(entry.result.node.Destination, liveVendor.address);
    assert.equal(entry.result.node.Condition, pair.condition);
    assert.equal(entry.result.node.DestinationTag, 4242);

    assert.equal(validateFulfillment(pair.fulfillment, pair.condition), true);
    const finishFee = String(10 * (33 + Math.ceil(Buffer.from(pair.fulfillment, 'hex').length / 16)));
    const vendorBefore = BigInt(xrpl.xrpToDrops(await client.getXrpBalance(liveVendor.address)));
    const finished = await client.submitAndWait({
      TransactionType: 'EscrowFinish', Account: liveVendor.address, Owner: liveDonor.address,
      OfferSequence: sequence, Condition: pair.condition, Fulfillment: pair.fulfillment, Fee: finishFee,
    }, { wallet: liveVendor, autofill: true });
    assert.equal(finished.result.meta.TransactionResult, 'tesSUCCESS');
    const vendorAfter = BigInt(xrpl.xrpToDrops(await client.getXrpBalance(liveVendor.address)));
    assert.equal(vendorAfter - vendorBefore, 5000000n - BigInt(finishFee));
    console.log(`live donation rails: payment ${pay.hash}, escrow ${created.hash}, finish ${finished.result.hash}`);
  });
});
