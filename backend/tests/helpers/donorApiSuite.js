'use strict';

/**
 * Donor API contract (fake validated ledger, fake Xaman): the release condition pool,
 * giving from the donor's own wallet (Xaman sign request or a manual unsigned
 * transaction), linking only what the ledger shows, "my gifts", and the refund package.
 * Run on memory (donorApi_test.js) and Postgres (donorStore_pg_test.js).
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const { generateConditionPair } = require('../../src/condition');
const { readNeedMemo } = require('../../src/needMemo');
const { createFakeXamanClient } = require('./xamanFake');
const { createFakeLedger } = require('./deliveryApiSuite');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const sha = (t) => createHash('sha256').update(t).digest('hex');
const CUSTODY_TOKEN = randomBytes(32).toString('hex');
const OTHER_TOKEN = randomBytes(32).toString('hex');
const tokenRecord = (token, tenantId, scopes) => ({ keyHash: sha(token), tenantId, scopes });

function donorApiSuite(label, makeBackend, { skip = false } = {}) {
describe(`donor API (${label})`, { skip }, () => {
  let server;
  let base;
  let backend;
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  const pool = Array.from({ length: 6 }, () => generateConditionPair().condition);
  let walletToken;
  let seq = 100;

  const call = async (method, path, { body, token } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  async function publishNeed(o = {}) {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Winter coats', quantity: 6, unitPriceXrp: '5', vendorName: 'Harbor Outfitters',
        vendorAddress: vendor.classicAddress, description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21, ...o,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    return r.body.need;
  }

  /** Put what the donor's wallet would have created on the fake validated ledger. */
  function landOnLedger(tx, { owner = donor.classicAddress, hash = sha(`tx${seq}`).toUpperCase(), ...o } = {}) {
    seq += 1;
    const memo = tx.Memos ? readNeedMemo(tx.Memos) : null;
    ledger.add({
      owner, sequence: seq, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, amount: tx.Amount,
      condition: tx.Condition, cancelAfter: tx.CancelAfter, finishAfter: null, createTxHash: hash,
      createdAt: new Date(clock).toISOString(), needMemo: memo, ...o,
    });
    ledger.txs.set(hash, { owner, sequence: seq, hash });
    return { hash, sequence: seq };
  }

  before(async () => {
    backend = await makeBackend();
    const apps = backend.applicationStore;
    server = createApiServer({
      tokenRecords: [tokenRecord(CUSTODY_TOKEN, 'release-keys', ['custody:conditions']), tokenRecord(OTHER_TOKEN, 'tenant-a', ['tenant:read'])],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: backend.walletProofNonces,
      charityPortalStore: backend.charityPortalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore,
      deliveryLedger: ledger,
      donorStore: backend.donorStore,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Family shelter by the harbor.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    await backend.verify(created.body.application.id, charity.classicAddress);
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(f.status, 201);
    walletToken = f.body.session.token;
  });
  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (backend) await backend.close();
  });

  it('lists open needs with their gift tags, and refuses to start without release conditions', async () => {
    const need = await publishNeed();
    const r = await call('GET', '/v1/donor/needs');
    assert.equal(r.status, 200);
    const row = r.body.needs.find((n) => n.id === need.id);
    assert.equal(row.destinationTag, need.destinationTag);
    assert.equal(row.funded, false);
    assert.equal(row.vendor.address, vendor.classicAddress);
    assert.deepEqual(r.body.giving, { xaman: true, manual: true, available: false });
    assert.match(r.body.labels.custody, /never holds your XRP, your keys, or the release secret/);
    const start = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'manual', account: donor.classicAddress } });
    assert.deepEqual([start.status, start.body.error], [503, 'no_release_conditions']);
  });

  it('takes public conditions only from release key holders', async () => {
    const path = '/v1/custody/conditions';
    assert.equal((await call('POST', path, { body: { batchId: 'b1', conditions: pool } })).status, 401);
    assert.equal((await call('POST', path, { token: OTHER_TOKEN, body: { batchId: 'b1', conditions: pool } })).status, 403);
    const bad = await call('POST', path, { token: CUSTODY_TOKEN, body: { batchId: 'b1', conditions: ['00'] } });
    assert.equal(bad.body.error, 'invalid_condition');
    const secret = await call('POST', path, { token: CUSTODY_TOKEN, body: { batchId: 'b1', conditions: pool, fulfillment: 'A0' } });
    assert.equal(secret.body.error, 'secret_fields_not_accepted');
    const ok = await call('POST', path, { token: CUSTODY_TOKEN, body: { batchId: 'b1', conditions: pool.slice(0, 5) } });
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.deepEqual([ok.body.added, ok.body.duplicates], [5, 0]);
    const again = await call('POST', path, { token: CUSTODY_TOKEN, body: { batchId: 'b2', conditions: pool.slice(4) } });
    assert.deepEqual([again.body.added, again.body.duplicates], [1, 1]);
    const status = await call('GET', path, { token: CUSTODY_TOKEN });
    assert.deepEqual(status.body.pool, { total: 6, assigned: 0, available: 6 });
  });

  it('checks a gift request before reserving anything', async () => {
    const need = await publishNeed();
    const start = (body) => call('POST', `/v1/donor/needs/${need.id}/gifts`, { body });
    assert.equal((await start({ method: 'wire' })).body.error, 'invalid_method');
    assert.equal((await start({ method: 'manual', account: 'rNope' })).body.error, 'invalid_account');
    assert.equal((await start({ method: 'manual', account: vendor.classicAddress })).body.error, 'donor_is_vendor');
    assert.equal((await start({ method: 'manual', note: 'x' })).body.error, 'unknown_field');
    assert.equal((await call('POST', `/v1/donor/needs/${'0'.repeat(8)}-0000-4000-8000-${'0'.repeat(12)}/gifts`, { body: { method: 'manual' } })).status, 404);
    const status = await call('GET', '/v1/custody/conditions', { token: CUSTODY_TOKEN });
    assert.equal(status.body.pool.assigned, 0, 'rejected requests take no condition');
  });

  let manualNeed;
  let manualGift;
  it('gives with a manual unsigned transaction that carries the tag, memo, and a pooled condition', async () => {
    manualNeed = await publishNeed();
    const r = await call('POST', `/v1/donor/needs/${manualNeed.id}/gifts`, { body: { method: 'manual', account: donor.classicAddress } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tx = r.body.unsignedTx;
    assert.equal(tx.TransactionType, 'EscrowCreate');
    assert.equal(tx.Account, donor.classicAddress);
    assert.equal(tx.Destination, vendor.classicAddress);
    assert.equal(tx.DestinationTag, manualNeed.destinationTag);
    assert.equal(tx.Amount, String(manualNeed.totalDrops));
    assert.ok(pool.includes(tx.Condition));
    assert.equal(tx.LastLedgerSequence, ledger.ledgerIndex + 250);
    assert.equal(tx.CancelAfter, xrpl.unixTimeToRippleTime(clock) + 21 * 86400);
    assert.deepEqual(readNeedMemo(tx.Memos), { needId: manualNeed.id });
    assert.ok(!('Fee' in tx) && !('Sequence' in tx) && !('TxnSignature' in tx), 'VeriChar never signs or autofills');
    assert.equal(r.body.xaman, undefined);
    manualGift = { id: r.body.gift.id, tx };

    const second = await call('POST', `/v1/donor/needs/${manualNeed.id}/gifts`, { body: { method: 'manual' } });
    assert.deepEqual([second.status, second.body.error], [409, 'need_reserved']);
    const listed = (await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress)).body;
    assert.deepEqual(listed.pending.map((p) => p.id), [manualGift.id]);
  });

  it('links the manual gift only when the validated ledger shows it with the assigned condition', async () => {
    const finish = (body) => call('POST', `/v1/donor/gifts/${manualGift.id}/finish`, { body });
    assert.equal((await finish({})).body.error, 'tx_hash_required');
    assert.equal((await finish({ txHash: 'abc' })).body.error, 'invalid_tx_hash');
    const pendingHash = sha('not yet').toUpperCase();
    const waiting = await finish({ txHash: pendingHash });
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger']);

    const other = landOnLedger({ ...manualGift.tx, Condition: pool[5] });
    const mismatch = await finish({ txHash: other.hash });
    assert.deepEqual([mismatch.status, mismatch.body.error], [409, 'escrow_condition_mismatch']);
    const untagged = landOnLedger({ ...manualGift.tx, DestinationTag: undefined });
    assert.equal((await finish({ txHash: untagged.hash })).body.error, 'escrow_missing_destination_tag');

    const real = landOnLedger(manualGift.tx);
    const ok = await finish({ txHash: real.hash.toLowerCase() });
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.equal(ok.body.state, 'linked');
    assert.equal(ok.body.escrow.matchMethod, 'destination_tag');
    assert.match(ok.body.gift.createTxUrl, new RegExp(`^https://testnet\\.xrpl\\.org/transactions/${real.hash}$`));
    const again = await finish({ txHash: real.hash });
    assert.deepEqual([again.status, again.body.state], [200, 'linked']);
    manualGift.escrowId = ok.body.gift.escrowId;

    const needs = (await call('GET', '/v1/donor/needs')).body.needs;
    assert.equal(needs.find((n) => n.id === manualNeed.id).funded, true);
    const late = await call('POST', `/v1/donor/needs/${manualNeed.id}/gifts`, { body: { method: 'manual' } });
    assert.equal(late.body.error, 'need_already_funded');
  });

  it('gives with a Xaman sign request that Xaman submits from the donor app', async () => {
    const need = await publishNeed();
    const r = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'xaman' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.match(r.body.xaman.signUrl, /^https:\/\/xumm\.app\/sign\//);
    const sent = xaman.last();
    assert.equal(sent.body.txjson.TransactionType, 'EscrowCreate');
    assert.equal(sent.body.txjson.Account, undefined, 'the signer is whoever opens it in Xaman');
    assert.equal(sent.body.txjson.DestinationTag, need.destinationTag);
    assert.equal(sent.body.txjson.LastLedgerSequence, undefined);
    assert.deepEqual([sent.body.options.submit, sent.body.options.force_network, sent.body.options.expire], [true, 'TESTNET', 10]);
    assert.equal(sent.body.custom_meta.blob.verichar.signed_by_verichar, false);
    assert.match(sent.body.options.return_url.web, new RegExp(`^https://verichar\\.net/donate\\?gift=${r.body.gift.id}$`));
    assert.doesNotMatch(JSON.stringify(sent.body), /123456789|office@example/);

    const finish = () => call('POST', `/v1/donor/gifts/${r.body.gift.id}/finish`, { body: {} });
    assert.equal((await finish()).body.state, 'waiting_for_signature');
    const tx = { ...sent.body.txjson, Account: donor.classicAddress };
    const hash = sha('xaman-signed').toUpperCase();
    xaman.signTx(sent.uuid, { txid: hash, account: donor.classicAddress });
    assert.equal((await finish()).body.state, 'waiting_for_ledger', 'Xaman saying it was sent is not enough');
    landOnLedger(tx, { hash });
    const ok = await finish();
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.equal(ok.body.gift.createTxHash, hash);
  });

  it('never reuses a release condition, even after a reservation lapses', async () => {
    const need = await publishNeed();
    const first = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'xaman' } });
    xaman.reject(xaman.last().uuid);
    assert.equal((await call('POST', `/v1/donor/gifts/${first.body.gift.id}/finish`, { body: {} })).body.state, 'declined');
    clock += 16 * 60 * 1000;
    const second = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'xaman' } });
    assert.equal(second.status, 201, JSON.stringify(second.body));
    assert.notEqual(second.body.unsignedTx.Condition, first.body.unsignedTx.Condition);
    const status = await call('GET', '/v1/custody/conditions', { token: CUSTODY_TOKEN });
    assert.equal(status.body.pool.assigned, 4);
  });

  it('tracks my gifts with the timeline and offers the refund only after the window opens', async () => {
    const mine = await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress);
    assert.equal(mine.status, 200);
    assert.equal(mine.body.gifts.length, 2);
    const g = mine.body.gifts.find((x) => x.escrow.id === manualGift.escrowId);
    assert.equal(g.need.destinationTag, manualNeed.destinationTag);
    assert.equal(typeof g.need.charity.name, 'string');
    assert.deepEqual(g.timeline.map((s) => s.key), ['listed', 'funded', 'delivered', 'confirmed', 'released', 'refund_window']);
    assert.equal(g.refund.available, false);
    assert.equal((await call('GET', '/v1/donor/gifts?account=nope')).body.error, 'invalid_account');
    const early = await call('POST', `/v1/donor/escrows/${manualGift.escrowId}/refund-xaman`, { body: {} });
    assert.equal(early.body.error, 'refund_window_not_open');

    clock += 22 * DAY;
    const later = (await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress)).body;
    const refund = later.gifts.find((x) => x.escrow.id === manualGift.escrowId).refund;
    assert.equal(refund.available, true);
    assert.deepEqual(refund.unsigned_escrow_cancel, {
      TransactionType: 'EscrowCancel', Account: donor.classicAddress, Owner: donor.classicAddress, OfferSequence: g.escrow.sequence,
    });
    const viaXaman = await call('POST', `/v1/donor/escrows/${manualGift.escrowId}/refund-xaman`, { body: {} });
    assert.equal(viaXaman.status, 201);
    assert.equal(xaman.last().body.txjson.TransactionType, 'EscrowCancel');
    assert.equal(xaman.last().body.custom_meta.blob.verichar.kind, 'donor_escrow_cancel');
  });

  it('answers only the methods each route supports', async () => {
    assert.equal((await call('POST', '/v1/donor/needs', { body: {} })).status, 405);
    assert.equal((await call('GET', `/v1/donor/gifts/${manualGift.id}/finish`)).status, 405);
    assert.equal((await call('DELETE', '/v1/custody/conditions', { token: CUSTODY_TOKEN })).status, 405);
  });
});
}

module.exports = { donorApiSuite };
