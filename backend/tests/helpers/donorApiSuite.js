'use strict';

/**
 * Donor API contract (fake validated ledger, fake Xaman): giving from the donor's own wallet
 * (Xaman sign request or a manual unsigned transaction) with a release lock made on the
 * donor's own device (releaseKit.js), linking only what the ledger shows, "my gifts", the
 * refund package, and the retired release condition pool.
 * Run on memory (donorApi_test.js) and Postgres (donorStore_pg_test.js).
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const kitLib = require('../../src/releaseKit');
const { parseOracleConfig } = require('../../src/oracleConfig');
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
  let oracles;
  let oracleKeys;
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

  /** What the donor's browser does: make the release kit for this need on the device. */
  const kitFor = (need) => kitLib.createReleaseKit({
    need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops },
    oracles,
  });
  const kitBody = (kit) => ({ condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares });
  const give = async (need, extra = {}, kit = null) => {
    const k = kit || await kitFor(need);
    const r = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { ...extra, ...kitBody(k) } });
    return { ...r, kit: k };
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
    oracleKeys = [await kitLib.generateOracleKeyPair(), await kitLib.generateOracleKeyPair()];
    oracles = parseOracleConfig(JSON.stringify([
      { id: 'oracle-a', name: 'Delivery oracle A', publicKeyJwk: oracleKeys[0].publicKeyJwk },
      { id: 'oracle-b', name: 'Delivery oracle B', publicKeyJwk: oracleKeys[1].publicKeyJwk },
    ]));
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
      oracles,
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

  it('lists open needs with their gift tags and the two oracles a donor device seals to', async () => {
    const need = await publishNeed();
    const r = await call('GET', '/v1/donor/needs');
    assert.equal(r.status, 200);
    const row = r.body.needs.find((n) => n.id === need.id);
    assert.equal(row.destinationTag, need.destinationTag);
    assert.equal(row.funded, false);
    assert.equal(row.vendor.address, vendor.classicAddress);
    assert.deepEqual(r.body.giving, {
      xaman: true, manual: true, available: true, pausedReason: null, releaseLock: 'made_on_donor_device',
      oracles: oracles.map((o) => ({ id: o.id, name: o.name, keyId: o.keyId, publicKeyJwk: o.publicKeyJwk })),
    });
    assert.doesNotMatch(JSON.stringify(r.body.giving), /"d":/, 'public keys only');
    assert.match(r.body.labels.custody, /never holds your XRP, your keys, or the release secret/);
    assert.match(r.body.labels.lock, /Your device makes this gift's release lock/);
  });

  it('pauses giving when two independent oracles are not connected', async () => {
    const paused = createApiServer({
      tokenRecords: [], applicationStore: backend.applicationStore, applicationDataKey: DATA_KEY, verifyApplication: async () => true,
      walletProofNonces: backend.walletProofNonces, charityPortalStore: backend.charityPortalStore, rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman, now: () => clock, codeHash: 'c'.repeat(40), vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore, deliveryLedger: ledger, donorStore: backend.donorStore, oracles: [],
    });
    await new Promise((resolve) => paused.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${paused.address().port}`;
      const needs = await (await fetch(`${url}/v1/donor/needs`)).json();
      assert.deepEqual([needs.giving.available, needs.giving.pausedReason, needs.giving.oracles], [false, 'oracles_not_configured', []]);
      const need = await publishNeed();
      const kit = await kitFor(need);
      const start = await fetch(`${url}/v1/donor/needs/${need.id}/gifts`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ method: 'manual', account: donor.classicAddress, ...kitBody(kit) }) });
      assert.deepEqual([start.status, (await start.json()).error], [503, 'oracles_not_configured']);
    } finally {
      await new Promise((resolve) => paused.close(resolve));
    }
  });

  it('has retired the release condition pool: nothing is uploaded or handed out', async () => {
    const path = '/v1/custody/conditions';
    const up = await call('POST', path, { token: CUSTODY_TOKEN, body: { batchId: 'b1', conditions: [(await kitFor(await publishNeed())).condition] } });
    assert.deepEqual([up.status, up.body.error], [410, 'release_condition_pool_retired']);
    assert.equal((await call('GET', path)).status, 401);
    assert.equal((await call('GET', path, { token: OTHER_TOKEN })).status, 403);
    const status = await call('GET', path, { token: CUSTODY_TOKEN });
    assert.equal(status.status, 200);
    assert.equal(status.body.pool.retired, true);
    assert.equal(status.body.pool.available, 0);
  });

  it('checks a gift request and its release kit before reserving anything', async () => {
    const need = await publishNeed();
    const other = await publishNeed();
    const kit = await kitFor(need);
    const start = (body) => call('POST', `/v1/donor/needs/${need.id}/gifts`, { body });
    assert.equal((await start({ method: 'wire', ...kitBody(kit) })).body.error, 'invalid_method');
    assert.equal((await start({ method: 'manual', account: 'rNope', ...kitBody(kit) })).body.error, 'invalid_account');
    assert.equal((await start({ method: 'manual', account: vendor.classicAddress, ...kitBody(kit) })).body.error, 'donor_is_vendor');
    assert.equal((await start({ method: 'manual', note: 'x', ...kitBody(kit) })).body.error, 'unknown_field');
    assert.equal((await start({ method: 'manual' })).body.error, 'invalid_condition', 'no lock, no gift');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), condition: '00' })).body.error, 'invalid_condition');
    // A kit made for another need, or with its condition swapped, names the wrong gift.
    const otherKit = await kitFor(other);
    assert.equal((await start({ method: 'manual', ...kitBody(otherKit) })).body.error, 'release_kit_wrong_gift');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), condition: otherKit.condition })).body.error, 'release_kit_wrong_gift');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), oracleShares: [kit.oracleShares[0]] })).body.error, 'release_kit_shares_invalid');
    const readable = { ...kitBody(kit), oracleShares: [{ v: 1, threshold: 2, x: 1, y: 'ab'.repeat(32) }, kit.oracleShares[1]] };
    assert.equal((await start({ method: 'manual', ...readable })).body.error, 'release_kit_shares_invalid', 'a readable share is refused');
    // Secrets are refused by name before anything else looks at the body.
    assert.equal((await start({ method: 'manual', ...kitBody(kit), fulfillment: 'A022' })).body.error, 'secret_fields_not_accepted');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), sealedEnvelope: { ...kit.sealedEnvelope, sealingKey: '00' } })).body.error, 'secret_fields_not_accepted');
    assert.equal((await call('POST', `/v1/donor/needs/${'0'.repeat(8)}-0000-4000-8000-${'0'.repeat(12)}/gifts`, { body: { method: 'manual', ...kitBody(kit) } })).status, 404);
    const ok = await start({ method: 'manual', ...kitBody(kit) });
    assert.equal(ok.status, 201, 'rejected requests reserved nothing: ' + JSON.stringify(ok.body));
  });

  let manualNeed;
  let manualGift;
  it('gives with a manual unsigned transaction that carries the tag, memo, and the donor device condition', async () => {
    manualNeed = await publishNeed();
    const r = await give(manualNeed, { method: 'manual', account: donor.classicAddress });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tx = r.body.unsignedTx;
    assert.equal(tx.TransactionType, 'EscrowCreate');
    assert.equal(tx.Account, donor.classicAddress);
    assert.equal(tx.Destination, vendor.classicAddress);
    assert.equal(tx.DestinationTag, manualNeed.destinationTag);
    assert.equal(tx.Amount, String(manualNeed.totalDrops));
    assert.equal(tx.Condition, r.kit.condition, 'the condition the donor device made, not one from the server');
    assert.equal(r.body.gift.condition, r.kit.condition);
    assert.equal(tx.LastLedgerSequence, ledger.ledgerIndex + 250);
    assert.equal(tx.CancelAfter, xrpl.unixTimeToRippleTime(clock) + 21 * 86400);
    assert.deepEqual(readNeedMemo(tx.Memos), { needId: manualNeed.id });
    assert.ok(!('Fee' in tx) && !('Sequence' in tx) && !('TxnSignature' in tx), 'VeriChar never signs or autofills');
    assert.equal(r.body.xaman, undefined);
    assert.deepEqual(r.body.releaseKit.oracles.map((o) => o.keyId), oracles.map((o) => o.keyId));
    manualGift = { id: r.body.gift.id, tx, kit: r.kit };

    // The sealed kit is public for the oracles, exactly as the donor device made it.
    const kit = await call('GET', r.body.releaseKit.url);
    assert.equal(kit.status, 200);
    assert.deepEqual([kit.body.condition, kit.body.made_on, kit.body.gift.status], [r.kit.condition, 'donor_device', 'started']);
    assert.deepEqual(kit.body.sealedEnvelope, r.kit.sealedEnvelope);
    assert.deepEqual(kit.body.oracleShares, r.kit.oracleShares);
    assert.equal((await call('GET', `/v1/custody/release-kits/${r.kit.condition.toLowerCase()}`)).status, 200);
    assert.equal((await call('GET', `/v1/custody/release-kits/A0258020${'0'.repeat(64)}810120`)).body.error, 'release_kit_not_found');
    // Only both oracles together can open what VeriChar stored.
    const s1 = await kitLib.openOracleShare(kit.body.oracleShares[0], oracleKeys[0].privateKeyJwk, { oracleId: 'oracle-a', condition: tx.Condition });
    const s2 = await kitLib.openOracleShare(kit.body.oracleShares[1], oracleKeys[1].privateKeyJwk, { oracleId: 'oracle-b', condition: tx.Condition });
    const { recoverFulfillment } = require('../../src/fulfillmentCustody');
    const f = recoverFulfillment({ envelope: kit.body.sealedEnvelope, keyShares: [s1, s2], condition: tx.Condition, needId: manualNeed.id, destination: tx.Destination, destinationTag: tx.DestinationTag, amountDrops: tx.Amount });
    assert.ok(await kitLib.fulfillmentMatchesCondition(f, tx.Condition));

    const second = await give(manualNeed, { method: 'manual' });
    assert.deepEqual([second.status, second.body.error], [409, 'need_reserved']);
    const listed = (await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress)).body;
    assert.deepEqual(listed.pending.map((p) => p.id), [manualGift.id]);
  });

  it('links the manual gift only when the validated ledger shows it with the registered condition', async () => {
    const finish = (body) => call('POST', `/v1/donor/gifts/${manualGift.id}/finish`, { body });
    assert.equal((await finish({})).body.error, 'tx_hash_required');
    assert.equal((await finish({ txHash: 'abc' })).body.error, 'invalid_tx_hash');
    const pendingHash = sha('not yet').toUpperCase();
    const waiting = await finish({ txHash: pendingHash });
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger']);

    const stranger = await kitFor(manualNeed);
    const other = landOnLedger({ ...manualGift.tx, Condition: stranger.condition });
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
    const kit = await call('GET', `/v1/custody/release-kits/${manualGift.tx.Condition}`);
    assert.deepEqual([kit.body.gift.status, kit.body.gift.escrowId], ['linked', manualGift.escrowId]);

    const needs = (await call('GET', '/v1/donor/needs')).body.needs;
    assert.equal(needs.find((n) => n.id === manualNeed.id).funded, true);
    const late = await give(manualNeed, { method: 'manual' });
    assert.equal(late.body.error, 'need_already_funded');
  });

  it('gives with a Xaman sign request that Xaman submits from the donor app', async () => {
    const need = await publishNeed();
    const r = await give(need, { method: 'xaman' });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.match(r.body.xaman.signUrl, /^https:\/\/xumm\.app\/sign\//);
    const sent = xaman.last();
    assert.equal(sent.body.txjson.TransactionType, 'EscrowCreate');
    assert.equal(sent.body.txjson.Account, undefined, 'the signer is whoever opens it in Xaman');
    assert.equal(sent.body.txjson.DestinationTag, need.destinationTag);
    assert.equal(sent.body.txjson.Condition, r.kit.condition);
    assert.equal(sent.body.txjson.LastLedgerSequence, undefined);
    assert.deepEqual([sent.body.options.submit, sent.body.options.force_network, sent.body.options.expire], [true, 'TESTNET', 10]);
    assert.equal(sent.body.custom_meta.blob.verichar.signed_by_verichar, false);
    assert.match(sent.body.options.return_url.web, new RegExp(`^https://verichar\\.net/donate\\?gift=${r.body.gift.id}$`));
    assert.doesNotMatch(JSON.stringify(sent.body), /123456789|office@example|sealedEnvelope|oracleShares/);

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

  it('never accepts a condition twice, even after a reservation lapses', async () => {
    const need = await publishNeed();
    const first = await give(need, { method: 'xaman' });
    assert.equal(first.status, 201, JSON.stringify(first.body));
    xaman.reject(xaman.last().uuid);
    assert.equal((await call('POST', `/v1/donor/gifts/${first.body.gift.id}/finish`, { body: {} })).body.state, 'declined');
    clock += 16 * 60 * 1000;
    const reused = await give(need, { method: 'xaman' }, first.kit);
    assert.deepEqual([reused.status, reused.body.error], [409, 'condition_already_used']);
    const fresh = await give(need, { method: 'xaman' });
    assert.equal(fresh.status, 201, JSON.stringify(fresh.body));
    assert.notEqual(fresh.body.unsignedTx.Condition, first.body.unsignedTx.Condition);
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
    assert.doesNotMatch(JSON.stringify(mine.body), /sealedEnvelope|oracleShares/);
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
    assert.equal((await call('POST', `/v1/custody/release-kits/${manualGift.tx.Condition}`, { body: {} })).status, 405);
  });
});
}

module.exports = { donorApiSuite };
