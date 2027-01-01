'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const { createFakeLedger } = require('./helpers/deliveryApiSuite');
const { fromXrplTime } = require('../src/xrplEpoch');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const sha = (t) => createHash('sha256').update(t).digest('hex');

describe('Xaman auditor conditional-pass fixes', () => {
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  let vendorKey;
  let charityKey;
  let walletToken;
  let seq = 800;
  let base;
  let server;
  const stores = {};

  const call = async (method, path, { body, token } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    stores.applicationStore = createFakeApplicationStore();
    stores.charityPortalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => stores.applicationStore.getForReview(id) });
    stores.deliveryStore = createMemoryDeliveryStore();
    stores.donorStore = createMemoryDonorStore();
    stores.walletProofNonces = createMemoryNonceStore();
    server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: stores.applicationStore,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: stores.walletProofNonces,
      charityPortalStore: stores.charityPortalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => stores.applicationStore.getForReview(id),
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: stores.deliveryStore,
      deliveryLedger: ledger,
      donorStore: stores.donorStore,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Family shelter by the harbor.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    Object.assign(stores.applicationStore.rows.get(created.body.application.id), { status: 'verified', xrpl_account: charity.classicAddress });
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: '123456789' } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(f.status, 201, JSON.stringify(f.body));
    walletToken = f.body.session.token;
    ledger.validatedCloseTime = async () => 1;
    ledger.historyCovers = async () => ledger.historyComplete !== false;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  const keyBody = (needId, role, pair, wallet) => {
    const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
    return { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) };
  };

  async function publishNeed() {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Winter coats', quantity: 6, unitPriceXrp: '5', vendorName: 'Harbor Outfitters',
        vendorAddress: vendor.classicAddress, description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    for (const [role, pair, wallet] of [['vendor', vendorKey, vendor], ['charity', charityKey, charity]]) {
      const k = await call('POST', '/v1/custody/needs/' + r.body.need.id + '/release-keys', { body: keyBody(r.body.need.id, role, pair, wallet) });
      assert.equal(k.status, 201, JSON.stringify(k.body));
    }
    return r.body.need;
  }

  async function kitForNeed(need) {
    return kitLib.createReleaseKit({
      need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops },
      keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } },
    });
  }

  async function startGift(need) {
    const kit = await kitForNeed(need);
    const start = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    return { start, created: xaman.last(), kit };
  }

  function signNoLls(created, { sequence = 77 } = {}) {
    xaman.signTx(created.uuid, { txid: null, account: donor.classicAddress, dispatched: 'terQUEUED' });
    const tx = { ...created.body.txjson, Account: donor.classicAddress, Sequence: sequence, Fee: '12', SigningPubKey: donor.publicKey };
    delete tx.LastLedgerSequence;
    const blob = donor.sign(tx).tx_blob;
    xaman.payloads.get(created.uuid).response.hex = blob;
    return { blob, hash: xrpl.hashes.hashSignedTx(blob).toUpperCase(), tx };
  }

  function land(tx, hash, owner = donor.classicAddress) {
    seq += 1;
    ledger.add({
      owner, sequence: seq, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, amount: tx.Amount,
      condition: tx.Condition, cancelAfter: tx.CancelAfter, finishAfter: null, createTxHash: hash,
      createdAt: new Date(clock).toISOString(), needMemo: require('../src/needMemo').readNeedMemo(tx.Memos),
    });
    ledger.txs.set(hash, { owner, sequence: seq, hash, condition: tx.Condition, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null });
    return seq;
  }

  it('M-a: an unseen signed Xaman gift stays reserved after 15 minutes and releases only after stored CancelAfter', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
    xaman.payloads.get(g.created.uuid).meta.exists = false;
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    const cancelAfter = stored.cancelAfter;
    assert.ok(Number.isInteger(cancelAfter));
    clock += 16 * 60_000;
    ledger.validatedCloseTime = async () => cancelAfter;
    const held = await server.noLlsReconcile.runOnce();
    assert.equal(held.released, 0, JSON.stringify(held));
    const secondKit = await kitForNeed(need);
    const second = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: secondKit.condition, sealedEnvelope: secondKit.sealedEnvelope, oracleShares: secondKit.oracleShares } });
    assert.equal(second.status, 409, JSON.stringify(second.body));
    assert.equal(second.body.error, 'need_reserved');

    ledger.validatedCloseTime = async () => cancelAfter + 1;
    clock += 31_000;
    const released = await server.noLlsReconcile.runOnce();
    assert.ok(released.released >= 1, JSON.stringify(released));
    clock += 1000;
    const thirdKit = await kitForNeed(need);
    const third = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: thirdKit.condition, sealedEnvelope: thirdKit.sealedEnvelope, oracleShares: thirdKit.oracleShares } });
    assert.equal(third.status, 201, JSON.stringify(third.body));
  });

  it('M-a: an unseen gift that landed is linked from the destination escrow, not released', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
    xaman.payloads.get(g.created.uuid).meta.exists = false;
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    land(g.created.body.txjson, sha('unseen' + need.id).toUpperCase());
    clock += 16 * 60_000;
    ledger.validatedCloseTime = async () => stored.cancelAfter + 1;
    const result = await server.noLlsReconcile.runOnce();
    const after = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(after.status, 'linked', JSON.stringify({ result, after }));
  });

  it('M-b: finish uses stored no-LLS facts when Xaman no longer has the payload', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    signNoLls(g.created);
    ledger.validatedAccountSequence = async () => 77;
    ledger.ticketExists = async () => true;
    ledger.validatedCloseTime = async () => 1;
    assert.equal((await finish()).status, 202);
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(stored.noLlsPending, true);
    assert.ok(stored.signedTxHash);
    xaman.payloads.get(g.created.uuid).meta.exists = false;
    const again = await finish();
    assert.equal(again.status, 202, JSON.stringify(again.body));
    assert.equal(again.body.state, 'waiting_for_ledger');
  });

  it('L-a: reconcile rotates so a newer signed gift is not starved by older holds', async () => {
    const oldIds = [];
    for (let i = 0; i < 25; i += 1) {
      const need = await publishNeed();
      const g = await startGift(need);
      assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
      oldIds.push(g.start.body.gift.id);
      clock += 4000;
    }
    const need = await publishNeed();
    const g = await startGift(need);
    const signed = signNoLls(g.created);
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    ledger.validatedAccountSequence = async () => 77;
    assert.equal((await finish()).status, 202);
    land(g.created.body.txjson, signed.hash);
    await server.noLlsReconcile.runOnce();
    clock += 31_000;
    await server.noLlsReconcile.runOnce();
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(stored.status, 'linked', JSON.stringify(stored));
  });

  it('L-b: a recently checked young hold is not checked again within 30 seconds', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    assert.equal(g.start.status, 201);
    const first = await server.noLlsReconcile.runOnce();
    assert.ok(first.checked >= 1, JSON.stringify(first));
    const second = await server.noLlsReconcile.runOnce();
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.ok(stored.lastCheckedAt, 'checked time recorded');
    assert.equal(second.checked, 0, JSON.stringify(second));
  });

  it('L-c: a missing hash is not a Sequence failure while ledger history is incomplete', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    signNoLls(g.created);
    ledger.validatedAccountSequence = async () => 77;
    ledger.validatedCloseTime = async () => 1;
    assert.equal((await finish()).status, 202);
    ledger.validatedAccountSequence = async () => 90;
    ledger.historyComplete = false;
    const pending = await finish();
    assert.deepEqual([pending.status, pending.body.state], [202, 'waiting_for_ledger'], JSON.stringify(pending.body));
    ledger.historyComplete = true;
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
  });

  it('UX: heldUntil stays the normal hold until the gift is signed and pending', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(g.start.body.gift.heldUntil, stored.expiresAt);
    const longDate = new Date(fromXrplTime(stored.cancelAfter)).toISOString();
    assert.notEqual(g.start.body.gift.heldUntil, longDate);
  });

  it('Info: finish and reconcile together link a landed gift once', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    const signed = signNoLls(g.created);
    ledger.validatedAccountSequence = async () => 77;
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    assert.equal((await finish()).status, 202);
    land(g.created.body.txjson, signed.hash);
    const [a, b] = await Promise.all([
      finish(),
      server.noLlsReconcile.runOnce(),
    ]);
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(stored.status, 'linked', JSON.stringify({ a, b, stored }));
    const again = await finish();
    assert.equal(again.status, 200, JSON.stringify(again.body));
    assert.equal(again.body.gift.escrowId, stored.escrowId);
  });
});
