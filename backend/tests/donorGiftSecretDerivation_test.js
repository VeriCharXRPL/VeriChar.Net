'use strict';

// Donor gift secrets: HKDF subkey, previous-key acceptance, and legacy raw-key acceptance during the transition.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, createHmac, hkdfSync } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const { walletSession } = require('./helpers/accountSession');

const KEY_A = Buffer.alloc(32, 9);
const KEY_B = Buffer.alloc(32, 4);
const DATA_KEY = KEY_B.toString('hex');
const EIN = '123456789';
const msg = (rec) => ['verichar/donor-gift', String(rec.id).toLowerCase(), rec.condition].join('/');
const sub = (k) => Buffer.from(hkdfSync('sha256', k, Buffer.alloc(0), 'verichar donor gift secret v1', 32));
const hkdfSecret = (k, rec) => createHmac('sha256', sub(k)).update(msg(rec)).digest('hex');
const rawSecret = (k, rec) => createHmac('sha256', k).update(msg(rec)).digest('hex');

describe('donor gift secrets', () => {
  let server; let base; let donorStore; let clock = Date.now();
  const xaman = createFakeXamanClient();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  let need; let keys;
  const call = async (method, p, { body, token, headers = {} } = {}) => {
    const response = await fetch(base + p, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let json = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: response.status, body: json, cookies: response.headers.getSetCookie ? response.headers.getSetCookie() : [] };
  };

  before(async () => {
    process.env.APPLICATION_DATA_KEY_PREVIOUS = KEY_A.toString('hex');
    const applicationStore = createFakeApplicationStore();
    const charityPortalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => applicationStore.getForReview(id) });
    donorStore = createMemoryDonorStore();
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: createMemoryNonceStore(), charityPortalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => applicationStore.getForReview(id), xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} }, verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity', now: () => clock, codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() }, deliveryStore: createMemoryDeliveryStore(), donorStore,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
    const created = await call('POST', '/v1/applications', { body: {
      kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
      taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Family shelter by the harbor.', privacyConsent: true, challengeToken: 'ok',
    } });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    Object.assign(applicationStore.rows.get(created.body.application.id), { status: 'verified', xrpl_account: charity.classicAddress });
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    const token = f.body.session && f.body.session.token;
    assert.ok(token, JSON.stringify(f.body));
    const vendorKey = await kitLib.generateHybridPartyKeyPair();
    const charityKey = await kitLib.generateHybridPartyKeyPair();
    keys = { vendor: vendorKey, charity: charityKey };
    const n = await call('POST', '/v1/charity/needs', { token, body: {
      item: 'Winter coats', quantity: 60, unitPriceXrp: '5', vendorName: 'Harbor Outfitters', vendorAddress: vendor.classicAddress,
      description: 'Coats for the shelter.', listingExpiresAt: new Date(clock + 20 * 86400000).toISOString(), cancelAfterDays: 21,
    } });
    assert.equal(n.status, 201, JSON.stringify(n.body));
    need = n.body.need;
    for (const [role, pair, wallet] of [['vendor', vendorKey, vendor], ['charity', charityKey, charity]]) {
      const statement = partyKeys.keyStatement({ needId: need.id, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
      const r = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', { body: { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) } });
      assert.equal(r.status, 201, JSON.stringify(r.body));
    }
  });
  after(async () => { delete process.env.APPLICATION_DATA_KEY_PREVIOUS; if (server) await new Promise((r) => server.close(r)); });

  async function startGift() {
    clock += 2 * 60 * 60 * 1000; // let the previous reservation lapse
    const pub = (k) => ({ publicKeyJwk: k.publicKeyJwk, ...(k.mlKemPublicKey ? { mlKemPublicKey: k.mlKemPublicKey } : {}) });
    const kit = await kitLib.createReleaseKit({
      need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops },
      keys: { vendor: pub(keys.vendor), charity: pub(keys.charity) },
    });
    const r = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const rec = await donorStore.getRequest(r.body.gift.id);
    return { r, rec };
  }
  const finish = (id, secret) => call('POST', '/v1/donor/gifts/' + id + '/finish', { body: secret === undefined ? {} : { requestSecret: secret } });

  it('issues the HKDF-derived secret, not the raw-key HMAC', async () => {
    const { r, rec } = await startGift();
    assert.equal(r.body.requestSecret, hkdfSecret(KEY_B, rec));
    assert.notEqual(r.body.requestSecret, rawSecret(KEY_B, rec));
  });

  it('accepts the current secret, the previous key secret, and legacy raw-key secrets during the transition', async () => {
    const { rec } = await startGift();
    const notOwner = async (secret) => (await finish(rec.id, secret)).status === 404;
    assert.equal(await notOwner(hkdfSecret(KEY_B, rec)), false, 'current HKDF secret');
    assert.equal(await notOwner(hkdfSecret(KEY_A, rec)), false, 'previous key HKDF secret');
    assert.equal(await notOwner(rawSecret(KEY_B, rec)), false, 'legacy raw current key');
    assert.equal(await notOwner(rawSecret(KEY_A, rec)), false, 'legacy raw previous key');
    assert.equal(await notOwner('a'.repeat(64)), true, 'random secret rejected');
  });

  it('stops accepting legacy raw-key secrets after the transition window', async () => {
    const { rec } = await startGift();
    const saved = clock;
    clock = Date.parse('2027-02-01T00:00:00Z');
    try {
      assert.equal((await finish(rec.id, rawSecret(KEY_B, rec))).status, 404);
      assert.notEqual((await finish(rec.id, hkdfSecret(KEY_B, rec))).status, 404);
      assert.notEqual((await finish(rec.id, hkdfSecret(KEY_A, rec))).status, 404);
    } finally { clock = saved; }
  });

  it('accepts a resume cookie issued with the legacy or previous-key secret during the transition', async () => {
    const { rec } = await startGift();
    const cookieFor = (secret) => {
      const secretHash = createHash('sha256').update(secret).digest();
      const proof = createHmac('sha256', secretHash).update('verichar/xaman-resume/donorGift/' + rec.id.toLowerCase()).digest('hex');
      return 'vc_xaman_gift=' + rec.id.toLowerCase() + '.' + proof;
    };
    const withCookie = (secret) => call('POST', '/v1/donor/gifts/' + rec.id + '/finish', { body: {}, headers: { cookie: cookieFor(secret), 'x-verichar-csrf': '1' } });
    for (const secret of [hkdfSecret(KEY_B, rec), hkdfSecret(KEY_A, rec), rawSecret(KEY_B, rec), rawSecret(KEY_A, rec)]) {
      assert.notEqual((await withCookie(secret)).status, 404, 'cookie accepted');
    }
    assert.equal((await withCookie('b'.repeat(64))).status, 404, 'unknown secret cookie rejected');
    const saved = clock;
    clock = Date.parse('2027-02-01T00:00:00Z');
    try {
      assert.equal((await withCookie(rawSecret(KEY_B, rec))).status, 404, 'legacy cookie refused after the window');
      assert.notEqual((await withCookie(hkdfSecret(KEY_A, rec))).status, 404, 'previous key still accepted');
    } finally { clock = saved; }
  });
});
