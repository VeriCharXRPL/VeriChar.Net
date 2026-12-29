'use strict';

/**
 * Wave 5 key rotation: APPLICATION_DATA_KEY (current, every write) + APPLICATION_DATA_KEY_PREVIOUS
 * (optional, read-only fallback). Offline tests (no Postgres): validation, AES-GCM fallback, blind-index
 * candidates, tracking seal/open, account-security and clinician sealed secrets, the second-factor
 * API (TOTP + recovery codes issued before a rotation), and charity email sign-in by blind index.
 * The Postgres side (409 tracking_number_in_use and carrier webhook lookup across a rotation,
 * re-seal sweep) is in keyRotation_pg_test.js.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const app = require('../src/applicationData');
const shipping = require('../src/shippingTracking');
const { createMemoryVendorStore, createDefaultVendorStore } = require('../src/vendorStore');
const sec = require('../src/accountSecurity');
const { screeningView } = require('../src/careApi');
const { deriveClinicianDataKey } = require('../src/careScreening');
const emailLogin = require('../src/emailLogin');
const { deriveWalletLinkKey } = require('../src/charityPortal');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const partyKeys = require('../src/partyKeys');
const Vault = require('../src/keyVault');

const KEY_A = Buffer.alloc(32, 0xa1).toString('hex');
const KEY_B = Buffer.alloc(32, 0xb2).toString('hex');
const KEY_C = Buffer.alloc(32, 0xc3).toString('hex');
const UPS = '1Z999AA10123456784';
const ENV_NAME = 'APPLICATION_DATA_KEY_PREVIOUS';

function withEnv(value, fn) {
  const saved = process.env[ENV_NAME];
  if (value === undefined) delete process.env[ENV_NAME]; else process.env[ENV_NAME] = value;
  const restore = () => { if (saved === undefined) delete process.env[ENV_NAME]; else process.env[ENV_NAME] = saved; };
  try {
    const out = fn();
    if (out && typeof out.then === 'function') return out.finally(restore);
    restore();
    return out;
  } catch (error) { restore(); throw error; }
}

describe('APPLICATION_DATA_KEY_PREVIOUS validation (fail closed)', () => {
  it('unset, empty and whitespace-only mean "no previous key"', () => {
    for (const v of [undefined, null, '', '   ', '\t\n']) assert.equal(app.getPreviousApplicationDataKey(v, KEY_B), null);
    assert.equal(withEnv(undefined, () => app.getPreviousApplicationDataKey(undefined, KEY_B)), null);
    assert.equal(withEnv('  ', () => app.getPreviousApplicationDataKey(undefined, KEY_B)), null);
  });

  it('a valid 64-hex key (any case) or a 32-byte Buffer is accepted', () => {
    assert.deepEqual(app.getPreviousApplicationDataKey(KEY_A, KEY_B), Buffer.from(KEY_A, 'hex'));
    assert.deepEqual(app.getPreviousApplicationDataKey(KEY_A.toUpperCase(), KEY_B), Buffer.from(KEY_A, 'hex'));
    assert.deepEqual(app.getPreviousApplicationDataKey(Buffer.from(KEY_A, 'hex'), KEY_B), Buffer.from(KEY_A, 'hex'));
    assert.deepEqual(withEnv(KEY_A, () => app.getPreviousApplicationDataKey(undefined, KEY_B)), Buffer.from(KEY_A, 'hex'));
    const both = app.getApplicationDataKeys(KEY_B, KEY_A);
    assert.deepEqual([both.current, both.previous], [Buffer.from(KEY_B, 'hex'), Buffer.from(KEY_A, 'hex')]);
    assert.equal(app.getApplicationDataKeys(KEY_B, '').previous, null);
  });

  it('malformed values throw a clear error that never contains key material', () => {
    const bad = ['abcd', KEY_A.slice(1), KEY_A + '0', 'g'.repeat(64), ' ' + KEY_A, KEY_A + ' ', Buffer.alloc(31), Buffer.alloc(33), 12345, {}, true];
    for (const v of bad) {
      assert.throws(() => app.getPreviousApplicationDataKey(v, KEY_B), (e) => {
        assert.match(e.message, /^APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes encoded as 64 hexadecimal characters\.$/);
        return true;
      });
    }
    assert.throws(() => withEnv('not-hex', () => app.getPreviousApplicationDataKey(undefined, KEY_B)), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
  });

  it('a previous key equal to the current key throws (case-insensitive, hex or Buffer)', () => {
    for (const [prev, cur] of [[KEY_A, KEY_A], [KEY_A.toUpperCase(), KEY_A], [KEY_A, KEY_A.toUpperCase()], [Buffer.from(KEY_A, 'hex'), KEY_A], [KEY_A, Buffer.from(KEY_A, 'hex')]]) {
      assert.throws(() => app.getPreviousApplicationDataKey(prev, cur), (e) => {
        assert.equal(e.message, 'APPLICATION_DATA_KEY_PREVIOUS must differ from APPLICATION_DATA_KEY.');
        assert.ok(!e.message.includes(KEY_A));
        return true;
      });
    }
    assert.throws(() => app.getApplicationDataKeys(KEY_A, KEY_A.toUpperCase()), /must differ/);
  });
});

describe('private data (AES-256-GCM) across a rotation', () => {
  const secret = { organizationName: 'Harbor Family Shelter', taxId: '123456789' };
  const keyA = app.getApplicationDataKey(KEY_A);
  const keyB = app.getApplicationDataKey(KEY_B);

  function rec(enc) { return { private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag }; }

  it('encrypt with A; rotate to B (current) + A (previous): decrypt succeeds; new encrypts use B and fail under A alone', () => {
    const old = rec(app.encryptPrivateData(secret, keyA));
    assert.throws(() => app.decryptPrivateData(old, keyB, null), /authenticate/);
    assert.throws(() => app.decryptPrivateData(old, keyB, undefined), /authenticate/, 'no env previous: no fallback');
    assert.deepEqual(app.decryptPrivateData(old, keyB, KEY_A), secret);
    assert.deepEqual(withEnv(KEY_A, () => app.decryptPrivateData(old, keyB)), secret, 'env fallback');

    const fresh = rec(app.encryptPrivateData(secret, keyB));
    assert.throws(() => app.decryptPrivateData(fresh, keyA, null), /authenticate/, 'new data is not readable under A alone');
    assert.deepEqual(app.decryptPrivateData(fresh, keyB, KEY_A), secret);
  });

  it('reports which key opened the row, so a sweep knows what to re-encrypt', () => {
    const old = rec(app.encryptPrivateData(secret, keyA));
    const fresh = rec(app.encryptPrivateData(secret, keyB));
    assert.equal(app.decryptPrivateDataWithKeyInfo(old, keyB, KEY_A).usedPrevious, true);
    assert.equal(app.decryptPrivateDataWithKeyInfo(fresh, keyB, KEY_A).usedPrevious, false);
  });

  it('rotating A out stops A rows opening; a third key never opens either; tampering still fails', () => {
    const old = rec(app.encryptPrivateData(secret, keyA));
    assert.throws(() => app.decryptPrivateData(old, keyB, KEY_C), /authenticate/);
    assert.throws(() => app.decryptPrivateData({ ...old, private_auth_tag: Buffer.alloc(16) }, keyB, KEY_A), /authenticate/);
    const failure = (() => { try { app.decryptPrivateData(old, keyB, KEY_C); } catch (e) { return e; } return null; })();
    assert.ok(!failure.message.includes(KEY_A) && !failure.message.includes(KEY_B) && !failure.message.includes(KEY_C));
  });

  it('a misconfigured previous key fails closed even when the current key would work', () => {
    const fresh = rec(app.encryptPrivateData(secret, keyB));
    assert.throws(() => app.decryptPrivateData(fresh, keyB, 'nope'), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
    assert.throws(() => app.decryptPrivateData(fresh, keyB, KEY_B), /must differ/);
    assert.throws(() => withEnv('zz', () => app.decryptPrivateData(fresh, keyB)), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
  });
});

describe('shipping tracking keys: seal, open and blind-index candidates across a rotation', () => {
  const keysA = shipping.deriveTrackingKeys(KEY_A, null);
  const keysBA = shipping.deriveTrackingKeys(KEY_B, KEY_A);
  const keysB = shipping.deriveTrackingKeys(KEY_B, null);

  it('without a previous key nothing changes: one blind index, previous is null', () => {
    assert.equal(withEnv(undefined, () => shipping.deriveTrackingKeys(KEY_B).previous), null);
    assert.equal(keysB.previous, null);
    assert.deepEqual(shipping.trackingBlindIndexes(keysB, 'ups', UPS), [shipping.trackingBlindIndex(keysB, 'ups', UPS)]);
  });

  it('writes always use the current key; opening falls back to the previous key', () => {
    const sealedA = shipping.sealTrackingNumber(keysA, { escrowId: 'e1', carrier: 'ups', trackingNumber: UPS });
    const sealedB = shipping.sealTrackingNumber(keysBA, { escrowId: 'e1', carrier: 'ups', trackingNumber: UPS });
    assert.equal(sealedB.blindIndex, shipping.trackingBlindIndex(keysB, 'ups', UPS), 'a rotated store indexes under B');
    assert.notEqual(sealedA.blindIndex, sealedB.blindIndex);
    const open = (keys, s) => shipping.openTrackingNumberWithKeyInfo(keys, { escrowId: 'e1', carrier: 'ups', ...s });
    assert.deepEqual(open(keysBA, sealedA), { trackingNumber: UPS, usedPrevious: true });
    assert.deepEqual(open(keysBA, sealedB), { trackingNumber: UPS, usedPrevious: false });
    assert.equal(shipping.openTrackingNumber(keysBA, { escrowId: 'e1', carrier: 'ups', ...sealedA }), UPS);
    assert.throws(() => open(keysA, sealedB), /authenticate/, 'B-sealed data does not open under A alone');
    assert.throws(() => open(keysB, sealedA), /authenticate/, 'rotating A out: A-sealed data no longer opens');
  });

  it('the previous key does not weaken the gift/carrier binding', () => {
    const sealedA = shipping.sealTrackingNumber(keysA, { escrowId: 'e1', carrier: 'ups', trackingNumber: UPS });
    assert.throws(() => shipping.openTrackingNumber(keysBA, { ...sealedA, escrowId: 'e2', carrier: 'ups' }), /authenticate/);
    assert.throws(() => shipping.openTrackingNumber(keysBA, { ...sealedA, escrowId: 'e1', carrier: 'usps' }), /authenticate/);
  });

  it('blind-index candidates are [current, previous]; lookups under B+A match A and B rows, B alone only B rows', () => {
    const idxA = shipping.trackingBlindIndex(keysA, 'ups', UPS);
    const idxB = shipping.trackingBlindIndex(keysB, 'ups', UPS);
    const cands = shipping.trackingBlindIndexes(keysBA, 'ups', ' 1z999aa10123456784 ');
    assert.deepEqual(cands, [idxB, idxA]);
    assert.ok(cands.includes(idxA) && cands.includes(idxB));
    assert.ok(!shipping.trackingBlindIndexes(keysB, 'ups', UPS).includes(idxA), 'rotating A out stops matching A rows');
    assert.throws(() => shipping.trackingBlindIndexes(keysBA, 'ontrac', UPS), /Carrier must be/);
  });

  it('deriveTrackingKeys validates the previous key', () => {
    assert.throws(() => shipping.deriveTrackingKeys(KEY_B, 'abc'), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
    assert.throws(() => shipping.deriveTrackingKeys(KEY_B, KEY_B.toUpperCase()), /must differ/);
    assert.throws(() => shipping.deriveTrackingKeys(Buffer.from(KEY_B, 'hex'), Buffer.from(KEY_B, 'hex')), /must differ/);
    assert.equal(shipping.deriveTrackingKeys(KEY_B, '  ').previous, null);
  });
});

describe('memory vendor store with a previous key configured', () => {
  const NOW = Date.parse('2026-12-12T15:00:00Z');
  const gift = (n) => ({ escrowId: '00000000-0000-4000-8000-00000000000' + n, needId: '10000000-0000-4000-8000-00000000000' + n, vendorAddress: 'rVendor' + n });

  it('keeps one parcel per gift (409), looks parcels up for webhooks, and re-seal is a no-op', async () => {
    const store = createMemoryVendorStore({ applicationDataKey: KEY_B, previousApplicationDataKey: KEY_A, now: () => NOW });
    const first = await store.attachShipment({ ...gift(1), carrier: 'ups', trackingNumber: UPS }, NOW);
    assert.equal(first.shipment.trackingNumber, UPS);
    assert.deepEqual(await store.attachShipment({ ...gift(2), carrier: 'ups', trackingNumber: UPS.toLowerCase() }, NOW), { conflict: 'tracking_number_in_use' });
    const found = await store.findShipmentsByTracking('UPS', UPS);
    assert.equal(found.length, 1);
    assert.equal(found[0].escrowId, gift(1).escrowId);
    assert.deepEqual(await store.resealTrackingNumbers(), { resealed: 0, scanned: 1 });
  });

  it('rejects a malformed or equal previous key at construction, and reads the env in createDefaultVendorStore', () => {
    assert.throws(() => createMemoryVendorStore({ applicationDataKey: KEY_B, previousApplicationDataKey: 'x' }), /APPLICATION_DATA_KEY_PREVIOUS/);
    assert.throws(() => createMemoryVendorStore({ applicationDataKey: KEY_B, previousApplicationDataKey: KEY_B }), /must differ/);
    assert.equal(createDefaultVendorStore({}).kind, 'memory');
  });
});

describe('sealed second-factor and clinician secrets across a rotation', () => {
  const keyOf = (hex) => sec.deriveAccountSecurityKey(Buffer.from(hex, 'hex'));

  it('openSecret takes one key or a [current, previous] list; sealSecret always takes the single current key', () => {
    const sealedA = sec.sealSecret(keyOf(KEY_A), 'JBSWY3DPEHPK3PXP', 'acct:totp');
    const sealedB = sec.sealSecret(keyOf(KEY_B), 'JBSWY3DPEHPK3PXP', 'acct:totp');
    assert.throws(() => sec.openSecret(keyOf(KEY_B), sealedA, 'acct:totp'), /authenticate/);
    assert.equal(sec.openSecret([keyOf(KEY_B), keyOf(KEY_A)], sealedA, 'acct:totp'), 'JBSWY3DPEHPK3PXP');
    assert.equal(sec.openSecret([keyOf(KEY_B), keyOf(KEY_A)], sealedB, 'acct:totp'), 'JBSWY3DPEHPK3PXP');
    assert.throws(() => sec.openSecret(keyOf(KEY_A), sealedB, 'acct:totp'), /authenticate/, 'new secrets need B');
    assert.throws(() => sec.openSecret([keyOf(KEY_B), keyOf(KEY_C)], sealedA, 'acct:totp'), /authenticate/);
    assert.throws(() => sec.openSecret([keyOf(KEY_B), keyOf(KEY_A)], sealedA, 'acct:other'), /authenticate/, 'AAD still binds');
    assert.throws(() => sec.openSecret([keyOf(KEY_B), keyOf(KEY_A)], { v: 2 }, 'x'), (e) => e.code === 'sealed_secret_invalid');
  });

  it('the clinician screening view opens legal names sealed before the rotation', () => {
    const kA = deriveClinicianDataKey(Buffer.from(KEY_A, 'hex'));
    const kB = deriveClinicianDataKey(Buffer.from(KEY_B, 'hex'));
    const clinician = { id: 'c1', accountId: 'acct1', legalNameEnc: sec.sealSecret(kA, 'Dr. Pat Example', 'clinician:acct1:legal_name') };
    assert.equal(screeningView(clinician, [kB, kA]).legalName, 'Dr. Pat Example');
    assert.equal(screeningView(clinician, kB).legalName, null, 'rotated out: the name is unreadable (the screening gate then fails closed)');
  });
});

describe('a malformed previous key stops the default in-memory vendor store at boot', () => {
  it('createApiServer refuses to start (fail closed)', () => {
    assert.throws(() => withEnv('not-a-key', () => createApiServer({ tokenRecords: [], applicationDataKey: KEY_B, rateLimiter: null, screeningGate: null })), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
  });
});

describe('second-factor API: TOTP and recovery codes issued before a rotation still work', () => {
  const store = createMemoryAccountSecurityStore();
  const wallet = xrpl.Wallet.generate();
  const PASS = 'correct horse 42';
  let clock = Date.parse('2026-12-11T18:00:00Z');
  let account; let totpSecret; let recovery; let authVerifier;

  async function boot(dataKey) {
    const server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: dataKey,
      accountSecurityStore: store, now: () => clock, screeningGate: null,
      vendorStore: createMemoryVendorStore({ applicationDataKey: dataKey, previousApplicationDataKey: null }),
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    let token = null;
    const call = async (method, path, body) => {
      const res = await fetch(base + path, {
        method,
        headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      let json = null; try { json = await res.json(); } catch { json = null; }
      if (res.ok && json && json.sessionToken) token = json.sessionToken;
      return { status: res.status, body: json };
    };
    const signIn = async (expectStatus = 201) => {
      token = null;
      const ch = await call('POST', '/v1/account/signin/challenge', { role: 'charity', address: wallet.classicAddress });
      const fin = await call('POST', '/v1/account/signin/finish', { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) });
      assert.equal(fin.status, expectStatus);
      token = fin.body.token;
      return fin.body;
    };
    return { server, call, signIn, close: () => new Promise((resolve) => server.close(resolve)) };
  }

  before(async () => {
    // Before the rotation: key A is the only key.
    const a = await withEnv(undefined, () => boot(KEY_A));
    try {
      account = (await a.signIn()).account;
      const kdf = Vault.newKdf();
      ({ authVerifier } = await Vault.deriveSecrets(PASS, kdf));
      assert.equal((await a.call('POST', '/v1/account/passcode', { authVerifier, kdf })).status, 200);
      const enroll = await a.call('POST', '/v1/account/2fa/totp/enroll', {});
      totpSecret = enroll.body.secret;
      const ok = await a.call('POST', '/v1/account/2fa/totp/confirm', { code: sec.totpCode(totpSecret, clock) });
      assert.equal(ok.status, 200);
      recovery = ok.body.recoveryCodes;
    } finally { await a.close(); }
  });

  it('after rotating to B (current) + A (previous): TOTP verifies, a recovery code works once, a new secret is sealed under B', async () => {
    const savedPrev = process.env[ENV_NAME];
    process.env[ENV_NAME] = KEY_A;
    const b = await boot(KEY_B);
    try {
      await b.signIn();
      assert.equal((await b.call('POST', '/v1/account/passcode/verify', { authVerifier })).status, 200);
      clock += 30_000;
      assert.equal((await b.call('POST', '/v1/account/2fa/verify', { method: 'totp', code: sec.totpCode(totpSecret, clock) })).status, 200, 'TOTP sealed under A');
      await b.signIn();
      await b.call('POST', '/v1/account/passcode/verify', { authVerifier });
      assert.equal((await b.call('POST', '/v1/account/2fa/verify', { method: 'recovery', code: recovery[0] })).status, 200, 'recovery hash made under A');
      assert.equal((await b.call('POST', '/v1/account/2fa/verify', { method: 'recovery', code: recovery[0] })).body.error, 'invalid_code', 'still single use');
      assert.equal((await b.call('POST', '/v1/account/2fa/verify', { method: 'recovery', code: 'AAAA-BBBB-CCCC' })).body.error, 'invalid_code');

      // New secrets are sealed under B only.
      await b.signIn();
      await b.call('POST', '/v1/account/passcode/verify', { authVerifier });
      await b.call('POST', '/v1/account/2fa/verify', { method: 'recovery', code: recovery[1] });
      assert.equal((await b.call('POST', '/v1/account/2fa/totp/enroll', {})).status, 201);
      const stored = await store.getAccountById(account.id);
      const aad = account.id + ':totp';
      assert.ok(sec.openSecret(sec.deriveAccountSecurityKey(Buffer.from(KEY_B, 'hex')), stored.totpPendingEnc, aad));
      assert.throws(() => sec.openSecret(sec.deriveAccountSecurityKey(Buffer.from(KEY_A, 'hex')), stored.totpPendingEnc, aad), /authenticate/);
      assert.ok(sec.openSecret(sec.deriveAccountSecurityKey(Buffer.from(KEY_A, 'hex')), stored.totpSecretEnc, aad), 'the confirmed secret is still under A until the user re-enrolls');
    } finally {
      await b.close();
      if (savedPrev === undefined) delete process.env[ENV_NAME]; else process.env[ENV_NAME] = savedPrev;
    }
  });

  it('a malformed previous key fails closed (503), never silently ignored', async () => {
    const savedPrev = process.env[ENV_NAME];
    process.env[ENV_NAME] = 'not-a-key';
    const b = await boot(KEY_B);
    try {
      const refused = await b.signIn(503);
      assert.equal(refused.error, 'account_security_key_missing', 'no session and no new second-factor secret while the rotation config is broken');
    } finally {
      await b.close();
      if (savedPrev === undefined) delete process.env[ENV_NAME]; else process.env[ENV_NAME] = savedPrev;
    }
  });
});

describe('charity portal: email sign-in finds applications indexed under the previous key', () => {
  const EMAIL = 'office@example.org';
  const apps = createFakeApplicationStore();
  const portalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) });
  const sent = [];
  const sender = { name: 'test', send: async (m) => { sent.push(m); } };
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  let clock = Date.now();

  async function boot(dataKey) {
    const server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: apps, applicationDataKey: dataKey,
      verifyApplication: async () => true, walletProofNonces: createMemoryNonceStore(), charityPortalStore: portalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => apps.getForReview(id),
      xamanClient: null, emailSender: sender, verifyEmailChallenge: async (t) => t === 'human', now: () => clock,
      portalUrl: 'https://verichar.net/charity', screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    const call = async (method, path, body) => {
      const res = await fetch(base + path, { method, headers: body !== undefined ? { 'content-type': 'application/json' } : {}, body: body === undefined ? undefined : JSON.stringify(body) });
      return { status: res.status, body: await res.json() };
    };
    return { call, close: () => new Promise((resolve) => server.close(resolve)) };
  }
  const apply = (call, wallet, email) => call('POST', '/v1/applications', {
    kind: 'charity', organizationName: 'Lakeside Community Health', contactName: 'Coordinator', contactEmail: email, taxId: '12-3456789',
    xrplAccount: wallet.classicAddress, publicListing: false, privacyConsent: true, challengeToken: 'ok',
  });
  const login = async (call, email) => {
    sent.length = 0;
    clock += 16 * 60 * 1000;
    await call('POST', '/v1/charity/email/start', { email, challengeToken: 'human' });
    await tick();
    if (sent.length === 0) return null;
    const code = /(\d{6})/.exec(sent[sent.length - 1].subject)[1];
    return call('POST', '/v1/charity/email/verify', { email, code });
  };

  it('rotated to B + previous A: an application filed under A still signs in; one filed under B does too; rotating A out stops A', async () => {
    const savedPrev = process.env[ENV_NAME];
    delete process.env[ENV_NAME];
    const a = await boot(KEY_A);
    const oldWallet = xrpl.Wallet.generate();
    try {
      assert.equal((await apply(a.call, oldWallet, EMAIL)).status, 201);
    } finally { await a.close(); }
    const hashA = [...apps.rows.values()][0].contact_email_hash;
    assert.equal(hashA, emailLogin.emailHash(emailLogin.deriveEmailKey(Buffer.from(KEY_A, 'hex')), EMAIL));
    assert.match([...apps.rows.values()][0].wallet_link_hash, /^[0-9a-f]{64}$/);
    assert.notEqual([...apps.rows.values()][0].wallet_link_hash, null);
    assert.ok(deriveWalletLinkKey(Buffer.from(KEY_A, 'hex')).length === 32);

    process.env[ENV_NAME] = KEY_A;
    const b = await boot(KEY_B);
    try {
      const rotated = await login(b.call, EMAIL);
      assert.ok(rotated, 'an email code is sent for the A-indexed application');
      assert.equal(rotated.status, 201, 'sign-in works across the rotation');
      assert.equal(rotated.body.charity.organizationName, 'Lakeside Community Health', 'private data opens through the previous key');

      assert.equal((await apply(b.call, xrpl.Wallet.generate(), 'new@example.org')).status, 201);
      const newest = [...apps.rows.values()].at(-1);
      assert.equal(newest.contact_email_hash, emailLogin.emailHash(emailLogin.deriveEmailKey(Buffer.from(KEY_B, 'hex')), 'new@example.org'), 'new rows are indexed under B');
      assert.equal((await login(b.call, 'new@example.org')).status, 201);
    } finally { await b.close(); }

    delete process.env[ENV_NAME];
    const b2 = await boot(KEY_B);
    try {
      assert.equal(await login(b2.call, EMAIL), null, 'previous key removed: the A-indexed application is no longer found (no email sent)');
      assert.equal((await login(b2.call, 'new@example.org')).status, 201, 'B rows are unaffected');
    } finally {
      await b2.close();
      if (savedPrev === undefined) delete process.env[ENV_NAME]; else process.env[ENV_NAME] = savedPrev;
    }
  });
});
