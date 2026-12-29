'use strict';

// A stored Vault Recovery Kit is never replaced or removed by a vault save.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const { compliantRecord } = require('./helpers/compliantVault');
const Vault = require('../src/keyVault');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');

describe('Vault Recovery Kit is never silently replaced', () => {
  let server; let base; const clock = Date.parse('2026-12-29T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const call = async (method, path, { body, token } = {}) => {
    const h = {};
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json };
  };
  async function fullSession(role = 'vendor') {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    if (ps.body.sessionToken) token = ps.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    if (cf.body.sessionToken) token = cf.body.sessionToken;
    return { token, accountId: fin.body.account.id };
  }
  before(async () => {
    server = createApiServer({ accountSecurityStore: store, now: () => clock, screeningGate: null, applicationDataKey: DATA_KEY, network: 'testnet', rateLimiter: null });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => new Promise((r) => server.close(r)));

  const recoveryId = (record) => record.slots.find((s) => s.kind === 'recovery').id;

  it('refuses a save that swaps the stored recovery slot for a new one, and keeps the stored kit', async () => {
    const s = await fullSession();
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    const record = await compliantRecord(legacy, s.accountId);
    assert.equal((await call('POST', '/v1/account/vault', { token: s.token, body: { record } })).status, 201);
    const stored = (await call('GET', '/v1/account/vault', { token: s.token })).body;

    // Build a replacement kit from the same DEK by re-deriving through the original creation material.
    const replaced = await Vault.addRecoverySlot(stored.vault, { dek: legacy.dek, payload: legacy.payload, accountId: s.accountId });
    assert.notEqual(recoveryId(replaced.record), recoveryId(stored.vault));
    const put = await call('POST', '/v1/account/vault', { token: s.token, body: { record: replaced.record, expectedVersion: stored.vaultVersion } });
    assert.deepEqual([put.status, put.body.error], [409, 'recovery_kit_exists']);
    const after = (await call('GET', '/v1/account/vault', { token: s.token })).body;
    assert.equal(recoveryId(after.vault), recoveryId(stored.vault));
    assert.equal(after.vaultVersion, stored.vaultVersion);
  });

  it('still accepts a save that keeps the stored recovery slot, and adding a passkey slot', async () => {
    const s = await fullSession();
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    const record = await compliantRecord(legacy, s.accountId);
    assert.equal((await call('POST', '/v1/account/vault', { token: s.token, body: { record } })).status, 201);
    const stored = (await call('GET', '/v1/account/vault', { token: s.token })).body;
    const withPasskey = await Vault.addPrfSlot(stored.vault, {
      dek: legacy.dek, payload: legacy.payload, prfOutput: new Uint8Array(32).fill(7),
      credentialId: Buffer.alloc(16, 8).toString('base64url'), prfSalt: Buffer.alloc(32, 9).toString('base64url'),
      rpId: 'verichar.net', accountId: s.accountId,
    });
    const put = await call('POST', '/v1/account/vault', { token: s.token, body: { record: withPasskey, expectedVersion: stored.vaultVersion } });
    assert.equal(put.status, 200, JSON.stringify(put.body));
    const after = (await call('GET', '/v1/account/vault', { token: s.token })).body;
    assert.equal(recoveryId(after.vault), recoveryId(stored.vault));
  });

  it('a legacy vault with no recovery slot can still be migrated by adding one', async () => {
    const s = await fullSession('charity');
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    assert.equal((await store.putVault(s.accountId, legacy.record, { expectedVersion: null }, clock)).conflict, undefined);
    const migrated = await compliantRecord(legacy, s.accountId);
    const put = await call('POST', '/v1/account/vault', { token: s.token, body: { record: { ...migrated, vaultVersion: 2 }, expectedVersion: 1 } });
    assert.equal(put.status, 200, JSON.stringify(put.body));
  });
});

describe('Stored Vault Recovery Kit must come back unchanged on every vault write path', () => {
  let server; let base; let clock = Date.parse('2026-12-29T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const call = async (method, path, { body, token } = {}) => {
    const h = {};
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json };
  };
  async function fullSession(role = 'vendor') {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    if (ps.body.sessionToken) token = ps.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    if (cf.body.sessionToken) token = cf.body.sessionToken;
    return { token, accountId: fin.body.account.id, authVerifier, secret: en.body.secret };
  }
  async function storedVault(s) {
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    const record = await compliantRecord(legacy, s.accountId);
    assert.equal((await call('POST', '/v1/account/vault', { token: s.token, body: { record } })).status, 201);
    return { legacy, stored: (await call('GET', '/v1/account/vault', { token: s.token })).body };
  }
  const slot = (record) => record.slots.find((x) => x.kind === 'recovery');
  const flip = (b64) => (b64[0] === 'A' ? 'B' : 'A') + b64.slice(1);
  function tampered(record, field) {
    const next = JSON.parse(JSON.stringify(record));
    next.vaultVersion += 1;
    const r = slot(next);
    if (field === 'createdAt') r.createdAt = '2020-01-01T00:00:00.000Z';
    else r[field] = flip(r[field]);
    return next;
  }
  before(async () => {
    server = createApiServer({ accountSecurityStore: store, now: () => clock, screeningGate: null, applicationDataKey: DATA_KEY, network: 'testnet', rateLimiter: null });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => new Promise((r) => server.close(r)));

  for (const field of ['recoverySalt', 'iv', 'wrappedDek', 'tag', 'createdAt']) {
    it('POST /v1/account/vault refuses the stored recovery id with a different ' + field, async () => {
      const s = await fullSession();
      const { stored } = await storedVault(s);
      const put = await call('POST', '/v1/account/vault', { token: s.token, body: { record: tampered(stored.vault, field), expectedVersion: stored.vaultVersion } });
      assert.deepEqual([put.status, put.body.error], [409, 'recovery_kit_exists']);
      const after = (await call('GET', '/v1/account/vault', { token: s.token })).body;
      assert.deepEqual(slot(after.vault), slot(stored.vault));
      assert.equal(after.vaultVersion, stored.vaultVersion);
    });
  }

  it('POST /v1/account/vault/rotate refuses a changed recovery slot and still rotates an unchanged one', async () => {
    const s = await fullSession();
    const { legacy, stored } = await storedVault(s);
    const u = await Vault.unlockWithPrf(stored.vault, { prfOutput: new Uint8Array(32).fill(1), credentialId: Buffer.alloc(16, 2).toString('base64url'), accountId: s.accountId });
    const rot = await Vault.rotateReleaseKey(stored.vault, { dek: u.dek, payload: u.payload, accountId: s.accountId });
    const bad = JSON.parse(JSON.stringify(rot.record));
    slot(bad).wrappedDek = flip(slot(bad).wrappedDek);
    const refused = await call('POST', '/v1/account/vault/rotate', { token: s.token, body: { record: bad, expectedVersion: stored.vaultVersion } });
    assert.deepEqual([refused.status, refused.body.error], [409, 'recovery_kit_exists']);
    const ok = await call('POST', '/v1/account/vault/rotate', { token: s.token, body: { record: rot.record, expectedVersion: stored.vaultVersion } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    const after = (await call('GET', '/v1/account/vault', { token: s.token })).body;
    assert.deepEqual(slot(after.vault), slot(stored.vault));
    assert.equal(legacy.dek.length, 32);
  });

  it('POST /v1/account/passcode/rotate refuses a changed or new recovery slot and keeps the stored kit', async () => {
    const s = await fullSession();
    const { legacy, stored } = await storedVault(s);
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('another passcode 77', kdf);
    const body = (record) => ({ currentAuthVerifier: s.authVerifier, authVerifier, kdf, record: { ...record, kdf }, expectedVersion: stored.vaultVersion });
    const changed = tampered(stored.vault, 'wrappedDek');
    const r1 = await call('POST', '/v1/account/passcode/rotate', { token: s.token, body: body(changed) });
    assert.deepEqual([r1.status, r1.body.error], [409, 'recovery_kit_exists']);
    const replaced = await Vault.addRecoverySlot(stored.vault, { dek: legacy.dek, payload: legacy.payload, accountId: s.accountId });
    const r2 = await call('POST', '/v1/account/passcode/rotate', { token: s.token, body: body(replaced.record) });
    assert.deepEqual([r2.status, r2.body.error], [409, 'recovery_kit_exists']);
    const after = (await call('GET', '/v1/account/vault', { token: s.token })).body;
    assert.deepEqual(slot(after.vault), slot(stored.vault));
    assert.equal(after.vaultVersion, stored.vaultVersion);
    const same = JSON.parse(JSON.stringify(stored.vault));
    same.vaultVersion += 1;
    const r3 = await call('POST', '/v1/account/passcode/rotate', { token: s.token, body: body(same) });
    assert.equal(r3.status, 200, JSON.stringify(r3.body));
    assert.deepEqual(slot((await call('GET', '/v1/account/vault', { token: s.token })).body.vault), slot(stored.vault));
  });

  it('a legacy vault with no recovery slot still gets its first kit through passcode/rotate', async () => {
    const s = await fullSession('charity');
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    assert.equal((await store.putVault(s.accountId, legacy.record, { expectedVersion: null }, clock)).conflict, undefined);
    const migrated = await compliantRecord(legacy, s.accountId);
    const newKdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('another passcode 77', newKdf);
    const r = await call('POST', '/v1/account/passcode/rotate', { token: s.token, body: { currentAuthVerifier: s.authVerifier, authVerifier, kdf: newKdf, record: { ...migrated, kdf: newKdf, vaultVersion: 2 }, expectedVersion: 1 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
  });
});

describe('Settings step-up for accounts without a passkey', () => {
  let server; let base; let clock = Date.parse('2026-12-29T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const call = async (method, path, { body, token } = {}) => {
    const h = {};
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json };
  };
  before(async () => {
    server = createApiServer({ accountSecurityStore: store, now: () => clock, screeningGate: null, applicationDataKey: DATA_KEY, network: 'testnet', rateLimiter: null });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => new Promise((r) => server.close(r)));

  it('needs a fresh passcode plus 2-step check once the last one is older than 5 minutes', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    let r = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    if (r.body.sessionToken) token = r.body.sessionToken;
    // No 2-step factor yet: settings stay reachable so the first factor can be enrolled.
    assert.equal((await call('GET', '/v1/account/security', { token })).status, 200);
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    r = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    if (r.body.sessionToken) token = r.body.sessionToken;
    assert.equal((await call('GET', '/v1/account/security', { token })).status, 200, 'fresh right after signing in');
    clock += 5 * 60_000 + 1000;
    const stale = await call('GET', '/v1/account/security', { token });
    assert.deepEqual([stale.status, stale.body.error], [403, 'passkey_step_up_required']);
    r = await call('POST', '/v1/account/passcode/verify', { token, body: { authVerifier } });
    if (r.body.sessionToken) token = r.body.sessionToken;
    assert.equal((await call('GET', '/v1/account/security', { token })).status, 403, 'a passcode alone is not enough');
    clock += 30_000;
    r = await call('POST', '/v1/account/2fa/verify', { token, body: { method: 'totp', code: sec.totpCode(en.body.secret, clock) } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    if (r.body.sessionToken) token = r.body.sessionToken;
    assert.equal((await call('GET', '/v1/account/security', { token })).status, 200, 'passcode plus 2-step opens settings');
  });
});
