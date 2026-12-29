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
    server = createApiServer({ accountSecurityStore: store, now: () => clock, screeningGate: null, applicationDataKey: DATA_KEY, network: 'testnet' });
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
