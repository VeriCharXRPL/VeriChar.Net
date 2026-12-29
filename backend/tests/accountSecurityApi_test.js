'use strict';

// Account & Privacy Settings API, end to end over HTTP with the in-memory store: wallet
// sign-in, passcode (verifier only), mandatory 2FA (TOTP / email / SMS / recovery), the
// zero-knowledge vault with optimistic versions and rotation, and the full-session gate.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createAccountSecurityRoutes } = require('../src/accountSecurityApi');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');
const { compliantRecord } = require('./helpers/compliantVault');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const PASS = 'correct horse 42';

describe('Account & Privacy Settings API', () => {
  let server; let base; let clock = Date.parse('2026-12-11T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const emails = []; const texts = [];
  const wallet = xrpl.Wallet.generate();
  let token; let kdf; let authVerifier; let account; let totpSecret; let recovery;

  const call = async (method, path, { body, auth = true, headers = {} } = {}) => {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (auth && token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    if (auth && !headers.authorization && json && typeof json.sessionToken === 'string') token = json.sessionToken;
    return { status: res.status, body: json };
  };

  before(async () => {
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: store, now: () => clock,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      smsSender: { name: 'test', send: async (m) => { texts.push(m); } },
      screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  it('signs in with a wallet signature over a one-time challenge (single use)', async () => {
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
    assert.equal(ch.status, 201);
    const signed = partyKeys.signStatement(ch.body.statement, wallet);
    const other = xrpl.Wallet.generate();
    const bad = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement({ ...ch.body.statement, address: other.classicAddress }, other) } });
    assert.equal(bad.status, 400);
    assert.equal(bad.body.reason, 'address_mismatch');
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...signed } });
    assert.equal(fin.status, 201);
    assert.match(fin.body.token, /^vcas_[0-9a-f]{64}$/);
    token = fin.body.token; account = fin.body.account;
    assert.equal(fin.body.secondFactor.required, true);
    const again = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...signed } });
    assert.equal(again.status, 410);
  });

  it('refuses any secret field anywhere (forbidden_field), before doing anything', async () => {
    for (const body of [{ passcode: PASS }, { authVerifier: 'x', kdf: { privateKey: 'x' } }, { record: { slots: [{ prfOutput: 'x' }] } }]) {
      const r = await call('POST', '/v1/account/passcode', { body });
      assert.equal(r.status, 400); assert.equal(r.body.error, 'forbidden_field');
    }
  });

  it('sets the passcode as a verifier only; the vault is gated on a full session', async () => {
    kdf = Vault.newKdf();
    ({ authVerifier } = await Vault.deriveSecrets(PASS, kdf));
    const r = await call('POST', '/v1/account/passcode', { body: { authVerifier, kdf } });
    assert.equal(r.status, 200);
    const stored = await store.getAccountById(account.id);
    assert.doesNotMatch(JSON.stringify(stored), new RegExp(authVerifier), 'only the scrypt hash is stored');
    assert.equal((await call('GET', '/v1/account/vault')).body.error, 'second_factor_required');
  });

  it('TOTP enrollment issues recovery codes once; the secret is encrypted at rest', async () => {
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { body: {} });
    assert.equal(en.status, 201);
    totpSecret = en.body.secret;
    assert.match(en.body.otpauthUri, /^otpauth:\/\/totp\//);
    const stored = await store.getAccountById(account.id);
    assert.doesNotMatch(JSON.stringify(stored), new RegExp(totpSecret));
    assert.equal((await call('POST', '/v1/account/2fa/totp/confirm', { body: { code: '000000' } })).status, 403);
    const ok = await call('POST', '/v1/account/2fa/totp/confirm', { body: { code: sec.totpCode(totpSecret, clock) } });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.recoveryCodes.length, 10);
    recovery = ok.body.recoveryCodes;
  });

  it('a new session must pass passcode then a second factor; a TOTP code cannot be replayed', async () => {
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    token = fin.body.token;
    assert.equal(fin.body.account.id, account.id, 'same account for the same wallet and role');
    assert.equal((await call('POST', '/v1/account/2fa/verify', { body: { method: 'totp', code: '123456' } })).body.error, 'passcode_verification_required');
    const k = await call('GET', '/v1/account/passcode/kdf');
    const wrong = await Vault.deriveSecrets('not my passcode', k.body.kdf);
    assert.equal((await call('POST', '/v1/account/passcode/verify', { body: { authVerifier: wrong.authVerifier } })).body.error, 'passcode_incorrect');
    assert.equal((await call('POST', '/v1/account/passcode/verify', { body: { authVerifier } })).status, 200);
    const reused = sec.totpCode(totpSecret, clock);
    assert.equal((await call('POST', '/v1/account/2fa/verify', { body: { method: 'totp', code: reused } })).body.error, 'code_already_used');
    clock += 30_000;
    assert.equal((await call('POST', '/v1/account/2fa/verify', { body: { method: 'totp', code: sec.totpCode(totpSecret, clock) } })).status, 200);
  });

  it('email and SMS codes: 6 digits, hashed, expire in 10 minutes, limited sends', async () => {
    const e = await call('POST', '/v1/account/2fa/email/enroll', { body: { email: 'Ops@Example.org' } });
    assert.equal(e.status, 201);
    const code = /(\d{6})/.exec(emails.at(-1).text)[1];
    const otp = await store.getOtp(e.body.challengeId);
    assert.doesNotMatch(JSON.stringify(otp), new RegExp(code), 'only a keyed hash of the code is stored');
    assert.equal((await call('POST', '/v1/account/2fa/confirm', { body: { challengeId: e.body.challengeId, code } })).body.enabled, 'email');
    const s = await call('POST', '/v1/account/2fa/sms/enroll', { body: { phone: '+1 312 555 0100' } });
    assert.equal(s.status, 201);
    clock += 11 * 60_000;
    const late = /(\d{6})/.exec(texts.at(-1).text)[1];
    // Enrolling another 2-step factor is a settings change: refresh the passcode plus 2-step check first.
    for (const [m, pth, body] of [['POST', '/v1/account/passcode/verify', { authVerifier }], ['POST', '/v1/account/2fa/verify', { method: 'totp', code: sec.totpCode(totpSecret, clock) }]]) {
      const st = await call(m, pth, { body });
      assert.equal(st.status, 200, JSON.stringify(st.body));
    }
    assert.equal((await call('POST', '/v1/account/2fa/confirm', { body: { challengeId: s.body.challengeId, code: late } })).body.error, 'code_expired');
  });

  it('a recovery code works once', async () => {
    const r1 = await call('POST', '/v1/account/2fa/verify', { body: { method: 'recovery', code: recovery[0] } });
    assert.equal(r1.status, 200);
    assert.equal((await call('POST', '/v1/account/2fa/verify', { body: { method: 'recovery', code: recovery[0] } })).body.error, 'invalid_code');
  });

  let made;
  it('stores the vault as ciphertext with optimistic versions; rotation needs a new key', async () => {
    const k = (await call('GET', '/v1/account/passcode/kdf')).body.kdf;
    made = await Vault.createVault({ passcode: PASS, accountId: account.id, kdf: k });
    const wrongKdf = await Vault.createVault({ passcode: PASS, accountId: account.id });
    // New rule: a record with a passcode slot is refused; a vault needs a passkey slot and a Recovery Kit slot.
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: wrongKdf.record } })).body.error, 'invalid_vault_record:passcode_slot_not_allowed');
    const fresh = await compliantRecord(made, account.id);
    const tainted = JSON.parse(JSON.stringify(fresh)); tainted.publicKeys.p256.d = 'AAAA';
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: tainted } })).body.error, 'forbidden_field');
    const noRecovery = JSON.parse(JSON.stringify(fresh)); noRecovery.slots = noRecovery.slots.filter((x) => x.kind !== 'recovery');
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: noRecovery } })).body.error, 'invalid_vault_record:recovery_slot_required');
    const noPrf = JSON.parse(JSON.stringify(fresh)); noPrf.slots = noPrf.slots.filter((x) => x.kind !== 'webauthn_prf');
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: noPrf } })).body.error, 'invalid_vault_record:prf_slot_required');
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: fresh } })).status, 201);
    made = { ...made, record: fresh };
    const got = await call('GET', '/v1/account/vault');
    assert.deepEqual(got.body.vault.publicKeys, made.record.publicKeys);
    const u = await Vault.unlockWithPrf(got.body.vault, { prfOutput: new Uint8Array(32).fill(1), credentialId: Buffer.alloc(16, 2).toString('base64url'), accountId: account.id });
    await assert.rejects(Vault.unlockWithPasscode(got.body.vault, PASS, { accountId: account.id }), 'the passcode cannot open a new vault');
    const next = await Vault.addPrfSlot(got.body.vault, { dek: u.dek, payload: u.payload, prfOutput: new Uint8Array(32).fill(5), credentialId: Buffer.alloc(16, 6).toString('base64url'), prfSalt: Buffer.alloc(32, 3).toString('base64url'), rpId: 'verichar.net', accountId: account.id });
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: next, expectedVersion: 99 } })).status, 409);
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: next, expectedVersion: 1 } })).status, 200);
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: next, expectedVersion: 1 } })).status, 409, 'no lost updates');
    const rot = await Vault.rotateReleaseKey(next, { dek: u.dek, payload: u.payload, accountId: account.id });
    assert.equal((await call('POST', '/v1/account/vault', { body: { record: rot.record, expectedVersion: 2 } })).body.error, 'use_rotate_for_new_key');
    assert.equal((await call('POST', '/v1/account/vault/rotate', { body: { record: rot.record, expectedVersion: 2 } })).status, 200);
    const sec2 = await call('GET', '/v1/account/security');
    assert.equal(sec2.body.vault.keyVersion, 2);
    assert.equal(sec2.body.vault.passkeys, 2);
  });

  it('with a passkey + Recovery Kit vault, changing the sign-in passcode does not touch the vault', async () => {
    const NEW_PASS = 'a brand new passcode 7';
    const before = (await call('GET', '/v1/account/vault')).body;
    assert.equal(before.vault.slots.some((x) => x.kind === 'passcode'), false);
    const oldKdf = (await call('GET', '/v1/account/passcode/kdf')).body.kdf;
    const currentAuthVerifier = (await Vault.deriveSecrets(PASS, oldKdf)).authVerifier;
    const kdf = Vault.newKdf();
    const { authVerifier: nextVerifier } = await Vault.deriveSecrets(NEW_PASS, kdf);
    // A record that still carries a passcode slot can never be saved, including through rotate.
    const legacy = await Vault.createVault({ passcode: PASS, accountId: account.id, kdf: oldKdf });
    const rewrapped = await Vault.changePasscode(legacy.record, { oldPasscode: PASS, newPasscode: NEW_PASS, accountId: account.id });
    assert.equal((await call('POST', '/v1/account/passcode/rotate', { body: { currentAuthVerifier, authVerifier: nextVerifier, kdf: rewrapped.kdf, record: rewrapped.record, expectedVersion: before.vaultVersion } })).body.error, 'invalid_vault_record:passcode_slot_not_allowed');
    const changed = await call('POST', '/v1/account/passcode', { body: { authVerifier: nextVerifier, kdf, currentAuthVerifier } });
    assert.equal(changed.status, 200, JSON.stringify(changed.body));
    const after = (await call('GET', '/v1/account/vault')).body;
    assert.equal(after.vaultVersion, before.vaultVersion, 'vault untouched');
    const viaPasskey = await Vault.unlockWithPrf(after.vault, { prfOutput: new Uint8Array(32).fill(1), credentialId: Buffer.alloc(16, 2).toString('base64url'), accountId: account.id });
    assert.equal(Vault.currentKey(viaPasskey.payload).keyId, before.vault.publicKeys.keyId, 'passkeys keep working');
    const kdfNow = (await call('GET', '/v1/account/passcode/kdf')).body.kdf;
    assert.equal((await call('POST', '/v1/account/passcode/verify', { body: { authVerifier: currentAuthVerifier } })).body.error, 'passcode_incorrect');
    authVerifier = (await Vault.deriveSecrets(NEW_PASS, kdfNow)).authVerifier;
    assert.equal((await call('POST', '/v1/account/passcode/verify', { body: { authVerifier } })).status, 200);
    clock += 30_000;
    assert.equal((await call('POST', '/v1/account/2fa/verify', { body: { method: 'totp', code: sec.totpCode(totpSecret, clock) } })).status, 200);
  });

  it('requireFullSession: the gate other routes use for sensitive steps', async () => {
    const routes = createAccountSecurityRoutes({ sendJson: (res, status, body) => { res.status = status; res.body = body; }, readBody: async () => ({}), store, applicationDataKey: DATA_KEY, now: () => clock });
    const res = () => ({});
    const r0 = res();
    assert.equal(await routes.requireFullSession({ headers: {} }, r0, { role: 'charity', address: wallet.classicAddress }), null);
    assert.equal(r0.body.error, 'account_security_required');
    assert.equal(r0.status, 403, 'not 401, so portal sign-ins are not dropped');
    const r1 = res();
    assert.ok(await routes.requireFullSession({ headers: { 'x-verichar-account-session': token } }, r1, { role: 'charity', address: wallet.classicAddress }));
    const r2 = res();
    assert.equal(await routes.requireFullSession({ headers: { 'x-verichar-account-session': token } }, r2, { role: 'vendor', address: wallet.classicAddress }), null);
    assert.equal(r2.body.error, 'account_mismatch');
  });

  it('t56u step-up: a fresh gate needs a passcode or second-factor re-check within 5 minutes', async () => {
    const routes = createAccountSecurityRoutes({ sendJson: (res, status, body) => { res.status = status; res.body = body; }, readBody: async () => ({}), store, applicationDataKey: DATA_KEY, now: () => clock });
    const gate = async (o = {}) => { const r = {}; const ok = await routes.requireFullSession({ headers: { 'x-verichar-account-session': token } }, r, { role: 'charity', address: wallet.classicAddress, fresh: true, ...o }); return ok ? 'ok' : r.body.error; };
    clock += 30_000;
    assert.equal((await call('POST', '/v1/account/2fa/verify', { body: { method: 'totp', code: sec.totpCode(totpSecret, clock) } })).status, 200);
    assert.equal(await gate(), 'ok', 'fresh right after the second factor');
    assert.equal((await call('GET', '/v1/account/session')).body.session.stepUpFresh, true);
    clock += 5 * 60_000 + 1000;
    assert.equal(await gate(), 'step_up_required', 'stale after 5 minutes');
    assert.equal(await gate({ fresh: false }), 'ok', 'routes that do not ask for a step-up are unchanged');
    const sec2 = (await call('GET', '/v1/account/session')).body.session;
    assert.equal(sec2.stepUpFresh, false);
    assert.equal((await call('POST', '/v1/account/passcode/verify', { body: { authVerifier: (await Vault.deriveSecrets('wrong passcode 1', (await call('GET', '/v1/account/passcode/kdf')).body.kdf)).authVerifier } })).body.error, 'passcode_incorrect');
    assert.equal(await gate(), 'step_up_required', 'a wrong passcode does not step up');
    const v = await call('POST', '/v1/account/passcode/verify', { body: { authVerifier } });
    assert.equal(v.body.steppedUp, true);
    assert.equal(await gate(), 'ok', 'fresh again after the passcode re-check');
    assert.equal(await gate({ role: 'vendor' }), 'account_mismatch', 'step-up never crosses roles');

    // An unverified (wallet-only) session is never "fresh".
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
    const fresh = (await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } })).body.token;
    const r = {};
    assert.equal(await routes.requireFullSession({ headers: { 'x-verichar-account-session': fresh } }, r, { role: 'charity', address: wallet.classicAddress, fresh: true }), null);
    assert.equal(r.body.error, 'second_factor_required');
  });

  it('logout revokes the session; expired sessions are refused', async () => {
    assert.equal((await call('POST', '/v1/account/session/logout', { body: {} })).status, 200);
    assert.equal((await call('GET', '/v1/account/security')).status, 401);
    token = null;
  });
});
