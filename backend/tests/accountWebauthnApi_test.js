'use strict';

// Server-side passkey (WebAuthn) step-up, end to end over HTTP with the in-memory store and a software
// authenticator holding real ES256 / RS256 keys. One fingerprint / Face ID tap = one server step-up.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const { compliantRecord } = require('./helpers/compliantVault');
const Vault = require('../src/keyVault');
const { createSoftAuthenticator, FLAGS } = require('./helpers/softAuthenticator');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');

describe('Account passkeys: server-side WebAuthn registration and one-tap step-up', () => {
  let server; let base; let clock = Date.parse('2026-12-17T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const rotated = new Map();
  const resolveToken = (t) => { let cur = t; while (cur && rotated.has(cur)) cur = rotated.get(cur); return cur; };
  const call = async (method, path, { body, token, headers = {} } = {}) => {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    const eff = resolveToken(token);
    if (eff) h.authorization = 'Bearer ' + eff;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    if (eff && json && typeof json.sessionToken === 'string') rotated.set(eff, json.sessionToken);
    return { status: res.status, body: json };
  };
  /** A full session (wallet sign-in, passcode verifier, TOTP) for a new wallet. */
  async function fullSession(role = 'vendor') {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    if (ps.body.sessionToken) token = ps.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    assert.equal(cf.status, 200);
    if (cf.body.sessionToken) token = cf.body.sessionToken;
    return { token, accountId: fin.body.account.id, authVerifier, wallet, totpSecret: en.body.secret };
  }
  const regOptions = (token) => call('POST', '/v1/account/security/webauthn/register/options', { token, body: {} });
  const regVerify = (token, challengeId, credential, label) => call('POST', '/v1/account/security/webauthn/register/verify', { token, body: { challengeId, credential, ...(label ? { label } : {}) } });
  const stepOptions = (token) => call('POST', '/v1/account/security/webauthn/step-up/options', { token, body: {} });
  const stepVerify = (token, challengeId, credential) => call('POST', '/v1/account/security/webauthn/step-up/verify', { token, body: { challengeId, credential } });
  const security = async (token) => (await call('GET', '/v1/account/security', { token })).body;
  async function register(s, a, label) {
    const o = await regOptions(s.token);
    assert.equal(o.status, 200, JSON.stringify(o.body));
    const r = await regVerify(s.token, o.body.challengeId, a.register({ challenge: o.body.publicKey.challenge, publicKey: a.publicKeySpki, publicKeyAlgorithm: a.alg }), label);
    assert.equal(r.status, 201, JSON.stringify(r.body));
    if (r.body.sessionToken) s.token = r.body.sessionToken;
    return r.body.credential;
  }
  /** Make the session stale (> 5 minutes since the last check). */
  const stale = () => { clock += 6 * 60_000; };

  before(async () => {
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: store, now: () => clock, screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  it('registration: fresh full session only; options carry RP, user handle, ES256 + RS256, UV required, attestation none', async () => {
    const s = await fullSession();
    const o = await regOptions(s.token);
    assert.equal(o.status, 200);
    const pk = o.body.publicKey;
    assert.equal(pk.rp.id, 'verichar.net');
    assert.deepEqual(pk.pubKeyCredParams.map((p) => p.alg), [-7, -257]);
    assert.equal(pk.authenticatorSelection.userVerification, 'required');
    assert.equal(pk.attestation, 'none');
    assert.equal(Buffer.from(pk.challenge, 'base64url').length, 32);
    assert.equal(Buffer.from(pk.user.id, 'base64url').length, 16);
    assert.doesNotMatch(JSON.stringify(o.body), new RegExp(s.wallet.classicAddress), 'no wallet address in the user handle');
    stale();
    assert.deepEqual([(await regOptions(s.token)).status, (await regOptions(s.token)).body.error], [403, 'step_up_required']);
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: s.wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, s.wallet) } });
    assert.equal((await regOptions(fin.body.token)).body.error, 'passcode_verification_required', 'a wallet-only session cannot add a passkey');
  });

  for (const alg of [-7, -257]) {
    it((alg === -7 ? 'ES256' : 'RS256') + ': register, then one tap steps up the session (stepped_up_at set); the challenge is single use', async () => {
      const s = await fullSession();
      const a = createSoftAuthenticator({ alg });
      const cred = await register(s, a, 'My phone');
      assert.deepEqual([cred.algorithm, cred.label, cred.credentialId], [alg === -7 ? 'ES256' : 'RS256', 'My phone', a.credentialId]);
      const stored = await store.getWebauthnCredential(a.credentialId);
      assert.deepEqual(Object.keys(stored).sort(), ['aaguid', 'accountId', 'algorithm', 'backedUp', 'backupEligible', 'createdAt', 'credentialId', 'label', 'lastUsedAt', 'publicKeySpki', 'revokedAt', 'signCount', 'transports']);
      assert.equal((await call('GET', '/v1/account/security', { token: s.token })).status, 200);
      stale();
      assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required');
      const o = await stepOptions(s.token);
      assert.equal(o.status, 200, JSON.stringify(o.body));
      assert.deepEqual(o.body.publicKey.allowCredentials.map((c) => c.id), [a.credentialId]);
      assert.equal(o.body.publicKey.userVerification, 'required');
      const assertion = a.assert({ challenge: o.body.publicKey.challenge });
      const v = await stepVerify(s.token, o.body.challengeId, assertion);
      assert.equal(v.status, 200, JSON.stringify(v.body));
      assert.equal(v.body.steppedUp, true);
      const after1 = await security(s.token);
      assert.equal(after1.session.stepUpFresh, true);
      assert.equal(after1.session.steppedUpAt, new Date(clock).toISOString());
      assert.equal((await store.getWebauthnCredential(a.credentialId)).signCount, 1);
      // Replay the same challenge + assertion: the challenge is gone.
      assert.deepEqual([(await stepVerify(s.token, o.body.challengeId, assertion)).body.error], ['webauthn_challenge_invalid']);
    });
  }

  it('registration failures: replayed / expired challenge, bad origin, bad rpIdHash, UV=0, UP=0; a failed attempt burns the challenge', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    for (const [o, want] of [[{ origin: 'https://evil.example' }, 'origin_mismatch'], [{ rp: 'evil.example' }, 'rp_id_mismatch'], [{ flags: FLAGS.UP }, 'user_not_verified'], [{ flags: FLAGS.UV }, 'user_not_present']]) {
      const opt = await regOptions(s.token);
      const bad = await regVerify(s.token, opt.body.challengeId, a.register({ challenge: opt.body.publicKey.challenge, ...o }));
      assert.deepEqual([bad.status, bad.body.error, bad.body.reason], [400, 'passkey_registration_failed', want]);
      const retry = await regVerify(s.token, opt.body.challengeId, a.register({ challenge: opt.body.publicKey.challenge }));
      assert.equal(retry.body.error, 'webauthn_challenge_invalid', 'the failed attempt consumed it');
    }
    const opt = await regOptions(s.token);
    clock += 2 * 60_000 + 1;
    assert.equal((await regVerify(s.token, opt.body.challengeId, a.register({ challenge: opt.body.publicKey.challenge }))).body.error, 'webauthn_challenge_invalid', 'expired');
    assert.equal((await security(s.token)).webauthn.credentials.length, 0);
    // A challenge issued to one session cannot be used from another session of another account.
    const other = await fullSession();
    const o2 = await regOptions(s.token);
    assert.equal((await regVerify(other.token, o2.body.challengeId, a.register({ challenge: o2.body.publicKey.challenge }))).body.error, 'webauthn_challenge_invalid');
    // The same credential can never be registered twice (any account).
    await register(s, a);
    const o3 = await regOptions(other.token);
    assert.equal((await regVerify(other.token, o3.body.challengeId, a.register({ challenge: o3.body.publicKey.challenge }))).body.error, 'credential_exists');
  });

  it('step-up failures: wrong / expired / replayed challenge, wrong origin, wrong rpId, UV=0, UP=0, tampered signature, unknown or other account credential, signCount rollback', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    await register(s, a);
    const other = await fullSession();
    const b = createSoftAuthenticator();
    await register(other, b);
    stale();
    const failWith = async (make, want) => {
      const o = await stepOptions(s.token);
      const r = await stepVerify(s.token, o.body.challengeId, make(o.body.publicKey.challenge));
      assert.deepEqual([r.status, r.body.error, r.body.reason], [403, 'passkey_verification_failed', want]);
      assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', want + ' never steps up');
    };
    await failWith(() => a.assert({ challenge: Buffer.alloc(32, 7).toString('base64url'), signCount: 100 }), 'challenge_mismatch');
    await failWith((c) => a.assert({ challenge: c, origin: 'https://evil.example', signCount: 100 }), 'origin_mismatch');
    await failWith((c) => a.assert({ challenge: c, rp: 'evil.example', signCount: 100 }), 'rp_id_mismatch');
    await failWith((c) => a.assert({ challenge: c, flags: FLAGS.UP, signCount: 100 }), 'user_not_verified');
    await failWith((c) => a.assert({ challenge: c, flags: FLAGS.UV, signCount: 100 }), 'user_not_present');
    await failWith((c) => a.assert({ challenge: c, tamper: true, signCount: 100 }), 'bad_signature');
    await failWith((c) => b.assert({ challenge: c }), 'unknown_credential');
    await failWith((c) => createSoftAuthenticator().assert({ challenge: c }), 'unknown_credential');
    // A good tap moves the counter to 1; a cloned authenticator replaying counter 1 (or 0) is refused.
    let o = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }))).status, 200);
    stale();
    await failWith((c) => a.assert({ challenge: c, signCount: 1 }), 'counter_rollback');
    await failWith((c) => a.assert({ challenge: c, signCount: 0 }), 'counter_rollback');
    // Expired challenge.
    o = await stepOptions(s.token);
    clock += 2 * 60_000 + 1;
    assert.equal((await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }))).body.error, 'webauthn_challenge_invalid');
    // A revoked passkey no longer works (revoking needs a fresh check: passcode here).
    assert.equal((await call('POST', '/v1/account/passcode/verify', { token: s.token, body: { authVerifier: s.authVerifier } })).body.steppedUp, true);
    assert.equal((await call('POST', '/v1/account/security/webauthn/credentials/revoke', { token: s.token, body: { credentialId: a.credentialId } })).body.error, 'passkey_step_up_required', 'a passcode check is not a passkey step-up');
    const unlock = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, unlock.body.challengeId, a.assert({ challenge: unlock.body.publicKey.challenge }))).status, 200);
    assert.equal((await call('POST', '/v1/account/security/webauthn/credentials/revoke', { token: s.token, body: { credentialId: a.credentialId } })).status, 200);
    assert.equal((await stepOptions(s.token)).body.error, 'no_passkey_registered');
  });

  it('a synced passkey (signCount 0 -> 0) steps up every time', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator({ synced: true });
    await register(s, a);
    for (let i = 0; i < 3; i += 1) {
      stale();
      const o = await stepOptions(s.token);
      const v = await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }));
      assert.equal(v.status, 200, JSON.stringify(v.body));
      assert.equal((await security(s.token)).session.stepUpFresh, true);
    }
    const stored = await store.getWebauthnCredential(a.credentialId);
    assert.deepEqual([stored.signCount, stored.backedUp, stored.backupEligible], [0, true, true]);
  });

  it('zero knowledge: raw WebAuthn fields only at credential.response.* on passkey routes; PRF output, passcodes, extension results refused', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    const o = await regOptions(s.token);
    const cred = a.register({ challenge: o.body.publicKey.challenge });
    const withPrf = { ...cred, response: { ...cred.response, prfOutput: 'AAAA' } };
    assert.equal((await regVerify(s.token, o.body.challengeId, withPrf)).body.error, 'forbidden_field');
    assert.equal((await call('POST', '/v1/account/security/webauthn/register/verify', { token: s.token, body: { challengeId: o.body.challengeId, credential: cred, passcode: 'x' } })).body.error, 'forbidden_field');
    assert.equal((await call('POST', '/v1/account/security/webauthn/register/verify', { token: s.token, body: { challengeId: o.body.challengeId, credential: cred, clientDataJSON: 'x' } })).body.error, 'forbidden_field', 'only at credential.response');
    assert.equal((await regVerify(s.token, o.body.challengeId, { ...cred, clientExtensionResults: { prf: { enabled: true } } })).body.error, 'unknown_field');
    // Elsewhere the raw WebAuthn fields are still refused outright.
    assert.equal((await call('POST', '/v1/account/passcode/verify', { token: s.token, body: { authVerifier: s.authVerifier, clientDataJSON: 'x' } })).body.error, 'forbidden_field');
    // The challenge is still unused (refused before verification), so it works now.
    assert.equal((await regVerify(s.token, o.body.challengeId, cred)).status, 201);
    stale();
    const locked = await call('GET', '/v1/account/security', { token: s.token });
    assert.equal(locked.body.error, 'passkey_step_up_required');
    const oStep = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, oStep.body.challengeId, a.assert({ challenge: oStep.body.publicKey.challenge }))).status, 200);
    const view = await security(s.token);
    assert.doesNotMatch(JSON.stringify(view), /publicKeySpki|signCount/, 'status shows only id + label');
  });

  it('fails closed when the relying-party config is unusable (503 webauthn_unavailable)', async () => {
    const bad = createApiServer({ tokenRecords: [], corsOrigins: [], rateLimiter: null, applicationDataKey: DATA_KEY, accountSecurityStore: store, now: () => clock, screeningGate: null,
      webauthnConfig: { rpId: 'verichar.net', origins: ['http://verichar.net'] } });
    await new Promise((resolve) => bad.listen(0, '127.0.0.1', resolve));
    try {
      const s = await fullSession();
      const r = await fetch('http://127.0.0.1:' + bad.address().port + '/v1/account/security/webauthn/step-up/options', { method: 'POST', headers: { authorization: 'Bearer ' + s.token, 'content-type': 'application/json' }, body: '{}' });
      assert.deepEqual([r.status, (await r.json()).error], [503, 'webauthn_unavailable']);
    } finally { await new Promise((resolve) => bad.close(resolve)); }
  });

  it('account reset and deletion erase passkeys', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    await register(s, a);
    await store.resetAccount(s.accountId, clock);
    assert.equal(await store.getWebauthnCredential(a.credentialId), null);
    const t = await fullSession();
    const b = createSoftAuthenticator();
    await register(t, b);
    await store.deleteAccount(t.accountId, {}, clock);
    assert.equal(await store.getWebauthnCredential(b.credentialId), null);
  });

  it('account settings stay closed until a passkey step-up, and a passcode check does not open them', async () => {
    const open = await fullSession();
    assert.equal((await call('GET', '/v1/account/security', { token: open.token })).status, 200, 'no passkey: exempt');

    const s = await fullSession();
    const a = createSoftAuthenticator();
    await register(s, a);
    // Right after UV passkey registration, the session is freshly stepped up; after 5 minutes it closes.
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).status, 200);
    stale();
    const locked = await call('GET', '/v1/account/security', { token: s.token });
    assert.deepEqual([locked.status, locked.body.error], [403, 'passkey_step_up_required']);
    assert.equal(locked.body.account, undefined);
    assert.equal((await call('GET', '/v1/account/vault', { token: s.token })).body.error, 'vault_not_found', 'the encrypted vault is readable by the full session; this account has none yet');
    assert.equal((await call('GET', '/v1/account/security/webauthn/credentials', { token: s.token })).body.error, 'passkey_step_up_required');

    assert.equal((await call('POST', '/v1/account/passcode/verify', { token: s.token, body: { authVerifier: s.authVerifier } })).status, 200);
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', 'passcode step-up is not the passkey step-up');

    const o = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }))).status, 200);
    const shown = await call('GET', '/v1/account/security', { token: s.token });
    assert.equal(shown.status, 200);
    assert.equal(shown.body.webauthn.credentials.length, 1);

    const other = await fullSession();
    const b = createSoftAuthenticator();
    await register(other, b);
    stale();
    assert.equal((await call('GET', '/v1/account/security', { token: other.token })).body.error, 'passkey_step_up_required', 'another account session is not unlocked');

    clock += 5 * 60_000 + 1;
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', 'the passkey step-up is short-lived');
  });

  it('light session stays available to a passkey account, while settings stay closed until passkey or passcode plus 2-step', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    await register(s, a);
    stale();
    const light = await call('GET', '/v1/account/session', { token: s.token });
    assert.equal(light.status, 200, JSON.stringify(light.body));
    assert.equal(light.body.signedIn, true);
    assert.equal(light.body.account.id, s.accountId);
    assert.equal(light.body.account.role, 'vendor');
    assert.equal(light.body.passkeyRegistered, true);
    assert.equal(light.body.webauthn, undefined);
    assert.equal(light.body.secondFactor.recoveryCodesLeft, undefined);
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required');

    assert.equal((await call('POST', '/v1/account/passcode/verify', { token: s.token, body: { authVerifier: s.authVerifier } })).status, 200);
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', 'passcode alone never opens settings');

    clock += 31_000;
    const code = sec.totpCode(s.totpSecret, clock);
    assert.equal((await call('POST', '/v1/account/2fa/verify', { token: s.token, body: { method: 'totp', code } })).status, 200);
    const opened = await call('GET', '/v1/account/security', { token: s.token });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
  });

  it('a 2-step code alone does not open settings, and the fallback expires', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    await register(s, a);
    stale();
    clock += 31_000;
    assert.equal((await call('POST', '/v1/account/2fa/verify', { token: s.token, body: { method: 'totp', code: sec.totpCode(s.totpSecret, clock) } })).status, 200);
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', '2-step alone is not the fallback');
    assert.equal((await call('POST', '/v1/account/passcode/verify', { token: s.token, body: { authVerifier: s.authVerifier } })).status, 200);
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).status, 200);
    clock += 5 * 60_000 + 1;
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', 'the fallback is short-lived');
  });

  it('web and mobile account settings offer the passcode plus 2-step fallback as a secondary option', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const root = path.join(__dirname, '..', '..');
    const html = fs.readFileSync(path.join(root, 'web', 'account.html'), 'utf8');
    const js = fs.readFileSync(path.join(root, 'assets', 'verichar-account.js'), 'utf8');
    const mobile = fs.readFileSync(path.join(root, 'mobile', 'src', 'screens', 'SettingsScreen.tsx'), 'utf8');
    assert.match(html, /id="accountFallback"/);
    assert.match(html, /Passkey not available\? Use your passcode and a 2-step code/);
    assert.match(html, /A passcode alone is not enough/);
    assert.match(js, /\/v1\/account\/passcode\/verify/);
    assert.match(js, /\/v1\/account\/2fa\/verify/);
    assert.match(mobile, /Passkey not available\? Use your passcode and a 2-step code/);
    assert.match(mobile, /verifyPasscode/);
    assert.match(mobile, /verifySecondFactor/);
    assert.match(mobile, /stepUpWithPasskey/);
  });
  it('a passkey account can fetch its encrypted vault for a delivery unlock more than 5 minutes after settings unlock', async () => {
    const s = await fullSession('charity');
    const a = createSoftAuthenticator();
    await register(s, a);
    const o = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }))).status, 200);
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    const made = { ...legacy, record: await compliantRecord(legacy, s.accountId) };
    assert.equal((await call('POST', '/v1/account/vault', { token: s.token, body: { record: made.record } })).status, 201);

    clock += 5 * 60_000 + 1;
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).body.error, 'passkey_step_up_required', 'settings stay closed');
    const got = await call('GET', '/v1/account/vault', { token: s.token });
    assert.equal(got.status, 200, JSON.stringify(got.body));
    assert.equal(got.body.vault.publicKeys.keyId, made.record.publicKeys.keyId);
    assert.equal(typeof got.body.vault.ciphertext, 'string');
    assert.doesNotMatch(JSON.stringify(got.body), /"d":/, 'ciphertext only');

    // Writes stay behind the settings gate.
    assert.equal((await call('POST', '/v1/account/vault', { token: s.token, body: { record: made.record, expectedVersion: got.body.vaultVersion } })).body.error, 'passkey_step_up_required');
    assert.equal((await call('POST', '/v1/account/vault/rotate', { token: s.token, body: { record: made.record, expectedVersion: got.body.vaultVersion } })).body.error, 'passkey_step_up_required');

    // Still needs a full session: no token, and a session that has not passed the passcode.
    assert.equal((await call('GET', '/v1/account/vault')).status, 401);
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, s.wallet) } });
    assert.equal((await call('GET', '/v1/account/vault', { token: fin.body.token })).body.error, 'passcode_verification_required');
  });
  it('legacy vault migration composes PRF + Recovery Kit + removePasscodeSlot and saves once at serverVersion + 1 (Issue 1 / B)', async () => {
    const s = await fullSession('charity');
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    // Seed a legacy v1 vault that still has a passcode slot (as existed before fingerprint-only).
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    assert.equal(legacy.record.vaultVersion, 1);
    assert.equal(Vault.hasPasscodeSlot(legacy.record), true);
    const seeded = await store.putVault(s.accountId, legacy.record, { expectedVersion: null }, clock);
    assert.equal(seeded.conflict, undefined);

    // Register a passkey (freshly stamps passkeySteppedUpAt), compose PRF + Recovery + removePasscodeSlot locally.
    const a = createSoftAuthenticator();
    await register(s, a);
    const prfOutput = crypto.getRandomValues(new Uint8Array(32));
    const prfSalt = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
    const withPrf = await Vault.addPrfSlot(legacy.record, { dek: legacy.dek, payload: legacy.payload, prfOutput, credentialId: a.credentialId, prfSalt, rpId: 'verichar.net', accountId: s.accountId });
    const withKit = await Vault.addRecoverySlot(withPrf, { dek: legacy.dek, payload: legacy.payload, accountId: s.accountId });
    // Without targetVersion, local vaultVersion would be 4; with targetVersion = serverVersion + 1 (2), it saves cleanly once.
    const migrated = await Vault.removePasscodeSlot(withKit.record, { dek: legacy.dek, payload: legacy.payload, accountId: s.accountId, targetVersion: 2 });
    assert.equal(migrated.vaultVersion, 2);
    assert.equal(Vault.hasPasscodeSlot(migrated), false);

    const saved = await call('POST', '/v1/account/vault', { token: s.token, body: { record: migrated, expectedVersion: 1 } });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    assert.equal(saved.body.vaultVersion, 2);

    const fetched = await call('GET', '/v1/account/vault', { token: s.token });
    assert.equal(fetched.status, 200);
    assert.equal(Vault.hasPasscodeSlot(fetched.body.vault), false);
    // PRF and Recovery Kit both open the migrated vault; passcode no longer can.
    const byPrf = await Vault.unlockWithPrf(fetched.body.vault, { prfOutput, credentialId: a.credentialId, accountId: s.accountId });
    assert.equal(byPrf.payload.keys[0].keyId, legacy.record.publicKeys.keyId);
    const byKit = await Vault.unlockWithRecoveryKey(fetched.body.vault, withKit.recoveryKey, { accountId: s.accountId });
    assert.equal(byKit.payload.keys[0].keyId, legacy.record.publicKeys.keyId);
    await assert.rejects(() => Vault.unlockWithPasscode(fetched.body.vault, 'correct horse 42', { accountId: s.accountId }));
  });

  it('POST /v1/account/passcode (change) requires settings step-up for passkey accounts (Issue 2)', async () => {
    const s = await fullSession('vendor');
    const a = createSoftAuthenticator();
    await register(s, a);
    stale();
    const newKdf = Vault.newKdf();
    const newAuth = (await Vault.deriveSecrets('another long horse 99', newKdf)).authVerifier;
    const blocked = await call('POST', '/v1/account/passcode', { token: s.token, body: { currentAuthVerifier: s.authVerifier, authVerifier: newAuth, kdf: newKdf } });
    assert.deepEqual([blocked.status, blocked.body.error], [403, 'passkey_step_up_required']);

    const o = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }))).status, 200);
    const ok = await call('POST', '/v1/account/passcode', { token: s.token, body: { currentAuthVerifier: s.authVerifier, authVerifier: newAuth, kdf: newKdf } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
  });

  it('2-step enrollment requires settings step-up for passkey accounts, without blocking brand-new accounts (Issue 3)', async () => {
    const s = await fullSession('charity');
    const a = createSoftAuthenticator();
    await register(s, a);
    stale();
    const blockedTotp = await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {} });
    assert.deepEqual([blockedTotp.status, blockedTotp.body.error], [403, 'passkey_step_up_required']);
    const blockedEmail = await call('POST', '/v1/account/2fa/email/enroll', { token: s.token, body: { email: 'second@example.org' } });
    assert.deepEqual([blockedEmail.status, blockedEmail.body.error], [403, 'passkey_step_up_required']);

    const o = await stepOptions(s.token);
    assert.equal((await stepVerify(s.token, o.body.challengeId, a.assert({ challenge: o.body.publicKey.challenge }))).status, 200);
    const allowedTotp = await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {} });
    assert.equal(allowedTotp.status, 201, JSON.stringify(allowedTotp.body));
  });

  it('first-time vault setup completes right after registering passkey #1 without 403 passkey_step_up_required (Finding A)', async () => {
    const s = await fullSession('vendor');
    const a = createSoftAuthenticator();
    await register(s, a);
    const kdf = (await call('GET', '/v1/account/passcode/kdf', { token: s.token })).body.kdf;
    const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId: s.accountId, kdf });
    const record = await compliantRecord(legacy, s.accountId);
    const saved = await call('POST', '/v1/account/vault', { token: s.token, body: { record } });
    assert.equal(saved.status, 201, JSON.stringify(saved.body));
  });

  it('donor without 2-step can bootstrap passkey, list credentials, and never hits a step-up loop (Findings C & D)', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'donor', address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    const token = fin.body.token;
    const kdf = Vault.newKdf();
    const authVerifier = (await Vault.deriveSecrets('donor horse battery 42', kdf)).authVerifier;
    // Brand-new donor sets passcode (no 2-step!).
    assert.equal((await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } })).status, 200);

    // Donor can immediately register passkey #1 without 2-step.
    const a = createSoftAuthenticator();
    const o = await regOptions(token);
    assert.equal(o.status, 200, JSON.stringify(o.body));
    const rv = await regVerify(token, o.body.challengeId, a.register({ challenge: o.body.publicKey.challenge }));
    assert.equal(rv.status, 201, JSON.stringify(rv.body));

    // Session is now full + fresh; credentials list succeeds; GET /vault returns 404 (not 403).
    const sess = await call('GET', '/v1/account/session', { token });
    assert.equal(sess.status, 200);
    assert.equal(sess.body.session.secondFactorOk, true);
    assert.equal(sess.body.session.stepUpFresh, true);
    assert.equal(sess.body.passkeyRegistered, true);
    const list = await call('GET', '/v1/account/security/webauthn/credentials', { token });
    assert.equal(list.status, 200);
    assert.equal(list.body.credentials.length, 1);
    assert.equal((await call('GET', '/v1/account/vault', { token })).status, 404);

    // After 5 minutes, passcode/verify satisfies stepUpFresh on GET /v1/account/session (no loop), and passkey step-up works too.
    stale();
    assert.equal((await call('GET', '/v1/account/session', { token })).body.session.stepUpFresh, false);
    assert.equal((await call('POST', '/v1/account/passcode/verify', { token, body: { authVerifier } })).status, 200);
    assert.equal((await call('GET', '/v1/account/session', { token })).body.session.stepUpFresh, true);

    stale();
    const so = await stepOptions(token);
    assert.equal(so.status, 200);
    const sv = await stepVerify(token, so.body.challengeId, a.assert({ challenge: so.body.publicKey.challenge }));
    assert.equal(sv.status, 200);
    assert.equal((await call('GET', '/v1/account/session', { token })).body.session.stepUpFresh, true);
  });
});

