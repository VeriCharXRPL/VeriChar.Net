'use strict';

// Account security hardening, end to end over HTTP (memory store): wallet-signed recovery reset,
// recovery-code regeneration, passcode change revokes other sessions, and parallel requests that
// cannot reuse a TOTP step or recovery code or get past the 5-attempt OTP / passcode caps.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const { compliantRecord } = require('./helpers/compliantVault');
const Vault = require('../src/keyVault');
const { jsonCall, walletSession, fullSession } = require('./helpers/accountSession');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');

describe('account security: recovery, regeneration and concurrency', () => {
  let server; let base; let clock = Date.parse('2026-12-11T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const emails = [];
  const now = () => clock;
  const call = (method, path, token, body, headers) => jsonCall(base, method, path, { token, body, headers });

  before(async () => {
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: store, now, screeningGate: null,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      smsSender: { name: 'test', send: async () => {} },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  /** A fresh session that has passed the passcode step only. */
  async function passcodeSession(role, wallet, authVerifier) {
    const s = await walletSession(base, role, wallet);
    const pv = await call('POST', '/v1/account/passcode/verify', s.token, { authVerifier });
    assert.equal(pv.status, 200);
    return pv.body.sessionToken || s.token;
  }

  it('mandatory 2FA covers charity, vendor, enterprise and clinician; donors are optional', async () => {
    for (const role of ['charity', 'vendor', 'enterprise', 'clinician', 'donor']) {
      const s = await walletSession(base, role, xrpl.Wallet.generate());
      assert.equal(s.secondFactor.required, role !== 'donor', role);
    }
    assert.deepEqual([...sec.GATED_ROLES].sort(), ['charity', 'clinician', 'enterprise', 'vendor']);
  });

  it('two parallel requests cannot use the same TOTP step', async () => {
    clock += 120_000;
    const w = xrpl.Wallet.generate();
    const full = await fullSession(base, 'vendor', w, now);
    clock += 60_000;
    const [a, b] = [await passcodeSession('vendor', w, full.authVerifier), await passcodeSession('vendor', w, full.authVerifier)];
    const code = sec.totpCode(full.totpSecret, clock);
    const res = await Promise.all([a, b].map((t) => call('POST', '/v1/account/2fa/verify', t, { method: 'totp', code })));
    assert.deepEqual(res.map((r) => r.status).sort(), [200, 403]);
    assert.equal(res.find((r) => r.status === 403).body.error, 'code_already_used');
  });

  it('two parallel requests cannot use the same recovery code', async () => {
    const w = xrpl.Wallet.generate();
    const full = await fullSession(base, 'charity', w, now);
    const tokens = [];
    for (let i = 0; i < 4; i += 1) tokens.push(await passcodeSession('charity', w, full.authVerifier));
    const code = full.recoveryCodes[0];
    const res = await Promise.all(tokens.map((t) => call('POST', '/v1/account/2fa/verify', t, { method: 'recovery', code })));
    assert.equal(res.filter((r) => r.status === 200).length, 1, JSON.stringify(res.map((r) => r.body)));
    const acct = await store.getAccountById(full.account.id);
    assert.equal(acct.recoveryCodeHashes.length, 9);
  });

  it('parallel wrong email codes never get past the 5-attempt cap', async () => {
    const w = xrpl.Wallet.generate();
    const s = await walletSession(base, 'enterprise', w);
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    const ps = await call('POST', '/v1/account/passcode', s.token, { authVerifier, kdf });
    if (ps.body && ps.body.sessionToken) s.token = ps.body.sessionToken;
    const e = await call('POST', '/v1/account/2fa/email/enroll', s.token, { email: 'ops@example.org' });
    assert.equal(e.status, 201);
    const right = /(\d{6})/.exec(emails.at(-1).text)[1];
    const wrong = right === '000000' ? '111111' : '000000';
    const res = await Promise.all(Array.from({ length: 12 }, () => call('POST', '/v1/account/2fa/confirm', s.token, { challengeId: e.body.challengeId, code: wrong })));
    assert.equal(res.filter((r) => r.body.error === 'invalid_code').length, sec.OTP_MAX_ATTEMPTS);
    assert.equal(res.filter((r) => r.body.error === 'too_many_attempts').length, 12 - sec.OTP_MAX_ATTEMPTS);
    assert.equal((await store.getOtp(e.body.challengeId)).attempts, sec.OTP_MAX_ATTEMPTS);
    const late = await call('POST', '/v1/account/2fa/confirm', s.token, { challengeId: e.body.challengeId, code: right });
    assert.equal(late.body.error, 'too_many_attempts', 'even the right code is refused after the cap');
  });

  it('parallel wrong passcodes never get past the 5-failure lock', async () => {
    const w = xrpl.Wallet.generate();
    const full = await fullSession(base, 'vendor', w, now);
    const s = await walletSession(base, 'vendor', w);
    const wrong = (await Vault.deriveSecrets('not my passcode', full.kdf)).authVerifier;
    const res = await Promise.all(Array.from({ length: 10 }, () => call('POST', '/v1/account/passcode/verify', s.token, { authVerifier: wrong })));
    assert.equal(res.filter((r) => r.body.error === 'passcode_incorrect').length, sec.PASSCODE_MAX_FAILURES - 1);
    assert.equal(res.filter((r) => r.body.error === 'passcode_locked').length, 10 - (sec.PASSCODE_MAX_FAILURES - 1));
    const acct = await store.getAccountById(full.account.id);
    assert.equal(acct.failedPasscodeAttempts, sec.PASSCODE_MAX_FAILURES);
    assert.equal((await call('POST', '/v1/account/passcode/verify', s.token, { authVerifier: full.authVerifier })).body.error, 'passcode_locked', 'locked even for the right passcode');
    clock += sec.PASSCODE_LOCK_MS + 1000;
    assert.equal((await call('POST', '/v1/account/passcode/verify', s.token, { authVerifier: full.authVerifier })).status, 200, 'the lock lifts after its window');
  });

  it('changing the passcode signs out every other session', async () => {
    const w = xrpl.Wallet.generate();
    const full = await fullSession(base, 'charity', w, now);
    const other = await walletSession(base, 'charity', w);
    const kdf = Vault.newKdf();
    const next = await Vault.deriveSecrets('a brand new passcode 7', kdf);
    const r = await call('POST', '/v1/account/passcode', full.token, { authVerifier: next.authVerifier, kdf, currentAuthVerifier: full.authVerifier });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    if (r.body.sessionToken) full.token = r.body.sessionToken;
    assert.equal(r.body.revokedSessions, 1);
    assert.equal((await call('GET', '/v1/account/security', other.token)).body.error, 'account_session_required');
    assert.equal((await call('GET', '/v1/account/security', full.token)).status, 200, 'the session that changed it stays signed in');
  });

  it('regenerates recovery codes only on a full session; old codes stop working', async () => {
    const w = xrpl.Wallet.generate();
    const full = await fullSession(base, 'vendor', w, now);
    const half = await walletSession(base, 'vendor', w);
    assert.equal((await call('POST', '/v1/account/2fa/recovery-codes', half.token, {})).body.error, 'passcode_verification_required');
    assert.equal((await call('POST', '/v1/account/2fa/recovery-codes', full.token, { n: 1 })).body.error, 'unknown_field');
    const r = await call('POST', '/v1/account/2fa/recovery-codes', full.token, {});
    assert.equal(r.status, 200);
    assert.equal(r.body.recoveryCodes.length, 10);
    assert.notDeepEqual(r.body.recoveryCodes, full.recoveryCodes);
    const t = await passcodeSession('vendor', w, full.authVerifier);
    assert.equal((await call('POST', '/v1/account/2fa/verify', t, { method: 'recovery', code: full.recoveryCodes[1] })).body.error, 'invalid_code');
    assert.equal((await call('POST', '/v1/account/2fa/verify', t, { method: 'recovery', code: r.body.recoveryCodes[0] })).status, 200);
  });

  it('wallet-signed reset erases vault, passcode and 2FA and revokes sessions (no permanent lockout)', async () => {
    const w = xrpl.Wallet.generate();
    const full = await fullSession(base, 'charity', w, now);
    const made = await Vault.createVault({ passcode: 'correct horse 42', accountId: full.account.id, kdf: full.kdf });
    assert.equal((await call('POST', '/v1/account/vault', full.token, { record: await compliantRecord(made, full.account.id) })).status, 201);
    const ch = await call('POST', '/v1/account/reset/challenge', undefined, { role: 'charity', address: w.classicAddress });
    assert.equal(ch.status, 201);
    assert.equal(ch.body.statement.kind, 'verichar/account-reset');
    assert.match(ch.body.statement.effect, /Erase/);
    const signed = partyKeys.signStatement(ch.body.statement, w);
    assert.equal((await call('POST', '/v1/account/reset/finish', undefined, { challengeId: ch.body.challengeId, ...signed })).body.error, 'confirmation_required');
    const stranger = xrpl.Wallet.generate();
    const bad = await call('POST', '/v1/account/reset/finish', undefined, { challengeId: ch.body.challengeId, confirm: 'ERASE', ...partyKeys.signStatement({ ...ch.body.statement, address: stranger.classicAddress }, stranger) });
    assert.equal(bad.body.reason, 'address_mismatch');
    // A sign-in challenge cannot be used to reset, and a reset challenge cannot sign in.
    const signin = await call('POST', '/v1/account/signin/challenge', undefined, { role: 'charity', address: w.classicAddress });
    assert.equal((await call('POST', '/v1/account/reset/finish', undefined, { challengeId: signin.body.challengeId, confirm: 'ERASE', ...partyKeys.signStatement(signin.body.statement, w) })).status, 410);
    assert.equal((await call('POST', '/v1/account/signin/finish', undefined, { challengeId: ch.body.challengeId, ...signed })).status, 410);
    const ok = await call('POST', '/v1/account/reset/finish', undefined, { challengeId: ch.body.challengeId, confirm: 'ERASE', ...signed });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.reset, true);
    assert.equal(ok.body.account.id, full.account.id, 'same account, re-armed');
    assert.deepEqual([ok.body.passcode.set, ok.body.secondFactor.enabled, ok.body.vault.present], [false, false, false]);
    assert.equal((await call('GET', '/v1/account/security', full.token)).body.error, 'account_session_required', 'old sessions are revoked');
    assert.equal(await store.getVault(full.account.id), null);
    assert.equal((await call('POST', '/v1/account/reset/finish', undefined, { challengeId: ch.body.challengeId, confirm: 'ERASE', ...signed })).status, 410, 'single use');
    // The account can be set up again from the new session.
    const kdf = Vault.newKdf();
    const again = await Vault.deriveSecrets('another passcode 99', kdf);
    assert.equal((await call('POST', '/v1/account/passcode', ok.body.token, { authVerifier: again.authVerifier, kdf })).status, 200);
  });
});
