'use strict';

/**
 * Security hardening regression tests for:
 *  - C-3: atomic vault create/update race (vault_version_conflict)
 *  - C-4: vault publicKeys P-256 on-curve validation, keyId binding, and !rotate key swap rejection
 *  - B-2: passcode escalating delays (5th=1m, 6th=5m, 7th-9th=15m), 10-failure step-up lock,
 *         unlock via passkey or emailed OTP, reset on success, and passcode-change lockout
 *  - B-4: session token rotation on privilege upgrade (old token revoked, new token works)
 *  - B-5: WEBAUTHN_ANDROID_ORIGINS validation and removal of hardcoded APK key hash
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const wa = require('../src/webauthn');
const Vault = require('../src/keyVault');
const { createSoftAuthenticator } = require('./helpers/softAuthenticator');
const { compliantRecord } = require('./helpers/compliantVault');

const DATA_KEY = Buffer.alloc(32, 7).toString('hex');
const PASS = 'correct horse 42';
const WRONG = 'wrong horse 99';

function lastCode(box) {
  const m = box.at(-1);
  return (m.text || m.subject || '').match(/\b(\d{6})\b/)[1];
}

async function makeValidVaultRecord(accountId, kdf, { vaultVersion = 1, keyVersion = 1 } = {}) {
  const made = await Vault.createVault({ passcode: PASS, accountId, kdf });
  const rec = await compliantRecord(made, accountId);
  rec.vaultVersion = vaultVersion;
  rec.keyVersion = keyVersion;
  return rec;
}

describe('Account security hardening regressions (C-3, C-4, B-2, B-4, B-5)', () => {
  let server;
  let base;
  let clock = Date.parse('2026-12-29T00:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const emails = [];

  const call = async (method, path, { body, token, headers = {} } = {}) => {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json, headers: res.headers };
  };

  async function freshFullAccount(role = 'vendor', { withEmail = false } = {}) {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    token = ps.body.sessionToken;
    let totpSecret = null;
    if (withEmail) {
      const en = await call('POST', '/v1/account/2fa/email/enroll', { token, body: { email: wallet.classicAddress.slice(0, 10) + '@example.org' } });
      assert.equal(en.status, 201);
      const cf = await call('POST', '/v1/account/2fa/confirm', { token, body: { challengeId: en.body.challengeId, code: lastCode(emails) } });
      assert.equal(cf.status, 200);
      token = cf.body.sessionToken;
    } else {
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
      totpSecret = en.body.secret;
      const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(totpSecret, clock) } });
      assert.equal(cf.status, 200);
      token = cf.body.sessionToken;
    }
    return { wallet, token, accountId: fin.body.account.id, authVerifier, kdf, totpSecret };
  }

  before(async () => {
    server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      rateLimiter: null,
      applicationDataKey: DATA_KEY,
      accountSecurityStore: store,
      now: () => clock,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      webauthnConfig: { rpId: 'verichar.net', origins: ['https://verichar.net'], androidOrigins: ['android:apk-key-hash:GyyYjfDmFtHU8ZH8CXQnu-DAA5xyJnKoLXPN5HXssvw'] },
      screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  it('C-3: concurrent first vault create only lets one writer win (vault_version_conflict)', async () => {
    const acc = await freshFullAccount();
    const recA = await makeValidVaultRecord(acc.accountId, acc.kdf, { vaultVersion: 1, keyVersion: 1 });
    const recB = await makeValidVaultRecord(acc.accountId, acc.kdf, { vaultVersion: 1, keyVersion: 1 });
    const [a, b] = await Promise.all([
      store.putVault(acc.accountId, recA, { expectedVersion: null }, clock),
      store.putVault(acc.accountId, recB, { expectedVersion: null }, clock),
    ]);
    const wins = [a, b].filter((r) => !r.conflict);
    const conflicts = [a, b].filter((r) => r.conflict === 'vault_version_conflict');
    assert.equal(wins.length, 1);
    assert.equal(conflicts.length, 1);
    assert.equal(conflicts[0].currentVersion, 1);
  });

  it('C-4: rejects off-curve P-256 points, mismatched keyId, and non-rotate publicKeys swap', async () => {
    const acc = await freshFullAccount();
    const valid = await makeValidVaultRecord(acc.accountId, acc.kdf, { vaultVersion: 1, keyVersion: 1 });

    // Off-curve P-256 point (all zeros)
    const zeroPoint = Buffer.alloc(32, 0).toString('base64url');
    const offCurve = structuredClone(valid);
    offCurve.publicKeys.p256.x = zeroPoint;
    offCurve.publicKeys.p256.y = zeroPoint;
    assert.throws(() => sec.validateVaultRecord(offCurve), /invalid_vault_record:p256/);

    // Mismatched keyId
    const badKeyId = structuredClone(valid);
    badKeyId.publicKeys.keyId = 'a'.repeat(64);
    assert.throws(() => sec.validateVaultRecord(badKeyId), /invalid_vault_record:keyId/);

    // Save v1, then try to swap publicKeys on a non-rotate PUT -> 409 use_rotate_for_new_key
    const put1 = await call('POST', '/v1/account/vault', { token: acc.token, body: { record: valid, expectedVersion: null } });
    assert.equal(put1.status, 201, JSON.stringify(put1.body));
    const swapped = await makeValidVaultRecord(acc.accountId, acc.kdf, { vaultVersion: 2, keyVersion: 1 });
    const put2 = await call('POST', '/v1/account/vault', { token: acc.token, body: { record: swapped, expectedVersion: 1 } });
    assert.deepEqual([put2.status, put2.body.error], [409, 'use_rotate_for_new_key']);
  });

  it('B-2: escalating delays at 5/6/7 failures, hard lock at 10, passkey step-up unlocks, and success resets count', async () => {
    const acc = await freshFullAccount('vendor');
    // Register a passkey so we can unlock the 10-failure lock with passkey step-up
    const auth = createSoftAuthenticator({ rpId: 'verichar.net', origin: 'https://verichar.net' });
    const ro = await call('POST', '/v1/account/security/webauthn/register/options', { token: acc.token, body: {} });
    const rv = await call('POST', '/v1/account/security/webauthn/register/verify', {
      token: acc.token,
      body: { challengeId: ro.body.challengeId, credential: auth.register({ challenge: ro.body.publicKey.challenge, publicKey: auth.publicKeySpki, publicKeyAlgorithm: auth.alg }) },
    });
    assert.equal(rv.status, 201);
    acc.token = rv.body.sessionToken;

    const wrongV = (await Vault.deriveSecrets(WRONG, acc.kdf)).authVerifier;
    // Start a fresh wallet session (passcodeOk=false) to test passcode/verify + passkey unlock
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: acc.wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, acc.wallet) } });
    let sTok = fin.body.token;

    // Attempts 1..4 -> 403 passcode_incorrect
    for (let i = 1; i <= 4; i++) {
      const r = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: wrongV } });
      assert.deepEqual([r.status, r.body.error], [403, 'passcode_incorrect']);
    }
    // Attempt 5 -> 429 passcode_locked with 1-minute delay
    const r5 = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: wrongV } });
    assert.deepEqual([r5.status, r5.body.error], [429, 'passcode_locked']);
    assert.equal(Date.parse(r5.body.lockedUntil) - clock, 60_000, '5th failure = 1 min delay');
    // Still blocked 30s later even for the right passcode
    clock += 30_000;
    const blocked5 = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: acc.authVerifier } });
    assert.deepEqual([blocked5.status, blocked5.body.error], [429, 'passcode_locked']);

    // Advance past 1 min -> attempt 6 -> 5-minute delay
    clock += 31_000;
    const r6 = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: wrongV } });
    assert.deepEqual([r6.status, r6.body.error], [429, 'passcode_locked']);
    assert.equal(Date.parse(r6.body.lockedUntil) - clock, 5 * 60_000, '6th failure = 5 min delay');

    // Advance past 5 min -> attempts 7, 8, 9 -> 15-minute delays
    for (const step of [7, 8, 9]) {
      clock += (step === 7 ? 5 : 15) * 60_000 + 1000;
      const chR = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: acc.wallet.classicAddress } });
      const finR = await call('POST', '/v1/account/signin/finish', { body: { challengeId: chR.body.challengeId, ...partyKeys.signStatement(chR.body.statement, acc.wallet) } });
      sTok = finR.body.token;
      const rs = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: wrongV } });
      assert.deepEqual([rs.status, rs.body.error], [429, 'passcode_locked']);
      assert.equal(Date.parse(rs.body.lockedUntil) - clock, 15 * 60_000, step + 'th failure = 15 min delay');
    }

    // Advance past 15 min -> attempt 10 -> hard lock requiring step-up (never expires by time)
    clock += 15 * 60_000 + 1000;
    const r10 = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: wrongV } });
    assert.deepEqual([r10.status, r10.body.error, r10.body.requiresStepUp], [429, 'passcode_locked', true]);

    // Waiting 24 hours does NOT lift the 10-failure lock (still requires step-up)
    clock += 24 * 60 * 60_000;
    const ch2 = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: acc.wallet.classicAddress } });
    const fin2 = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch2.body.challengeId, ...partyKeys.signStatement(ch2.body.statement, acc.wallet) } });
    sTok = fin2.body.token;
    const stillLocked = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: acc.authVerifier } });
    assert.deepEqual([stillLocked.status, stillLocked.body.error, stillLocked.body.requiresStepUp], [429, 'passcode_locked', true]);

    // Passkey path is NEVER locked: step-up with passkey succeeds and unlocks passcode verification!
    const so = await call('POST', '/v1/account/security/webauthn/step-up/options', { token: sTok, body: {} });
    assert.equal(so.status, 200, JSON.stringify(so.body));
    const sv = await call('POST', '/v1/account/security/webauthn/step-up/verify', {
      token: sTok,
      body: { challengeId: so.body.challengeId, credential: auth.assert({ challenge: so.body.publicKey.challenge }) },
    });
    assert.equal(sv.status, 200, JSON.stringify(sv.body));
    sTok = sv.body.sessionToken;

    // Now passcode verification works again and resets failures on success
    const okAfter = await call('POST', '/v1/account/passcode/verify', { token: sTok, body: { authVerifier: acc.authVerifier } });
    assert.equal(okAfter.status, 200, JSON.stringify(okAfter.body));
    assert.equal((await store.getAccountById(acc.accountId)).failedPasscodeAttempts, 0);
  });

  it('B-2: passcode change path enforces lockout and emailed OTP unlocks a 10-failure lock', async () => {
    const acc = await freshFullAccount('charity', { withEmail: true });
    const wrongV = (await Vault.deriveSecrets(WRONG, acc.kdf)).authVerifier;
    const nextKdf = Vault.newKdf();
    const nextV = (await Vault.deriveSecrets('brand new passcode 8', nextKdf)).authVerifier;

    // 4 wrong attempts on POST /v1/account/passcode (changing) -> 403; 5th -> 429 passcode_locked (1m)
    for (let i = 1; i <= 4; i++) {
      const r = await call('POST', '/v1/account/passcode', { token: acc.token, body: { authVerifier: nextV, kdf: nextKdf, currentAuthVerifier: wrongV } });
      assert.deepEqual([r.status, r.body.error], [403, 'passcode_incorrect']);
    }
    const r5 = await call('POST', '/v1/account/passcode', { token: acc.token, body: { authVerifier: nextV, kdf: nextKdf, currentAuthVerifier: wrongV } });
    assert.deepEqual([r5.status, r5.body.error], [429, 'passcode_locked']);

    // Wait 1 min, then succeed with the right current passcode -> resets failure counter to 0
    clock += 61_000;
    const okChange = await call('POST', '/v1/account/passcode', { token: acc.token, body: { authVerifier: nextV, kdf: nextKdf, currentAuthVerifier: acc.authVerifier } });
    assert.equal(okChange.status, 200, JSON.stringify(okChange.body));
    acc.token = okChange.body.sessionToken;
    assert.equal((await store.getAccountById(acc.accountId)).failedPasscodeAttempts, 0);

    // Drive to 10 failures to trigger hard lock, then unlock via emailed OTP
    await store.updateAccount(acc.accountId, { failedPasscodeAttempts: 10, lockedUntil: null }, clock);
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: acc.wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, acc.wallet) } });
    let tok = fin.body.token;
    const locked = await call('POST', '/v1/account/passcode/verify', { token: tok, body: { authVerifier: nextV } });
    assert.deepEqual([locked.status, locked.body.error, locked.body.requiresStepUp], [429, 'passcode_locked', true]);

    const sent = await call('POST', '/v1/account/2fa/send', { token: tok, body: { method: 'email' } });
    assert.equal(sent.status, 201, JSON.stringify(sent.body));
    const ver = await call('POST', '/v1/account/2fa/verify', { token: tok, body: { method: 'email', challengeId: sent.body.challengeId, code: lastCode(emails) } });
    assert.equal(ver.status, 200, JSON.stringify(ver.body));
    tok = ver.body.sessionToken;
    assert.equal((await store.getAccountById(acc.accountId)).failedPasscodeAttempts, 0);
    const unlocked = await call('POST', '/v1/account/passcode/verify', { token: tok, body: { authVerifier: nextV } });
    assert.equal(unlocked.status, 200, JSON.stringify(unlocked.body));
  });

  it('B-4: privilege upgrade rotates session token and revokes the previous token', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'donor', address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    const oldToken = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const ps = await call('POST', '/v1/account/passcode', { token: oldToken, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    assert.match(ps.body.sessionToken, /^vcas_[0-9a-f]{64}$/);
    assert.notEqual(ps.body.sessionToken, oldToken);
    // Old token is revoked
    const stale = await call('GET', '/v1/account/session', { token: oldToken });
    assert.deepEqual([stale.status, stale.body.error], [401, 'account_session_required']);
    // New token works
    const fresh = await call('GET', '/v1/account/session', { token: ps.body.sessionToken });
    assert.equal(fresh.status, 200);
  });

  it('B-5: WEBAUTHN_ANDROID_ORIGINS validates format and no hardcoded APK hash is accepted when omitted', () => {
    const cfgNoAndroid = wa.normalizeConfig({ rpId: 'verichar.net', origins: ['https://verichar.net'] });
    assert.deepEqual(cfgNoAndroid.androidOrigins, []);
    const cfgWithAndroid = wa.normalizeConfig({
      rpId: 'verichar.net',
      origins: ['https://verichar.net'],
      androidOrigins: ['android:apk-key-hash:GyyYjfDmFtHU8ZH8CXQnu-DAA5xyJnKoLXPN5HXssvw'],
    });
    assert.equal(cfgWithAndroid.androidOrigins.length, 1);
    assert.throws(() => wa.normalizeConfig({
      rpId: 'verichar.net',
      origins: ['https://verichar.net'],
      androidOrigins: ['android:apk-key-hash:not-valid!'],
    }), /webauthn_misconfigured/);
  });

  it('B-5: the preview Android passkey origin is accepted only on Testnet and never on Mainnet', () => {
    const { webauthnConfigFromEnv } = require('../src/api');
    const fs = require('node:fs');
    const path = require('node:path');
    const preview = 'android:apk-key-hash:GyyYjfDmFtHU8ZH8CXQnu-DAA5xyJnKoLXPN5HXssvw';
    const vars = { WEBAUTHN_RP_ID: 'verichar.net', WEBAUTHN_ORIGINS: 'https://verichar.net', WEBAUTHN_ANDROID_ORIGINS: preview };
    const blueprint = fs.readFileSync(path.join(__dirname, '..', '..', 'render.yaml'), 'utf8');
    const lines = blueprint.split(String.fromCharCode(10)).map((line) => line.trim());
    assert.ok(lines.some((line, i) => line === '- key: NETWORK' && lines[i + 1] === 'value: testnet'));

    const testnet = webauthnConfigFromEnv({ ...vars, NETWORK: 'testnet' });
    assert.deepEqual(testnet.androidOrigins, [preview]);
    // An unset or empty NETWORK resolves to Testnet in config.js.
    for (const network of [undefined, '']) {
      const cfg = webauthnConfigFromEnv({ ...vars, ...(network === undefined ? {} : { NETWORK: network }) });
      assert.deepEqual(cfg.androidOrigins, [preview], String(network));
    }
    for (const network of ['mainnet', 'Mainnet', 'devnet']) {
      const cfg = webauthnConfigFromEnv({ ...vars, ...(network === undefined ? {} : { NETWORK: network }), MAINNET_ENABLED: 'true' });
      assert.deepEqual(cfg.androidOrigins, [], String(network));
    }

    const challenge = Buffer.alloc(32, 7);
    const check = (cfg, origin = preview) => wa.checkClientData(
      Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: challenge.toString('base64url'), origin })).toString('base64url'),
      { type: 'webauthn.get', challengeHash: wa.sha256(challenge), config: wa.normalizeConfig(cfg) },
    );
    const saved = process.env.NETWORK;
    try {
      process.env.NETWORK = 'testnet';
      assert.doesNotThrow(() => check(testnet));
      process.env.NETWORK = 'mainnet';
      assert.throws(() => check(webauthnConfigFromEnv({ ...vars, NETWORK: 'mainnet' })), /origin_mismatch/);
      // Even a config that still lists the preview origin is refused on Mainnet.
      assert.throws(() => check({ rpId: 'verichar.net', origins: ['https://verichar.net'], androidOrigins: [preview] }), /origin_mismatch/);
      assert.doesNotThrow(() => check(testnet, 'https://verichar.net'));
      delete process.env.NETWORK;
      assert.doesNotThrow(() => check(testnet));
      process.env.NETWORK = '';
      assert.doesNotThrow(() => check(testnet));
      for (const network of ['mainnet', 'Mainnet', 'devnet']) {
        process.env.NETWORK = network;
        assert.throws(() => check(testnet), /origin_mismatch/, network);
      }
    } finally {
      if (saved === undefined) delete process.env.NETWORK; else process.env.NETWORK = saved;
    }
  });

  it('B-5: startup without NETWORK accepts the preview Android origin; a Mainnet process refuses it', () => {
    const { spawnSync } = require('node:child_process');
    const path = require('node:path');
    const script = [
      "const wa = require('./src/webauthn');",
      "const { webauthnConfigFromEnv } = require('./src/api');",
      "const preview = wa.TESTNET_PREVIEW_ANDROID_ORIGIN;",
      "const challenge = Buffer.alloc(32, 7);",
      "const cfg = webauthnConfigFromEnv({ ...process.env, WEBAUTHN_RP_ID: 'verichar.net', WEBAUTHN_ORIGINS: 'https://verichar.net', WEBAUTHN_ANDROID_ORIGINS: preview });",
      "const check = (c) => { try { wa.checkClientData(Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: challenge.toString('base64url'), origin: preview })).toString('base64url'), { type: 'webauthn.get', challengeHash: wa.sha256(challenge), config: wa.normalizeConfig(c) }); return true; } catch (e) { if (e.code === 'origin_mismatch' || /origin_mismatch/.test(String(e.message))) return false; throw e; } };",
      "const forced = check({ rpId: 'verichar.net', origins: ['https://verichar.net'], androidOrigins: [preview] });",
      "const alternate = webauthnConfigFromEnv({ WEBAUTHN_ANDROID_ORIGINS: preview, NETWORK: 'testnet' }).androidOrigins.includes(preview);",
      "console.log(JSON.stringify({ network: require('./src/config').NETWORK, listed: cfg.androidOrigins.includes(preview), accepted: check(cfg), forced, alternate }));",
    ].join('\n');
    const run = (network, extra = {}) => {
      const env = { ...process.env, ...extra };
      delete env.NETWORK;
      delete env.MAINNET_ENABLED;
      if (network !== undefined) env.NETWORK = network;
      Object.assign(env, extra);
      const out = spawnSync(process.execPath, ['-e', script], { cwd: path.join(__dirname, '..'), env, encoding: 'utf8', timeout: 30000 });
      return out;
    };
    for (const network of [undefined, '', 'testnet']) {
      const out = run(network);
      assert.equal(out.status, 0, out.stderr);
      assert.deepEqual(JSON.parse(out.stdout.trim().split('\n').pop()), { network: 'testnet', listed: true, accepted: true, forced: true, alternate: true });
    }
    const mainnet = run('mainnet', { MAINNET_ENABLED: 'true' });
    assert.equal(mainnet.status, 0, mainnet.stderr);
    assert.deepEqual(JSON.parse(mainnet.stdout.trim().split('\n').pop()), { network: 'mainnet', listed: false, accepted: false, forced: false, alternate: false });
    for (const network of ['mainnet', 'Mainnet', 'devnet']) {
      assert.notEqual(run(network).status, 0, network);
    }
  });
});
