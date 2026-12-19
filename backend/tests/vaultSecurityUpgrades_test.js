'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { Wallet } = require('xrpl');
const Vault = require('../src/keyVault');
const sec = require('../src/accountSecurity');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const kp = require('ripple-keypairs');

const ROOT = path.join(__dirname, '..', '..');
const ACCOUNT = '1b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a99';
const PASS = 'correct horse battery 42';
const PEPPER_A = '7b2e9c4a1d6f8035b2e4d6f8103a5c7e9b1d3f507284a6c8e0f123456789abcd';
const PEPPER_B = '1a3c5e7092b4d6f8a0c2e4f61739b5d7f1a3c5e7092b4d6e8a0c2e4f61739b5d';

function rawReq(port, method, urlPath, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : JSON.stringify(body);
    const req = http.request({
      hostname: '127.0.0.1', port, method, path: urlPath,
      headers: {
        accept: 'application/json',
        ...(payload ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } : {}),
        ...headers,
      },
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch { /* non-json */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json, text });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('Vault Security Upgrades: Argon2id KDF + Legacy PBKDF2 Compatibility', () => {
  it('defaults to Argon2id (OWASP memory-hard) via argon2idAsync and validates bounds', async () => {
    const kdf = Vault.newKdf();
    assert.equal(kdf.alg, 'Argon2id');
    assert.equal(kdf.v, 19);
    assert.equal(kdf.m, 19456);
    assert.equal(kdf.t, 2);
    assert.equal(kdf.p, 1);
    assert.deepEqual(sec.validateKdf(kdf), kdf);

    // Reject weak Argon2id params
    assert.throws(() => sec.validateKdf({ ...kdf, m: 4096 }), /kdf_too_weak/);
    assert.throws(() => sec.validateKdf({ ...kdf, t: 1 }), /kdf_too_weak/);
    assert.throws(() => sec.validateKdf({ ...kdf, p: 8 }), /kdf_too_weak/);
    // OWASP 46 MiB + t=1 tier is accepted
    assert.doesNotThrow(() => sec.validateKdf({ ...kdf, m: 47104, t: 1 }));
    // Legacy PBKDF2 >= 600k is accepted; < 600k is rejected
    const legacy = Vault.newLegacyPbkdf2Kdf();
    assert.deepEqual(sec.validateKdf(legacy), legacy);
    assert.throws(() => sec.validateKdf({ ...legacy, iterations: 100000 }), /kdf_too_weak/);
  });

  it('unlocks legacy PBKDF2 vaults (including 8-char legacy passcodes) and upgrades cleanly to Argon2id without allowing downgrade', async () => {
    const legacyKdf = Vault.newLegacyPbkdf2Kdf();
    const { vaultKey, authVerifier } = await Vault.deriveSecrets('oldpass8', legacyKdf, { legacyPasscode: true });
    assert.equal(vaultKey.extractable, false);
    assert.equal(Buffer.from(authVerifier, 'base64url').length, 32);

    // Create a legacy PBKDF2 vault with a 12+ char passcode and verify backward-compatible unlock + upgrade
    const legacyVault = await Vault.createVault({ passcode: PASS, accountId: ACCOUNT, kdf: legacyKdf });
    assert.equal(legacyVault.record.kdf.alg, 'PBKDF2');
    const unlocked = await Vault.unlockWithPasscode(legacyVault.record, PASS, { accountId: ACCOUNT });
    assert.equal(unlocked.needsKdfUpgrade, true);
    Vault.wipe(unlocked.dek, legacyVault.dek);

    // changePasscode upgrades legacy PBKDF2 -> Argon2id even if obsolete iterations param is passed
    const upgraded = await Vault.changePasscode(legacyVault.record, {
      oldPasscode: PASS, newPasscode: 'upgraded argon2id pass 99', accountId: ACCOUNT, iterations: 600000,
    });
    assert.equal(upgraded.kdf.alg, 'Argon2id');
    assert.equal(upgraded.record.kdf.alg, 'Argon2id');
    const openedA2 = await Vault.unlockWithPasscode(upgraded.record, 'upgraded argon2id pass 99', { accountId: ACCOUNT });
    assert.equal(openedA2.needsKdfUpgrade, false);
    Vault.wipe(openedA2.dek);

    // Refuses explicit downgrade from Argon2id back to PBKDF2
    await assert.rejects(
      Vault.changePasscode(upgraded.record, {
        oldPasscode: 'upgraded argon2id pass 99',
        newPasscode: 'another strong passphrase 1',
        accountId: ACCOUNT,
        kdf: Vault.newLegacyPbkdf2Kdf(),
      }),
      /kdf_downgrade_refused/
    );
  });
});

describe('Vault Security Upgrades: Client-Side Recovery Kit (24-bit Checksum, Zero Custody)', () => {
  it('generates checksummed VC-RK1 key, catches single-char typos, wraps/unwraps DEK, and blocks server upload of recoveryKey', async () => {
    const made = await Vault.createVault({ passcode: PASS, accountId: ACCOUNT });
    const added = await Vault.addRecoverySlot(made.record, { dek: made.dek, payload: made.payload, accountId: ACCOUNT });
    assert.match(added.recoveryKey, /^VC-RK1-([A-Z2-9]{4}-){13}[A-Z2-9]{4}$/);
    assert.doesNotThrow(() => sec.validateVaultRecord(added.record));
    assert.equal(sec.findForbiddenFields(added.record).length, 0);

    // Single-character typo is caught immediately by the 24-bit checksum
    const chars = added.recoveryKey.split('');
    const lastIdx = chars.length - 1;
    chars[lastIdx] = chars[lastIdx] === 'A' ? 'B' : 'A';
    assert.throws(() => Vault.parseRecoveryKey(chars.join('')), /invalid_recovery_key/);
    await assert.rejects(Vault.unlockWithRecoveryKey(added.record, chars.join(''), { accountId: ACCOUNT }), /invalid_recovery_key/);

    // Valid recovery key unlocks the exact release key
    const opened = await Vault.unlockWithRecoveryKey(added.record, added.recoveryKey, { accountId: ACCOUNT });
    assert.equal(opened.payload.keys[0].keyId, made.record.publicKeys.keyId);
    Vault.wipe(opened.dek);

    // Wrong accountId fails AAD verification
    await assert.rejects(Vault.unlockWithRecoveryKey(added.record, added.recoveryKey, { accountId: 'wrong-account' }), /vault_unlock_failed/);

    // Printable Recovery Kit text contains key and zero-custody notice
    const kitText = Vault.formatRecoveryKitText({ accountId: ACCOUNT, role: 'charity', recoveryId: added.recoveryId, recoveryKey: added.recoveryKey, keyId: made.record.publicKeys.keyId });
    assert.match(kitText, /VERICHAR ZERO-KNOWLEDGE VAULT RECOVERY KIT/);
    assert.ok(kitText.includes(added.recoveryKey));

    // Forbidden field defense in depth (both client and server reject recoveryKey)
    assert.throws(() => Vault.assertServerSafe({ recoveryKey: added.recoveryKey }), /secret field/);
    assert.throws(() => sec.assertZeroKnowledgeBody({ recoveryKey: added.recoveryKey }), /forbidden_field/);

    // Remove recovery slot cleanly
    const removed = await Vault.resealVault(Vault.removeRecoverySlot(added.record), { dek: made.dek, payload: made.payload, accountId: ACCOUNT });
    assert.doesNotThrow(() => sec.validateVaultRecord(removed));
    await assert.rejects(Vault.unlockWithRecoveryKey(removed, added.recoveryKey, { accountId: ACCOUNT }), /no_recovery_slot/);
    Vault.wipe(made.dek);
  });
});

describe('Vault Security Upgrades: Client Memory Hygiene & Idle Auto-Lock', () => {
  it('auto-locks after idle timeout, zeroes DEK bytes, and wipes payload keys', async () => {
    const made = await Vault.createVault({ passcode: PASS, accountId: ACCOUNT });
    const reasons = [];
    const sess = Vault.createMemoryVaultSession({ idleMs: 40, onLock: (r) => reasons.push(r) });
    sess.unlock({ payload: made.payload, dek: made.dek, record: made.record });
    assert.equal(sess.isUnlocked(), true);
    assert.ok(made.dek.some((b) => b !== 0));

    await new Promise((r) => setTimeout(r, 90));
    assert.equal(sess.isUnlocked(), false);
    assert.equal(sess.get(), null);
    assert.deepEqual(reasons, ['idle']);
    assert.ok(made.dek.every((b) => b === 0), 'DEK bytes zeroed on idle lock');
    assert.equal(made.payload.keys.length, 0, 'payload keys cleared on idle lock');
  });
});

describe('Vault Security Upgrades: Server-Side Pepper (VAULT_VERIFIER_PEPPER)', () => {
  it('hashes with HMAC-SHA-256 pepper outside Postgres, fails closed without pepper, and stays backward compatible with legacy scrypt$', async () => {
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);

    const peppered = await sec.hashVerifier(authVerifier, { pepper: PEPPER_A });
    assert.ok(peppered.startsWith('scrypt-peppered$v1$'));
    assert.equal(await sec.verifierMatches(authVerifier, peppered, { pepper: PEPPER_A }), true);
    assert.equal(await sec.verifierMatches(authVerifier, peppered, { pepper: PEPPER_B }), false);
    assert.equal(await sec.verifierMatches(authVerifier, peppered, { pepper: '' }), false, 'fails closed when pepper is missing');

    const legacy = await sec.hashVerifier(authVerifier, { pepper: '' });
    assert.ok(legacy.startsWith('scrypt$'));
    assert.equal(await sec.verifierMatches(authVerifier, legacy, { pepper: PEPPER_A }), true, 'legacy unpeppered hash still verifies');
    assert.equal(sec.verifierNeedsPepperUpgrade(legacy, { pepper: PEPPER_A }), true);
    assert.equal(sec.verifierNeedsPepperUpgrade(peppered, { pepper: PEPPER_A }), false);
  });
});

describe('Vault Security Upgrades: HttpOnly __Host- Cookie Session, CORS Credentials, CSRF & Transparent Pepper Upgrade', () => {
  let server;
  let port;
  let store;
  const origPepper = process.env.VAULT_VERIFIER_PEPPER;

  before(async () => {
    store = createMemoryAccountSecurityStore();
    server = createApiServer({
      accountSecurityStore: store,
      applicationDataKey: '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6',
      corsOrigins: ['https://verichar.net', 'https://www.verichar.net'],
      rateLimitDisabled: true,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });

  after(async () => {
    if (origPepper === undefined) delete process.env.VAULT_VERIFIER_PEPPER;
    else process.env.VAULT_VERIFIER_PEPPER = origPepper;
    await new Promise((r) => server.close(r));
  });

  it('issues host-only __Host- cookie over HTTPS, enforces CSRF on cookie writes, sends CORS credentials for exact origin, and clears on logout', async () => {
    const wallet = Wallet.generate();
    const ch = await rawReq(port, 'POST', '/v1/account/signin/challenge', {
      headers: { origin: 'https://verichar.net', 'x-forwarded-proto': 'https' },
      body: { role: 'charity', address: wallet.classicAddress },
    });
    assert.equal(ch.status, 201);
    assert.equal(ch.headers['access-control-allow-origin'], 'https://verichar.net');
    assert.equal(ch.headers['access-control-allow-credentials'], 'true');

    const sig = { publicKey: wallet.publicKey, signature: kp.sign(ch.body.messageHex, wallet.privateKey) };
    const fin = await rawReq(port, 'POST', '/v1/account/signin/finish', {
      headers: { origin: 'https://verichar.net', 'x-forwarded-proto': 'https' },
      body: { challengeId: ch.body.challengeId, publicKey: sig.publicKey, signature: sig.signature },
    });
    assert.equal(fin.status, 201);
    const setCookies = fin.headers['set-cookie'] || [];
    assert.equal(setCookies.length, 1);
    const cookieStr = setCookies[0];
    assert.match(cookieStr, /^__Host-vc_account_session=vcas_[0-9a-f]{64};/);
    assert.match(cookieStr, /HttpOnly/);
    assert.match(cookieStr, /Secure/);
    assert.match(cookieStr, /SameSite=Lax/);
    assert.match(cookieStr, /Path=\//);
    assert.doesNotMatch(cookieStr, /Domain=/i, 'host-only cookie must not set Domain');

    const cookiePair = cookieStr.split(';')[0];

    // GET authenticates via HttpOnly cookie alone (no Authorization header)
    const secRes = await rawReq(port, 'GET', '/v1/account/security', {
      headers: { cookie: cookiePair, origin: 'https://verichar.net' },
    });
    assert.equal(secRes.status, 200);
    assert.equal(secRes.body.account.address, wallet.classicAddress);

    // State-changing cookie request WITHOUT X-VeriChar-CSRF: 1 is blocked (403 csrf_check_failed)
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const noCsrf = await rawReq(port, 'POST', '/v1/account/passcode', {
      headers: { cookie: cookiePair, origin: 'https://verichar.net' },
      body: { authVerifier, kdf },
    });
    assert.equal(noCsrf.status, 403);
    assert.equal(noCsrf.body.error, 'csrf_check_failed');

    // State-changing cookie request WITH untrusted Origin is blocked even with CSRF header
    const badOrigin = await rawReq(port, 'POST', '/v1/account/passcode', {
      headers: { cookie: cookiePair, origin: 'https://evil.example', 'x-verichar-csrf': '1' },
      body: { authVerifier, kdf },
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(badOrigin.body.error, 'csrf_check_failed');
    assert.equal(badOrigin.headers['access-control-allow-origin'], undefined);

    // State-changing cookie request WITH X-VeriChar-CSRF: 1 + allowed Origin succeeds
    delete process.env.VAULT_VERIFIER_PEPPER;
    const setPass = await rawReq(port, 'POST', '/v1/account/passcode', {
      headers: { cookie: cookiePair, origin: 'https://verichar.net', 'x-verichar-csrf': '1' },
      body: { authVerifier, kdf },
    });
    assert.equal(setPass.status, 200);
    const acctBefore = await store.getAccountById(fin.body.account.id);
    assert.ok(acctBefore.passcodeVerifier.startsWith('scrypt$'));

    // Now enable VAULT_VERIFIER_PEPPER and verify transparent upgrade on /v1/account/passcode/verify
    process.env.VAULT_VERIFIER_PEPPER = PEPPER_A;
    const verifyRes = await rawReq(port, 'POST', '/v1/account/passcode/verify', {
      headers: { cookie: cookiePair, origin: 'https://verichar.net', 'x-verichar-csrf': '1' },
      body: { authVerifier },
    });
    assert.equal(verifyRes.status, 200);
    const acctAfter = await store.getAccountById(fin.body.account.id);
    assert.ok(acctAfter.passcodeVerifier.startsWith('scrypt-peppered$v1$'), 'legacy verifier transparently upgraded to peppered hash');

    // Logout revokes session and clears cookie (Max-Age=0)
    const out = await rawReq(port, 'POST', '/v1/account/session/logout', {
      headers: { cookie: cookiePair, origin: 'https://verichar.net', 'x-verichar-csrf': '1', 'x-forwarded-proto': 'https' },
    });
    assert.equal(out.status, 200);
    assert.match((out.headers['set-cookie'] || [])[0] || '', /__Host-vc_account_session=;.*Max-Age=0/);
    const afterLogout = await rawReq(port, 'GET', '/v1/account/security', { headers: { cookie: cookiePair } });
    assert.equal(afterLogout.status, 401);
  });

  it('frontend pages never store raw account session tokens in sessionStorage', () => {
    for (const rel of ['assets/verichar-account.js', 'charity.html', 'vendor.html', 'enterprise.html', 'clinician.html']) {
      const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
      assert.doesNotMatch(text, /sessionStorage\.setItem\([^)]*token:\s*s\.token/, rel + ' must not store raw token in sessionStorage');
      assert.match(text, /credentials:\s*'include'/, rel + ' must send cookies with credentials: include');
      assert.match(text, /x-verichar-csrf/, rel + ' must send x-verichar-csrf on state-changing requests');
    }
  });
});

describe('QA follow-up: __Host- cookie pinning and server-side KDF downgrade refusal', () => {
  let server;
  let port;
  before(async () => {
    server = createApiServer({
      accountSecurityStore: createMemoryAccountSecurityStore(),
      applicationDataKey: '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6',
      corsOrigins: ['https://verichar.net', 'https://www.verichar.net'],
      rateLimitDisabled: true,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  after(async () => { await new Promise((r) => server.close(r)); });

  async function signIn(https) {
    const wallet = Wallet.generate();
    const proto = https ? { 'x-forwarded-proto': 'https' } : {};
    const ch = await rawReq(port, 'POST', '/v1/account/signin/challenge', { headers: proto, body: { role: 'charity', address: wallet.classicAddress } });
    const kp = require('ripple-keypairs');
    const sig = { publicKey: wallet.publicKey, signature: kp.sign(ch.body.messageHex, wallet.privateKey) };
    const fin = await rawReq(port, 'POST', '/v1/account/signin/finish', { headers: proto, body: { challengeId: ch.body.challengeId, publicKey: sig.publicKey, signature: sig.signature } });
    assert.equal(fin.status, 201);
    return { setCookie: fin.headers['set-cookie'] || [], body: fin.body, token: fin.body.token };
  }

  it('HTTPS requests accept ONLY __Host-vc_account_session; plain vc_account_session is ignored (401)', async () => {
    const s1 = await signIn(true);
    assert.match(s1.setCookie[0], /^__Host-vc_account_session=/);
    const https = { 'x-forwarded-proto': 'https' };
    const ok = await rawReq(port, 'GET', '/v1/account/security', { headers: { ...https, cookie: '__Host-vc_account_session=' + s1.token } });
    assert.equal(ok.status, 200);
    const tossed = await rawReq(port, 'GET', '/v1/account/security', { headers: { ...https, cookie: 'vc_account_session=' + s1.token } });
    assert.equal(tossed.status, 401, 'plain cookie must be ignored over HTTPS');
    const both = await rawReq(port, 'GET', '/v1/account/security', { headers: { ...https, cookie: 'vc_account_session=' + s1.token + '; __Host-vc_account_session=' + s1.token } });
    assert.equal(both.status, 200, 'the __Host- cookie still authenticates alongside a stray plain cookie');
    const write = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { ...https, cookie: 'vc_account_session=' + s1.token, 'x-verichar-csrf': '1', origin: 'https://verichar.net' } });
    const still = await rawReq(port, 'GET', '/v1/account/security', { headers: { ...https, cookie: '__Host-vc_account_session=' + s1.token } });
    assert.equal(still.status, 200, 'a plain-name logout over HTTPS cannot act on the session');
    assert.equal(write.status, 200);
  });

  it('plain vc_account_session works only on non-HTTPS local HTTP dev', async () => {
    const s1 = await signIn(false);
    assert.match(s1.setCookie[0], /^vc_account_session=/);
    const dev = await rawReq(port, 'GET', '/v1/account/security', { headers: { cookie: 'vc_account_session=' + s1.token } });
    assert.equal(dev.status, 200);
  });

  it('logout over HTTPS clears both cookie names', async () => {
    const s1 = await signIn(true);
    const out = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { 'x-forwarded-proto': 'https', cookie: '__Host-vc_account_session=' + s1.token, 'x-verichar-csrf': '1', origin: 'https://verichar.net' } });
    assert.equal(out.status, 200);
    const cleared = out.headers['set-cookie'] || [];
    assert.ok(cleared.some((c) => /^__Host-vc_account_session=;.*Max-Age=0/.test(c)), JSON.stringify(cleared));
    assert.ok(cleared.some((c) => /^vc_account_session=;.*Max-Age=0/.test(c)), JSON.stringify(cleared));
  });

  it('server refuses rotating an Argon2id passcode/vault back to PBKDF2 (400 kdf_downgrade_refused)', async () => {
    const { fullSession } = require('./helpers/accountSession');
    const base = 'http://127.0.0.1:' + port;
    const full = await fullSession(base, 'charity', Wallet.generate(), () => Date.now(), PASS);
    assert.equal(full.kdf.alg, 'Argon2id');
    const bearer = { authorization: 'Bearer ' + full.token };
    const made = await Vault.createVault({ passcode: PASS, accountId: full.account.id, kdf: full.kdf });
    const { jsonCall } = require('./helpers/accountSession');
    const put = await jsonCall(base, 'POST', '/v1/account/vault', { token: full.token, body: { record: made.record } });
    assert.ok(put.status === 200 || put.status === 201, JSON.stringify(put.body));

    const legacyKdf = Vault.newLegacyPbkdf2Kdf();
    const legacyVerifier = (await Vault.deriveSecrets('another long passphrase 5', legacyKdf, { legacyPasscode: true })).authVerifier;
    const legacyRecord = { ...made.record, vaultVersion: made.record.vaultVersion + 1, kdf: legacyKdf };
    const down = await jsonCall(base, 'POST', '/v1/account/passcode/rotate', { token: full.token, body: { currentAuthVerifier: full.authVerifier, authVerifier: legacyVerifier, kdf: legacyKdf, record: legacyRecord, expectedVersion: made.record.vaultVersion } });
    assert.equal(down.status, 400, JSON.stringify(down.body));
    assert.equal(down.body.error, 'kdf_downgrade_refused');

    // An Argon2id rotation still succeeds.
    const nextKdf = Vault.newKdf();
    const up = await Vault.changePasscode(made.record, { oldPasscode: PASS, newPasscode: 'another long passphrase 5', accountId: full.account.id, kdf: nextKdf });
    const okRot = await jsonCall(base, 'POST', '/v1/account/passcode/rotate', { token: full.token, body: { currentAuthVerifier: up.currentAuthVerifier, authVerifier: up.authVerifier, kdf: up.kdf, record: up.record, expectedVersion: made.record.vaultVersion } });
    assert.equal(okRot.status, 200, JSON.stringify(okRot.body));
    Vault.wipe(made.dek);
  });
});
