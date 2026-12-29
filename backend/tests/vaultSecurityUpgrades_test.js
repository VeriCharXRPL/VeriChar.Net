'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { Wallet } = require('xrpl');
const { compliantRecord } = require('./helpers/compliantVault');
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
    assert.throws(() => sec.validateVaultRecord(added.record), /passcode_slot_not_allowed/);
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
    const removed = await Vault.removeRecoverySlot(added.record, { dek: made.dek, payload: made.payload, accountId: ACCOUNT });
    assert.throws(() => sec.validateVaultRecord(removed), /passcode_slot_not_allowed/);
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
      verifyContactStartChallenge: async () => true,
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

    let cookiePair = cookieStr.split(';')[0];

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
      headers: { cookie: cookiePair, origin: 'https://verichar.net', 'x-verichar-csrf': '1', 'x-forwarded-proto': 'https' },
      body: { authVerifier, kdf },
    });
    assert.equal(setPass.status, 200);
    if (setPass.headers['set-cookie'] && setPass.headers['set-cookie'][0]) cookiePair = setPass.headers['set-cookie'][0].split(';')[0];
    const acctBefore = await store.getAccountById(fin.body.account.id);
    assert.ok(acctBefore.passcodeVerifier.startsWith('scrypt$'));

    // Now enable VAULT_VERIFIER_PEPPER and verify transparent upgrade on /v1/account/passcode/verify
    process.env.VAULT_VERIFIER_PEPPER = PEPPER_A;
    const verifyRes = await rawReq(port, 'POST', '/v1/account/passcode/verify', {
      headers: { cookie: cookiePair, origin: 'https://verichar.net', 'x-verichar-csrf': '1', 'x-forwarded-proto': 'https' },
      body: { authVerifier },
    });
    assert.equal(verifyRes.status, 200);
    if (verifyRes.headers['set-cookie'] && verifyRes.headers['set-cookie'][0]) cookiePair = verifyRes.headers['set-cookie'][0].split(';')[0];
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
      const text = fs.readFileSync(repoFile(rel), 'utf8');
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
      verifyContactStartChallenge: async () => true,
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
    const put = await jsonCall(base, 'POST', '/v1/account/vault', { token: full.token, body: { record: await compliantRecord(made, full.account.id) } });
    assert.ok(put.status === 200 || put.status === 201, JSON.stringify(put.body));

    const legacyKdf = Vault.newLegacyPbkdf2Kdf();
    const legacyVerifier = (await Vault.deriveSecrets('another long passphrase 5', legacyKdf, { legacyPasscode: true })).authVerifier;
    const compliant = await compliantRecord(made, full.account.id);
    const legacyRecord = { ...compliant, vaultVersion: compliant.vaultVersion + 1, kdf: legacyKdf };
    const down = await jsonCall(base, 'POST', '/v1/account/passcode/rotate', { token: full.token, body: { currentAuthVerifier: full.authVerifier, authVerifier: legacyVerifier, kdf: legacyKdf, record: legacyRecord, expectedVersion: made.record.vaultVersion } });
    assert.equal(down.status, 400, JSON.stringify(down.body));
    assert.equal(down.body.error, 'kdf_downgrade_refused');

    // An Argon2id rotation still succeeds.
    const nextKdf = Vault.newKdf();
    // The stored vault has no passcode slot, so the sign-in passcode changes on its own.
    const currentAuthVerifier = (await Vault.deriveSecrets(PASS, full.kdf)).authVerifier;
    const up = { currentAuthVerifier, ...(await Vault.deriveSecrets('another long passphrase 5', nextKdf)), kdf: nextKdf };
    const okRot = await jsonCall(base, 'POST', '/v1/account/passcode', { token: full.token, body: { currentAuthVerifier: up.currentAuthVerifier, authVerifier: up.authVerifier, kdf: up.kdf } });
    assert.equal(okRot.status, 200, JSON.stringify(okRot.body));
    Vault.wipe(made.dek);
  });
});

describe('Browser isolation headers, cookie-write Origin/Referer requirement & widened forbidden recovery fields', () => {
  let server;
  let port;
  let base;
  const store = createMemoryAccountSecurityStore();
  const emails = [];
  const lastCode = (box) => /(\d{6})/.exec(box[box.length - 1].text)[1];
  const CSD = '"cookies", "storage"';
  const SITE = { origin: 'https://verichar.net', 'x-verichar-csrf': '1', 'x-forwarded-proto': 'https' };

  before(async () => {
    server = createApiServer({
      verifyContactStartChallenge: async () => true,
      accountSecurityStore: store,
      applicationDataKey: '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6',
      corsOrigins: ['https://verichar.net', 'https://www.verichar.net'],
      rateLimiter: null,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      smsSender: { name: 'test', send: async () => {} },
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    base = 'http://127.0.0.1:' + port;
  });
  after(async () => { await new Promise((r) => server.close(r)); });

  async function walletCookie(wallet, role = 'charity') {
    const ch = await rawReq(port, 'POST', '/v1/account/signin/challenge', { headers: SITE, body: { role, address: wallet.classicAddress } });
    assert.equal(ch.status, 201);
    const fin = await rawReq(port, 'POST', '/v1/account/signin/finish', {
      headers: SITE,
      body: { challengeId: ch.body.challengeId, publicKey: wallet.publicKey, signature: kp.sign(ch.body.messageHex, wallet.privateKey) },
    });
    assert.equal(fin.status, 201);
    assert.equal(fin.headers['clear-site-data'], undefined, 'sign-in must not clear site data');
    return { cookie: (fin.headers['set-cookie'] || [])[0].split(';')[0], body: fin.body };
  }

  it('POST /v1/account/session/logout returns Clear-Site-Data: "cookies", "storage" and keeps Set-Cookie clearing + CORS', async () => {
    const s = await walletCookie(Wallet.generate());
    const out = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { ...SITE, cookie: s.cookie }, body: {} });
    assert.equal(out.status, 200);
    assert.equal(out.headers['clear-site-data'], CSD);
    assert.ok((out.headers['set-cookie'] || []).some((c) => /^__Host-vc_account_session=;.*Max-Age=0/.test(c)), 'cookie clearing preserved');
    assert.equal(out.headers['access-control-allow-origin'], 'https://verichar.net');
    assert.equal(out.headers['access-control-allow-credentials'], 'true');
    // Logout without a session still tells the browser to clear.
    const again = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: SITE, body: {} });
    assert.equal(again.status, 200);
    assert.equal(again.headers['clear-site-data'], CSD);
    // A CSRF-refused logout does not emit it.
    const s2 = await walletCookie(Wallet.generate());
    const refused = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { cookie: s2.cookie, 'x-verichar-csrf': '1', 'x-forwarded-proto': 'https' }, body: {} });
    assert.equal(refused.status, 403);
    assert.equal(refused.headers['clear-site-data'], undefined);
  });

  it('POST /v1/account/reset/finish (wallet-signed reset) omits Clear-Site-Data so the new session cookie survives', async () => {
    const w = Wallet.generate();
    await walletCookie(w);
    const ch = await rawReq(port, 'POST', '/v1/account/reset/challenge', { headers: SITE, body: { role: 'charity', address: w.classicAddress } });
    assert.equal(ch.status, 201);
    assert.equal(ch.headers['clear-site-data'], undefined, 'reset challenge does not reset anything');
    const partyKeys = require('../src/partyKeys');
    const ok = await rawReq(port, 'POST', '/v1/account/reset/finish', { headers: SITE, body: { challengeId: ch.body.challengeId, confirm: 'ERASE', ...partyKeys.signStatement(ch.body.statement, w) } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.reset, true);
    assert.equal(ok.headers['clear-site-data'], undefined, 'reset issues a fresh session cookie; Clear-Site-Data would wipe it');
    assert.ok((ok.headers['set-cookie'] || []).some((c) => /^__Host-vc_account_session=vcas_[0-9a-f]{64};/.test(c)), 'new session cookie issued');
    assert.equal((await rawReq(port, 'GET', '/v1/account/security', { headers: { cookie: ok.headers['set-cookie'][0].split(';')[0], 'x-forwarded-proto': 'https' } })).status, 200, 'the new reset session works');
  });

  it('POST /v1/account/reset/contact omits Clear-Site-Data (new session cookie survives); POST /v1/account/delete returns it', async () => {
    const start = await rawReq(port, 'POST', '/v1/account/contact/start', { headers: SITE, body: { role: 'vendor', method: 'email', email: 'csd.reset@example.com' } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const fin = await rawReq(port, 'POST', '/v1/account/contact/finish', { headers: SITE, body: { challengeId: start.body.challengeId, code: lastCode(emails) } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    let cookie = (fin.headers['set-cookie'] || [])[0].split(';')[0];
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const sp = await rawReq(port, 'POST', '/v1/account/passcode', { headers: { ...SITE, cookie }, body: { authVerifier, kdf } });
    assert.equal(sp.status, 200);
    if (sp.headers['set-cookie'] && sp.headers['set-cookie'][0]) cookie = sp.headers['set-cookie'][0].split(';')[0];

    const reset = await rawReq(port, 'POST', '/v1/account/reset/contact', { headers: { ...SITE, cookie }, body: { confirm: 'ERASE' } });
    assert.equal(reset.status, 200, JSON.stringify(reset.body));
    assert.equal(reset.body.reset, true);
    assert.equal(reset.headers['clear-site-data'], undefined, 'reset issues a fresh session cookie; Clear-Site-Data would wipe it');
    assert.ok((reset.headers['set-cookie'] || []).some((c) => /^__Host-vc_account_session=vcas_[0-9a-f]{64};/.test(c)), 'new session cookie issued');
    assert.equal((await rawReq(port, 'GET', '/v1/account/security', { headers: { cookie: reset.headers['set-cookie'][0].split(';')[0], 'x-forwarded-proto': 'https' } })).status, 200, 'the new reset session works');
    // Deletion needs a FULL session (passcode + 2-step): use a wallet account taken to full.
    const { fullSession, jsonCall } = require('./helpers/accountSession');
    const full = await fullSession(base, 'charity', Wallet.generate(), () => Date.now(), PASS);
    cookie = '__Host-vc_account_session=' + full.token;
    const bad = await rawReq(port, 'POST', '/v1/account/delete', { headers: { ...SITE, cookie }, body: { confirm: 'DELETE' } });
    assert.notEqual(bad.status, 200);
    assert.equal(bad.headers['clear-site-data'], undefined, 'failed deletion does not clear');
    const del = await rawReq(port, 'POST', '/v1/account/delete', { headers: { ...SITE, cookie }, body: { confirm: 'DELETE', authVerifier: full.authVerifier } });
    assert.equal(del.status, 200, JSON.stringify(del.body));
    assert.equal(del.headers['clear-site-data'], CSD);
    assert.ok((del.headers['set-cookie'] || []).some((c) => /^__Host-vc_account_session=;.*Max-Age=0/.test(c)), 'cookie clearing preserved');
    assert.equal(del.headers['access-control-allow-origin'], 'https://verichar.net');
  });

  it('cookie-authenticated writes with X-VeriChar-CSRF: 1 but neither Origin nor Referer fail closed (403 csrf_check_failed)', async () => {
    const s = await walletCookie(Wallet.generate());
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const none = await rawReq(port, 'POST', '/v1/account/passcode', { headers: { cookie: s.cookie, 'x-verichar-csrf': '1', 'x-forwarded-proto': 'https' }, body: { authVerifier, kdf } });
    assert.equal(none.status, 403);
    assert.equal(none.body.error, 'csrf_check_failed');
    const logoutNone = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { cookie: s.cookie, 'x-verichar-csrf': '1' }, body: {} });
    assert.equal(logoutNone.status, 403);
    assert.equal(logoutNone.body.error, 'csrf_check_failed');
    // Still signed in: the refused requests did nothing.
    assert.equal((await rawReq(port, 'GET', '/v1/account/security', { headers: { cookie: s.cookie } })).status, 200);
    // Allowed Referer (no Origin) still works; disallowed Referer is refused.
    const refOk = await rawReq(port, 'POST', '/v1/account/passcode', { headers: { cookie: s.cookie, 'x-verichar-csrf': '1', referer: 'https://verichar.net/account' }, body: { authVerifier, kdf } });
    assert.equal(refOk.status, 200, JSON.stringify(refOk.body));
    const refBad = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { cookie: s.cookie, 'x-verichar-csrf': '1', referer: 'https://evil.example/' }, body: {} });
    assert.equal(refBad.status, 403);
    // Bearer clients (native app, no cookies) are unaffected by the Origin/Referer rule.
    const bearerOut = await rawReq(port, 'POST', '/v1/account/session/logout', { headers: { authorization: 'Bearer ' + s.body.token }, body: {} });
    assert.equal(bearerOut.status, 200);
  });

  it('FORBIDDEN_FIELD also rejects recovery-key, recoveryKit, recovery_kit, recoveryPhrase, recovery_phrase (server and client)', async () => {
    const names = ['recovery-key', 'recoveryKit', 'recovery_kit', 'recoveryPhrase', 'recovery_phrase', 'Recovery-Key', 'RECOVERYKIT', 'Recovery_Phrase'];
    for (const n of names) {
      assert.ok(sec.FORBIDDEN_FIELD.test(n), n);
      assert.deepEqual(sec.findForbiddenFields({ record: { nested: [{ [n]: 'x' }] } }), ['record.nested[0].' + n]);
      assert.throws(() => sec.assertZeroKnowledgeBody({ [n]: 'x' }), /forbidden_field/, n);
      assert.throws(() => Vault.assertServerSafe({ outer: { [n]: 'x' } }), /secret field/, n);
    }
    for (const n of ['recoveryKey', 'recovery_key', 'recoverySecret', 'recovery_secret']) assert.ok(sec.FORBIDDEN_FIELD.test(n), n);
    // Legitimate 2-step recovery-code field names and recovery slot metadata stay allowed.
    for (const n of ['recoveryCode', 'recoveryCodes', 'recoveryId', 'recovery']) {
      assert.equal(sec.FORBIDDEN_FIELD.test(n), false, n);
      assert.doesNotThrow(() => Vault.assertServerSafe({ [n]: 'x' }), n);
    }
    const mobile = fs.readFileSync(path.join(ROOT, 'mobile', 'src', 'crypto', 'shared', 'keyVault.js'));
    assert.ok(mobile.equals(fs.readFileSync(path.join(ROOT, 'backend', 'src', 'keyVault.js'))), 'mobile keyVault.js stays byte-identical');
  });
});
