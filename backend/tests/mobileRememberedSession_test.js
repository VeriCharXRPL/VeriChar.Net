'use strict';

/**
 * Device-bound remembered Companion sessions:
 *  - ECDSA P-256 DPoP-style proof-of-possession (X-VeriChar-Device-Proof)
 *  - Forged headers and lifted web cookies cannot become remembered
 *  - Anti-replay nonce enforcement, method/path/token-hash/key binding
 *  - 30-day idle timeout and 90-day absolute cap (configurable)
 *  - Refresh token rotation and session-family reuse detection
 *  - Revocation on passkey removal, passcode lockout, recovery code, recovery-kit (logout-all keepCurrent), and sign-out-all
 *  - Session list endpoint (non-secret metadata only)
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { DEFAULT_REMEMBERED_IDLE_TTL_MS, DEFAULT_REMEMBERED_ABSOLUTE_TTL_MS, SESSION_TTL_MS } = require('../src/accountSecurityApi');
const partyKeys = require('../src/partyKeys');
const Vault = require('../src/keyVault');
const { createSoftAuthenticator } = require('./helpers/softAuthenticator');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const PASS = 'correct horse 42';
const WRONG = 'wrong horse 99';
const DAY_MS = 24 * 60 * 60_000;

function makeDeviceKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pub = publicKey.export({ format: 'jwk' });
  const jwk = { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y };
  const jkt = createHash('sha256').update(JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y })).digest('base64url');
  return {
    jwk,
    jkt,
    signProof({ method, path, accessToken = null, nowMs, jti = randomBytes(16).toString('base64url'), iat = null, extraHeader = {}, extraPayload = {} }) {
      const header = { typ: 'verichar-dpop+jwt', alg: 'ES256', jwk, ...extraHeader };
      const payload = {
        jti,
        htm: method.toUpperCase(),
        htu: 'https://api.verichar.net' + path.split('?')[0],
        iat: iat !== null ? iat : Math.floor(nowMs / 1000),
        ...(accessToken ? { ath: createHash('sha256').update(accessToken).digest('base64url') } : {}),
        ...extraPayload,
      };
      const h = Buffer.from(JSON.stringify(header)).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const sig = sign('sha256', Buffer.from(h + '.' + p, 'ascii'), { key: privateKey, dsaEncoding: 'ieee-p1363' });
      return h + '.' + p + '.' + sig.toString('base64url');
    },
  };
}

function lastCode(box) {
  const m = box.at(-1);
  return (m.text || m.subject || '').match(/\b(\d{6})\b/)[1];
}

describe('Device-bound remembered Companion sessions', () => {
  let server;
  let base;
  let clock = Date.parse('2026-12-29T18:00:00Z');
  const store = createMemoryAccountSecurityStore({ now: () => clock });
  const emails = [];

  const call = async (method, path, { body, token, cookie, headers = {}, deviceKey = null } = {}) => {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    if (cookie) h.cookie = cookie;
    if (deviceKey && !h['x-verichar-device-proof']) {
      h['x-verichar-device-proof'] = deviceKey.signProof({ method, path, accessToken: token || null, nowMs: clock });
    }
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
  };

  async function signInFull({ role = 'charity', deviceKey = null, headers = {}, cookieFlow = false } = {}) {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress }, headers });
    assert.equal(ch.status, 201);
    const fin = await call('POST', '/v1/account/signin/finish', {
      body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) },
      headers,
      deviceKey,
    });
    assert.equal(fin.status, 201);
    let token = fin.body.token;
    let cookie = cookieFlow ? (fin.headers.get('set-cookie') || '').split(';')[0] : null;
    const authOpts = () => (cookieFlow ? { cookie, headers: { ...headers, 'x-verichar-csrf': '1' } } : { token, headers, deviceKey });
    const updateFrom = (res) => {
      if (cookieFlow) {
        const sc = res.headers.get('set-cookie');
        if (sc) cookie = sc.split(';')[0];
      } else if (res.body && res.body.sessionToken) {
        token = res.body.sessionToken;
      }
    };

    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const ps = await call('POST', '/v1/account/passcode', { ...authOpts(), body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    updateFrom(ps);

    const enr = await call('POST', '/v1/account/2fa/email/enroll', { ...authOpts(), body: { email: wallet.classicAddress.slice(0, 8) + '@example.org' } });
    assert.equal(enr.status, 201);
    const conf = await call('POST', '/v1/account/2fa/confirm', { ...authOpts(), body: { challengeId: enr.body.challengeId, code: lastCode(emails) } });
    assert.equal(conf.status, 200);
    updateFrom(conf);

    return { wallet, token, cookie, kdf, authVerifier, recoveryCodes: conf.body.recoveryCodes, expiresAt: conf.body.sessionExpiresAt };
  }

  before(async () => {
    server = createApiServer({
      accountSecurityStore: store,
      applicationDataKey: DATA_KEY,
      emailSender: { send: async (m) => emails.push(m) },
      webauthn: { rpId: 'verichar.net', origins: ['https://verichar.net'] },
      corsOrigins: ['https://verichar.net'],
      rateLimiter: null,
      now: () => clock,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
  });

  after(() => new Promise((r) => server.close(r)));

  it('defaults idle timeout to 30 days and absolute cap to 90 days', () => {
    assert.equal(DEFAULT_REMEMBERED_IDLE_TTL_MS, 30 * DAY_MS);
    assert.equal(DEFAULT_REMEMBERED_ABSOLUTE_TTL_MS, 90 * DAY_MS);
    assert.equal(SESSION_TTL_MS, 30 * 60_000);
  });

  it('forged headers alone (x-verichar-remember-session) never remember a session', async () => {
    const s = await signInFull({ headers: { 'x-verichar-remember-session': '1' } });
    const g = await call('GET', '/v1/account/session', { token: s.token, headers: { 'x-verichar-remember-session': '1' } });
    assert.equal(g.status, 200);
    assert.equal(g.body.session.remembered, false);
    assert.equal(g.body.session.deviceBound, false);
    assert.ok(Date.parse(g.body.session.expiresAt) <= clock + SESSION_TTL_MS + 1000);
  });

  it('a web cookie session lifted out to a non-browser client cannot be upgraded even with a valid device proof', async () => {
    const s = await signInFull({ cookieFlow: true, headers: { origin: 'https://verichar.net' } });
    const liftedToken = s.cookie.split('=')[1];
    const attackerKey = makeDeviceKey();
    const g = await call('GET', '/v1/account/session', { token: liftedToken, deviceKey: attackerKey });
    assert.equal(g.status, 200);
    assert.equal(g.body.session.remembered, false);
    assert.equal(g.body.sessionToken, undefined);
    const ref = await call('POST', '/v1/account/session/refresh', { token: liftedToken, body: {}, deviceKey: attackerKey });
    assert.equal(ref.status, 200);
    assert.equal(ref.body.session.remembered, false);
    assert.ok(Date.parse(ref.body.session.expiresAt) <= clock + SESSION_TTL_MS + 1000);
  });

  it('device-bound full sign-in sets 30d idle / 90d absolute caps, enforces DPoP, blocks replay, and keeps 5m step-up', async () => {
    const dk = makeDeviceKey();
    const s = await signInFull({ deviceKey: dk });
    assert.equal(Date.parse(s.expiresAt), clock + 30 * DAY_MS);

    // Missing proof -> 401 device_proof_required
    const noProof = await call('GET', '/v1/account/session', { token: s.token });
    assert.deepEqual([noProof.status, noProof.body.error], [401, 'device_proof_required']);

    // Wrong device key -> 401 device_proof_invalid
    const otherKey = makeDeviceKey();
    const wrongKey = await call('GET', '/v1/account/session', { token: s.token, deviceKey: otherKey });
    assert.deepEqual([wrongKey.status, wrongKey.body.error], [401, 'device_proof_invalid']);

    // Wrong method in proof -> 401 device_proof_invalid
    const badMethod = dk.signProof({ method: 'POST', path: '/v1/account/session', accessToken: s.token, nowMs: clock });
    const bmRes = await call('GET', '/v1/account/session', { token: s.token, headers: { 'x-verichar-device-proof': badMethod } });
    assert.deepEqual([bmRes.status, bmRes.body.error], [401, 'device_proof_invalid']);

    // Replay of an already-accepted proof -> 401 device_proof_replayed
    const singleProof = dk.signProof({ method: 'GET', path: '/v1/account/session', accessToken: s.token, nowMs: clock });
    const ok1 = await call('GET', '/v1/account/session', { token: s.token, headers: { 'x-verichar-device-proof': singleProof } });
    assert.equal(ok1.status, 200);
    assert.equal(ok1.body.session.remembered, true);
    assert.equal(ok1.body.session.deviceBound, true);
    assert.equal(Date.parse(ok1.body.session.absoluteExpiresAt), clock + 90 * DAY_MS);
    const replay = await call('GET', '/v1/account/session', { token: s.token, headers: { 'x-verichar-device-proof': singleProof } });
    assert.deepEqual([replay.status, replay.body.error], [401, 'device_proof_replayed']);

    // After 7 days: session is still valid, step-up is no longer fresh (5 min cap intact)
    clock += 7 * DAY_MS;
    const after7d = await call('GET', '/v1/account/session', { token: s.token, deviceKey: dk });
    assert.equal(after7d.status, 200);
    assert.equal(after7d.body.session.stepUpFresh, false);
  });

  it('GET /v1/account/session never upgrades or rotates a session created without a device key', async () => {
    // Full session created without a device proof at sign-in (earlier build, or a stolen bearer token)
    const s = await signInFull();
    const dk = makeDeviceKey();
    const up = await call('GET', '/v1/account/session', { token: s.token, deviceKey: dk });
    assert.equal(up.status, 200);
    assert.equal(up.body.session.remembered, false);
    assert.equal(up.body.session.deviceBound, false);
    assert.equal(up.body.sessionToken, undefined);
    assert.ok(Date.parse(up.body.session.expiresAt) <= clock + SESSION_TTL_MS + 1000);
    // The original token still works without any proof: nothing was bound to dk.
    const again = await call('GET', '/v1/account/session', { token: s.token });
    assert.equal(again.status, 200);
    assert.equal(again.body.session.deviceBound, false);
  });

  it('a stolen unbound bearer token cannot be bound to an attacker key through GET /v1/account/session', async () => {
    const s = await signInFull();
    const attacker = makeDeviceKey();
    for (let i = 0; i < 3; i += 1) {
      const g = await call('GET', '/v1/account/session', { token: s.token, deviceKey: attacker });
      assert.equal(g.status, 200);
      assert.equal(g.body.session.remembered, false);
      assert.equal(g.body.session.deviceBound, false);
      assert.equal(g.body.sessionToken, undefined);
    }
    clock += 31 * 60_000;
    const expired = await call('GET', '/v1/account/session', { token: s.token, deviceKey: attacker });
    assert.equal(expired.status, 401);
  });

  it('a stolen unbound bearer token cannot be bound to an attacker key through POST /v1/account/session/refresh', async () => {
    const s = await signInFull();
    const attacker = makeDeviceKey();
    const ref = await call('POST', '/v1/account/session/refresh', { token: s.token, body: {}, deviceKey: attacker });
    assert.equal(ref.status, 200);
    assert.equal(ref.body.session.remembered, false);
    assert.equal(ref.body.session.deviceBound, false);
    assert.ok(Date.parse(ref.body.session.expiresAt) <= clock + SESSION_TTL_MS + 1000);
    const tok = ref.body.sessionToken || s.token;
    // Usable without the attacker key, so it was never bound, and it still dies at 30 minutes.
    const plain = await call('GET', '/v1/account/session', { token: tok });
    assert.equal(plain.status, 200);
    assert.equal(plain.body.session.deviceBound, false);
    clock += 31 * 60_000;
    const expired = await call('POST', '/v1/account/session/refresh', { token: tok, body: {}, deviceKey: attacker });
    assert.equal(expired.status, 401);
  });

  it('a step-up rotation on an unbound session does not bind a key sent with it', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    assert.equal(fin.status, 201);
    const attacker = makeDeviceKey();
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const ps = await call('POST', '/v1/account/passcode', { token: fin.body.token, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    let tok = ps.body.sessionToken || fin.body.token;
    const pv = await call('POST', '/v1/account/passcode/verify', { token: tok, body: { authVerifier }, deviceKey: attacker });
    assert.equal(pv.status, 200);
    tok = pv.body.sessionToken || tok;
    const g = await call('GET', '/v1/account/session', { token: tok });
    assert.equal(g.status, 200);
    assert.equal(g.body.session.deviceBound, false);
    assert.equal(g.body.session.remembered, false);
  });

  it('a sign-in finish that carries a browser Origin header is never device-bound, even with a valid device proof', async () => {
    const dk = makeDeviceKey();
    const s = await signInFull({ deviceKey: dk, headers: { origin: 'https://verichar.net' } });
    const g = await call('GET', '/v1/account/session', { token: s.token, deviceKey: dk });
    assert.equal(g.status, 200);
    assert.equal(g.body.session.deviceBound, false);
    assert.equal(g.body.session.remembered, false);
    assert.ok(Date.parse(s.expiresAt) <= clock + SESSION_TTL_MS + 1000);
    const ref = await call('POST', '/v1/account/session/refresh', { token: s.token, body: {}, deviceKey: dk });
    assert.equal(ref.status, 200);
    assert.equal(ref.body.session.remembered, false);
    assert.equal(ref.body.session.deviceBound, false);
  });

  it('device proof htu must be the full API URI (scheme + host + path)', async () => {
    const dk = makeDeviceKey();
    const s = await signInFull({ deviceKey: dk });
    const bad = dk.signProof({ method: 'GET', path: '/v1/account/session', accessToken: s.token, nowMs: clock, extraPayload: { htu: '/v1/account/session' } });
    const r1 = await call('GET', '/v1/account/session', { token: s.token, headers: { 'x-verichar-device-proof': bad } });
    assert.deepEqual([r1.status, r1.body.error, r1.body.reason], [401, 'device_proof_invalid', 'proof_path_mismatch']);
    const wrongHost = dk.signProof({ method: 'GET', path: '/v1/account/session', accessToken: s.token, nowMs: clock, extraPayload: { htu: 'https://evil.example/v1/account/session' } });
    const r2 = await call('GET', '/v1/account/session', { token: s.token, headers: { 'x-verichar-device-proof': wrongHost } });
    assert.deepEqual([r2.status, r2.body.error, r2.body.reason], [401, 'device_proof_invalid', 'proof_path_mismatch']);
    const ok = await call('GET', '/v1/account/session', { token: s.token, deviceKey: dk });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.sessionToken, undefined);
  });

  it('refresh rotates token every time, never extends absolute cap, and reuse revokes the entire session family', async () => {
    const dk = makeDeviceKey();
    const s = await signInFull({ deviceKey: dk });
    const t1 = s.token;
    const absStart = clock + 90 * DAY_MS;

    clock += 10 * DAY_MS;
    const r1 = await call('POST', '/v1/account/session/refresh', { token: t1, body: {}, deviceKey: dk });
    assert.equal(r1.status, 200);
    const t2 = r1.body.sessionToken;
    assert.notEqual(t2, t1);
    assert.equal(Date.parse(r1.body.session.absoluteExpiresAt), absStart);
    assert.equal(Date.parse(r1.body.session.expiresAt), clock + 30 * DAY_MS);

    // Presenting the already-rotated t1 triggers reuse detection and kills the whole family (including t2!)
    const reuse = await call('GET', '/v1/account/session', { token: t1, deviceKey: dk });
    assert.deepEqual([reuse.status, reuse.body.error], [401, 'account_session_required']);

    const victim = await call('GET', '/v1/account/session', { token: t2, deviceKey: dk });
    assert.deepEqual([victim.status, victim.body.error], [401, 'account_session_required']);
  });

  it('enforces idle timeout (30d without authenticated request) and absolute cap (90d even when active)', async () => {
    // Idle timeout test
    const dk1 = makeDeviceKey();
    const s1 = await signInFull({ deviceKey: dk1 });
    clock += 30 * DAY_MS + 1000;
    const expiredIdle = await call('GET', '/v1/account/session', { token: s1.token, deviceKey: dk1 });
    assert.deepEqual([expiredIdle.status, expiredIdle.body.error], [401, 'account_session_required']);

    // Absolute cap test: active every 20 days, still dies at 90d + 1s
    const dk2 = makeDeviceKey();
    const s2 = await signInFull({ deviceKey: dk2 });
    let tok = s2.token;
    for (let i = 0; i < 4; i += 1) {
      clock += 20 * DAY_MS; // 20, 40, 60, 80 days
      const ref = await call('POST', '/v1/account/session/refresh', { token: tok, body: {}, deviceKey: dk2 });
      assert.equal(ref.status, 200);
      tok = ref.body.sessionToken;
    }
    clock += 10 * DAY_MS + 1000; // 90 days + 1s
    const expiredAbs = await call('GET', '/v1/account/session', { token: tok, deviceKey: dk2 });
    assert.deepEqual([expiredAbs.status, expiredAbs.body.error], [401, 'account_session_required']);
  });

  it('revokes long-lived sessions on passkey removal, passcode lockout, recovery code, and logout-all; lists active sessions safely', async () => {
    const dk = makeDeviceKey();
    const s = await signInFull({ deviceKey: dk });

    // Second web session on the same account
    const ch2 = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    const fin2 = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch2.body.challengeId, ...partyKeys.signStatement(ch2.body.statement, s.wallet) } });
    const pv2 = await call('POST', '/v1/account/passcode/verify', { token: fin2.body.token, body: { authVerifier: s.authVerifier } });
    const send2 = await call('POST', '/v1/account/2fa/send', { token: pv2.body.sessionToken, body: { method: 'email' } });
    const ver2 = await call('POST', '/v1/account/2fa/verify', { token: pv2.body.sessionToken, body: { method: 'email', challengeId: send2.body.challengeId, code: lastCode(emails) } });
    const webTok = ver2.body.sessionToken;

    // 1. Session list returns both sessions with non-secret metadata only
    const list = await call('GET', '/v1/account/sessions', { token: s.token, deviceKey: dk });
    assert.equal(list.status, 200);
    assert.equal(list.body.sessions.length, 2);
    assert.equal(list.body.sessions.filter((x) => x.current).length, 1);
    assert.equal(list.body.sessions.filter((x) => x.remembered && x.deviceBound && x.deviceJkt === dk.jkt).length, 1);
    assert.equal(JSON.stringify(list.body).includes(s.token), false);

    // 2. Passkey removal revokes remembered sessions
    const auth = createSoftAuthenticator({ rpId: 'verichar.net', origin: 'https://verichar.net' });
    const regOpt = await call('POST', '/v1/account/security/webauthn/register/options', { token: webTok, body: {} });
    assert.equal(regOpt.status, 200);
    const cred = auth.register({ challenge: regOpt.body.publicKey.challenge });
    const regVer = await call('POST', '/v1/account/security/webauthn/register/verify', { token: webTok, body: { challengeId: regOpt.body.challengeId, credential: cred } });
    assert.equal(regVer.status, 201);
    const webTok2 = regVer.body.sessionToken;
    const revPk = await call('POST', '/v1/account/security/webauthn/credentials/revoke', { token: webTok2, body: { credentialId: cred.id } });
    assert.equal(revPk.status, 200);
    assert.equal(revPk.body.revokedSessions, 1);
    const deadAfterPk = await call('GET', '/v1/account/session', { token: s.token, deviceKey: dk });
    assert.equal(deadAfterPk.status, 401);

    // 3. Passcode lockout revokes remembered sessions
    const ch3 = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    const fin3 = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch3.body.challengeId, ...partyKeys.signStatement(ch3.body.statement, s.wallet) }, deviceKey: dk });
    const pv3 = await call('POST', '/v1/account/passcode/verify', { token: fin3.body.token, body: { authVerifier: s.authVerifier }, deviceKey: dk });
    const send3 = await call('POST', '/v1/account/2fa/send', { token: pv3.body.sessionToken, body: { method: 'email' }, deviceKey: dk });
    const ver3 = await call('POST', '/v1/account/2fa/verify', { token: pv3.body.sessionToken, body: { method: 'email', challengeId: send3.body.challengeId, code: lastCode(emails) }, deviceKey: dk });
    const remTok3 = ver3.body.sessionToken;
    assert.equal((await call('GET', '/v1/account/session', { token: remTok3, deviceKey: dk })).status, 200);

    const { authVerifier: badVerifier } = await Vault.deriveSecrets(WRONG, s.kdf);
    for (let i = 0; i < 5; i += 1) {
      await call('POST', '/v1/account/passcode/verify', { token: webTok2, body: { authVerifier: badVerifier } });
    }
    const deadAfterLock = await call('GET', '/v1/account/session', { token: remTok3, deviceKey: dk });
    assert.equal(deadAfterLock.status, 401);

    // Unlock via email OTP + recovery code revokes other sessions
    clock += 10 * 60_000;
    const ch4 = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    const fin4 = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch4.body.challengeId, ...partyKeys.signStatement(ch4.body.statement, s.wallet) }, deviceKey: dk });
    const pv4 = await call('POST', '/v1/account/passcode/verify', { token: fin4.body.token, body: { authVerifier: s.authVerifier }, deviceKey: dk });
    const send4 = await call('POST', '/v1/account/2fa/send', { token: pv4.body.sessionToken, body: { method: 'email' }, deviceKey: dk });
    const ver4 = await call('POST', '/v1/account/2fa/verify', { token: pv4.body.sessionToken, body: { method: 'email', challengeId: send4.body.challengeId, code: lastCode(emails) }, deviceKey: dk });
    const remTok4 = ver4.body.sessionToken;

    // Another session uses a recovery code -> remTok4 is revoked
    const ch5 = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    const fin5 = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch5.body.challengeId, ...partyKeys.signStatement(ch5.body.statement, s.wallet) } });
    const pv5 = await call('POST', '/v1/account/passcode/verify', { token: fin5.body.token, body: { authVerifier: s.authVerifier } });
    const recVer = await call('POST', '/v1/account/2fa/verify', { token: pv5.body.sessionToken, body: { method: 'recovery', code: s.recoveryCodes[0] } });
    assert.equal(recVer.status, 200);
    const deadAfterRec = await call('GET', '/v1/account/session', { token: remTok4, deviceKey: dk });
    assert.equal(deadAfterRec.status, 401);

    // 4. POST /v1/account/sessions/logout-all (keepCurrent: true for recovery-kit, and full logout-all)
    const ch6 = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    const fin6 = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch6.body.challengeId, ...partyKeys.signStatement(ch6.body.statement, s.wallet) }, deviceKey: dk });
    const pv6 = await call('POST', '/v1/account/passcode/verify', { token: fin6.body.token, body: { authVerifier: s.authVerifier }, deviceKey: dk });
    const send6 = await call('POST', '/v1/account/2fa/send', { token: pv6.body.sessionToken, body: { method: 'email' }, deviceKey: dk });
    const ver6 = await call('POST', '/v1/account/2fa/verify', { token: pv6.body.sessionToken, body: { method: 'email', challengeId: send6.body.challengeId, code: lastCode(emails) }, deviceKey: dk });
    const remTok6 = ver6.body.sessionToken;

    const revOthers = await call('POST', '/v1/account/sessions/logout-all', { token: recVer.body.sessionToken, body: { keepCurrent: true } });
    assert.equal(revOthers.status, 200);
    assert.equal(revOthers.body.revokedOthers, true);
    assert.equal((await call('GET', '/v1/account/session', { token: remTok6, deviceKey: dk })).status, 401);
    assert.equal((await call('GET', '/v1/account/session', { token: recVer.body.sessionToken })).status, 200);

    const revAll = await call('POST', '/v1/account/sessions/logout-all', { token: recVer.body.sessionToken, body: {} });
    assert.equal(revAll.status, 200);
    assert.equal(revAll.body.signedOutAll, true);
    assert.equal((await call('GET', '/v1/account/session', { token: recVer.body.sessionToken })).status, 401);
  });

  // ---------- account resets with device proofs ----------
  const resetHash = (token) => createHash('sha256').update(token).digest('hex');
  let resetSeq = 0;

  async function contactResetAccount({ initialDevice = null } = {}) {
    clock += 11 * 60_000;
    const email = 'reset.' + (++resetSeq) + '@example.org';
    const start = await call('POST', '/v1/account/contact/start', { body: { role: 'vendor', method: 'email', email, client: 'mobile' } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: lastCode(emails) }, deviceKey: initialDevice });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    let token = fin.body.token;
    let recoveryCodes = [];
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf }, deviceKey: initialDevice });
    assert.equal(ps.status, 200, JSON.stringify(ps.body));
    if (ps.body.sessionToken) token = ps.body.sessionToken;
    const enr = await call('POST', '/v1/account/2fa/email/enroll', { token, body: { email: 'factor.' + email }, deviceKey: initialDevice });
    assert.equal(enr.status, 201, JSON.stringify(enr.body));
    const conf = await call('POST', '/v1/account/2fa/confirm', { token, body: { challengeId: enr.body.challengeId, code: lastCode(emails) }, deviceKey: initialDevice });
    assert.equal(conf.status, 200, JSON.stringify(conf.body));
    if (conf.body.sessionToken) token = conf.body.sessionToken;
    recoveryCodes = conf.body.recoveryCodes;
    const session = await store.getSession(resetHash(token));
    return { token, recoveryCodes, accountId: session.accountId };
  }

  async function walletResetAccount() {
    clock += 11 * 60_000;
    const s = await signInFull();
    const ch = await call('POST', '/v1/account/reset/challenge', { body: { role: 'charity', address: s.wallet.classicAddress } });
    assert.equal(ch.status, 201, JSON.stringify(ch.body));
    const session = await store.getSession(resetHash(s.token));
    return { ...s, accountId: session.accountId, body: { challengeId: ch.body.challengeId, confirm: 'ERASE', ...partyKeys.signStatement(ch.body.statement, s.wallet) } };
  }

  async function assertResetResult(res, oldToken, device) {
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.reset, true);
    assert.ok(res.body.token);
    const old = await store.getSession(resetHash(oldToken));
    assert.ok(old.revokedAt, 'old session revoked by the reset');
    const created = await store.getSession(resetHash(res.body.token));
    const get = await call('GET', '/v1/account/session', { token: res.body.token, deviceKey: device });
    assert.equal(get.status, 200, JSON.stringify(get.body));
    assert.equal(get.body.session.deviceBound, Boolean(device));
    if (device) {
      assert.equal(created.deviceJkt, device.jkt);
      assert.equal(created.webOrigin, false);
      const missing = await call('GET', '/v1/account/session', { token: res.body.token });
      assert.deepEqual([missing.status, missing.body.error], [401, 'device_proof_required']);
    } else {
      assert.equal(created.deviceJkt || null, null);
      assert.equal(created.webOrigin, true);
      assert.equal(created.remembered, false);
      assert.ok(Date.parse(created.expiresAt) <= clock + SESSION_TTL_MS);
    }
  }

  const tampered = (proof) => {
    const [h, p, sig] = proof.split('.');
    const bytes = Buffer.from(sig, 'base64url');
    bytes[0] ^= 1;
    return [h, p, bytes.toString('base64url')].join('.');
  };

  for (const kind of ['contact', 'wallet']) {
    const path = kind === 'contact' ? '/v1/account/reset/contact' : '/v1/account/reset/finish';
    async function fixture(opts) {
      if (kind === 'wallet') return walletResetAccount();
      const c = await contactResetAccount(opts);
      return { ...c, body: { confirm: 'ERASE', recoveryCode: c.recoveryCodes[0] } };
    }

    it(kind + ' reset succeeds with a mobile-style proof bound to the presented token', async () => {
      const f = await fixture();
      const dk = makeDeviceKey();
      const res = await call('POST', path, { token: f.token, body: f.body, deviceKey: dk });
      await assertResetResult(res, f.token, dk);
    });

    it(kind + ' reset rejects bad, mismatched and replayed device proofs without changing the account', async () => {
      const f = await fixture();
      const dk = makeDeviceKey();
      const before = await store.getAccountById(f.accountId);
      assert.ok(before.passcodeVerifier);

      const used = dk.signProof({ method: 'POST', path, accessToken: f.token, nowMs: clock });
      const parts = JSON.parse(Buffer.from(used.split('.')[1], 'base64url').toString());
      assert.equal(await store.consumeDeviceProofNonce(dk.jkt, parts.jti, clock + 150_000, clock), true);

      const cases = [
        ['malformed', 'device_proof_invalid'],
        [tampered(dk.signProof({ method: 'POST', path, accessToken: f.token, nowMs: clock })), 'device_proof_invalid'],
        [dk.signProof({ method: 'POST', path, accessToken: 'vcas_' + 'a'.repeat(64), nowMs: clock }), 'device_proof_invalid'],
        [used, 'device_proof_replayed'],
      ];
      for (const [proof, error] of cases) {
        const res = await call('POST', path, { token: f.token, body: f.body, headers: { 'x-verichar-device-proof': proof } });
        assert.deepEqual([res.status, res.body && res.body.error], [401, error], JSON.stringify(res.body));
        const current = await store.getSession(resetHash(f.token));
        assert.ok(!current.revokedAt, 'existing session remains active');
        assert.deepEqual(await store.getAccountById(f.accountId), before, 'account unchanged');
        const alive = await call('GET', '/v1/account/session', { token: f.token });
        assert.equal(alive.status, 200);
      }
      // The same recovery code or wallet challenge is still usable.
      const retry = await call('POST', path, { token: f.token, body: f.body, deviceKey: dk });
      // Contact resets allow five attempts per minute; this retry is the fifth.
      await assertResetResult(retry, f.token, dk);
    });

    for (const withProof of [false, true]) {
      it(kind + ' reset from a web Origin works and leaves the session unbound' + (withProof ? ' even with a device proof' : ''), async () => {
        const f = await fixture();
        const headers = { origin: 'https://verichar.net', 'x-verichar-csrf': '1' };
        if (withProof) {
          headers['x-verichar-device-proof'] = makeDeviceKey().signProof({ method: 'POST', path, accessToken: f.token, nowMs: clock });
        }
        const res = await call('POST', path, { token: f.token, body: f.body, headers });
        await assertResetResult(res, f.token, null);
      });
    }
  }

  it('contact reset from an already device-bound session reuses its verified proof', async () => {
    const dk = makeDeviceKey();
    const f = await contactResetAccount({ initialDevice: dk });
    const res = await call('POST', '/v1/account/reset/contact', { token: f.token, body: { confirm: 'ERASE', recoveryCode: f.recoveryCodes[0] }, deviceKey: dk });
    await assertResetResult(res, f.token, dk);
  });

  it('wallet reset accepts a proof without a token and rejects ath when no token is presented', async () => {
    const f = await walletResetAccount();
    const dk = makeDeviceKey();
    const path = '/v1/account/reset/finish';
    const orphan = dk.signProof({ method: 'POST', path, accessToken: f.token, nowMs: clock });
    const bad = await call('POST', path, { body: f.body, headers: { 'x-verichar-device-proof': orphan } });
    assert.deepEqual([bad.status, bad.body.error], [401, 'device_proof_invalid']);
    assert.ok(!(await store.getSession(resetHash(f.token))).revokedAt);
    const res = await call('POST', path, { body: f.body, deviceKey: dk });
    await assertResetResult(res, f.token, dk);
  });

  it('wallet reset accepts the mobile account-session header', async () => {
    const f = await walletResetAccount();
    const dk = makeDeviceKey();
    const path = '/v1/account/reset/finish';
    const proof = dk.signProof({ method: 'POST', path, accessToken: f.token, nowMs: clock });
    const res = await call('POST', path, { body: f.body, headers: { 'x-verichar-account-session': f.token, 'x-verichar-device-proof': proof } });
    await assertResetResult(res, f.token, dk);
  });

  it('in-memory device proof nonce store rejects new nonces when full and recovers after expiry', async () => {
    const t = Date.parse('2026-12-29T18:00:00Z');
    const mem = createMemoryAccountSecurityStore({ now: () => t });
    for (let i = 0; i < 10_000; i++) {
      const ok = await mem.consumeDeviceProofNonce('key-' + Math.floor(i / 500), 'nonce-' + i, t + 150_000, t);
      assert.equal(ok, true);
    }
    assert.equal(await mem.consumeDeviceProofNonce('another-key', 'another-nonce', t + 150_000, t + 1), false);
    assert.equal(await mem.consumeDeviceProofNonce('key-0', 'nonce-0', t + 150_000, t + 1), false, 'original nonce is still remembered');
    assert.equal(await mem.consumeDeviceProofNonce('another-key', 'another-nonce', t + 150_000, t + 149_999), false);
    assert.equal(await mem.consumeDeviceProofNonce('another-key', 'another-nonce', t + 300_000, t + 150_000), true, 'expired entries are pruned');
    assert.equal(await mem.consumeDeviceProofNonce('another-key', 'another-nonce', t + 300_000, t + 150_000), false);
  });
});
