'use strict';

/**
 * Runtime tests for signed-out one-tap WebAuthn passkey sign-in (app, web, charity portal without EIN).
 * Exercises the real HTTP API server with real ES256 WebAuthn ceremonies, DPoP device proofs,
 * lockout ladder, anti-enumeration, Android & web origin checks, and charity account bridge.
 */

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createSoftAuthenticator, FLAGS } = require('./helpers/softAuthenticator');
const { TESTNET_PREVIEW_ANDROID_ORIGIN } = require('../src/webauthn');
const { encryptPrivateData } = require('../src/applicationData');
const { PASSCODE_LOCKOUT_POLICY } = require('../src/accountSecurity');

const DATA_KEY = randomBytes(32).toString('hex');
const RP_ID = 'verichar.net';
const WEB_ORIGIN = 'https://verichar.net';
const PROD_ANDROID_ORIGIN = 'android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

function makeDeviceKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const pubJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
  const signProof = ({ method, path, apiOrigin = 'https://api.verichar.net', accessToken = null, nowSec = Math.floor(Date.now() / 1000) }) => {
    const header = Buffer.from(JSON.stringify({ typ: 'verichar-dpop+jwt', alg: 'ES256', jwk: pubJwk })).toString('base64url');
    const payload = {
      jti: randomUUID(),
      htm: method.toUpperCase(),
      htu: apiOrigin + path,
      iat: nowSec,
      ...(accessToken ? { ath: createHash('sha256').update(accessToken).digest().toString('base64url') } : {}),
    };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = sign('sha256', Buffer.from(header + '.' + body), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    return header + '.' + body + '.' + sig;
  };
  return { pubJwk, signProof };
}

function makePasscodeVerifier() {
  return {
    authVerifier: randomBytes(32).toString('base64url'),
    kdf: { alg: 'Argon2id', v: 19, m: 19456, t: 2, p: 1, salt: randomBytes(16).toString('base64url'), hkdf: 'HKDF-SHA-256' },
  };
}

describe('one-tap passkey sign-in (backend runtime)', () => {
  let server;
  let baseUrl;
  let clockMs;
  let secStore;
  let portalStore;
  let appStore;
  const wallet = xrpl.Wallet.generate();
  const CHARITY_EIN = '123456789';
  const CHARITY_EMAIL = 'charity-passkey@example.org';
  const sentCodes = [];

  async function req(method, path, { body, headers = {}, cookie } = {}) {
    const h = { accept: 'application/json', ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (cookie) h.cookie = cookie;
    const res = await fetch(baseUrl + path, {
      method,
      headers: h,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* ignore */ }
    const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    return { status: res.status, ok: res.ok, body: json, headers: res.headers, setCookies };
  }

  function extractCookie(setCookies, prefix) {
    for (const c of setCookies) {
      const m = /^([^=]+)=([^;]+)/.exec(c);
      if (m && m[1].includes(prefix)) return m[1] + '=' + m[2];
    }
    return null;
  }

  /** Helper: register a charity account (email -> passcode -> 2FA -> link wallet -> register passkey) */
  let acctSeq = 0;
  async function createPasskeyAccount({ role = 'charity', email = CHARITY_EMAIL, linkWallet = true, auth = createSoftAuthenticator() } = {}) {
    acctSeq += 1;
    clockMs += 16 * 60_000;
    const start = await req('POST', '/v1/account/contact/start', {
      headers: { 'x-forwarded-for': '192.0.2.' + acctSeq },
      body: { role, method: 'email', email, client: 'mobile' },
    });
    assert.equal(start.status, 202, 'contact/start: ' + JSON.stringify(start.body));
    const last = sentCodes[sentCodes.length - 1];
    const fin = await req('POST', '/v1/account/contact/finish', {
      headers: { origin: WEB_ORIGIN },
      body: { challengeId: start.body.challengeId, code: last.code },
    });
    assert.equal(fin.status, 201, 'contact/finish: ' + JSON.stringify(fin.body));
    const tok = fin.body.token;
    const { authVerifier, kdf } = makePasscodeVerifier();
    const pc = await req('POST', '/v1/account/passcode', {
      headers: { authorization: 'Bearer ' + tok },
      body: { authVerifier, kdf },
    });
    assert.equal(pc.status, 200, 'set passcode: ' + JSON.stringify(pc.body));
    const tok2 = pc.body.sessionToken || tok;
    const enr = await req('POST', '/v1/account/2fa/email/enroll', {
      headers: { authorization: 'Bearer ' + tok2 },
      body: { email: '2fa-' + email },
    });
    assert.equal(enr.status, 201, 'enroll 2fa: ' + JSON.stringify(enr.body));
    const code2 = sentCodes[sentCodes.length - 1].code;
    const conf = await req('POST', '/v1/account/2fa/confirm', {
      headers: { authorization: 'Bearer ' + tok2 },
      body: { challengeId: enr.body.challengeId, code: code2 },
    });
    assert.equal(conf.status, 200, 'confirm 2fa: ' + JSON.stringify(conf.body));
    const tok3 = conf.body.sessionToken || tok2;

    if (linkWallet) {
      await secStore.linkAddress(fin.body.account.id, wallet.classicAddress, clockMs);
    }

    // Register passkey via real /register/options + /register/verify
    const regOpt = await req('POST', '/v1/account/security/webauthn/register/options', {
      headers: { authorization: 'Bearer ' + tok3 },
      body: {},
    });
    assert.equal(regOpt.status, 200, 'register/options: ' + JSON.stringify(regOpt.body));
    // Verify residentKey: 'required'
    assert.equal(regOpt.body.publicKey.authenticatorSelection.residentKey, 'required');
    assert.equal(regOpt.body.publicKey.authenticatorSelection.requireResidentKey, true);
    assert.equal(regOpt.body.publicKey.authenticatorSelection.userVerification, 'required');

    const regCred = auth.register({ challenge: regOpt.body.publicKey.challenge, origin: WEB_ORIGIN });
    const regVer = await req('POST', '/v1/account/security/webauthn/register/verify', {
      headers: { authorization: 'Bearer ' + tok3 },
      body: { challengeId: regOpt.body.challengeId, credential: regCred, label: 'Test Phone' },
    });
    assert.equal(regVer.status, 201, 'register/verify: ' + JSON.stringify(regVer.body));

    return { accountId: fin.body.account.id, userId: regOpt.body.publicKey.user.id, auth, regOpt: regOpt.body };
  }

  beforeEach(async () => {
    sentCodes.length = 0;
    acctSeq = 0;
    clockMs = Date.UTC(2027, 0, 1, 12, 0, 0);
    secStore = createMemoryAccountSecurityStore({ now: () => clockMs });
    portalStore = createMemoryCharityPortalStore({ now: () => clockMs });
    appStore = createFakeApplicationStore();

    // Seed a verified charity application matching wallet.classicAddress + CHARITY_EIN
    const dataKeyBuf = Buffer.from(DATA_KEY, 'hex');
    const appId = randomUUID();
    const privateData = {
      organizationName: 'Passkey Relief Foundation',
      taxId: CHARITY_EIN,
      contactEmail: CHARITY_EMAIL,
      xrplAccount: wallet.classicAddress,
    };
    const encrypted = encryptPrivateData(privateData, dataKeyBuf, { id: appId, kind: 'charity' });
    await appStore.create({
      id: appId,
      kind: 'charity',
      publicName: 'Passkey Relief Foundation',
      publicSummary: 'Verified relief charity',
      xrplAccount: wallet.classicAddress,
      publicListing: true,
    }, encrypted);
    appStore.rows.get(appId).status = 'verified';

    server = createApiServer({
      applicationStore: appStore,
      charityPortalStore: portalStore,
      accountSecurityStore: secStore,
      applicationDataKey: DATA_KEY,
      corsOrigins: [WEB_ORIGIN],
      webauthnConfig: {
        rpId: RP_ID,
        origins: [WEB_ORIGIN],
        androidOrigins: [TESTNET_PREVIEW_ANDROID_ORIGIN, PROD_ANDROID_ORIGIN],
      },
      emailSender: { sendLoginCode: async ({ to, code }) => { sentCodes.push({ to, code }); }, send: async ({ to, text, code }) => { const m = code || (String(text || '').match(/\b(\d{6})\b/) || [])[1]; sentCodes.push({ to, code: m }); } },
      verifyEmailChallenge: async () => true,
      now: () => clockMs,
      rateLimiter: null,
      trustProxy: true,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = 'http://127.0.0.1:' + addr.port;
  });

  afterEach(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  it('web one-tap passkey sign-in creates a full cookie session with no email code or passcode, and charity portal opens with NO EIN', async () => {
    const { auth, userId } = await createPasskeyAccount();

    // Signed-out passkey sign-in options (no auth header, no cookie)
    const opt = await req('POST', '/v1/account/security/webauthn/signin/options', {
      headers: { origin: WEB_ORIGIN },
      body: {},
    });
    assert.equal(opt.status, 200);
    assert.equal(opt.body.publicKey.rpId, RP_ID);
    assert.equal(opt.body.publicKey.userVerification, 'required');
    assert.equal(opt.body.publicKey.allowCredentials, undefined, 'usernameless discoverable credential has no allowCredentials');

    const assertion = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN });
    assertion.response.userHandle = userId;

    const ver = await req('POST', '/v1/account/security/webauthn/signin/verify', {
      headers: { origin: WEB_ORIGIN },
      body: { challengeId: opt.body.challengeId, credential: assertion },
    });
    assert.equal(ver.status, 200, JSON.stringify(ver.body));
    assert.equal(ver.body.signedIn, true);
    assert.equal(ver.body.method, 'passkey');
    assert.equal(ver.body.session.passcodeOk, true);
    assert.equal(ver.body.session.secondFactorOk, true);
    assert.equal(ver.body.session.stepUpFresh, true);
    assert.equal(ver.body.deviceBound, false);
    assert.equal(ver.body.remembered, false);

    const acctCookie = extractCookie(ver.setCookies, 'account');
    assert.ok(acctCookie, 'sets HttpOnly account session cookie');

    // Account security settings open immediately with no second prompt (passkeySteppedUpAt is fresh)
    const sec = await req('GET', '/v1/account/security', {
      headers: { origin: WEB_ORIGIN },
      cookie: acctCookie,
    });
    assert.equal(sec.status, 200, JSON.stringify(sec.body));

    // Charity portal opens via /v1/charity/account/session using ONLY the account cookie — NO EIN!
    const portal = await req('POST', '/v1/charity/account/session', {
      headers: { origin: WEB_ORIGIN, 'x-verichar-csrf': '1' },
      cookie: acctCookie,
      body: {},
    });
    assert.equal(portal.status, 201, JSON.stringify(portal.body));
    assert.equal(portal.body.session.authMethod, 'account');
    assert.equal(portal.body.charity.organizationName, 'Passkey Relief Foundation');
    const portalCookie = extractCookie(portal.setCookies, 'charity');
    assert.ok(portalCookie, 'sets HttpOnly charity portal session cookie');

    // Charity session read works without EIN
    const me = await req('GET', '/v1/charity/session', {
      headers: { origin: WEB_ORIGIN },
      cookie: portalCookie,
    });
    assert.equal(me.status, 200);
    assert.equal(me.body.session.authMethod, 'account');
    assert.equal(me.body.charity.canPublish, true);
  });

  it('mobile passkey sign-in binds DPoP device key, creates 30d idle / 90d absolute remembered session, and accepts Android origins', async () => {
    const { auth } = await createPasskeyAccount({ email: 'mobile-pk@example.org', linkWallet: false });
    const device = makeDeviceKey();
    const otherDevice = makeDeviceKey();

    for (const androidOrigin of [TESTNET_PREVIEW_ANDROID_ORIGIN, PROD_ANDROID_ORIGIN]) {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { body: {} });
      assert.equal(opt.status, 200);
      const assertion = auth.assert({ challenge: opt.body.publicKey.challenge, origin: androidOrigin });
      const dpop = device.signProof({ method: 'POST', path: '/v1/account/security/webauthn/signin/verify', nowSec: Math.floor(clockMs / 1000) });

      const ver = await req('POST', '/v1/account/security/webauthn/signin/verify', {
        headers: { 'x-verichar-device-proof': dpop, 'x-forwarded-for': '198.51.100.' + (androidOrigin === PROD_ANDROID_ORIGIN ? 2 : 1) },
        body: { challengeId: opt.body.challengeId, credential: assertion },
      });
      assert.equal(ver.status, 200, androidOrigin + ': ' + JSON.stringify(ver.body));
      assert.equal(ver.body.deviceBound, true);
      assert.equal(ver.body.remembered, true);
      assert.equal(ver.body.session.passcodeOk, true);
      assert.equal(ver.body.session.secondFactorOk, true);

      const expDelta = Date.parse(ver.body.expiresAt) - clockMs;
      const absDelta = Date.parse(ver.body.absoluteExpiresAt) - clockMs;
      assert.equal(expDelta, 30 * 86_400_000, '30-day idle TTL');
      assert.equal(absDelta, 90 * 86_400_000, '90-day absolute TTL');

      // Calling GET /v1/account/session with the bound DPoP key succeeds
      const goodProof = device.signProof({ method: 'GET', path: '/v1/account/session', accessToken: ver.body.token, nowSec: Math.floor(clockMs / 1000) });
      const okSess = await req('GET', '/v1/account/session', {
        headers: { authorization: 'Bearer ' + ver.body.token, 'x-verichar-device-proof': goodProof },
      });
      assert.equal(okSess.status, 200);

      // Missing or wrong DPoP key is rejected
      const noProof = await req('GET', '/v1/account/session', { headers: { authorization: 'Bearer ' + ver.body.token } });
      assert.equal(noProof.status, 401);
      const wrongProof = otherDevice.signProof({ method: 'GET', path: '/v1/account/session', accessToken: ver.body.token, nowSec: Math.floor(clockMs / 1000) });
      const badSess = await req('GET', '/v1/account/session', {
        headers: { authorization: 'Bearer ' + ver.body.token, 'x-verichar-device-proof': wrongProof },
      });
      assert.equal(badSess.status, 401);
    }
  });

  it('refuses replay, expired challenge, wrong origin, UV=false, cloned counter, wrong userHandle, and unknown credential without enumeration', async () => {
    const { auth } = await createPasskeyAccount({ email: 'sec-pk@example.org', linkWallet: false });

    // Advance stored counter to 1 with a valid sign-in first
    {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      const a1 = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, signCount: 1 });
      const v1 = await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a1 } });
      assert.equal(v1.status, 200);

      // 1. Replay of the same challengeId is refused
      const replay = await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a1 } });
      assert.equal(replay.status, 400);
      assert.equal(replay.body.error, 'webauthn_challenge_invalid');
    }

    // 2. Expired challenge is refused
    {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      clockMs += 3 * 60_000; // past 2-minute TTL
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, signCount: 2 });
      const exp = await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a } });
      assert.equal(exp.status, 400);
      assert.equal(exp.body.error, 'webauthn_challenge_invalid');
    }

    // Helper for uniform 403 anti-enumeration check
    const assertUniformFail = (res, label) => {
      assert.equal(res.status, 403, label + ': expected 403, got ' + res.status + ' ' + JSON.stringify(res.body));
      assert.deepEqual(res.body, { error: 'passkey_signin_failed' }, label + ': must not leak reason or account state');
    };

    // 3. Wrong origin refused
    {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: 'https://evil.example', signCount: 2 });
      assertUniformFail(await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a } }), 'wrong origin');
    }

    // 4. UV false refused
    {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, flags: FLAGS.UP, signCount: 2 });
      assertUniformFail(await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a } }), 'UV false');
    }

    // 5. Cloned / rolled-back counter refused (signCount === 1 <= stored 1)
    {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, signCount: 1 });
      assertUniformFail(await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a } }), 'cloned counter');
    }

    // 6. Wrong userHandle refused
    {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, signCount: 2 });
      a.response.userHandle = randomBytes(16).toString('base64url');
      assertUniformFail(await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a } }), 'wrong userHandle');
    }

    // 7. Unknown credential returns identical error (anti-enumeration)
    {
      const unknownAuth = createSoftAuthenticator();
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN }, body: {} });
      const a = unknownAuth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN });
      assertUniformFail(await req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN }, body: { challengeId: opt.body.challengeId, credential: a } }), 'unknown credential');
    }
  });

  it('enforces the lockout ladder (1m, 5m, 15m, hard-lock until step-up) and refuses even valid passkey while locked', async () => {
    const { auth, accountId } = await createPasskeyAccount({ email: 'lockout-pk@example.org', linkWallet: false });
    let nextCount = 1;

    async function tryBad(ip) {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN, 'x-forwarded-for': ip }, body: {} });
      assert.equal(opt.status, 200);
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, signCount: nextCount++, tamper: true });
      return req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN, 'x-forwarded-for': ip }, body: { challengeId: opt.body.challengeId, credential: a } });
    }
    async function tryGood(ip) {
      const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers: { origin: WEB_ORIGIN, 'x-forwarded-for': ip }, body: {} });
      assert.equal(opt.status, 200);
      const a = auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, signCount: nextCount++ });
      return req('POST', '/v1/account/security/webauthn/signin/verify', { headers: { origin: WEB_ORIGIN, 'x-forwarded-for': ip }, body: { challengeId: opt.body.challengeId, credential: a } });
    }

    // 5 bad attempts -> triggers 1-minute lock
    for (let i = 0; i < PASSCODE_LOCKOUT_POLICY.delayStart; i += 1) {
      const r = await tryBad('10.0.1.' + (i + 1));
      assert.equal(r.status, 403);
    }
    // Even a valid assertion is refused during the 1-minute cooldown
    const during1m = await tryGood('10.0.1.99');
    assert.equal(during1m.status, 403);
    assert.deepEqual(during1m.body, { error: 'passkey_signin_failed' });

    // Advance past 1-minute cooldown -> 6th failure triggers 5-minute lock
    clockMs += 61_000;
    assert.equal((await tryBad('10.0.2.1')).status, 403);
    clockMs += 61_000; // still inside 5-minute lock
    assert.equal((await tryGood('10.0.2.2')).status, 403);

    // Advance past 5-minute lock -> 7th failure triggers 15-minute lock
    clockMs += 5 * 60_000;
    assert.equal((await tryBad('10.0.3.1')).status, 403);
    clockMs += 5 * 60_000; // still inside 15-minute lock
    assert.equal((await tryGood('10.0.3.2')).status, 403);

    // Drive to hard lock (10 failures total)
    for (let i = 8; i <= PASSCODE_LOCKOUT_POLICY.hardLockFailures; i += 1) {
      clockMs += 16 * 60_000;
      assert.equal((await tryBad('10.0.4.' + i)).status, 403);
    }
    // Even a day later, hard-locked account refuses valid passkey until step-up unlocks it
    clockMs += 24 * 60 * 60_000;
    assert.equal((await tryGood('10.0.5.1')).status, 403);

    // Once unlocked by step-up (clearing failures), valid passkey works again
    await secStore.clearPasscodeFailures(accountId, clockMs);
    const afterUnlock = await tryGood('10.0.5.2');
    assert.equal(afterUnlock.status, 200);
    assert.equal(afterUnlock.body.signedIn, true);
  });

  it('rate-limits signed-out passkey sign-in options requests', async () => {
    let saw429 = false;
    for (let i = 0; i < 35; i += 1) {
      const r = await req('POST', '/v1/account/security/webauthn/signin/options', {
        headers: { origin: WEB_ORIGIN },
        body: {},
      });
      if (r.status === 429) {
        assert.equal(r.body.error, 'rate_limited');
        saw429 = true;
        break;
      }
      assert.equal(r.status, 200);
    }
    assert.equal(saw429, true, 'must enforce per-IP rate limit on signin/options');
  });
});

it('PG: migration 048 supports signed-out sign_in challenges (single-use) and charity account sessions', {
  skip: !process.env.CHARITY_PORTAL_TEST_DATABASE_URL && 'set CHARITY_PORTAL_TEST_DATABASE_URL',
}, async () => {
  const { Pool } = require('pg');
  const { runMigrations } = require('../src/migrate');
  const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
  const { createPgCharityPortalStore } = require('../src/charityPortalStore');
  const pool = new Pool({ connectionString: process.env.CHARITY_PORTAL_TEST_DATABASE_URL });
  try {
    await runMigrations({ pool, log: () => {} });
    const sec = createPgAccountSecurityStore({ pool });
    const portal = createPgCharityPortalStore({ pool });
    const now = Date.now();
    const id = randomUUID();
    const challengeHash = createHash('sha256').update(randomBytes(32)).digest('hex');
    await sec.createWebauthnChallenge({ id, accountId: null, tokenHash: null, purpose: 'sign_in', challengeHash, createdAt: now, expiresAt: now + 60_000 });
    const row = await sec.consumeWebauthnChallenge(id, { purpose: 'sign_in' }, now + 100);
    assert.ok(row && row.challengeHash === challengeHash && row.purpose === 'sign_in' && row.accountId === null && row.tokenHash === null);
    const replay = await sec.consumeWebauthnChallenge(id, { purpose: 'sign_in' }, now + 200);
    assert.equal(replay, null, 'PG sign_in challenge is single-use');

    const appId = randomUUID();
    await pool.query(
      `INSERT INTO applications (id, kind, status, public_name, public_summary, xrpl_account, public_listing, private_data, private_nonce, private_auth_tag, created_at, updated_at)
       VALUES ($1, 'charity', 'verified', 'PG Passkey Charity', 'test', $2, true, $3, $4, $5, now(), now())`,
      [appId, xrpl.Wallet.generate().classicAddress, randomBytes(16), randomBytes(12), randomBytes(16)]
    );
    const tokenHash = createHash('sha256').update(randomBytes(16)).digest('hex');
    await portal.createSession({
      applicationId: appId,
      address: xrpl.Wallet.generate().classicAddress,
      authMethod: 'account',
      tokenHash,
      expiresAt: now + 3600_000,
    });
    const sess = await portal.getSession(tokenHash, now + 100);
    assert.ok(sess && sess.authMethod === 'account');
    await pool.query('DELETE FROM charity_sessions WHERE application_id = $1', [appId]);
    await pool.query('DELETE FROM applications WHERE id = $1', [appId]);
  } finally {
    await pool.end();
  }
});
