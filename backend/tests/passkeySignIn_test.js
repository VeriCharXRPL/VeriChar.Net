'use strict';

/**
 * Runtime tests for signed-out one-tap WebAuthn passkey sign-in (app, web, charity portal without EIN).
 * Exercises the real HTTP API server with real ES256 WebAuthn ceremonies, DPoP device proofs,
 * independent passcode lockout, anti-enumeration, Android & web origin checks, and charity account bridge.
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

    const userId = regOpt.body.publicKey.user.id;
    const assertOriginal = auth.assert.bind(auth);
    auth.assert = (options = {}) => {
      const credential = assertOriginal(options);
      credential.response.userHandle = userId;
      return credential;
    };
    return { accountId: fin.body.account.id, userId, auth, authVerifier, email, role, regOpt: regOpt.body };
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
    assert.equal(ver.body.session.stepUpFresh, false);
    assert.equal(ver.body.deviceBound, false);
    assert.equal(ver.body.remembered, false);

    const acctCookie = extractCookie(ver.setCookies, 'account');
    assert.ok(acctCookie, 'sets HttpOnly account session cookie');

    // Account settings open immediately for viewing after passkey sign-in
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

let reviewIp = 0;
  async function attempt(acct, { bad = false, credentialId = null, userHandle, omitHandle = false } = {}) {
    reviewIp += 1;
    const headers = { origin: WEB_ORIGIN, 'cf-connecting-ip': '203.0.113.' + ((reviewIp % 200) + 1) };
    const opt = await req('POST', '/v1/account/security/webauthn/signin/options', { headers, body: {} });
    assert.equal(opt.status, 200, JSON.stringify(opt.body));
    const credential = acct.auth.assert({ challenge: opt.body.publicKey.challenge, origin: WEB_ORIGIN, tamper: bad });
    if (credentialId) { credential.id = credentialId; credential.rawId = credentialId; }
    if (userHandle !== undefined) credential.response.userHandle = userHandle;
    if (omitHandle) delete credential.response.userHandle;
    return req('POST', '/v1/account/security/webauthn/signin/verify', { headers, body: { challengeId: opt.body.challengeId, credential } });
  }
  const webHeaders = { origin: WEB_ORIGIN, 'x-verichar-csrf': '1' };

  it('ten bad passkey assertions neither lock the passkey nor change or block passcode login', async () => {
    const acct = await createPasskeyAccount({ email: 'independent-pk@example.org', linkWallet: false });

    // Keep one real passcode failure in place to show passkey sign-in does not touch that counter.
    await secStore.reservePasscodeAttempt(acct.accountId, require('../src/accountSecurity').PASSCODE_LOCKOUT_POLICY, clockMs);
    const before = await secStore.getAccountById(acct.accountId);
    assert.equal(before.failedPasscodeAttempts, 1);

    for (let i = 0; i < 10; i += 1) {
      const bad = await attempt(acct, { bad: true });
      assert.equal(bad.status, 403, JSON.stringify(bad.body));
      assert.deepEqual(bad.body, { error: 'passkey_signin_failed' });
    }
    assert.equal((await secStore.getAccountById(acct.accountId)).failedPasscodeAttempts, 1);

    // A new fallback sign-in can still verify the real passcode.
    const start = await req('POST', '/v1/account/contact/start', {
      headers: { 'x-forwarded-for': '192.0.2.220' },
      body: { role: acct.role, method: 'email', email: acct.email, client: 'mobile' },
    });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const fin = await req('POST', '/v1/account/contact/finish', {
      headers: { origin: WEB_ORIGIN },
      body: { challengeId: start.body.challengeId, code: sentCodes.at(-1).code },
    });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    const pc = await req('POST', '/v1/account/passcode/verify', {
      headers: { authorization: 'Bearer ' + fin.body.token },
      body: { authVerifier: acct.authVerifier },
    });
    assert.equal(pc.status, 200, JSON.stringify(pc.body));

    // Record another passcode failure; a successful passkey sign-in must leave it unchanged.
    await secStore.reservePasscodeAttempt(acct.accountId, require('../src/accountSecurity').PASSCODE_LOCKOUT_POLICY, clockMs);
    const good = await attempt(acct);
    assert.equal(good.status, 200, JSON.stringify(good.body));
    assert.equal((await secStore.getAccountById(acct.accountId)).failedPasscodeAttempts, 1);
  });

  it('unknown and live credentials return identical status sequences before and after the credential limit', async () => {
    const acct = await createPasskeyAccount({ email: 'limits-pk@example.org', linkWallet: false });
    const unknown = randomBytes(32).toString('base64url');
    const run = async (credentialId) => {
      const out = [];
      for (let i = 0; i < 20; i += 1) {
        const r = await attempt(acct, { bad: true, credentialId });
        out.push({ status: r.status, body: r.body });
      }
      return out;
    };
    const live = await run(null);
    const missing = await run(unknown);
    assert.deepEqual(live, missing);
    assert.deepEqual(live, Array.from({ length: 20 }, () => ({ status: 403, body: { error: 'passkey_signin_failed' } })));

    // The limit is temporary and applies equally after the window ends.
    clockMs += 61_000;
    assert.equal((await attempt(acct)).status, 200);

  });

  it('credential limit is applied before looking up known or unknown credentials', async () => {
    const acct = await createPasskeyAccount({ email: 'prelookup-pk@example.org', linkWallet: false });
    const unknown = randomBytes(32).toString('base64url');
    const original = secStore.getWebauthnCredential.bind(secStore);
    for (const id of [acct.auth.credentialId, unknown]) {
      let lookups = 0;
      secStore.getWebauthnCredential = async (value) => { if (value === id) lookups += 1; return original(value); };
      try {
        for (let i = 0; i < 17; i += 1) {
          const r = await attempt(acct, { bad: true, credentialId: id });
          assert.equal(r.status, 403);
          assert.deepEqual(r.body, { error: 'passkey_signin_failed' });
        }
      } finally {
        secStore.getWebauthnCredential = original;
      }
      assert.equal(lookups, 15);
    }
  });

  it('passkey sign-in requires a matching non-empty userHandle', async () => {
    const acct = await createPasskeyAccount({ email: 'handle-pk@example.org', linkWallet: false });
    const missing = await attempt(acct, { omitHandle: true });
    assert.equal(missing.status, 403, JSON.stringify(missing.body));
    assert.deepEqual(missing.body, { error: 'passkey_signin_failed' });
    for (const value of [null, '', 123, randomBytes(16).toString('base64url')]) {
      const r = await attempt(acct, { userHandle: value });
      assert.equal(r.status, 403, String(value) + ': ' + JSON.stringify(r.body));
      assert.deepEqual(r.body, { error: 'passkey_signin_failed' });
    }
    const good = await attempt(acct);
    assert.equal(good.status, 200, JSON.stringify(good.body));
  });

  async function stepUpCookie(acct, cookie) {
    const o = await req('POST', '/v1/account/security/webauthn/step-up/options', { headers: webHeaders, cookie, body: {} });
    assert.equal(o.status, 200, JSON.stringify(o.body));
    const credential = acct.auth.assert({ challenge: o.body.publicKey.challenge, origin: WEB_ORIGIN });
    const v = await req('POST', '/v1/account/security/webauthn/step-up/verify', {
      headers: webHeaders, cookie, body: { challengeId: o.body.challengeId, credential },
    });
    assert.equal(v.status, 200, JSON.stringify(v.body));
    return extractCookie(v.setCookies, 'account') || cookie;
  }

  it('adding or removing a passkey after passkey sign-in requires a fresh passkey check', async () => {
    const acct = await createPasskeyAccount({ email: 'fresh-pk@example.org', linkWallet: false });
    const login = await attempt(acct);
    assert.equal(login.status, 200, JSON.stringify(login.body));
    let cookie = extractCookie(login.setCookies, 'account');
    const session = await secStore.getSession(createHash('sha256').update(login.body.token).digest('hex'));
    assert.equal(session.passkeySteppedUpAt, null);
    assert.ok(!session.steppedUpAt);

    const view = await req('GET', '/v1/account/security', { headers: webHeaders, cookie });
    assert.equal(view.status, 200, JSON.stringify(view.body));

    const add = await req('POST', '/v1/account/security/webauthn/register/options', { headers: webHeaders, cookie, body: {} });
    assert.equal(add.status, 403, JSON.stringify(add.body));
    assert.equal(add.body.error, 'passkey_step_up_required');
    const remove = await req('POST', '/v1/account/security/webauthn/credentials/revoke', {
      headers: webHeaders, cookie, body: { credentialId: acct.auth.credentialId },
    });
    assert.equal(remove.status, 403, JSON.stringify(remove.body));
    assert.equal(remove.body.error, 'passkey_step_up_required');

    cookie = await stepUpCookie(acct, cookie);
    const after = await req('POST', '/v1/account/security/webauthn/register/options', { headers: webHeaders, cookie, body: {} });
    assert.equal(after.status, 200, JSON.stringify(after.body));
  });

  async function openCharity(acct) {
    const login = await attempt(acct);
    assert.equal(login.status, 200, JSON.stringify(login.body));
    const accountCookie = extractCookie(login.setCookies, 'account');
    const portal = await req('POST', '/v1/charity/account/session', { headers: webHeaders, cookie: accountCookie, body: {} });
    assert.equal(portal.status, 201, JSON.stringify(portal.body));
    const portalCookie = extractCookie(portal.setCookies, 'charity');
    assert.ok(portalCookie);
    assert.equal((await req('GET', '/v1/charity/session', { headers: webHeaders, cookie: portalCookie })).status, 200);
    return { accountCookie, portalCookie, tokenHash: createHash('sha256').update(portal.body.session.token).digest('hex') };
  }

  it('account logout revokes charity sessions from that sign-in and leaves other devices signed in', async () => {
    const acct = await createPasskeyAccount({ email: 'logout-pk@example.org' });
    const first = await openCharity(acct);
    const second = await openCharity(acct);

    const out = await req('POST', '/v1/account/session/logout', { headers: webHeaders, cookie: first.accountCookie, body: {} });
    assert.equal(out.status, 200, JSON.stringify(out.body));
    assert.equal(await portalStore.getSession(first.tokenHash, clockMs), null, 'charity session row is revoked');
    assert.equal((await req('GET', '/v1/charity/session', { headers: webHeaders, cookie: first.portalCookie })).status, 401);
    assert.equal((await req('GET', '/v1/charity/session', { headers: webHeaders, cookie: second.portalCookie })).status, 200);
  });

  it('account deletion revokes every charity session bridged from that account', async () => {
    const acct = await createPasskeyAccount({ email: 'delete-pk@example.org' });
    const first = await openCharity(acct);
    const second = await openCharity(acct);
    const cookie = await stepUpCookie(acct, first.accountCookie);
    const del = await req('POST', '/v1/account/delete', {
      headers: webHeaders, cookie, body: { confirm: 'DELETE', authVerifier: acct.authVerifier },
    });
    assert.equal(del.status, 200, JSON.stringify(del.body));
    for (const s of [first, second]) {
      assert.equal(await portalStore.getSession(s.tokenHash, clockMs), null, 'charity session is removed');
      assert.equal((await req('GET', '/v1/charity/session', { headers: webHeaders, cookie: s.portalCookie })).status, 401);
    }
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

it('PG: account logout and deletion revoke linked charity sessions', {
  skip: !process.env.CHARITY_PORTAL_TEST_DATABASE_URL && 'set CHARITY_PORTAL_TEST_DATABASE_URL',
}, async () => {
  const { Pool } = require('pg');
  const { runMigrations } = require('../src/migrate');
  const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
  const { createPgCharityPortalStore } = require('../src/charityPortalStore');
  const pool = new Pool({ connectionString: process.env.CHARITY_PORTAL_TEST_DATABASE_URL });
  let srv;
  const accountId = randomUUID();
  const appId = randomUUID();
  const wallet = xrpl.Wallet.generate();
  const hash = (v) => createHash('sha256').update(v).digest('hex');
  try {
    await runMigrations({ pool, log: () => {} });
    const sec = createPgAccountSecurityStore({ pool });
    const portal = createPgCharityPortalStore({ pool });
    const apps = createFakeApplicationStore();
    const privateData = {
      organizationName: 'PG Passkey Charity', taxId: '123456789',
      contactEmail: 'pg-passkey@example.org', xrplAccount: wallet.classicAddress,
    };
    await apps.create({
      id: appId, kind: 'charity', publicName: 'PG Passkey Charity', publicSummary: 'test',
      xrplAccount: wallet.classicAddress, publicListing: true,
    }, encryptPrivateData(privateData, Buffer.from(DATA_KEY, 'hex'), { id: appId, kind: 'charity' }));
    apps.rows.get(appId).status = 'verified';
    await pool.query(
      `INSERT INTO applications (id, kind, status, public_name, public_summary, xrpl_account, public_listing, private_data, private_nonce, private_auth_tag)
       VALUES ($1, 'charity', 'verified', 'PG Passkey Charity', 'test', $2, true, $3, $4, $5)`,
      [appId, wallet.classicAddress, randomBytes(16), randomBytes(12), randomBytes(16)]);
    const now = Date.now();
    await sec.createAccount({ id: accountId, role: 'charity', address: wallet.classicAddress }, now);
    await pool.query('UPDATE account_security SET email_verified_at = now() WHERE account_id = $1', [accountId]);

    srv = createApiServer({
      applicationStore: apps, charityPortalStore: portal, accountSecurityStore: sec,
      applicationDataKey: DATA_KEY, corsOrigins: [WEB_ORIGIN],
      webauthnConfig: { rpId: RP_ID, origins: [WEB_ORIGIN] },
      rateLimiter: null,
    });
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + srv.address().port;
    const call = async (method, path, token, body) => {
      const res = await fetch(base + path, {
        method,
        headers: { accept: 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* ignore */ }
      return { status: res.status, body: json };
    };
    const open = async () => {
      const token = 'vcas_' + randomBytes(32).toString('hex');
      const t = Date.now();
      await sec.createSession({
        tokenHash: hash(token), familyId: randomUUID(), accountId,
        passcodeOk: true, secondFactorOk: true, passkeySignIn: true,
        createdAt: t, signedInAt: t, lastSeenAt: t, expiresAt: t + 1800_000,
      });
      const bridged = await call('POST', '/v1/charity/account/session', token, {});
      assert.equal(bridged.status, 201, JSON.stringify(bridged.body));
      return { token, portalHash: hash(bridged.body.session.token) };
    };
    const first = await open();
    const second = await open();
    const stored = await sec.getSession(hash(first.token));
    assert.equal(stored.passkeySignIn, true);

    const out = await call('POST', '/v1/account/session/logout', first.token, {});
    assert.equal(out.status, 200, JSON.stringify(out.body));
    const rows = (await pool.query('SELECT token_hash, revoked_at FROM charity_sessions WHERE application_id = $1', [appId])).rows;
    assert.ok(rows.find((r) => r.token_hash === first.portalHash).revoked_at, 'logout revokes the linked row');
    assert.equal(rows.find((r) => r.token_hash === second.portalHash).revoked_at, null, 'other device remains');

    assert.ok(await sec.deleteAccount(accountId, { reason: 'user_request' }, Date.now()));
    const left = await pool.query('SELECT token_hash FROM charity_sessions WHERE application_id = $1', [appId]);
    assert.equal(left.rowCount, 0, 'deletion removes linked charity sessions');
  } finally {
    if (srv) await new Promise((resolve) => srv.close(resolve));
    await pool.query('DELETE FROM charity_sessions WHERE application_id = $1', [appId]);
    await pool.query('DELETE FROM applications WHERE id = $1', [appId]);
    await pool.end();
  }
});
