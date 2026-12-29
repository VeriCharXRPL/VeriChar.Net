'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes } = require('node:crypto');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');

const REMEMBER = { 'x-verichar-remember-session': '1', 'x-verichar-client': 'companion/0.1' };
const FOREVER = '9999-12-31T23:59:59.000Z';
const DAY = 24 * 60 * 60_000;
const hash = (t) => createHash('sha256').update(t).digest('hex');

describe('Remembered Companion sessions', () => {
  let server; let base; let clock = Date.parse('2026-12-29T17:41:07Z');
  const store = createMemoryAccountSecurityStore();
  const emails = [];
  let seq = 0;
  let credentials;

  async function call(method, path, { token, body, headers = {} } = {}) {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null;
    try { json = await res.json(); } catch { /* empty response */ }
    return { status: res.status, body: json };
  }
  async function start(role = 'vendor', headers = REMEMBER) {
    const email = 'remembered' + (++seq) + '@example.com';
    const st = await call('POST', '/v1/account/contact/start', { body: { role, method: 'email', email, client: 'mobile' } });
    assert.equal(st.status, 202, JSON.stringify(st.body));
    const code = /(\d{6})/.exec(emails[emails.length - 1].text)[1];
    const fin = await call('POST', '/v1/account/contact/finish', { headers, body: { challengeId: st.body.challengeId, code } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    return { ...fin.body, email };
  }
  async function full(role = 'vendor', headers = REMEMBER) {
    const s = await start(role, headers);
    const ps = await call('POST', '/v1/account/passcode', { token: s.token, headers, body: credentials });
    assert.equal(ps.status, 200, JSON.stringify(ps.body));
    assert.equal(ps.body.sessionExpiresAt, s.expiresAt, 'passcode alone does not remember a vendor or charity');
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: ps.body.sessionToken, headers, body: {} });
    assert.equal(en.status, 201, JSON.stringify(en.body));
    const conf = await call('POST', '/v1/account/2fa/totp/confirm', {
      token: ps.body.sessionToken, headers, body: { code: sec.totpCode(en.body.secret, clock) },
    });
    assert.equal(conf.status, 200, JSON.stringify(conf.body));
    return { token: conf.body.sessionToken, expiresAt: conf.body.sessionExpiresAt, initialExpiry: s.expiresAt, accountId: s.account.id };
  }
  const session = (token, headers = REMEMBER) => call('GET', '/v1/account/session', { token, headers });

  before(async () => {
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('plain words 2026', kdf);
    credentials = { authVerifier, kdf };
    server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null,
      applicationDataKey: Buffer.alloc(32, 7).toString('hex'),
      accountSecurityStore: store, now: () => clock, xamanClient: createFakeXamanClient(),
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      smsSender: { name: 'test', send: async () => {} },
      screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  for (const role of ['vendor', 'charity']) {
    it(role + ': full sign-in survives days and token rotation, while step-up still expires', async () => {
      const s = await full(role);
      assert.equal(s.expiresAt, FOREVER);
      clock += 7 * DAY;
      const later = await session(s.token);
      assert.equal(later.status, 200, JSON.stringify(later.body));
      assert.equal(later.body.session.expiresAt, FOREVER);
      assert.equal(later.body.session.stepUpFresh, false);

      const rotated = await call('POST', '/v1/account/passcode/verify', {
        token: s.token, headers: REMEMBER, body: { authVerifier: credentials.authVerifier },
      });
      assert.equal(rotated.status, 200, JSON.stringify(rotated.body));
      assert.equal(rotated.body.sessionExpiresAt, FOREVER);
      assert.equal((await session(s.token)).status, 401, 'rotated-out token stays revoked');

      const out = await call('POST', '/v1/account/session/logout', { token: rotated.body.sessionToken, headers: REMEMBER });
      assert.equal(out.status, 200);
      assert.equal((await session(rotated.body.sessionToken)).status, 401);
    });
  }

  it('donor: remembered only after the passcode', async () => {
    const s = await start('donor');
    assert.equal((await session(s.token)).body.session.expiresAt, s.expiresAt);
    const ps = await call('POST', '/v1/account/passcode', { token: s.token, headers: REMEMBER, body: credentials });
    assert.equal(ps.status, 200, JSON.stringify(ps.body));
    assert.equal(ps.body.sessionExpiresAt, FOREVER);
    clock += 2 * DAY;
    assert.equal((await session(ps.body.sessionToken)).status, 200);
  });

  it('partial mobile sessions expire after 30 minutes', async () => {
    const s = await start();
    const checked = await session(s.token);
    assert.equal(checked.body.session.expiresAt, s.expiresAt);
    clock += 30 * 60_000 + 1;
    assert.equal((await session(s.token)).status, 401);
    assert.equal(await store.rememberSession(hash(s.token), FOREVER, clock), null);
  });

  it('default API and browser sessions keep their 30-minute lifetime', async () => {
    const plain = await full('vendor', {});
    assert.equal(plain.expiresAt, plain.initialExpiry);

    const cookie = await call('GET', '/v1/account/session', {
      headers: { ...REMEMBER, cookie: 'vc_account_session=' + plain.token, 'x-verichar-csrf': '1' },
    });
    assert.equal(cookie.status, 200, JSON.stringify(cookie.body));
    assert.equal(cookie.body.session.expiresAt, plain.initialExpiry);

    const browser = await session(plain.token, { ...REMEMBER, origin: 'https://verichar.net' });
    assert.equal(browser.status, 200);
    assert.equal(browser.body.session.expiresAt, plain.initialExpiry);

    clock += 30 * 60_000 + 1;
    assert.equal((await session(plain.token, {})).status, 401);
    assert.equal((await session(plain.token)).status, 401, 'an expired session is never revived');
  });

  it('upgrades a valid session from the previous app, and account revocation still ends it', async () => {
    const s = await full('vendor', {});
    clock += 10 * 60_000;
    const upgraded = await session(s.token);
    assert.equal(upgraded.status, 200);
    assert.equal(upgraded.body.session.expiresAt, FOREVER);
    clock += 30 * DAY;
    assert.equal((await session(s.token)).status, 200);
    await store.revokeAccountSessions(s.accountId, {}, clock);
    assert.equal((await session(s.token)).status, 401);
    assert.equal(await store.rememberSession(hash(s.token), FOREVER, clock), null);

    const other = await full('charity');
    await store.deleteAccount(other.accountId, {}, clock);
    assert.equal((await session(other.token)).status, 401);
    assert.equal((await session('vcas_' + randomBytes(32).toString('hex'))).status, 401);
  });
});
