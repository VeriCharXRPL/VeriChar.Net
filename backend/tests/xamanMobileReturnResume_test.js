'use strict';

// Phone browser return from Xaman on /account (Android Chrome reloads the page, or Xaman opens a
// new tab). The pending Xaman challenge lived only in page memory, so "5. Link signing account"
// went back to the start and the link never finished. These tests cover the server side of the
// resume: the web return URL names the flow and challenge, a link can be finished by the signed-in
// account without the request secret, and a wallet sign-in / reset can be finished with the
// HttpOnly resume cookie set when it started (never with the challenge id alone).

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');

const PASS = 'plain words 2026';

describe('Xaman return on a phone browser: resume link / sign-in / reset', () => {
  let server; let base; let clock = Date.parse('2026-12-26T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const xaman = createFakeXamanClient();
  const emails = [];
  const lastCode = () => /(\d{6})/.exec(emails[emails.length - 1].text)[1];
  const lastReturn = () => xaman.created[xaman.created.length - 1].body.options.return_url;

  const call = async (method, path, { body, token, cookie, headers = {} } = {}) => {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    if (cookie) { h.cookie = cookie; h['x-verichar-csrf'] = '1'; Object.assign(h, headers); }
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json, cookies: res.headers.getSetCookie() };
  };
  async function fullContactAccount(role, email) {
    const start = await call('POST', '/v1/account/contact/start', { body: { role, method: 'email', email } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: lastCode() } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const sp = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(sp.status, 200); if (sp.body.sessionToken) token = sp.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    assert.equal(en.status, 201);
    const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    assert.equal(cf.status, 200); if (cf.body.sessionToken) token = cf.body.sessionToken;
    return token;
  }
  const cookiePair = (cookies, name) => {
    const c = cookies.find((x) => x.startsWith(name + '='));
    return c ? c.split(';')[0] : null;
  };

  before(async () => {
    server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: Buffer.alloc(32, 7).toString('hex'),
      accountSecurityStore: store, now: () => clock, xamanClient: xaman,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } }, smsSender: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  it('link: web return URL names the link challenge; mobile keeps its pinned app link', async () => {
    const token = await fullContactAccount('vendor', 'resume.link@example.com');
    const wallet = xrpl.Wallet.generate();
    let r = await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress, via: 'xaman' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(lastReturn().web, 'https://verichar.net/account?xaman=link&challenge=' + r.body.challengeId);
    assert.ok(!lastReturn().web.includes(r.body.requestSecret));
    assert.equal(r.cookies.filter((c) => c.includes('vc_xaman_')).length, 0, 'link resume needs no cookie');
    r = await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress, via: 'xaman', client: 'mobile' } });
    assert.equal(lastReturn().app, 'verichar://xaman/return?k=link&r=' + r.body.challengeId);
  });

  it('link: after the page lost its state, the signed-in account finishes with only the challenge id', async () => {
    const token = await fullContactAccount('vendor', 'resume.link2@example.com');
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress, via: 'xaman' } });
    assert.equal(ch.status, 201);
    // Came back before signing in Xaman: still waiting, challenge kept.
    let r = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([r.status, r.body.state], [202, 'waiting_for_signature']);
    xaman.sign(xaman.last().uuid, wallet);
    // Another account cannot finish this link.
    const other = await fullContactAccount('vendor', 'resume.other@example.com');
    r = await call('POST', '/v1/account/wallet/link/finish', { token: other, body: { challengeId: ch.body.challengeId } });
    assert.equal(r.status, 410);
    // No session at all: refused.
    r = await call('POST', '/v1/account/wallet/link/finish', { body: { challengeId: ch.body.challengeId } });
    assert.equal(r.status, 401);
    r = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.linked, true);
    assert.equal(r.body.account.address, wallet.classicAddress);
    // Single use.
    r = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId } });
    assert.equal(r.status, 410);
  });

  it('link: a declined Xaman request is reported, and a wrong request secret is still refused', async () => {
    clock += 60_000;
    const token = await fullContactAccount('charity', 'resume.decline@example.com');
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress, via: 'xaman' } });
    assert.equal(ch.status, 201);
    let r = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId, requestSecret: 'f'.repeat(64) } });
    assert.deepEqual([r.status, r.body.error], [403, 'invalid_request_secret']);
    xaman.reject(xaman.last().uuid);
    r = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([r.status, r.body.error], [409, 'signature_declined']);
  });

  it('sign-in: web start sets an HttpOnly resume cookie; finish without the secret needs that cookie', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: wallet.classicAddress, via: 'xaman' } });
    assert.equal(ch.status, 201, JSON.stringify(ch.body));
    assert.equal(lastReturn().web, 'https://verichar.net/account?xaman=signin&challenge=' + ch.body.challengeId);
    const set = ch.cookies.find((c) => c.startsWith('vc_xaman_signin='));
    assert.ok(set, 'resume cookie set: ' + JSON.stringify(ch.cookies));
    assert.match(set, /HttpOnly/);
    assert.match(set, /SameSite=Lax/);
    assert.match(set, /Max-Age=300/);
    const cookie = cookiePair(ch.cookies, 'vc_xaman_signin');
    assert.ok(cookie.startsWith('vc_xaman_signin=' + ch.body.challengeId + '.'));
    assert.ok(!cookie.includes(ch.body.requestSecret), 'cookie does not carry the request secret');

    // Challenge id alone (no cookie) is never enough.
    let r = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([r.status, r.body.error], [400, 'invalid_request']);
    // Cookie for a different challenge is not accepted.
    r = await call('POST', '/v1/account/signin/finish', { cookie: 'vc_xaman_signin=00000000-0000-4000-8000-000000000000.' + ch.body.requestSecret, body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([r.status, r.body.error], [400, 'invalid_request']);
    // Back before signing: waiting.
    r = await call('POST', '/v1/account/signin/finish', { cookie, body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([r.status, r.body.state], [202, 'waiting_for_signature']);
    xaman.sign(xaman.last().uuid, wallet);
    r = await call('POST', '/v1/account/signin/finish', { cookie, body: { challengeId: ch.body.challengeId } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.account.address, wallet.classicAddress);
    assert.ok(r.cookies.some((c) => /^vc_xaman_signin=;.*Max-Age=0/.test(c)), 'resume cookie cleared');
  });

  it('sign-in: the mobile app start sets no resume cookie, and the existing secret finish is unchanged', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress, via: 'xaman', client: 'mobile' } });
    assert.equal(ch.status, 201);
    assert.equal(ch.cookies.filter((c) => c.includes('vc_xaman_')).length, 0);
    xaman.sign(xaman.last().uuid, wallet);
    const r = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, requestSecret: ch.body.requestSecret } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.cookies.filter((c) => c.includes('vc_xaman_')).length, 0);
  });

  for (const purpose of ['signin', 'reset']) {
    it(purpose + ': resume cookie requires CSRF, clears on success, and ends cleanly after cancel, expiry or a second finish', async () => {
      const wallet = xrpl.Wallet.generate();
      const ok = purpose === 'signin' ? 201 : 200;
      const cookieName = 'vc_xaman_' + purpose;
      async function start() {
        clock += 60_000;
        const r = await call('POST', '/v1/account/' + purpose + '/challenge', { body: { role: 'vendor', address: wallet.classicAddress, via: 'xaman' } });
        assert.equal(r.status, 201, JSON.stringify(r.body));
        const cookie = cookiePair(r.cookies, cookieName);
        assert.ok(cookie, JSON.stringify(r.cookies));
        assert.ok(!cookie.includes(r.body.requestSecret));
        return { ...r.body, cookie, uuid: xaman.last().uuid };
      }
      async function finish(ch, extra = {}) {
        const body = { challengeId: ch.challengeId, ...(purpose === 'reset' ? { confirm: 'ERASE' } : {}), ...(extra.body || {}) };
        const r = await call('POST', '/v1/account/' + purpose + '/finish', {
          body, cookie: extra.noCookie ? undefined : (extra.cookie || ch.cookie), headers: extra.headers || {},
        });
        assert.ok(r.status < 300 || r.status >= 400, 'no redirect');
        return r;
      }
      const cleared = (r) => r.cookies.some((c) => c.startsWith(cookieName + '=;') && c.includes('Max-Age=0'));

      const cancelled = await start();
      let r = await finish(cancelled);
      assert.deepEqual([r.status, r.body.state], [202, 'waiting_for_signature']);
      assert.equal(cleared(r), false);
      xaman.reject(cancelled.uuid);
      r = await finish(cancelled);
      assert.deepEqual([r.status, r.body.error], [409, 'signature_declined']);
      assert.equal(cleared(r), true);
      assert.equal(r.cookies.some((c) => c.includes('vc_account_session=')), false);

      const forged = await start();
      xaman.reject(forged.uuid);
      const stale = cookieName + '=' + forged.challengeId + '.' + 'f'.repeat(64);
      r = await finish(forged, { cookie: stale, headers: { 'x-verichar-csrf': '' } });
      assert.deepEqual([r.status, r.body.error], [400, 'invalid_request']);
      assert.equal(cleared(r), false, 'no cookie is cleared without CSRF');
      r = await finish(forged, { cookie: stale });
      assert.deepEqual([r.status, r.body.error], [400, 'invalid_request']);
      assert.equal(cleared(r), true, 'a stale cookie for this request is cleared');

      const wrongWallet = await start();
      xaman.sign(wrongWallet.uuid, xrpl.Wallet.generate());
      r = await finish(wrongWallet);
      assert.deepEqual([r.status, r.body.error], [400, 'signin_statement_invalid']);
      assert.equal(cleared(r), true);

      const invalid = await start();
      xaman.sign(invalid.uuid, wallet, { memoText: 'different statement' });
      r = await finish(invalid);
      assert.deepEqual([r.status, r.body.error], [400, 'signin_statement_invalid']);
      assert.equal(cleared(r), true);

      const expired = await start();
      xaman.expire(expired.uuid);
      r = await finish(expired);
      assert.deepEqual([r.status, r.body.error], [410, 'challenge_expired']);
      assert.equal(cleared(r), true);

      const late = await start();
      xaman.sign(late.uuid, wallet);
      clock += 6 * 60_000;
      r = await finish(late);
      assert.deepEqual([r.status, r.body.error], [410, 'challenge_expired']);
      assert.equal(cleared(r), true);
      r = await finish(late, { noCookie: true });
      assert.deepEqual([r.status, r.body.error], [410, 'challenge_expired']);

      const good = await start();
      xaman.sign(good.uuid, wallet);
      r = await finish(good, { headers: { 'x-verichar-csrf': '' } });
      assert.deepEqual([r.status, r.body.error], [400, 'invalid_request']);
      r = await finish(good, { cookie: cookieName + '=' + good.challengeId + '.' + good.requestSecret });
      assert.deepEqual([r.status, r.body.error], [400, 'invalid_request'], 'old plaintext cookie is refused');
      const otherName = purpose === 'signin' ? 'vc_xaman_reset' : 'vc_xaman_signin';
      r = await finish(good, { cookie: good.cookie.replace(cookieName, otherName) });
      assert.deepEqual([r.status, r.body.error], [400, 'invalid_request'], 'cookie for another flow is refused');
      r = await finish(good);
      assert.equal(r.status, ok, JSON.stringify(r.body));
      assert.equal(cleared(r), true, JSON.stringify(r.cookies));
      assert.ok(r.cookies.some((c) => c.startsWith('vc_account_session=') && !c.includes('Max-Age=0')), 'session cookie kept');
      r = await finish(good);
      assert.deepEqual([r.status, r.body.error], [410, 'challenge_expired']);
      assert.equal(cleared(r), true, 'replay clears the cookie');
      r = await finish(good, { noCookie: true });
      assert.deepEqual([r.status, r.body.error], [410, 'challenge_expired']);

      const bodySecret = await start();
      xaman.sign(bodySecret.uuid, wallet);
      r = await finish(bodySecret, { noCookie: true, body: { requestSecret: bodySecret.requestSecret } });
      assert.equal(r.status, ok, JSON.stringify(r.body));
    });
  }

  it('the account page shows an existing restart message for invalid_request', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const vm = require('node:vm');
    const root = path.join(__dirname, '..', '..');
    const src = fs.readFileSync(path.join(root, 'assets', 'verichar-account.js'), 'utf8');
    const code = src.slice(src.indexOf('  const ERRORS = {'), src.indexOf('  // Session token lives in an HttpOnly'));
    const errText = vm.runInNewContext(code + '; errText;');
    const text = 'That signing request is not valid here. Please start again.';
    assert.equal(errText({ error: 'invalid_request' }, 400), text);
    assert.ok(fs.readFileSync(path.join(root, 'web', 'charity.html'), 'utf8').includes(text));
  });

  it('sign-in: over HTTPS the resume cookie uses the __Host- name', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await call('POST', '/v1/account/signin/challenge', { headers: { 'x-forwarded-proto': 'https' }, body: { role: 'vendor', address: wallet.classicAddress, via: 'xaman' } });
    assert.equal(ch.status, 201);
    const set = ch.cookies.find((c) => c.startsWith('__Host-vc_xaman_signin='));
    assert.ok(set, JSON.stringify(ch.cookies));
    assert.match(set, /Secure/);
  });
});
