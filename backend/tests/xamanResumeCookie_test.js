'use strict';

// The charity and vendor pages finish Xaman requests after returning from the Xaman app
// using an HttpOnly resume cookie, so the request secret is never kept in browser storage.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const { setXamanResumeCookie, verifyXamanResumeCookie } = require('../src/xamanResumeCookie');
const sha256 = (v) => createHash('sha256').update(v).digest('hex');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const ID = '0b6f3c1e-6a7d-4c55-9d0e-2f1a3b4c5d6e';
const SECRET = 'a'.repeat(64);

function fakeResponse() {
  const headers = {};
  return {
    headers,
    setHeader(name, value) { headers[name.toLowerCase()] = value; },
    getHeader(name) { return headers[name.toLowerCase()]; },
  };
}

describe('Xaman resume cookie', () => {
  it('sets an HttpOnly cookie whose proof verifies only with the page CSRF header and the stored hash', () => {
    const response = fakeResponse();
    setXamanResumeCookie({ headers: { 'x-forwarded-proto': 'https' } }, response, 'releaseKey', ID, sha256(SECRET), Date.now() + 600000);
    const cookies = response.getHeader('set-cookie');
    assert.equal(cookies.length, 1);
    assert.match(cookies[0], /^__Host-vc_xaman_release_key=/);
    assert.match(cookies[0], /; HttpOnly/);
    assert.match(cookies[0], /; Secure/);
    assert.match(cookies[0], /; SameSite=Lax/);
    const cookie = cookies[0].split(';')[0];
    assert.ok(!cookie.includes(SECRET), 'cookie does not carry the request secret');
    const https = { 'x-forwarded-proto': 'https' };
    assert.equal(verifyXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'releaseKey', ID, sha256(SECRET)), true);
    assert.equal(verifyXamanResumeCookie({ headers: { ...https, cookie } }, 'releaseKey', ID, sha256(SECRET)), false, 'no CSRF header');
    assert.equal(verifyXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'releaseKey', ID, sha256('b'.repeat(64))), false, 'other request secret');
    assert.equal(verifyXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'releaseKey', '1b6f3c1e-6a7d-4c55-9d0e-2f1a3b4c5d6e', sha256(SECRET)), false, 'other request');
    assert.equal(verifyXamanResumeCookie({ headers: { ...https, cookie, 'x-verichar-csrf': '1' } }, 'charitySignIn', ID, sha256(SECRET)), false, 'other flow');
  });

  it('keeps Xaman request secrets out of charity and vendor browser storage', () => {
    const charity = read('web/charity.html');
    const vendor = read('web/vendor.html');
    assert.match(charity, /const \{ requestSecret: _signInSecret, \.\.\.storedX \} = x;/);
    assert.match(charity, /sessionStorage\.setItem\(XAMAN_KEY, JSON\.stringify\(storedX\)\)/);
    assert.match(charity, /const \{ requestSecret: _decisionSecret, \.\.\.storedD \} = d;/);
    assert.match(charity, /sessionStorage\.setItem\(DECISION_KEY, JSON\.stringify\(storedD\)\)/);
    assert.match(charity, /const \{ requestSecret: _keySecret, \.\.\.storedK \} = k;/);
    assert.match(charity, /sessionStorage\.setItem\(CKEY_SIGN, JSON\.stringify\(storedK\)\)/);
    assert.match(vendor, /sessionStorage\.setItem\(KEY_SIGN, JSON\.stringify\(storedK\)\)/);
    assert.doesNotMatch(charity, /sessionStorage\.setItem\((XAMAN_KEY|DECISION_KEY|CKEY_SIGN), JSON\.stringify\([xdk]\)\)/);
    assert.doesNotMatch(vendor, /sessionStorage\.setItem\(KEY_SIGN, JSON\.stringify\(k\)\)/);
  });
});

describe('charity Xaman sign-in resumes from the HttpOnly cookie', () => {
  it('finalizes without the request secret in the body, and refuses the cookie without the CSRF header', async () => {
    const apps = createFakeApplicationStore();
    const xaman = createFakeXamanClient();
    const charity = xrpl.Wallet.generate();
    const server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: Buffer.alloc(32, 5).toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }),
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman,
      emailSender: null,
      verifyEmailChallenge: async (token) => token === 'human',
      portalUrl: 'https://verichar.net/charity',
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      const startRes = await fetch(base + '/v1/charity/xaman/start', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ein: '123456789' }),
      });
      const started = await startRes.json();
      const setCookie = startRes.headers.getSetCookie ? startRes.headers.getSetCookie() : [];
      assert.equal(startRes.status, 201, JSON.stringify(started));
      const resume = setCookie.find((c) => c.startsWith('vc_xaman_charity_signin=') || c.startsWith('__Host-vc_xaman_charity_signin='));
      assert.ok(resume, 'start sets the resume cookie: ' + JSON.stringify(setCookie));
      assert.match(resume, /HttpOnly/);
      assert.ok(!resume.includes(started.requestSecret));
      const cookie = resume.split(';')[0];
      xaman.sign(xaman.last().uuid, charity);
      const noCsrf = await fetch(base + '/v1/charity/xaman/finalize', {
        method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ requestId: started.requestId }),
      });
      assert.equal(noCsrf.status, 404, 'cookie without the CSRF header is not honoured');
      const ok = await fetch(base + '/v1/charity/xaman/finalize', {
        method: 'POST', headers: { 'content-type': 'application/json', cookie, 'x-verichar-csrf': '1' }, body: JSON.stringify({ requestId: started.requestId }),
      });
      const okBody = await ok.json();
      // The cookie proof passed the secret check; the unlinked test wallet is then refused on its own merits.
      assert.deepEqual([ok.status, okBody.error], [403, 'wallet_not_linked'], JSON.stringify(okBody));
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
  it('clears the charity sign-in cookie on declined, expired, invalid, unlinked and stale requests', async () => {
    const apps = createFakeApplicationStore();
    const xaman = createFakeXamanClient();
    const wallet = xrpl.Wallet.generate();
    let clock = Date.now();
    const server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: apps,
      applicationDataKey: Buffer.alloc(32, 5).toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }),
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman, emailSender: null,
      verifyEmailChallenge: async () => true,
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    const send = async (url, body, cookie, csrf = true) => {
      const headers = { 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      if (csrf) headers['x-verichar-csrf'] = '1';
      const res = await fetch(base + url, { method: 'POST', headers, body: JSON.stringify(body), redirect: 'manual' });
      return { status: res.status, body: await res.json(), cookies: res.headers.getSetCookie() };
    };
    const clearsCookie = (r) => r.cookies.some((c) => c.startsWith('vc_xaman_charity_signin=;') && c.includes('Max-Age=0'));
    try {
      for (const [outcome, status, error] of [
        ['declined', 401, 'xaman_rejected'],
        ['expired', 410, 'xaman_expired'],
        ['late', 410, 'xaman_expired'],
        ['invalid', 401, 'wallet_proof_failed'],
        ['unlinked', 403, 'wallet_not_linked'],
        ['stale', 404, 'xaman_request_not_found'],
      ]) {
        clock += 60_000;
        const start = await send('/v1/charity/xaman/start', { ein: '123456789' });
        assert.equal(start.status, 201, JSON.stringify(start.body));
        const cookie = start.cookies.find((c) => c.startsWith('vc_xaman_charity_signin=')).split(';')[0];
        const body = { requestId: start.body.requestId };
        const finish = (c = cookie, csrf = true) => send('/v1/charity/xaman/finalize', body, c, csrf);
        let r = await finish();
        assert.equal(r.status, 202, outcome);
        assert.equal(clearsCookie(r), false, outcome);
        const uuid = xaman.last().uuid;
        if (outcome === 'declined') xaman.reject(uuid);
        else if (outcome === 'expired') xaman.expire(uuid);
        else if (outcome === 'late') { xaman.sign(uuid, wallet); clock += 24 * 3600_000; }
        else if (outcome === 'invalid') xaman.sign(uuid, wallet, { memoText: 'different statement' });
        else if (outcome === 'unlinked') xaman.sign(uuid, wallet);
        if (outcome === 'stale') {
          r = await finish(cookie, false);
          assert.equal(r.status, 404);
          assert.equal(clearsCookie(r), false);
          r = await finish('vc_xaman_charity_signin=' + start.body.requestId + '.' + 'f'.repeat(64));
        } else r = await finish();
        assert.deepEqual([r.status, r.body.error], [status, error], outcome + ' ' + JSON.stringify(r.body));
        assert.equal(clearsCookie(r), true, outcome);
        if (outcome !== 'stale') {
          r = await finish();
          // Non-signed terminal outcomes are idempotent so mobile retries never turn a decline into xaman_request_used.
          assert.deepEqual([r.status, r.body.error], [status, error], outcome + ': replay');
          assert.equal(clearsCookie(r), true, outcome + ': replay');
        }
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});