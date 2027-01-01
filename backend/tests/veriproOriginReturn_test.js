'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const http = require('node:http');
const { randomUUID, createHash } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');

if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);

const { createApiServer } = require('../src/api');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createMemoryVeriNowStore } = require('../src/verinowStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createSessionToken, hashSessionToken } = require('../src/charityPortal');
const { createFakeXamanClient } = require('./helpers/xamanFake');

const ROOT = path.resolve(__dirname, '../..');

async function fixture(t, extra = {}) {
  const portalStore = createMemoryCharityPortalStore();
  const veriproStore = createMemoryVeriProStore();
  const xaman = createFakeXamanClient();
  const wallet = xrpl.Wallet.generate();
  await veriproStore.createMember({
    id: randomUUID(),
    memberRole: 'supplier',
    organizationName: 'Return Test Supplies',
    tradeCategory: 'emergency_equipment',
    jurisdiction: 'TX',
    xrplAddress: wallet.classicAddress,
    publicRecordSource: 'state_business_registry',
    publicRecordRef: 'TX-RET-1',
    contactEmailEnc: 'enc',
    contactEmailHash: createHash('sha256').update('return@example.org').digest('hex'),
    emailVerified: true,
    status: 'verified',
    nowMs: Date.now(),
  });
  const server = createApiServer({
    tokenRecords: [],
    corsOrigins: ['https://verichar.net'],
    veriproEnv: { VERIPRO_TESTNET: 'enabled' },
    verinowEnv: { VERINOW_TESTNET: 'enabled' },
    screeningGate: { async check() { return { ok: true }; } },
    veriproStore,
    verinowStore: createMemoryVeriNowStore(),
    charityPortalStore: portalStore,
    deliveryStore: createMemoryDeliveryStore(),
    donorStore: createMemoryDonorStore(),
    vendorStore: createMemoryVendorStore(),
    xamanClient: xaman,
    walletProofNonces: createMemoryNonceStore(),
    rateLimiter: null,
    ...extra,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });
  const base = 'http://127.0.0.1:' + server.address().port;
  async function call(method, p, { body, headers = {} } = {}) {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    const res = await fetch(base + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
  }
  return { base, call, xaman, wallet, portalStore };
}

function cookieOf(res) {
  return (res.headers.getSetCookie() || []).find((c) => c.includes('vc_xaman_veripro_signin=')) || '';
}

// Browser page with its own sessionStorage; the cookie jar belongs to the whole browser.
function openPage(f, browser, url = 'https://verichar.net/veripro') {
  const html = fs.readFileSync(path.join(ROOT, 'veripro/veripro.html'), 'utf8');
  const script = html.match(/<script id="vc-veripro">([\s\S]*?)<\/script>/)[1];
  const els = new Map();
  const storage = new Map();
  const pending = new Set();
  const calls = [];
  let currentUrl = new URL(url);
  function el(id) {
    if (!els.has(id)) {
      els.set(id, {
        id, value: '', hidden: false, textContent: '', className: '', style: {}, dataset: {}, children: [], listeners: {},
        addEventListener(type, fn) { this.listeners[type] = fn; },
        setAttribute() {}, getAttribute() { return null; },
        removeAttribute(k) { delete this[k]; },
        appendChild(c) { this.children.push(c); return c; },
        reset() {},
      });
    }
    return els.get(id);
  }
  const location = {
    hostname: 'verichar.net',
    origin: 'https://verichar.net',
    get search() { return currentUrl.search; },
    get pathname() { return currentUrl.pathname; },
    get hash() { return currentUrl.hash; },
  };
  const sandbox = {
    console, URLSearchParams, location, navigator: {}, setTimeout, clearTimeout,
    history: { replaceState(_s, _t, next) { currentUrl = new URL(next, currentUrl); } },
    sessionStorage: {
      getItem: (k) => storage.has(k) ? storage.get(k) : null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    document: {
      visibilityState: 'visible',
      getElementById: el,
      createElement: () => el(randomUUID()),
      querySelectorAll: () => [],
      querySelector: () => null,
      addEventListener() {},
    },
    addEventListener() {},
    VeriCharXamanWatch: () => ({ close() {} }),
    fetch(target, opts = {}) {
      const u = new URL(target, f.base);
      const headers = { ...(opts.headers || {}), origin: 'https://verichar.net' };
      if (opts.credentials === 'include' && browser.cookie) headers.cookie = browser.cookie;
      calls.push({ path: u.pathname, body: opts.body ? JSON.parse(opts.body) : null, credentials: opts.credentials });
      const task = (async () => {
        if (browser.offline && u.pathname.startsWith('/v1/veripro/auth/xaman/')) {
          browser.offline = false;
          throw new Error('offline');
        }
        let res = await fetch(f.base + u.pathname + u.search, { method: opts.method, headers, body: opts.body });
        for (const c of res.headers.getSetCookie()) {
          if (c.includes('vc_xaman_veripro_signin=')) browser.cookie = /Max-Age=0/.test(c) ? '' : c.split(';')[0];
        }
        if (browser.links && res.ok && u.pathname === '/v1/veripro/auth/xaman/start') {
          res = new Response(JSON.stringify({ ...(await res.json()), ...browser.links }), { status: res.status, headers: { 'content-type': 'application/json' } });
        }
        return res;
      })();
      pending.add(task);
      task.finally(() => pending.delete(task)).catch(() => {});
      return task;
    },
  };
  sandbox.window = sandbox;
  sandbox.window.VeriCharSafeUrl = require('./helpers/safeUrl');
  vm.runInNewContext(script, sandbox);
  const settle = async () => {
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 10));
      await Promise.allSettled([...pending]);
    }
  };
  return {
    el, calls, storage, settle,
    async click(id) { await el(id).listeners.click(); await settle(); },
    url: () => currentUrl.toString(),
  };
}

describe('VeriPro sign-in returns and origin checks', () => {
  it('sends native sign-in straight to the VeriPro app and web sign-in to the VeriPro page', async (t) => {
    const f = await fixture(t);
    const native = await f.call('POST', '/v1/veripro/auth/xaman/start', { body: { client: 'veripro-mobile' } });
    assert.equal(native.status, 201);
    assert.deepEqual(f.xaman.last().body.options.return_url, {
      app: 'veripro://xaman/return?k=portal&r=' + native.body.requestId,
    });
    assert.equal(cookieOf(native), '');

    for (const body of [undefined, {}, { client: 'web' }, { client: 'https://evil.example', returnUrl: 'https://evil.example', return_url: 'https://evil.example' }]) {
      const web = await f.call('POST', '/v1/veripro/auth/xaman/start', { body });
      assert.equal(web.status, 201);
      const expected = 'https://verichar.net/veripro?xaman=' + web.body.requestId;
      assert.deepEqual(f.xaman.last().body.options.return_url, { app: expected, web: expected });
      if (body && body.client === 'web') {
        assert.match(cookieOf(web), /HttpOnly; Path=\/; SameSite=Lax/);
      } else {
        assert.equal(cookieOf(web), '');
      }
    }
  });

  it('finishes web sign-in when Xaman returns to a new tab, including after a lost connection', async (t) => {
    const f = await fixture(t);
    const browser = { cookie: '' };
    const first = openPage(f, browser);
    await first.settle();
    await first.click('vpXamanStart');
    const start = first.calls.find((c) => c.path === '/v1/veripro/auth/xaman/start');
    assert.deepEqual(start.body, { client: 'web' });
    assert.equal(start.credentials, 'include');
    assert.ok(browser.cookie);
    for (const value of first.storage.values()) assert.equal(JSON.parse(value).requestSecret, undefined);

    const created = f.xaman.last();
    f.xaman.sign(created.uuid, f.wallet);
    const requestId = new URL(created.body.options.return_url.web).searchParams.get('xaman');

    // No cookie, missing CSRF header, or another origin cannot finish the request.
    const poll = '/v1/veripro/auth/xaman/' + requestId;
    assert.equal((await f.call('POST', poll, { body: { resume: true }, headers: { 'x-verichar-csrf': '1', origin: 'https://verichar.net' } })).status, 404);
    assert.equal((await f.call('POST', poll, { body: { resume: true }, headers: { cookie: browser.cookie, origin: 'https://verichar.net' } })).status, 404);
    assert.equal((await f.call('POST', poll, { body: { resume: true }, headers: { cookie: browser.cookie, 'x-verichar-csrf': '1', origin: 'https://evil.example' } })).status, 404);

    browser.offline = true;
    const returned = openPage(f, browser, created.body.options.return_url.web);
    await returned.settle();
    assert.equal(returned.url(), 'https://verichar.net/veripro');
    assert.equal(returned.el('tab-auth').hidden, false);
    assert.equal(returned.el('vpXamanWait').hidden, false);
    await returned.click('vpXamanCheck');
    assert.equal(returned.el('vpXamanMsg').textContent, 'Signed in with Xaman as Return Test Supplies.');
    assert.equal(browser.cookie, '');
    assert.equal(returned.storage.size, 0);
  });

  it('renders only checked Xaman links and QR codes when starting or restoring sign-in', async (t) => {
    const f = await fixture(t);
    const browser = { cookie: '' };
    const goodSign = 'https://xumm.app/sign/abc';
    const goodQr = 'https://xaman.app/sign/abc_q.png';
    const bad = [
      'javascript:void(0)', 'data:image/png;base64,AAAA', 'http://xumm.app/sign/abc',
      'https://xumm.app.example.com/sign/abc', 'https://user:pass@xumm.app/sign/abc',
      'https://user@xaman.app/sign/abc', 'https://:pass@xumm.app/sign/abc',
      'https://xumm.app:8443/sign/abc', 'https://xaman.app:80/sign/abc',
    ];
    const check = (page, sign, qr) => {
      const link = page.el('vpXamanOpen');
      const image = page.el('vpXamanQr');
      assert.equal(link.href || '', sign || '', page.el('vpXamanMsg').textContent);
      assert.equal(image.src || '', qr || '');
      assert.equal(link.hidden, !sign);
      assert.equal(image.hidden, !qr);
      assert.equal(page.el('vpXamanWait').hidden, false);
    };
    const page = openPage(f, browser);
    await page.settle();
    const cases = [[goodSign, goodQr, goodSign, goodQr]];
    cases.push([bad[0], goodQr, '', goodQr]);
    cases.push([goodSign, bad[0], goodSign, '']);
    for (const url of bad) cases.push([url, url, '', '']);
    for (const [sign, qr, expectedSign, expectedQr] of cases) {
      await page.click('vpXamanCancel');
      page.el('vpXamanOpen').href = goodSign;
      page.el('vpXamanQr').src = goodQr;
      browser.links = { signUrl: sign, qrUrl: qr };
      await page.click('vpXamanStart');
      check(page, expectedSign, expectedQr);
    }

    await page.click('vpXamanCancel');
    browser.links = null;
    await page.click('vpXamanStart');
    const created = f.xaman.last();
    const returned = openPage(f, browser, created.body.options.return_url.web);
    await returned.settle();
    check(returned, '', '');
    f.xaman.sign(created.uuid, f.wallet);
    await returned.click('vpXamanCheck');
    assert.equal(returned.el('vpXamanMsg').textContent, 'Signed in with Xaman as Return Test Supplies.');
  });

  it('requires CSRF and an allowed origin for VeriNow cookie writes', async (t) => {
    const f = await fixture(t);
    const token = createSessionToken();
    await f.portalStore.createSession({
      tokenHash: hashSessionToken(token),
      applicationId: randomUUID(),
      address: f.wallet.classicAddress,
      expiresAt: new Date(Date.now() + 3600000).toISOString(),
      authMethod: 'wallet',
    });
    const withdraw = '/v1/verinow/needs/' + randomUUID() + '/withdraw';
    const secure = { cookie: '__Host-vc_charity_session=' + token, 'x-forwarded-proto': 'https', 'x-charity-session': '1' };
    const insecure = { ...secure, cookie: 'vc_charity_session=' + token };

    for (const p of [withdraw, '/v1/verinow/auth/logout']) {
      for (const headers of [
        secure,
        { ...secure, 'x-verichar-csrf': '1', origin: 'https://evil.example' },
        { ...secure, 'x-verichar-csrf': '1' },
        { ...insecure, 'x-verichar-csrf': '1', origin: 'https://verichar.net' },
      ]) {
        const r = await f.call('POST', p, { body: {}, headers });
        assert.equal(r.status, 401, p + ' ' + JSON.stringify(r.body));
      }
    }
    const allowed = { ...secure, 'x-verichar-csrf': '1', origin: 'https://verichar.net' };
    assert.equal((await f.call('POST', withdraw, { body: {}, headers: allowed })).status, 404);
    const out = await f.call('POST', '/v1/verinow/auth/logout', { body: {}, headers: allowed });
    assert.equal(out.status, 200, JSON.stringify(out.body));
    assert.equal(await f.portalStore.getSession(hashSessionToken(token), Date.now()), null);
  });

  it('authenticates VeriPro members with Bearer tokens only', async (t) => {
    const f = await fixture(t);
    const start = await f.call('POST', '/v1/veripro/auth/xaman/start', { body: { client: 'veripro-mobile' } });
    f.xaman.sign(f.xaman.last().uuid, f.wallet);
    const done = await f.call('POST', '/v1/veripro/auth/xaman/' + start.body.requestId, { body: { requestSecret: start.body.requestSecret } });
    assert.equal(done.status, 201, JSON.stringify(done.body));
    const token = done.body.session.token;
    assert.equal((await f.call('GET', '/v1/veripro/earnings?year=2026', { headers: { 'x-charity-session': token } })).status, 401);
    assert.equal((await f.call('GET', '/v1/veripro/earnings?year=2026', { headers: { authorization: 'Bearer ' + token } })).status, 200);
  });

  it('sets Vary: Origin on every API response, including refused origins and errors', async (t) => {
    let limited = false;
    const f = await fixture(t, { rateLimiter: { check: () => ({ allowed: !limited }) } });
    const cases = [
      ['GET', '/healthz', { origin: 'https://verichar.net' }, 200],
      ['GET', '/v1/veripro/status', { origin: 'https://evil.example' }, 200],
      ['OPTIONS', '/v1/veripro/jobs', { origin: 'https://evil.example' }, 204],
      ['GET', '/v1/veripro/earnings', {}, 401],
      ['POST', '/v1/mobile/anything', { origin: 'https://verichar.net' }, null],
      ['GET', '/does-not-exist', {}, 401],
    ];
    for (const [method, p, headers, status] of cases) {
      const r = await f.call(method, p, { headers });
      if (status !== null) assert.equal(r.status, status, p);
      assert.equal(r.headers.get('vary'), 'Origin', method + ' ' + p);
      if (headers.origin === 'https://evil.example') assert.equal(r.headers.get('access-control-allow-origin'), null);
    }
    const malformed = await new Promise((resolve, reject) => {
      const u = new URL(f.base);
      http.get({ host: u.hostname, port: u.port, path: 'http://[' }, (res) => {
        res.resume();
        resolve(res);
      }).on('error', reject);
    });
    assert.equal(malformed.headers.vary, 'Origin');

    limited = true;
    const r = await f.call('GET', '/v1/veripro/status', { headers: { origin: 'https://evil.example' } });
    assert.equal(r.status, 429);
    assert.equal(r.headers.get('vary'), 'Origin');
  });
});
