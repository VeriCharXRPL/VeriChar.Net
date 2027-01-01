'use strict';

// Runs the website's link-rendering code with valid and unsafe addresses.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'verichar-account.js'), 'utf8');
const LINK_ID = '11111111-1111-4111-8111-111111111111';
const ACCOUNT_ID = '33333333-3333-4333-8333-333333333333';
const SECRET = 'a'.repeat(64);

function makeStorage(init = {}) {
  const m = new Map(Object.entries(init));
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(k, String(v)); },
    removeItem: (k) => { m.delete(k); },
    dump: () => Object.fromEntries(m),
  };
}

function makeDom() {
  const els = new Map();
  const el = (sel) => {
    if (!els.has(sel)) {
      const node = {
        sel, hidden: sel.startsWith('#link') || sel === '#securityCards' || sel === '#signinXaman', value: '', textContent: '', href: '', src: '', checked: true,
        children: [], listeners: {}, scrolled: 0, attrs: {},
        addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
        async click() { for (const fn of this.listeners.click || []) await fn({ preventDefault() {} }); },
        setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
        removeAttribute(k) { delete this.attrs[k]; this[k] = ''; },
        appendChild(c) { this.children.push(c); this.textContent += c.textContent; },
        scrollIntoView() { this.scrolled += 1; }, focus() {},
        querySelector: (s) => el(sel + ' ' + s),
      };
      els.set(sel, node);
    }
    return els.get(sel);
  };
  return { el, document: { querySelector: (s) => (s.startsWith('meta') ? null : el(s)), createElement: () => ({ className: '', textContent: '' }), body: {} } };
}

const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };

/**
 * Load the page script. api: (method, path, body) => { status, body }.
 */
async function loadPage({ search = '', local = {}, session = {}, api, signedIn = true, linked = false }) {
  const dom = makeDom();
  const localStorage = makeStorage(local);
  const sessionStorage = makeStorage(session);
  const calls = [];
  const state = { linked };
  const replaced = [];
  const winListeners = {};
  const fetch = async (url, opts = {}) => {
    const p = new URL(url).pathname;
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    calls.push({ method: opts.method || 'GET', path: p, body });
    let out;
    if (p === '/v1/account/security') {
      out = signedIn
        ? { status: 200, body: security(state.linked) }
        : { status: 401, body: { error: 'account_session_required' } };
    } else out = await api(opts.method || 'GET', p, body, state);
    return { ok: out.status >= 200 && out.status < 300, status: out.status, json: async () => out.body };
  };
  const sandbox = {
    window: { VeriCharKeyVault: vaultStub(), addEventListener: (t, fn) => { winListeners[t] = fn; } },
    document: dom.document,
    location: { hostname: 'verichar.net', pathname: '/account', search, hash: '' },
    history: { replaceState: (a, b, url) => { replaced.push(url); } },
    localStorage, sessionStorage, fetch, URLSearchParams, URL, AbortController, setTimeout, clearTimeout, setInterval: () => 1, clearInterval() {}, console,
  };
  vm.runInNewContext(SRC, sandbox, { filename: 'verichar-account.js' });
  await flush();
  return { dom, el: dom.el, localStorage, calls, replaced, state };
}

function security(linked) {
  return {
    session: { passcodeOk: true, secondFactorOk: true, expiresAt: new Date(Date.now() + 3600_000).toISOString() },
    account: { id: ACCOUNT_ID, role: 'vendor', address: linked ? 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz' : null, walletLinked: linked, signInContact: { sentTo: 'v...@proton.me' } },
    passcode: { set: true }, secondFactor: { enabled: true, required: true, recoveryCodesLeft: 8, emailAvailable: true, smsAvailable: false },
    vault: { present: false }, webauthn: { available: false, credentials: [] },
  };
}
function vaultStub() {
  return {
    createMemoryVaultSession: () => ({ attachWindowListeners() {}, lock() {}, isUnlocked: () => false, unlock() {} }),
    DEFAULT_IDLE_LOCK_MS: 600000, assertServerSafe() {}, assertWebAuthnSafe() {}, passkeySupported: () => false,
  };
}
const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

function section(page, startText, endText) {
  const html = read('web/' + page + '.html');
  const open = '<script id="vc-' + page + '">';
  const startScript = html.indexOf(open);
  assert.ok(startScript >= 0);
  const source = html.slice(startScript + open.length, html.indexOf('<\/script>', startScript));
  const start = source.indexOf(startText);
  const end = source.indexOf(endText, start + startText.length);
  assert.ok(start >= 0 && end > start, page + ': ' + startText);
  return source.slice(start, end);
}

function dom() {
  const elements = new Map();
  const $ = (sel) => {
    if (!elements.has(sel)) {
      const node = {
        hidden: false, value: '', textContent: '', innerHTML: '', href: '', src: '', checked: false,
        parentElement: { hidden: false }, about: {}, street: {}, city: {}, region: {}, postalCode: {}, areaOnly: {},
        addEventListener(type, fn) { this[type] = fn; },
        removeAttribute(k) { if (k === 'href' || k === 'src') this[k] = ''; },
        querySelectorAll() { return []; },
        insertAdjacentHTML(_where, html) { this.innerHTML += html; },
        focus() {}, scrollIntoView() {},
      };
      elements.set(sel, node);
    }
    return elements.get(sel);
  };
  return $;
}

function run(page, code, context = {}) {
  const window = { qrcode: undefined };
  const shared = path.join(ROOT, 'assets', 'verichar-safe-url.js');
  const html = read('web/' + page + '.html');
  if (html.includes('<script src="/assets/verichar-safe-url.js"') && fs.existsSync(shared)) vm.runInNewContext(read('assets/verichar-safe-url.js'), { window, URL });
  const helpers = window.VeriCharSafeUrl || {};
  const $ = dom();
  const ctx = {
    $, $$: () => [], window, URL, Date, console,
    ...helpers,
    location: { origin: 'https://verichar.net' },
    document: { title: '', visibilityState: 'visible' },
    esc: (v) => String(v == null ? '' : v).split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;').split('"').join('&quot;'),
    setInterval: () => 1, clearInterval() {}, setTimeout() {}, clearTimeout() {},
    ...context,
  };
  vm.createContext(ctx);
  vm.runInContext(code, ctx, { filename: page + '.html' });
  return ctx;
}

const anchors = (html) => Array.from(String(html).matchAll(/<a [^>]*href="([^"]*)"/g), (m) => m[1]);
const unsafe = ['javascript:void(0)', ' JaVaScRiPt:void(0)', 'data:text/html,hello', 'http://example.com/', '//example.com/', 'https://user:pass@example.com/'];

test('account sign-in, reset and wallet linking show only checked Xaman links and QR codes', async () => {
  const cases = [
    ['https://xumm.app/sign/abc', 'https://xumm.app/sign/abc_q.png', true, true],
    ['https://xaman.app/sign/abc', 'https://xaman.app/sign/abc_q.png', true, true],
    ['javascript:void(0)', 'https://xumm.app/sign/abc_q.png', false, true],
    ['https://xumm.app/sign/abc', 'https://example.com/qr.png', true, false],
    ['https://xumm.app.example.com/sign', 'data:image/png;base64,AAAA', false, false],
  ];
  for (const flow of [
    { action: '#signinStart', endpoint: '/v1/account/signin/challenge', link: '#xamanLink', qr: '#xamanQr' },
    { action: '#resetStart', endpoint: '/v1/account/reset/challenge', link: '#xamanLink', qr: '#xamanQr' },
    { action: '#linkStart', endpoint: '/v1/account/wallet/link/challenge', link: '#linkXamanLink', qr: '#linkQr' },
  ]) {
    let current = cases[0];
    const page = await loadPage({
      api: async (_method, p) => {
        if (p === flow.endpoint) return { status: 201, body: { challengeId: LINK_ID, requestSecret: SECRET, expiresAt: new Date(Date.now() + 300000).toISOString(), xaman: { signUrl: current[0], qrUrl: current[1] } } };
        return { status: 404, body: {} };
      },
    });
    page.el('#address').value = security(true).account.address;
    page.el('#role').value = 'vendor';
    page.el('#resetConfirm').checked = true;
    for (current of cases) {
      const before = page.calls.length;
      await page.el(flow.action).click();
      await flush();
      assert.ok(page.calls.slice(before).some((c) => c.path.endsWith('/challenge')), flow.action + ' starts a challenge');
      const link = page.el(flow.link);
      const qr = page.el(flow.qr);
      assert.equal(link.href || '', current[2] ? current[0] : '', flow.action + ' ' + current[0]);
      assert.equal(qr.src || '', current[3] ? current[1] : '', flow.action + ' ' + current[1]);
      if (!current[2]) assert.equal(link.hidden, true);
      if (!current[3]) assert.equal(qr.hidden, true);
    }
  }
});

test('charity portal shows only checked Xaman links and keeps the new-tab return flow', () => {
  const code = [
    'let xamanTimer = null, xamanRetryTimer = null, xamanPollTimer = null, xamanSocket = null, xamanWatchGen = 0, xamanResumeWatch = null, finalizing = false;',
    section('charity', '  function showXamanWait(x) {', "  $('#xamanForm').addEventListener('submit'"),
  ].join('\n');
  const ctx = run('charity', code, { showMsg() {}, stopXaman() {}, finalizeXaman() {}, ERRORS: {} });
  const expiresAt = new Date(Date.now() + 300000).toISOString();
  const check = (x) => {
    ctx.showXamanWait({ ...x, expiresAt });
    return {
      link: ctx.$('#xamanOpen').href || '', qr: ctx.$('#xamanQr').src || '',
      linkHidden: ctx.$('#xamanOpen').hidden, qrHidden: ctx.$('#xamanQr').hidden,
    };
  };
  const good = { signUrl: 'https://xumm.app/sign/abc', qrUrl: 'https://xumm.app/sign/abc_q.png' };
  assert.deepEqual(check(good), { link: good.signUrl, qr: good.qrUrl, linkHidden: false, qrHidden: false });
  assert.deepEqual(check({ signUrl: 'javascript:void(0)', qrUrl: good.qrUrl }), { link: '', qr: good.qrUrl, linkHidden: true, qrHidden: false });
  assert.deepEqual(check({ signUrl: good.signUrl, qrUrl: 'https://example.com/qr.png' }), { link: good.signUrl, qr: '', linkHidden: false, qrHidden: true });
  assert.deepEqual(check({}), { link: '', qr: '', linkHidden: true, qrHidden: true });
  assert.deepEqual(check(good), { link: good.signUrl, qr: good.qrUrl, linkHidden: false, qrHidden: false });
});

test('charity public-page link stays on this site', () => {
  const code = section('charity', '  function isSafeBioPath(bioPath) {', "  $('#bioAreaOnly').addEventListener");
  const ctx = run('charity', code, { renderBioShare() {} });
  const render = (bioPagePath) => {
    ctx.charity = { bio: { city: 'Austin' }, publicDirectory: true, bioPagePath };
    ctx.renderBio();
    return { href: ctx.$('#bioOpen').href || '', hidden: ctx.$('#bioOpen').hidden };
  };
  assert.deepEqual(render('/donate?charity=abc'), { href: '/donate?charity=abc', hidden: false });
  assert.deepEqual(render(null), { href: '/donate', hidden: false });
  for (const bad of ['//example.com/donate', 'https://example.com/', 'javascript:void(0)', 'donate', '/' + String.fromCharCode(92) + 'example.com/', '/' + String.fromCharCode(10) + '/example.com/', 42]) {
    assert.deepEqual(render(bad), { href: '', hidden: true }, String(bad));
  }
  assert.deepEqual(render('/donate?charity=abc'), { href: '/donate?charity=abc', hidden: false });
});

test('charity QR code is drawn only for a page on this site', () => {
  const html = read('web/charity.html');
  const start = html.indexOf('  function isSafeBioPath(bioPath) {') >= 0
    ? '  function isSafeBioPath(bioPath) {' : '  function bioStreetToggle() {';
  const code = [
    section('charity', start, "  $('#bioAreaOnly').addEventListener"),
    section('charity', '  function qrSvg(text) {', "  $('#secRecheck').addEventListener"),
  ].join('\n');
  const drawn = [];
  const window = { qrcode: () => ({ addData(text) { drawn.push(text); }, make() {}, createSvgTag() { return '<svg></svg>'; } }) };
  const ctx = run('charity', code, { window });
  const render = (bioPagePath) => {
    ctx.charity = { bio: { city: 'Austin', areaOnly: true }, publicDirectory: true, bioPagePath };
    ctx.renderBioShare();
    return ctx.$('#bioShare').innerHTML;
  };
  assert.ok(render('/donate?charity=abc').includes('<svg>'));
  assert.deepEqual(drawn, ['https://verichar.net/donate?charity=abc']);
  for (const bad of ['https://example.com/', '//example.com/donate', 'https://verichar.net/donate', 'javascript:void(0)', 'donate', '/' + String.fromCharCode(92) + 'example.com/', '/' + String.fromCharCode(10) + '/example.com/', 42, null]) {
    drawn.length = 0;
    const html = render(bad);
    assert.deepEqual(drawn, [], String(bad));
    assert.equal(html.includes('<svg>'), false, String(bad));
    assert.deepEqual(anchors(html), ['https://www.google.com/maps/search/?api=1&amp;query=Austin'], String(bad));
  }
  assert.ok(render('/donate?charity=abc').includes('<svg>'));
});

const donationCode = section('donate', '  let needs = [];', "  let giving =") + '\n' + section('donate', '  async function openBio(id) {', "  $('#bioBack').addEventListener");

test('donation charity page renders only HTTPS map and website links', async () => {
  let charity;
  const ctx = run('donate', donationCode, {
    api: async () => ({ ok: true, body: { charity } }),
    qrSvg: () => '', showMsg() {}, loadNeeds: async () => {}, needCard: () => '',
  });
  const render = async (mapsUrl, website) => {
    charity = { id: 'abc', name: 'Test charity', pagePath: '/donate?charity=abc', mapsUrl, website, location: { place: 'Austin' } };
    await ctx.openBio('abc');
    return anchors(ctx.$('#bioBody').innerHTML);
  };
  assert.deepEqual(await render('https://www.google.com/maps/search/?api=1&query=Austin', 'https://charity.example.org/'),
    ['https://charity.example.org/', 'https://www.google.com/maps/search/?api=1&amp;query=Austin']);
  for (const bad of unsafe) {
    assert.deepEqual(await render(bad, 'https://charity.example.org/'), ['https://charity.example.org/'], 'map: ' + bad);
    assert.deepEqual(await render('https://www.google.com/maps/', bad), ['https://www.google.com/maps/'], 'website: ' + bad);
  }
  assert.deepEqual(await render(null, ''), []);
});

test('vendor gift search renders only HTTPS transaction links', async () => {
  let body;
  const code = section('vendor', "  $('#findGifts').addEventListener('click'", "  $('#linkForm').addEventListener");
  const ctx = run('vendor', code, {
    api: async () => ({ ok: true, body }),
    needId: 'need', view: null, ERRORS: {},
    giftAmt: () => '1 XRP', short: (v) => v, fmtDateTime: () => 'later', errorText: () => '',
    showMsg(el) { el.innerHTML = ''; },
  });
  const good = 'https://testnet.xrpl.org/transactions/ABC';
  const gift = (url) => ({ owner: 'rOwner', sequence: 1, amountDrops: '1000000', createTxUrl: url, reason: 'other' });
  ctx.$('#findGifts');
  for (const url of [good, ...unsafe, null]) {
    for (const withCandidates of [true, false]) {
      body = { candidates: withCandidates ? [gift(url)] : [], refused: [gift(url)] };
      await ctx.$('#findGifts').click();
      const expected = url === good ? (withCandidates ? [good, good] : [good]) : [];
      assert.deepEqual(anchors(ctx.$('#candidates').innerHTML), expected, String(url));
      if (withCandidates) assert.ok(ctx.$('#candidates').innerHTML.includes('Use this gift'));
    }
  }
});

test('account and charity reject Xaman links with credentials or non-default ports', async () => {
  const code = [
    'let xamanTimer = null, xamanRetryTimer = null, xamanPollTimer = null, xamanSocket = null, xamanWatchGen = 0, xamanResumeWatch = null, finalizing = false;',
    section('charity', '  function showXamanWait(x) {', "  $('#xamanForm').addEventListener('submit'"),
  ].join('\n');
  const charity = run('charity', code, { showMsg() {}, stopXaman() {}, finalizeXaman() {}, ERRORS: {} });
  let current;
  const account = await loadPage({
    api: async (_method, p) => {
      if (p === '/v1/account/signin/challenge') {
        return { status: 201, body: { challengeId: LINK_ID, requestSecret: SECRET, expiresAt: new Date(Date.now() + 300000).toISOString(), xaman: { signUrl: current[0], qrUrl: current[1] } } };
      }
      return { status: 404, body: {} };
    },
  });
  account.el('#address').value = security(true).account.address;
  account.el('#role').value = 'vendor';
  const good = ['https://xumm.app/sign/abc', 'https://xumm.app/sign/abc_q.png'];
  const check = async (signUrl, qrUrl, expectedSign, expectedQr) => {
    current = [signUrl, qrUrl];
    await account.el('#signinStart').click();
    await flush();
    charity.showXamanWait({ signUrl, qrUrl, expiresAt: new Date(Date.now() + 300000).toISOString() });
    for (const [name, link, qr] of [
      ['account', account.el('#xamanLink'), account.el('#xamanQr')],
      ['charity', charity.$('#xamanOpen'), charity.$('#xamanQr')],
    ]) {
      assert.equal(link.href || '', expectedSign, name + ' link ' + signUrl);
      assert.equal(qr.src || '', expectedQr, name + ' QR ' + qrUrl);
      assert.equal(link.hidden, !expectedSign, name + ' link ' + signUrl);
      assert.equal(qr.hidden, !expectedQr, name + ' QR ' + qrUrl);
    }
  };
  for (const host of ['xumm.app', 'xaman.app']) {
    for (const authority of ['user:pass@' + host, 'user@' + host, ':pass@' + host, host + ':8443', host + ':80', 'user:pass@' + host + ':8443']) {
      const bad = 'https://' + authority + '/sign/abc';
      await check(...good, ...good);
      await check(bad, good[1], '', good[1]);
      await check(good[0], bad, good[0], '');
    }
    await check('https://' + host + ':443/sign/abc', 'https://' + host + ':443/sign/abc_q.png',
      'https://' + host + '/sign/abc', 'https://' + host + '/sign/abc_q.png');
  }
});
