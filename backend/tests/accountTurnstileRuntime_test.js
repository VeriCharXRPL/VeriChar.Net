'use strict';

// Executes the /account page script: a security-check script that fails to load is retried
// on the next Send my code click, and no code request is sent without a security-check token.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const SRC = fs.readFileSync(path.join(ROOT, 'assets', 'verichar-account.js'), 'utf8');
const HTML = fs.readFileSync(path.join(ROOT, 'web', 'account.html'), 'utf8');
const UNAVAILABLE = 'The security check is unavailable right now. Please try again in a minute.';

const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };

function storage() {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(k, String(v)); },
    removeItem: (k) => { m.delete(k); },
  };
}

async function load() {
  const elements = new Map();
  const scripts = [];
  const calls = [];
  let widget = null;
  let renders = 0;
  let resets = 0;

  const el = (sel) => {
    if (!elements.has(sel)) {
      elements.set(sel, {
        hidden: false, value: '', textContent: '', children: [], listeners: {}, attrs: {},
        addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
        async click() { for (const fn of this.listeners.click || []) await fn({ preventDefault() {} }); await flush(); },
        setAttribute(k, v) { this.attrs[k] = v; },
        getAttribute(k) { return this.attrs[k]; },
        appendChild(c) { this.children.push(c); this.textContent += c.textContent; },
        scrollIntoView() {}, focus() {},
        querySelector: (s) => el(sel + ' ' + s),
      });
    }
    return elements.get(sel);
  };
  const siteKey = /<meta name="turnstile-site-key" content="([^"]+)">/.exec(HTML)[1];
  const window = { addEventListener() {} };
  window.VeriCharKeyVault = {
    createMemoryVaultSession: () => ({ attachWindowListeners() {}, lock() {}, isUnlocked: () => false, unlock() {} }),
    DEFAULT_IDLE_LOCK_MS: 600000, assertServerSafe() {}, assertWebAuthnSafe() {}, passkeySupported: () => false,
  };
  const document = {
    querySelector(s) {
      if (s === 'meta[name="turnstile-site-key"]') return { content: siteKey };
      if (s.startsWith('meta')) return null;
      return el(s);
    },
    createElement(tag) {
      return {
        tagName: tag, className: '', textContent: '',
        remove() { const i = scripts.indexOf(this); if (i >= 0) scripts.splice(i, 1); },
      };
    },
    head: { append(node) { scripts.push(node); } },
    body: {},
  };
  const appended = [];
  const append = document.head.append;
  document.head.append = (node) => { appended.push(node); append(node); };

  const fetch = async (url, opts = {}) => {
    const p = new URL(url).pathname;
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    calls.push({ method: opts.method || 'GET', path: p, body, headers: { ...opts.headers } });
    let status = 401;
    let out = { error: 'account_session_required' };
    if (p === '/v1/account/contact/start') {
      status = 202;
      out = { challengeId: 'challenge', sentTo: 'a***@example.com' };
    }
    return { ok: status >= 200 && status < 300, status, json: async () => out };
  };
  const loadTimers = new Map();
  let nextTimer = 1;
  const sandbox = {
    window, document, fetch, URL, URLSearchParams, AbortController, console,
    location: { hostname: 'verichar.net', pathname: '/account', search: '', hash: '' },
    history: { replaceState() {} },
    localStorage: storage(), sessionStorage: storage(),
    setTimeout(fn, ms) {
      if (ms === 12000) { const id = nextTimer++; loadTimers.set(id, fn); return id; }
      const t = setTimeout(fn, ms); t.unref(); return t;
    },
    clearTimeout(t) { if (!loadTimers.delete(t)) clearTimeout(t); },
  };
  el('#contactMethod').value = 'email';
  el('#role').value = 'charity';
  el('#contactValue').value = 'person@example.com';
  vm.runInNewContext(SRC, sandbox, { filename: 'verichar-account.js' });
  await flush();

  return {
    el, appended, scripts, loadTimers,
    timeout() { for (const [id, fn] of Array.from(loadTimers)) { loadTimers.delete(id); fn(); } },
    sends: () => calls.filter((c) => c.path === '/v1/account/contact/start'),
    failScript() { appended[appended.length - 1].onerror(); },
    loadScript() {
      window.turnstile = {
        render(selector, options) { renders++; widget = options; return 'widget-' + renders; },
        reset() { resets++; },
      };
      appended[appended.length - 1].onload();
    },
    token(t) { widget.callback(t); },
    expire() { widget['expired-callback'](); },
    renders: () => renders,
    resets: () => resets,
  };
}

describe('/account security check runtime', () => {
  it('load failure shows the existing message, sends nothing, keeps the email, and retries', async () => {
    const p = await load();
    assert.equal(p.appended.length, 1);
    p.failScript();
    await p.el('#contactStart').click();
    assert.equal(p.sends().length, 0);
    assert.equal(p.el('#signinMsg').textContent, UNAVAILABLE);
    assert.equal(p.el('#contactValue').value, 'person@example.com');
    assert.equal(p.appended.length, 2);
    assert.equal(p.appended[1].src, 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit');

    // Another click while the retry is loading does not add a duplicate script or send a request.
    await p.el('#contactStart').click();
    assert.equal(p.appended.length, 2);
    assert.equal(p.sends().length, 0);

    p.failScript();
    await p.el('#contactStart').click();
    assert.equal(p.appended.length, 3);
    assert.equal(p.sends().length, 0);

    p.loadScript();
    p.token('challenge-token');
    await p.el('#contactStart').click();
    assert.equal(p.sends().length, 1);
    assert.deepEqual(p.sends()[0].body, {
      role: 'charity', method: 'email', email: 'person@example.com', challengeToken: 'challenge-token',
    });
    assert.equal(p.sends()[0].headers['x-verichar-csrf'], '1');
    assert.equal(p.resets(), 1);
    assert.equal(p.renders(), 1);
  });

  it('an expired token sends nothing and leaves the email in place', async () => {
    const p = await load();
    p.loadScript();
    p.token('challenge-token');
    p.expire();
    await p.el('#contactStart').click();
    assert.equal(p.sends().length, 0);
    assert.equal(p.el('#signinMsg').textContent, UNAVAILABLE);
    assert.equal(p.el('#contactValue').value, 'person@example.com');
  });

  it('a valid token sends the code request once', async () => {
    const p = await load();
    p.loadScript();
    p.token('valid-token');
    await p.el('#contactStart').click();
    assert.equal(p.sends().length, 1);
    assert.equal(p.sends()[0].body.challengeToken, 'valid-token');
    assert.equal(p.el('#contactStep2').hidden, false);
  });

  it('a hung or silently blocked script times out after 12 seconds and the next click retries', async () => {
    const p = await load();
    assert.equal(p.appended.length, 1);
    assert.equal(p.loadTimers.size, 1);
    await p.el('#contactStart').click();
    assert.equal(p.appended.length, 1);
    assert.equal(p.sends().length, 0);

    const stale = p.appended[0];
    p.timeout();
    assert.equal(p.scripts.length, 0);
    await p.el('#contactStart').click();
    assert.equal(p.appended.length, 2);
    assert.equal(p.scripts.length, 1);
    assert.equal(p.sends().length, 0);
    assert.equal(p.el('#signinMsg').textContent, UNAVAILABLE);
    assert.equal(p.el('#contactValue').value, 'person@example.com');

    // Late events from the removed script do not disturb the retry.
    stale.onload();
    stale.onerror();
    p.loadScript();
    assert.equal(p.renders(), 1);
    assert.equal(p.loadTimers.size, 0);
    p.token('recovered-token');
    await p.el('#contactStart').click();
    assert.equal(p.sends().length, 1);
    assert.equal(p.sends()[0].body.challengeToken, 'recovered-token');
  });

  it('double tapping Send my code sends only one request', async () => {
    const p = await load();
    p.loadScript();
    p.token('valid-token');
    const first = p.el('#contactStart').click();
    const second = p.el('#contactStart').click();
    await Promise.all([first, second]);
    assert.equal(p.sends().length, 1);
  });
});
