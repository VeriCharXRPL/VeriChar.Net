'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'verichar-account.js'), 'utf8');
const ACCOUNT_ID = '33333333-3333-4333-8333-333333333333';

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
    localStorage, sessionStorage, fetch, URLSearchParams, URL, AbortController, setTimeout, clearTimeout, console,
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
    deriveSecrets: async () => ({ authVerifier: 'verifier' }),
    DEFAULT_IDLE_LOCK_MS: 600000, assertServerSafe() {}, assertWebAuthnSafe() {}, passkeySupported: () => false,
  };
}
it('account page explains why an open escrow blocks deletion and keeps other errors unchanged', async () => {
  let response = { status: 409, body: { error: 'active_escrow_pending' } };
  const page = await loadPage({
    api: async (method, p) => {
      if (p === '/v1/account/passcode/kdf') return { status: 200, body: { kdf: {} } };
      if (p === '/v1/account/delete') return response;
      return { status: 404, body: {} };
    },
  });
  const attempt = async () => {
    page.el('#deleteConfirm').value = 'DELETE';
    page.el('#deletePass').value = 'passcode';
    await page.el('#deleteBtn').click();
    await flush();
    return page.el('#deleteMsg').textContent;
  };
  assert.equal(await attempt(), 'You can delete your account once your open jobs are paid out or refunded.');
  assert.equal(page.calls.filter((c) => c.path === '/v1/account/delete').length, 1);
  assert.ok(!page.el('#signinMsg').textContent.includes('account was deleted'));

  response = { status: 403, body: { error: 'passcode_incorrect' } };
  assert.equal(await attempt(), 'That passcode is not right.');
  response = { status: 500, body: { error: 'internal_error' } };
  assert.equal(await attempt(), 'Request failed (internal_error).');
  assert.equal(page.calls.filter((c) => c.path === '/v1/account/delete').length, 3);
});
