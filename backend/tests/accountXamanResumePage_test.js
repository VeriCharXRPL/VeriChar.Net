'use strict';

// /account page script (assets/verichar-account.js): returning from Xaman on a phone browser.
// Runs the real page script in a small fake DOM + fake API, then "reloads" it (same-tab reload)
// or starts it with empty tab storage (new tab) and checks that a signed link / sign-in finishes
// by itself, an unsigned one restores "Open Xaman" + "I've signed", and the stored marker holds
// no secret.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'verichar-account.js'), 'utf8');
const LINK_ID = '11111111-1111-4111-8111-111111111111';
const SIGNIN_ID = '22222222-2222-4222-8222-222222222222';
const ACCOUNT_ID = '33333333-3333-4333-8333-333333333333';
const SECRET = 'a'.repeat(64);
const KEY = 'verichar.pendingXaman.v1';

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
    DEFAULT_IDLE_LOCK_MS: 600000, assertServerSafe() {}, assertWebAuthnSafe() {}, passkeySupported: () => false,
  };
}
const marker = (extra = {}) => JSON.stringify({
  kind: 'link', challengeId: LINK_ID, accountId: ACCOUNT_ID, address: 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz',
  expiresAt: new Date(Date.now() + 4 * 60_000).toISOString(), savedAt: Date.now(),
  signUrl: 'https://xumm.app/sign/abc', qrUrl: 'https://xumm.app/sign/abc_q.png', ...extra,
});

describe('/account: back from Xaman on a phone browser', () => {
  it('starting a Xaman link stores only non-secret pending details in localStorage', async () => {
    const page = await loadPage({
      api: async (m, p) => {
        if (p === '/v1/account/wallet/link/challenge') return { status: 201, body: { challengeId: LINK_ID, requestSecret: SECRET, expiresAt: new Date(Date.now() + 300_000).toISOString(), xaman: { signUrl: 'https://xumm.app/sign/abc', qrUrl: 'https://xumm.app/sign/abc_q.png' } } };
        return { status: 404, body: {} };
      },
    });
    page.el('#linkAddress').value = 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz';
    await page.el('#linkStart').click();
    await flush();
    const stored = page.localStorage.getItem(KEY);
    assert.ok(stored, 'pending marker stored');
    const p = JSON.parse(stored);
    assert.equal(p.kind, 'link');
    assert.equal(p.challengeId, LINK_ID);
    assert.equal(p.accountId, ACCOUNT_ID);
    assert.ok(!stored.includes(SECRET), 'request secret never stored');
    assert.deepEqual(Object.keys(p).sort(), ['accountId', 'address', 'challengeId', 'expiresAt', 'kind', 'qrUrl', 'savedAt', 'signUrl']);
  });

  it('same-tab reload after signing in Xaman: finishes the link, clears the marker, shows confirmation', async () => {
    const page = await loadPage({
      search: '?xaman=link&challenge=' + LINK_ID,
      local: { [KEY]: marker() },
      api: async (m, p, body, state) => {
        if (p === '/v1/account/wallet/link/finish') {
          assert.deepEqual(body, { challengeId: LINK_ID }, 'finish sends only the challenge id');
          state.linked = true;
          return { status: 200, body: { linked: true } };
        }
        return { status: 404, body: {} };
      },
    });
    assert.ok(page.calls.some((c) => c.path === '/v1/account/wallet/link/finish'));
    assert.equal(page.localStorage.getItem(KEY), null, 'marker cleared');
    assert.equal(page.el('#stLink').textContent, 'Linked');
    assert.match(page.el('#linkDoneMsg').textContent, /Signing account linked\./);
    assert.ok(page.el('#stLink').scrolled > 0, 'scrolled to the result');
    assert.deepEqual(page.replaced, ['/account']);
  });

  it('new tab opened by Xaman (no tab storage, marker shared in localStorage): finishes the link', async () => {
    const page = await loadPage({
      search: '?xaman=link&challenge=' + LINK_ID,
      local: { [KEY]: marker() },
      session: {},
      api: async (m, p, body, state) => {
        if (p === '/v1/account/wallet/link/finish') { state.linked = true; return { status: 200, body: { linked: true } }; }
        return { status: 404, body: {} };
      },
    });
    assert.equal(page.el('#stLink').textContent, 'Linked');
    assert.equal(page.localStorage.getItem(KEY), null);
  });

  it('new tab with localStorage unavailable: the return URL alone finishes the signed link', async () => {
    const page = await loadPage({
      search: '?xaman=link&challenge=' + LINK_ID,
      api: async (m, p, body, state) => {
        if (p === '/v1/account/wallet/link/finish') { assert.equal(body.challengeId, LINK_ID); state.linked = true; return { status: 200, body: { linked: true } }; }
        return { status: 404, body: {} };
      },
    });
    assert.equal(page.el('#stLink').textContent, 'Linked');
  });

  it('came back before signing: restores Open Xaman + I’ve signed without asking for the passcode again', async () => {
    const page = await loadPage({
      search: '?xaman=link&challenge=' + LINK_ID,
      local: { [KEY]: marker() },
      api: async (m, p) => (p === '/v1/account/wallet/link/finish' ? { status: 202, body: { state: 'waiting_for_signature' } } : { status: 404, body: {} }),
    });
    assert.equal(page.el('#linkXaman').hidden, false);
    assert.equal(page.el('#linkXamanLink').href, 'https://xumm.app/sign/abc');
    assert.equal(page.el('#linkStepUp').hidden, true);
    assert.equal(page.el('#linkAddress').value, 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz');
    assert.ok(page.localStorage.getItem(KEY), 'marker kept while waiting');
    assert.match(page.el('#linkMsg').textContent, /I’ve signed/);
  });

  it('expired marker is removed and nothing is finished', async () => {
    const page = await loadPage({
      local: { [KEY]: marker({ expiresAt: new Date(Date.now() - 1000).toISOString() }) },
      api: async () => ({ status: 500, body: {} }),
    });
    assert.equal(page.localStorage.getItem(KEY), null);
    assert.ok(!page.calls.some((c) => c.path === '/v1/account/wallet/link/finish'));
  });

  it('marker for a different account is ignored and cleared', async () => {
    const page = await loadPage({
      local: { [KEY]: marker({ accountId: '44444444-4444-4444-8444-444444444444' }) },
      api: async () => ({ status: 500, body: {} }),
    });
    assert.equal(page.localStorage.getItem(KEY), null);
    assert.ok(!page.calls.some((c) => c.path === '/v1/account/wallet/link/finish'));
  });

  it('sign out clears the pending marker', async () => {
    const page = await loadPage({
      local: { [KEY]: marker() },
      api: async (m, p) => (p === '/v1/account/wallet/link/finish' ? { status: 202, body: { state: 'waiting_for_signature' } } : { status: 200, body: {} }),
    });
    assert.ok(page.localStorage.getItem(KEY));
    await page.el('#logout').click();
    await flush();
    assert.equal(page.localStorage.getItem(KEY), null);
  });

  it('wallet sign-in: reload after Xaman signed finishes with the challenge id only (resume cookie)', async () => {
    const page = await loadPage({
      signedIn: false,
      search: '?xaman=signin&challenge=' + SIGNIN_ID,
      local: { [KEY]: marker({ kind: 'signin', challengeId: SIGNIN_ID, accountId: null, address: null }) },
      api: async (m, p, body) => {
        if (p === '/v1/account/signin/finish') {
          assert.deepEqual(body, { challengeId: SIGNIN_ID });
          return { status: 201, body: { expiresAt: new Date(Date.now() + 3600_000).toISOString() } };
        }
        return { status: 404, body: {} };
      },
    });
    assert.ok(page.calls.some((c) => c.path === '/v1/account/signin/finish'));
    assert.equal(page.localStorage.getItem(KEY), null);
  });

  it('wallet sign-in: back before signing restores the Xaman sign-in buttons', async () => {
    const page = await loadPage({
      signedIn: false,
      local: { [KEY]: marker({ kind: 'signin', challengeId: SIGNIN_ID, accountId: null, address: null }) },
      api: async (m, p) => (p === '/v1/account/signin/finish' ? { status: 202, body: { state: 'waiting_for_signature' } } : { status: 404, body: {} }),
    });
    assert.equal(page.el('#signinXaman').hidden, false);
    assert.equal(page.el('#xamanLink').href, 'https://xumm.app/sign/abc');
  });
  for (const kind of ['signin', 'reset']) {
    it(kind + ': cancelled, expired and already finished returns stop without another request or redirect', async () => {
      for (const [status, error] of [[409, 'signature_declined'], [410, 'challenge_expired'], [400, 'invalid_request']]) {
        const page = await loadPage({
          signedIn: false,
          search: '?xaman=' + kind + '&challenge=' + SIGNIN_ID,
          local: { [KEY]: marker({ kind, challengeId: SIGNIN_ID, accountId: null, address: null, expiresAt: new Date(Date.now() - 60000).toISOString() }) },
          api: async (m, p) => (p === '/v1/account/' + kind + '/finish' ? { status, body: { error } } : { status: 404, body: {} }),
        });
        const finishes = page.calls.filter((c) => c.path.endsWith('/finish'));
        assert.equal(finishes.length, 1);
        assert.equal(finishes[0].path, '/v1/account/' + kind + '/finish');
        assert.equal(page.calls.some((c) => c.path.endsWith('/challenge')), false, 'does not restart sign-in');
        assert.equal(page.localStorage.getItem(KEY), null);
        assert.deepEqual(page.replaced, ['/account']);
        assert.equal(page.location, undefined);
        const reloaded = await loadPage({ signedIn: false, local: page.localStorage.dump(), api: async () => ({ status: 500, body: {} }) });
        assert.equal(reloaded.calls.some((c) => c.path.endsWith('/finish') || c.path.endsWith('/challenge')), false);
      }
    });
  }

});
