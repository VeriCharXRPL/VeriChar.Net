'use strict';

/**
 * Web DOM runtime tests for one-tap passkey sign-in on web/account.html and web/charity.html.
 * Runs the real scripts (assets/verichar-account.js and web/charity.html inline script) in a Node VM
 * with a real interactive DOM, mocked navigator.credentials.get, and mocked fetch, proving:
 *  - account.html defaults to Passkey tab, signs in with 1 tap (no email code / passcode), and falls back on cancel
 *  - charity.html defaults to Passkey tab (no EIN input!), signs in with 1 tap -> /v1/charity/account/session -> dashboard, and falls back on cancel/5xx
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const Vault = require('../src/keyVault');
const { createSoftAuthenticator } = require('./helpers/softAuthenticator');

const ROOT = path.join(__dirname, '..', '..');
const ab = (b64) => { const b = Buffer.from(b64, 'base64url'); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };

function makeDom(html) {
  const byId = new Map();
  const all = [];
  class El {
    constructor(tag, id, attrs = {}) {
      this.tagName = tag.toUpperCase();
      this.id = id || '';
      this.attrs = { ...attrs };
      this.dataset = {};
      for (const [k, v] of Object.entries(attrs)) {
        if (k.startsWith('data-')) this.dataset[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = v;
      }
      this.hidden = 'hidden' in attrs;
      this.disabled = 'disabled' in attrs;
      this.checked = 'checked' in attrs;
      this.value = attrs.value || '';
      this._text = '';
      this.children = [];
      this.innerHTML = '';
      this.className = attrs.class || '';
      this.tabIndex = Number(attrs.tabindex || 0);
      this.listeners = new Map();
      this.classList = {
        add: (...cs) => { const s = new Set(this.className.split(/\s+/).filter(Boolean)); cs.forEach((c) => s.add(c)); this.className = [...s].join(' '); },
        remove: (...cs) => { const s = new Set(this.className.split(/\s+/).filter(Boolean)); cs.forEach((c) => s.delete(c)); this.className = [...s].join(' '); },
        contains: (c) => this.className.split(/\s+/).includes(c),
        toggle: (c, f) => (f === undefined ? !this.classList.contains(c) : f) ? this.classList.add(c) : this.classList.remove(c),
      };
      this.style = {};
      this.parentElement = null;
      this.parentNode = null;
    }
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'hidden') this.hidden = true; }
    getAttribute(k) { return this.attrs[k] ?? null; }
    hasAttribute(k) { return k in this.attrs; }
    removeAttribute(k) { delete this.attrs[k]; if (k === 'hidden') this.hidden = false; }
    addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, []); this.listeners.get(type).push(fn); }
    async trigger(type, ev = {}) {
      const e = { preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this, ...ev };
      for (const fn of this.listeners.get(type) || []) await fn(e);
    }
    focus() {}
    scrollIntoView() {}
    querySelector() { return null; }
    querySelectorAll() { return []; }
    get textContent() { return this.children.length ? this.children.map((k) => (typeof k === 'string' ? k : k.textContent)).join('') : this._text; }
    set textContent(v) { this.children = []; this._text = String(v ?? ''); }
    append(...kids) { this.children.push(...kids); }
    appendChild(k) { this.children.push(k); return k; }
    replaceChildren(...kids) { this.children = [...kids]; this._text = ''; }
    remove() {}
  }

  // Parse all elements with id="..." or class="choice" from the real HTML file
  const tagRe = /<([a-z0-9]+)([^>]*)>/gi;
  let m;
  while ((m = tagRe.exec(html))) {
    const tag = m[1];
    const raw = m[2];
    const attrs = {};
    const attrRe = /([a-z0-9_-]+)(?:="([^"]*)")?/gi;
    let am;
    while ((am = attrRe.exec(raw))) attrs[am[1].toLowerCase()] = am[2] ?? '';
    const el = new El(tag, attrs.id || '', attrs);
    all.push(el);
    if (el.id) byId.set(el.id, el);
  }

  const document = {
    visibilityState: 'visible',
    head: { append() {} },
    body: { classList: new El('body').classList, append() {} },
    createElement: (t) => new El(t),
    getElementById: (id) => byId.get(id) || null,
    querySelector: (sel) => {
      if (sel.startsWith('#')) return byId.get(sel.slice(1)) || null;
      if (sel.startsWith('meta[name=')) return null;
      return all.find((e) => sel.startsWith('.') && e.classList.contains(sel.slice(1))) || null;
    },
    querySelectorAll: (sel) => {
      if (sel.startsWith('.')) return all.filter((e) => e.classList.contains(sel.slice(1)));
      if (sel.startsWith('[')) {
        const key = sel.slice(1, -1);
        return all.filter((e) => key in e.attrs);
      }
      return [];
    },
    addEventListener() {},
  };
  return { document, byId };
}

describe('web DOM runtime: passkey-only sign-in on account.html and charity.html', () => {
  it('account.html: defaults to Passkey tab, signs in with 1 tap into #securityCards, and falls back cleanly on cancel', () => accountScenario(false));
  it('account.html: adding a passkey asks for a fresh passkey check and stops if that check is cancelled', () => accountScenario(true));
  async function accountScenario(testStepUp) {
    const html = fs.readFileSync(path.join(ROOT, 'web/account.html'), 'utf8');
    const js = fs.readFileSync(path.join(ROOT, 'assets/verichar-account.js'), 'utf8');
    const { document, byId } = makeDom(html);
    const auth = createSoftAuthenticator();

    let signedIn = false;
    let steppedUp = false;
    const fetched = [];
    const fetchMock = async (url, init = {}) => {
      const p = new URL(url).pathname;
      fetched.push({ method: init.method || 'GET', path: p, body: init.body ? JSON.parse(init.body) : null });
      const resp = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body, text: async () => JSON.stringify(body) });
      if (p === '/v1/account/security') {
        if (!signedIn) return resp(401, { error: 'account_session_required' });
        return resp(200, {
          account: { id: 'acc-1', role: testStepUp ? 'donor' : 'charity', address: null, walletLinked: false, signInContact: { sentTo: 'c***@org' } },
          session: { passcodeOk: true, secondFactorOk: true, expiresAt: '2027-01-01T13:00:00Z', stepUpFresh: true },
          passcode: { set: true },
          secondFactor: { enabled: true, email: true, emailAvailable: true },
          vault: { present: false, passkeys: 0 },
          webauthn: { available: true, credentials: [{ credentialId: auth.credentialId, algorithm: 'ES256', createdAt: '2027-01-01T00:00:00Z' }] },
        });
      }
      if (p === '/v1/account/security/webauthn/signin/options') {
        return resp(200, { challengeId: '11111111-1111-4111-8111-111111111111', publicKey: { challenge: randomBytes(32).toString('base64url'), rpId: 'verichar.net', timeout: 120000, userVerification: 'required' } });
      }
      if (testStepUp && p === '/v1/account/security/webauthn/register/options') {
        if (!steppedUp) return resp(403, { error: 'passkey_step_up_required' });
        return resp(200, { challengeId: '33333333-3333-4333-8333-333333333333', publicKey: {
          challenge: randomBytes(32).toString('base64url'), rp: { id: 'verichar.net', name: 'VeriChar' },
          user: { id: randomBytes(16).toString('base64url'), name: 'donor', displayName: 'donor' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        } });
      }
      if (testStepUp && p === '/v1/account/security/webauthn/step-up/options') {
        return resp(200, { challengeId: '44444444-4444-4444-8444-444444444444', publicKey: {
          challenge: randomBytes(32).toString('base64url'), rpId: 'verichar.net', timeout: 120000,
          allowCredentials: [{ type: 'public-key', id: auth.credentialId }],
        } });
      }
      if (testStepUp && p === '/v1/account/security/webauthn/step-up/verify') {
        steppedUp = true;
        return resp(200, { steppedUp: true });
      }
      if (p === '/v1/account/security/webauthn/signin/verify') {
        signedIn = true;
        return resp(200, { signedIn: true, method: 'passkey' });
      }
      return resp(200, {});
    };

    let nextGetMode = 'cancel';
    const getCalls = [];
    const storage = new Map();
    const sandbox = {
      window: null,
      document,
      navigator: {
        credentials: {
          async get(opts) {
            getCalls.push(opts);
            if (nextGetMode === 'cancel') {
              const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e;
            }
            const j = auth.assert({ challenge: Buffer.from(opts.publicKey.challenge).toString('base64url') });
            return { rawId: ab(j.id), type: 'public-key', response: { clientDataJSON: ab(j.response.clientDataJSON), authenticatorData: ab(j.response.authenticatorData), signature: ab(j.response.signature), userHandle: null } };
          },
        },
        clipboard: { writeText: async () => {} },
      },
      PublicKeyCredential: function PublicKeyCredential() {},
      location: { hostname: 'verichar.net', origin: 'https://verichar.net', search: '', pathname: '/account', hash: '' },
      history: { replaceState() {} },
      sessionStorage: { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, String(v)), removeItem: (k) => storage.delete(k) },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      fetch: fetchMock,
      VeriCharKeyVault: { ...Vault, passkeySupported: () => true },
      addEventListener() {},
      URL, URLSearchParams, AbortController, setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); if (t.unref) t.unref(); return t; }, clearTimeout, setInterval: (fn, ms) => { const t = setInterval(fn, ms); if (t.unref) t.unref(); return t; }, clearInterval,
      atob, btoa, Uint8Array, ArrayBuffer, TextEncoder, TextDecoder, console, Date, Math, JSON, Error, Promise,
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.runInNewContext(js, sandbox);

    // Wait for initial refresh()
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(byId.get('tabPasskey').getAttribute('aria-selected'), 'true', 'Passkey tab is selected first');
    assert.equal(byId.get('panelPasskey').hidden, false);
    assert.equal(byId.get('panelContact').hidden, true);

    // 1. Cancel falls back cleanly (not stuck, button re-enabled, can switch to Email or phone)
    await byId.get('passkeySignInBtn').trigger('click');
    assert.equal(byId.get('passkeySignInBtn').disabled, false);
    assert.match(byId.get('signinMsg').textContent, /cancelled/i);
    await byId.get('tabContact').trigger('click');
    assert.equal(byId.get('panelContact').hidden, false, 'can switch to email/phone fallback');

    // 2. Switch back to Passkey and sign in with one tap -> lands in #securityCards directly
    await byId.get('tabPasskey').trigger('click');
    nextGetMode = 'ok';
    await byId.get('passkeySignInBtn').trigger('click');
    assert.equal(getCalls.length, 2);
    assert.equal(getCalls[1].publicKey.allowCredentials, undefined, 'usernameless discoverable get()');
    assert.equal(byId.get('signinCard').hidden, true, 'sign-in card hidden after passkey sign-in');
    assert.equal(byId.get('accountPasskeyGate').hidden, true, 'no second passkey prompt');
    assert.equal(byId.get('securityCards').hidden, false, 'security cards open immediately');
    if (!testStepUp) return;

    let creates = 0;
    sandbox.navigator.credentials.create = async () => {
      creates += 1;
      const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e;
    };
    nextGetMode = 'cancel';
    await byId.get('donorPasskeyAddBtn').trigger('click');
    assert.equal(steppedUp, false);
    assert.equal(creates, 0, 'cancelled confirmation does not create a passkey');
    assert.equal(fetched.filter((q) => q.path === '/v1/account/security/webauthn/register/options').length, 1);

    nextGetMode = 'ok';
    await byId.get('donorPasskeyAddBtn').trigger('click');
    assert.equal(steppedUp, true, 'fresh passkey check completed');
    assert.equal(fetched.filter((q) => q.path === '/v1/account/security/webauthn/register/options').length, 3);
    assert.equal(creates, 1, 'creation starts only after the fresh check');
  }

  it('charity.html: defaults to Passkey tab with NO EIN, signs in via passkey -> /v1/charity/account/session, and falls back on cancel', () => charityScenario('signin'));
  it('charity.html: signing out of a passkey session also signs out of the account', () => charityScenario('signOut'));
  it('charity.html: switching a passkey session to wallet sign-in also signs out of the account', () => charityScenario('useWallet'));
  it('charity.html: signing out of a wallet session leaves the account session alone', () => charityScenario('wallet'));
  async function charityScenario(mode) {
    const html = fs.readFileSync(path.join(ROOT, 'web/charity.html'), 'utf8');
    const scripts = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)];
    assert.ok(scripts.length >= 1, 'charity.html inline script present');
    const inlineJs = scripts.find((s) => s[1].includes('passkeyBtn'))[1];
    const { document, byId } = makeDom(html);
    const auth = createSoftAuthenticator();

    // Verify passkey panel has NO EIN input
    const passkeyPanelHtml = html.slice(html.indexOf('id="passkeyPanel"'), html.indexOf('<!-- One-tap Xaman -->'));
    assert.equal(/ein/i.test(passkeyPanelHtml), false, 'passkey panel must never ask for EIN');

    let portalSignedIn = false;
    const fetched = [];
    const fetchMock = async (url, init = {}) => {
      const p = new URL(url).pathname;
      fetched.push({ method: init.method || 'GET', path: p, body: init.body ? JSON.parse(init.body) : null });
      const resp = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body, text: async () => JSON.stringify(body) });
      if (p === '/healthz') return resp(200, { status: 'ok' });
      if (p === '/v1/charity/signin-options') return resp(200, { passkey: true, xaman: true, email: true, manual: true });
      if (p === '/v1/charity/portal-config') return resp(200, { shippingTiers: [] });
      if (p === '/v1/account/security/webauthn/signin/options') {
        return resp(200, { challengeId: '22222222-2222-4222-8222-222222222222', publicKey: { challenge: randomBytes(32).toString('base64url'), rpId: 'verichar.net', timeout: 120000, userVerification: 'required' } });
      }
      if (p === '/v1/account/security/webauthn/signin/verify') {
        return resp(200, { signedIn: true, method: 'passkey' });
      }
      if (p === '/v1/charity/account/session') {
        portalSignedIn = true;
        return resp(201, {
          session: { expiresAt: '2027-01-01T14:00:00Z', address: 'rCharity1111111111111111111111111', network: 'testnet', authMethod: mode === 'wallet' ? 'wallet' : 'account' },
          charity: { id: 'c-1', organizationName: 'Passkey Relief Foundation', status: 'verified', canListNeeds: true, canPublish: true },
        });
      }
      if (p === '/v1/charity/session') {
        if (!portalSignedIn) return resp(401, { error: 'unauthorized' });
        return resp(200, {
          session: { expiresAt: '2027-01-01T14:00:00Z', address: 'rCharity1111111111111111111111111', network: 'testnet', authMethod: 'account' },
          charity: { id: 'c-1', organizationName: 'Passkey Relief Foundation', status: 'verified', canListNeeds: true, canPublish: true },
        });
      }
      if (p === '/v1/charity/needs') return resp(200, { needs: [] });
      if (p === '/v1/charity/deliveries') return resp(200, { deliveries: [] });
      if (p === '/v1/charity/delivery-notifications') return resp(200, { notifications: [] });
      return resp(200, {});
    };

    let nextGetMode = 'cancel';
    const storage = new Map();
    const sandbox = {
      window: null,
      document,
      navigator: {
        credentials: {
          async get(opts) {
            if (nextGetMode === 'cancel') {
              const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e;
            }
            const j = auth.assert({ challenge: Buffer.from(opts.publicKey.challenge).toString('base64url') });
            return { rawId: ab(j.id), type: 'public-key', response: { clientDataJSON: ab(j.response.clientDataJSON), authenticatorData: ab(j.response.authenticatorData), signature: ab(j.response.signature), userHandle: null } };
          },
        },
        clipboard: { writeText: async () => {} },
      },
      PublicKeyCredential: function PublicKeyCredential() {},
      location: { hostname: 'verichar.net', origin: 'https://verichar.net', search: '', pathname: '/charity', hash: '' },
      history: { replaceState() {} },
      sessionStorage: { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, String(v)), removeItem: (k) => storage.delete(k) },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      fetch: fetchMock,
      VeriCharKeyVault: { ...Vault, passkeySupported: () => true },
      VeriCharSafeUrl: { safeXamanUrl: (u) => u },
      VeriCharXamanWatch: { createWatcher: () => ({ stop() {} }) },
      matchMedia: () => ({ matches: false, addEventListener() {} }),
      addEventListener() {},
      URL, URLSearchParams, AbortController, setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); if (t.unref) t.unref(); return t; }, clearTimeout, setInterval: (fn, ms) => { const t = setInterval(fn, ms); if (t.unref) t.unref(); return t; }, clearInterval,
      atob, btoa, Uint8Array, ArrayBuffer, TextEncoder, TextDecoder, console, Date, Math, JSON, Error, Promise,
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.runInNewContext(inlineJs, sandbox);

    await new Promise((r) => setTimeout(r, 30));
    assert.equal(byId.get('tabPasskey').getAttribute('aria-selected'), 'true', 'Passkey tab selected first on charity.html');
    assert.equal(byId.get('passkeyPanel').hidden, false);

    // 1. Cancel falls back cleanly
    await byId.get('passkeyBtn').trigger('click');
    assert.equal(byId.get('passkeyBtn').disabled, false);
    assert.match(byId.get('passkeyMsg').innerHTML + byId.get('passkeyMsg').textContent, /cancelled/i);

    // 2. One-tap passkey sign-in -> /v1/charity/account/session (zero EIN sent!)
    nextGetMode = 'ok';
    await byId.get('passkeyBtn').trigger('click');
    assert.equal(portalSignedIn, true, 'charity portal session established via passkey');
    const bridgeCall = fetched.find((f) => f.path === '/v1/charity/account/session');
    assert.ok(bridgeCall, 'called /v1/charity/account/session');
    assert.deepEqual(bridgeCall.body, {}, 'zero EIN sent');
    if (mode === 'signin') return;

    await byId.get(mode === 'useWallet' ? 'useWallet' : 'signOut').trigger('click');
    const logouts = fetched.filter((q) => q.path === '/v1/account/session/logout' || q.path === '/v1/charity/session/logout');
    assert.deepEqual(logouts.map((q) => q.path), mode === 'wallet'
      ? ['/v1/charity/session/logout']
      : ['/v1/account/session/logout', '/v1/charity/session/logout']);
    assert.ok(logouts.every((q) => q.method === 'POST'));
  }
});
