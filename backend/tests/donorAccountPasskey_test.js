'use strict';

// Runs the real /account script against the nesting of the real account page, so a control
// inside a hidden parent cannot pass as visible.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
const SRC = read('assets/verichar-account.js');
const HTML = read('web/account.html');
const DONATE = read('web/donate.html');
const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };

function storage() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
}

function makeDom() {
  const byId = new Map();
  const node = (id, parent = null) => ({
    id, parent, hidden: false, value: '', textContent: '', className: '', children: [], listeners: {}, attrs: {},
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    async click() { for (const fn of this.listeners.click || []) await fn({ preventDefault() {} }); },
    setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); this.textContent += c.textContent; return c; },
    scrollIntoView() {}, focus() {},
    querySelector: (s) => query('#' + id + ' ' + s),
  });
  const stack = [];
  const voids = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const clean = HTML;
  let skipUntil = '';
  for (const m of clean.matchAll(/<\/?([a-zA-Z][\w-]*)\b([^>]*)>/g)) {
    const tag = m[1].toLowerCase();
    if (skipUntil) {
      if (m[0].startsWith('</') && tag === skipUntil) skipUntil = '';
      continue;
    }
    if (!m[0].startsWith('</') && (tag === 'script' || tag === 'style')) { skipUntil = tag; continue; }
    if (m[0].startsWith('</')) {
      for (let i = stack.length - 1; i >= 0; i--) if (stack[i].tag === tag) { stack.length = i; break; }
      continue;
    }
    const attrs = m[2];
    const idMatch = attrs.match(/(?:^|\s)id="([^"]+)"/);
    let parent = null;
    for (let i = stack.length - 1; i >= 0; i--) if (stack[i].node) { parent = stack[i].node; break; }
    let n = null;
    if (idMatch) {
      assert.equal(byId.has(idMatch[1]), false, 'duplicate id ' + idMatch[1]);
      n = node(idMatch[1], parent);
      n.hidden = /(?:^|\s)hidden(?:\s|=|$)/.test(attrs);
      const rest = clean.slice(m.index + m[0].length);
      if (tag === 'button') n.textContent = rest.slice(0, rest.indexOf('<'));
      byId.set(idMatch[1], n);
    }
    if (!voids.has(tag) && !attrs.endsWith('/')) stack.push({ tag, node: n });
  }
  const extra = new Map();
  function query(sel) {
    if (sel.startsWith('meta')) return null;
    if (sel.startsWith('#') && byId.has(sel.slice(1))) return byId.get(sel.slice(1));
    if (!extra.has(sel)) extra.set(sel, node(sel));
    return extra.get(sel);
  }
  const visible = (sel) => {
    let n = byId.get(sel.slice(1));
    if (!n) return false;
    for (; n; n = n.parent) if (n.hidden) return false;
    return true;
  };
  return { query, visible, document: { querySelector: query, referrer: '', createElement: () => node(''), body: node('body') } };
}

async function load({ role = 'donor', search = '', referrer = '', stale = false, fail = false, cancel = false, lockedPasscode = false, vault = false, unlocked = false } = {}) {
  const dom = makeDom();
  dom.document.referrer = referrer;
  const calls = [];
  const navigations = [];
  const state = { registered: false, stale };
  const full = role !== 'donor';
  const view = () => ({
    session: {
      passcodeOk: !lockedPasscode,
      secondFactorOk: !lockedPasscode && (full || state.registered),
      expiresAt: new Date(Date.now() + 3600000).toISOString(),
    },
    account: { id: '33333333-3333-4333-8333-333333333333', role, address: null, walletLinked: false, signInContact: { sentTo: 'd...@example.org' } },
    passcode: { set: true },
    secondFactor: { enabled: full, required: full, recoveryCodesLeft: 0, emailAvailable: true, smsAvailable: false },
    vault: vault ? { present: true, vaultVersion: 1, keyVersion: 1, passkeys: 1, hasRecoveryKit: true } : { present: false },
    webauthn: { available: true, credentials: state.registered ? [{ credentialId: 'credential' }] : [] },
  });
  const fetch = async (url, opts = {}) => {
    const p = new URL(url).pathname;
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    calls.push({ method: opts.method || 'GET', path: p, body });
    let status = 200; let out = {};
    if (p === '/v1/account/security') out = view();
    else if (p === '/v1/account/security/webauthn/register/options') {
      if (state.stale) { status = 403; out = { error: 'step_up_required' }; }
      else out = { challengeId: 'challenge', publicKey: { challenge: 'AAAA', rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: 'AAAA', name: 'donor', displayName: 'donor' }, pubKeyCredParams: [], excludeCredentials: [] } };
    } else if (p === '/v1/account/passcode/kdf') out = { kdf: {} };
    else if (p === '/v1/account/passcode/verify') state.stale = false;
    else if (p === '/v1/account/security/webauthn/register/verify') {
      if (fail) { status = 400; out = { error: 'passkey_registration_failed' }; }
      else { state.registered = true; status = 201; out = { credential: { credentialId: 'credential' } }; }
    } else if (p === '/v1/account/vault') { status = 404; out = { error: 'vault_not_found' }; }
    else { status = 404; out = { error: 'not_found' }; }
    return { ok: status >= 200 && status < 300, status, json: async () => out };
  };
  const keyVault = {
    createMemoryVaultSession: () => ({ attachWindowListeners() {}, lock() {}, isUnlocked: () => unlocked, get: () => null }),
    DEFAULT_IDLE_LOCK_MS: 600000, assertServerSafe() {}, assertWebAuthnSafe() {}, passkeySupported: () => true,
    deriveSecrets: async () => ({ authVerifier: 'verifier' }),
  };
  const bytes = new Uint8Array([1, 2, 3]).buffer;
  const creds = { create: async () => {
    if (cancel) { const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e; }
    return { id: 'AQID', rawId: bytes, response: { clientDataJSON: bytes, attestationObject: bytes } };
  } };
  const sandbox = {
    window: { VeriCharKeyVault: keyVault, PublicKeyCredential: function () {}, addEventListener() {} },
    navigator: { credentials: creds },
    document: dom.document,
    location: { hostname: 'verichar.net', host: 'verichar.net', pathname: '/account', search, hash: '', assign: (u) => navigations.push(u) },
    history: { replaceState() {} },
    localStorage: storage(), sessionStorage: storage(), fetch, URLSearchParams, URL, AbortController, setTimeout, clearTimeout, console, atob, btoa,
  };
  vm.runInNewContext(SRC, sandbox, { filename: 'verichar-account.js' });
  await flush();
  return { ...dom, el: dom.query, calls, navigations, state };
}

describe('/account: donor passkey without a vault', () => {
  it('a new donor signed in with passcode only can see and use Add a passkey; the vault stays hidden', async () => {
    const p = await load({ vault: false });
    assert.equal(p.visible('#donorPasskeyCard'), true);
    assert.equal(p.visible('#donorPasskeyAddBtn'), true);
    assert.equal(p.el('#donorPasskeyAddBtn').textContent, 'Add a passkey');
    assert.equal(p.visible('#vaultCard'), false);
    assert.equal(p.visible('#vaultCreate'), false);

    p.el('#donorPasskeyLabel').value = 'My phone';
    await p.el('#donorPasskeyAddBtn').click();
    await flush();
    const reg = p.calls.filter((c) => c.path === '/v1/account/security/webauthn/register/verify');
    assert.equal(reg.length, 1);
    assert.equal(reg[0].body.label, 'My phone');
    assert.deepEqual(reg[0].body.credential.clientExtensionResults, {});
    assert.equal(p.calls.some((c) => c.path.startsWith('/v1/account/vault')), false);
    assert.deepEqual(p.navigations, []);
    assert.equal(p.visible('#securityCards'), true, 'the verified registration keeps settings open');
    assert.equal(p.visible('#vaultCard'), false);
    assert.match(p.el('#donorPasskeyMsg').textContent, /Passkey added/);
  });

  it('a donor whose sign-in is older than five minutes confirms the passcode in the donor card and continues', async () => {
    const p = await load({ stale: true, search: '?returnPortal=donate' });
    await p.el('#donorPasskeyAddBtn').click();
    assert.equal(p.visible('#donorPasskeyPassRow'), true);
    assert.deepEqual(p.navigations, []);
    p.el('#donorPasskeyPass').value = 'donor horse battery 42';
    await p.el('#donorPasskeyAddBtn').click();
    assert.equal(p.state.registered, true);
    assert.deepEqual(p.navigations, ['/donate']);
  });

  it('returns to /donate only after a successful registration when the donor came from there', async () => {
    const links = DONATE.match(/<a class="btn gold" href="\/account[^"]*">Account &amp; Privacy Settings<\/a>/g) || [];
    assert.equal(links.length, 3);
    for (const l of links) assert.match(l, /href="\/account\?returnPortal=donate"/);

    const referrer = await load({ referrer: 'https://verichar.net/donate' });
    await referrer.el('#donorPasskeyAddBtn').click();
    assert.deepEqual(referrer.navigations, ['/donate']);

    for (const opts of [
      { search: '?returnPortal=https%3A%2F%2Fevil.example' },
      { search: '?returnPortal=%2F%2Fevil.example' },
      { referrer: 'https://evil.example/donate' },
      { search: '?returnPortal=donate', fail: true },
      { search: '?returnPortal=donate', cancel: true },
    ]) {
      const p = await load(opts);
      await p.el('#donorPasskeyAddBtn').click();
      assert.deepEqual(p.navigations, [], JSON.stringify(opts));
    }
  });

  it('does not show donor passkey setup before the passcode is checked', async () => {
    const p = await load({ lockedPasscode: true });
    assert.equal(p.visible('#donorPasskeyAddBtn'), false);
    assert.equal(p.visible('#vaultCard'), false);
  });

  it('charity, vendor and enterprise keep their existing vault controls', async () => {
    for (const role of ['charity', 'vendor', 'enterprise']) {
      const fresh = await load({ role, search: '?returnPortal=donate' });
      assert.equal(fresh.visible('#donorPasskeyCard'), false, role);
      assert.equal(fresh.visible('#vaultCard'), true, role);
      assert.equal(fresh.visible('#vaultCreate'), true, role);
      assert.equal(fresh.visible('#vaultHave'), false, role);
      await fresh.el('#donorPasskeyAddBtn').click();
      assert.equal(fresh.calls.some((c) => c.path === '/v1/account/security/webauthn/register/options'), false);

      const locked = await load({ role, vault: true });
      assert.equal(locked.visible('#vaultHave'), true, role);
      assert.equal(locked.visible('#passkeyAdd'), false, role);
      const open = await load({ role, vault: true, unlocked: true });
      assert.equal(open.visible('#passkeyAdd'), true, role);
      assert.equal(open.visible('#donorPasskeyCard'), false, role);
    }
  });

  it('/donate recognizes a server-registered donor passkey from the light session call', () => {
    const line = DONATE.split('\n').find((l) => l.includes('const donorHasPasskey ='));
    assert.ok(line);
    const check = (donorStatus) => vm.runInNewContext(line + '\ndonorHasPasskey();', { donorStatus });
    assert.equal(check({ passkeyRegistered: true, vault: { present: false, passkeys: 0 } }), true);
    assert.equal(check({ passkeyRegistered: false, vault: { present: false, passkeys: 0 } }), false);
    assert.equal(check({ vault: { present: true, passkeys: 1 } }), true);
    assert.equal(check(null), false);
  });
});
