'use strict';

// Stolen-session setup gap on the web: when first-time setup is refused because the session is
// not fresh from sign-in, /account sends the existing sign-in code to the stored sign-in contact
// and shows the existing code step; finishing it signs in again and setup continues.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..', '..');
const SRC = fs.readFileSync(path.join(root, 'assets/verichar-account.js'), 'utf8');
const HTML = fs.readFileSync(path.join(root, 'web/account.html'), 'utf8');
const flush = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };

function storage() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
}

function makeDom() {
  const byId = new Map();
  const extra = new Map();
  const doc = { activeElement: null, referrer: '' };
  function node(tag, id = '') {
    return {
      tag, id, parentNode: null, childNodes: [], hidden: false, open: false, value: '', className: '', listeners: {}, attrs: {}, ownText: '',
      get nextSibling() { if (!this.parentNode) return null; const a = this.parentNode.childNodes; return a[a.indexOf(this) + 1] || null; },
      get textContent() { return this.ownText + this.childNodes.map((c) => c.textContent).join(''); },
      set textContent(v) { for (const c of this.childNodes) c.parentNode = null; this.childNodes = []; this.ownText = String(v); },
      addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
      async click() { for (const fn of this.listeners.click || []) await fn({ preventDefault() {} }); },
      setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; },
      appendChild(c) { return this.insertBefore(c, null); },
      insertBefore(c, ref) {
        if (c.parentNode) {
          const a = c.parentNode.childNodes;
          const i = a.indexOf(c);
          if (i >= 0) a.splice(i, 1);
        }
        const i = ref ? this.childNodes.indexOf(ref) : -1;
        if (i >= 0) this.childNodes.splice(i, 0, c); else this.childNodes.push(c);
        c.parentNode = this;
        return c;
      },
      scrollIntoView() {},
      focus() { if (visibleNode(this)) doc.activeElement = this; },
      querySelector(s) { return query('#' + id + ' ' + s); },
    };
  }
  function visibleNode(n) {
    if (!n) return false;
    let child = null;
    for (; n; child = n, n = n.parentNode) {
      if (n.hidden) return false;
      if (n.tag === 'details' && child && !n.open && child.tag !== 'summary') return false;
    }
    return true;
  }
  const top = node('document');
  const stack = [top];
  const voids = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  let skipUntil = '';
  for (const m of HTML.matchAll(/<\/?([a-zA-Z][\w-]*)\b([^>]*)>/g)) {
    const tag = m[1].toLowerCase();
    const closing = m[0].startsWith('</');
    if (skipUntil) { if (closing && tag === skipUntil) skipUntil = ''; continue; }
    if (closing) {
      for (let i = stack.length - 1; i > 0; i--) if (stack[i].tag === tag) { stack.length = i; break; }
      continue;
    }
    const attrs = m[2];
    const idMatch = attrs.match(/(?:^|\s)id="([^"]+)"/);
    const n = node(tag, idMatch ? idMatch[1] : '');
    n.hidden = /(?:^|\s)hidden(?:\s|=|$)/.test(attrs);
    const parent = stack[stack.length - 1];
    parent.appendChild(n);
    if (tag === 'option') {
      const v = attrs.match(/(?:^|\s)value="([^"]*)"/);
      if (v && parent.tag === 'select' && !parent.value) parent.value = v[1];
    }
    if (n.id) byId.set(n.id, n);
    if (tag === 'script' || tag === 'style') {
      skipUntil = tag;
      continue;
    }
    if (!voids.has(tag) && !attrs.endsWith('/')) stack.push(n);
  }
  function query(sel) {
    if (sel.startsWith('meta')) return null;
    if (sel.startsWith('#') && byId.has(sel.slice(1))) return byId.get(sel.slice(1));
    if (!extra.has(sel)) extra.set(sel, node('div', sel));
    return extra.get(sel);
  }
  doc.querySelector = query;
  doc.createElement = (tag) => node(tag);
  doc.body = node('body');
  return { document: doc, el: query, visible: (sel) => visibleNode(byId.get(sel.slice(1))) };
}

async function load(options = {}) {
  const dom = makeDom();
  const calls = [];
  const listeners = {};
  const state = {
    passkey: false, passcode: false, method: 'totp', unlocked: true, passcodeOk: false, second: false, stale: true, gate: false,
    failures: {}, passkeyFails: false, ...options,
  };
  const view = () => ({
    session: { passcodeOk: state.passcodeOk || state.unlocked, secondFactorOk: state.unlocked, expiresAt: new Date(Date.now() + 3600000).toISOString() },
    account: { id: '33333333-3333-4333-8333-333333333333', role: 'charity', address: state.noContact ? 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY' : null, walletLinked: Boolean(state.noContact), signInContact: state.noContact ? null : { sentTo: 'c...@example.org' } },
    passcode: { set: state.passcode },
    secondFactor: {
      enabled: state.second, required: true, recoveryCodesLeft: 0, emailAvailable: true, smsAvailable: false,
      totp: state.method === 'totp', email: state.method === 'email', sms: state.method === 'sms',
    },
    vault: { present: false },
    webauthn: { available: true, credentials: state.passkey ? [{ credentialId: 'AQID' }] : [] },
  });
  const fetch = async (url, opts = {}) => {
    const p = new URL(url).pathname;
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    calls.push({ method: opts.method || 'GET', path: p, body });
    let status = 200; let out = {};
    const fail = (code, s) => { status = s; out = code ? { error: code } : null; };
    const queue = state.failures[p];
    if (queue && queue.length) {
      const f = queue.shift();
      if (f === 'offline') throw new TypeError('Failed to fetch');
      fail(f[1], f[0]);
    } else if (p === '/v1/account/security') {
      if (state.unlocked) out = view(); else fail('passkey_step_up_required', 403);
    } else if (p === '/v1/account/session') {
      const v = view();
      out = { signedIn: true, account: v.account, session: v.session, passcode: v.passcode, secondFactor: v.secondFactor, passkeyRegistered: state.passkey };
    } else if (p === '/v1/account/security/webauthn/step-up/options') {
      if (state.emptyOptions) out = { challengeId: 'challenge', publicKey: { challenge: 'AAAA', rpId: 'verichar.net', allowCredentials: [] } };
      else if (!state.passkey) fail('no_passkey_registered', 409);
      else out = { challengeId: 'challenge', publicKey: { challenge: 'AAAA', rpId: 'verichar.net', allowCredentials: [{ type: 'public-key', id: 'AQID' }] } };
    } else if (p === '/v1/account/security/webauthn/step-up/verify') {
      state.unlocked = true; out = { steppedUp: true };
    } else if (p === '/v1/account/passcode/kdf') {
      if (state.passcode) out = { kdf: {} }; else fail('passcode_not_set', 404);
    } else if (p === '/v1/account/passcode' && opts.method === 'POST') {
      if (state.stale) fail('step_up_required', 403), out = { error: 'step_up_required', reverifySignIn: true };
      else { state.passcode = true; state.passcodeOk = true; out = view(); }
    } else if (p === '/v1/account/passcode/verify') {
      if (!state.passcode) fail('passcode_not_set', 409);
      else { state.passcodeOk = true; out = { passcodeOk: true }; }
    } else if (p === '/v1/account/2fa/totp/enroll') {
      if (state.stale && !state.second) { status = 403; out = { error: 'step_up_required', reverifySignIn: true }; }
      else { status = 201; out = { secret: 'JBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/x' }; }
    } else if (p === '/v1/account/contact/reverify') {
      if (state.noContact) fail('contact_unavailable', 409);
      else { status = 202; out = { challengeId: 'reverify-1', method: 'email', sentTo: 'c...@example.org' }; }
    } else if (p === '/v1/account/contact/finish' || p === '/v1/account/contact/reverify/finish') {
      state.stale = false; out = { token: 'vcas_' + 'a'.repeat(64), expiresAt: new Date(Date.now() + 3600000).toISOString() };
    } else if (p === '/v1/account/2fa/send') {
      if (!state.passcodeOk) fail('passcode_verification_required', 403);
      else { status = 201; out = { challengeId: 'sent-code', sentTo: 'c...@example.org' }; }
    } else if (p === '/v1/account/2fa/verify') {
      if (!state.passcodeOk) fail('passcode_verification_required', 403);
      else if (body.method !== state.method) fail('method_not_enrolled', 409);
      else { state.unlocked = true; out = { verified: true }; }
    } else fail('not_found', 404);
    return { ok: status >= 200 && status < 300, status, json: async () => { if (out === null) throw new Error('not json'); return out; } };
  };
  const keyVault = {
    createMemoryVaultSession: () => ({ attachWindowListeners() {}, lock() {}, isUnlocked: () => false, get: () => null }),
    DEFAULT_IDLE_LOCK_MS: 600000, assertServerSafe() {}, assertWebAuthnSafe() {},
    passkeySupported: () => !state.unsupported,
    deriveSecrets: async () => ({ authVerifier: 'verifier' }),
    checkPasscode: () => {}, newKdf: () => ({}), assertionJSON: (got) => ({ id: got.id }),
  };
  const timers = [];
  const sandbox = {
    window: { VeriCharKeyVault: keyVault, PublicKeyCredential: function () {}, addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); } },
    navigator: { credentials: { get: async () => { if (state.cancel) { const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e; } return { id: 'AQID' }; } } },
    document: dom.document,
    location: { hostname: 'verichar.net', host: 'verichar.net', pathname: '/account', search: '', hash: '', assign() {} },
    history: { replaceState() {} },
    localStorage: storage(), sessionStorage: storage(), fetch, URLSearchParams, URL, AbortController,
    setTimeout: (fn, ms, ...args) => { if (ms >= 10000) { timers.push(fn); return timers.length; } return setTimeout(fn, 0, ...args); },
    clearTimeout: (t) => { if (typeof t === 'object') clearTimeout(t); },
    console, atob, btoa,
  };
  vm.runInNewContext(SRC, sandbox, { filename: 'verichar-account.js' });
  await flush();
  if (state.gate !== false) assert.equal(dom.visible('#accountPasskeyGate'), true);
  return {
    ...dom, calls, state,
    async click(sel) { await dom.el(sel).click(); await flush(); },
    focused() { return dom.document.activeElement && dom.document.activeElement.id; },
    async online() { for (const fn of listeners.online || []) await fn({}); await flush(); },
  };
}

function noRawError(p) {
  const text = ['#accountPasskeyGate', '#signinMsg', '#passMsg'].map((s) => p.el(s).textContent).join('\n');
  assert.doesNotMatch(text, /Request failed|no_passkey_registered|passcode_not_set|passkey_verification_failed|webauthn_|code_already_used|code_not_found|method_not_enrolled|unknown_internal_error|\[object Object\]|function toString/);
}

const OPTIONS = '/v1/account/security/webauthn/step-up/options';
const VERIFY = '/v1/account/security/webauthn/step-up/verify';


describe('/account first-time setup on a session that is not fresh from sign-in', () => {
  it('a refused first passcode sends the sign-in code and shows the existing code step, then setup continues', async () => {
    const p = await load({});
    assert.equal(p.visible('#passSet'), true);
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.ok(p.calls.some((c) => c.path === '/v1/account/contact/reverify'), 're-verify code requested');
    assert.equal(p.visible('#signinCard'), true);
    assert.equal(p.visible('#contactStep2'), true);
    assert.equal(p.visible('#contactStep1'), false);
    assert.match(p.el('#signinMsg').textContent, /Code sent to c\.\.\.@example\.org/);
    assert.doesNotMatch(p.el('#signinMsg').textContent + p.el('#passMsg').textContent, /step_up_required|Request failed/);
    p.el('#contactCode').value = '123456';
    await p.click('#contactFinish');
    assert.equal(p.state.stale, false);
    assert.equal(p.visible('#passSet'), true, 'back at first passcode setup');
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.state.passcode, true);
  });

  it('a refused first 2-step enrollment does the same', async () => {
    const p = await load({ passcode: true, passcodeOk: true });
    await p.click('#totpStart');
    assert.ok(p.calls.some((c) => c.path === '/v1/account/contact/reverify'));
    assert.equal(p.visible('#contactStep2'), true);
    assert.doesNotMatch(p.el('#twoMsg').textContent, /step_up_required|Request failed/);
  });

  it('an account with no email / phone sign-in goes to wallet sign-in with its address filled in', async () => {
    const p = await load({ noContact: true });
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.visible('#signinCard'), true);
    assert.equal(p.visible('#panelWallet'), true);
    assert.equal(p.el('#address').value, 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY');
    assert.equal(p.el('#role').value, 'charity');
  });

  it('shows the code step even when the wallet sign-in tab was selected, and sends a new code if it expires', async () => {
    const p = await load({ passcode: true, passcodeOk: true, failures: { '/v1/account/contact/reverify/finish': [[410, 'code_expired']] } });
    await p.click('#tabWallet');
    await p.click('#totpStart');
    assert.equal(p.visible('#contactStep2'), true);
    p.el('#contactCode').value = '123456';
    await p.click('#contactFinish');
    assert.equal(p.calls.filter((c) => c.path === '/v1/account/contact/reverify').length, 2);
    assert.equal(p.visible('#contactStep2'), true);
    p.el('#contactCode').value = '123456';
    await p.click('#contactFinish');
    assert.equal(p.state.stale, false);
    await p.click('#totpStart');
    assert.match(p.el('#totpSecret').textContent, /JBSW/);
  });

  it('a temporary failure to send the code can recover, and going back returns to the account', async () => {
    const p = await load({ failures: { '/v1/account/contact/reverify': ['offline'] } });
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.visible('#contactStep2'), true);
    await p.click('#contactBack');
    assert.equal(p.visible('#passSet'), true);
  });

  it('the settings gate fallback recovers through re-verification and then sets the passcode', async () => {
    const p = await load({ unlocked: false, gate: true, second: true, method: 'email' });
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#passSet'), true);
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.visible('#signinCard'), true);
    assert.equal(p.visible('#accountPasskeyGate'), false);
    assert.equal(p.visible('#contactStep2'), true);
    p.el('#contactCode').value = '123456';
    await p.click('#contactFinish');
    assert.ok(p.calls.some((c) => c.path === '/v1/account/contact/reverify/finish'));
    assert.equal(p.visible('#accountPasskeyGate'), true);
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#passSet'), true);
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.state.passcode, true);
    assert.equal(p.visible('#securityCards'), false, 'a new passcode alone does not open settings');
    noRawError(p);
  });

  it('a fresh sign-in still sets the first passcode without another code', async () => {
    const p = await load({ stale: false });
    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.state.passcode, true);
    assert.equal(p.calls.some((c) => c.path.startsWith('/v1/account/contact/reverify')), false);
  });
});
