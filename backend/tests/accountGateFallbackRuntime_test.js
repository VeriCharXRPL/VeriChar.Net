'use strict';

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
  const initialHome = dom.el('#passSet').parentNode;
  const initialNext = dom.el('#passSet').nextSibling;
  // The small DOM parser records elements; keep the original text of the 2-step note.
  dom.el('#twoEnrollNote').textContent = (HTML.match(/<p class="note" id="twoEnrollNote">([^<]*)<\/p>/) || HTML.match(/<div id="twoEnroll" hidden>\s*<p class="note"[^>]*>([^<]*)<\/p>/))[1];
  const state = {
    passkey: false, passcode: true, method: 'totp', unlocked: false, passcodeOk: false,
    twoFactor: true,
    failures: {}, passkeyFails: false, ...options,
  };
  const view = () => ({
    session: { passcodeOk: state.passcodeOk || state.unlocked, secondFactorOk: state.unlocked, expiresAt: new Date(Date.now() + 3600000).toISOString() },
    account: { id: '33333333-3333-4333-8333-333333333333', role: 'charity', address: null, walletLinked: false, signInContact: { sentTo: 'c...@example.org' } },
    passcode: { set: state.passcode },
    secondFactor: {
      enabled: state.twoFactor, required: true, recoveryCodesLeft: 0, emailAvailable: true, smsAvailable: false,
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
      state.passcode = true; state.passcodeOk = true; out = view();
    } else if (p === '/v1/account/passcode/verify') {
      if (!state.passcode) fail('passcode_not_set', 409);
      else { state.passcodeOk = true; out = { passcodeOk: true }; }
    } else if (p === '/v1/account/2fa/totp/confirm' && opts.method === 'POST') {
      state.twoFactor = true; state.unlocked = true; out = { recoveryCodes: [] };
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
    setTimeout: (fn, ms, ...args) => { if (ms >= 10000) { const t = { fn, cleared: false }; timers.push(t); return t; } return setTimeout(fn, 0, ...args); },
    clearTimeout: (t) => { if (t && timers.includes(t)) t.cleared = true; else if (t && typeof t === 'object') clearTimeout(t); },
    console, atob, btoa,
  };
  vm.runInNewContext(SRC, sandbox, { filename: 'verichar-account.js' });
  await flush();
  if (options.failures && options.failures['/v1/account/session']) {
    for (let i = 0; i < 5; i++) { await new Promise((r) => setTimeout(r, 10)); await flush(); }
  }
  assert.equal(dom.visible('#accountPasskeyGate'), !options.unlocked);
  return {
    ...dom, calls, state, initialHome, initialNext,
    async click(sel) { await dom.el(sel).click(); await flush(); },
    focused() { return dom.document.activeElement && dom.document.activeElement.id; },
    async online() { for (const fn of listeners.online || []) await fn({}); await flush(); },
    async retryTimer() {
      while (timers.length) {
        const t = timers.shift();
        if (!t.cleared) { await t.fn(); break; }
      }
      await flush();
    },
    async restorePage() { for (const fn of listeners.pageshow || []) await fn({ persisted: true }); await flush(); },
  };
}

function noRawError(p) {
  const text = ['#accountPasskeyGate', '#signinMsg', '#passMsg'].map((s) => p.el(s).textContent).join('\n');
  assert.doesNotMatch(text, /Request failed|no_passkey_registered|passcode_not_set|passkey_verification_failed|webauthn_|code_already_used|code_not_found|method_not_enrolled|unknown_internal_error|\[object Object\]|function toString/);
}

const OPTIONS = '/v1/account/security/webauthn/step-up/options';
const VERIFY = '/v1/account/security/webauthn/step-up/verify';

describe('/account settings gate fallback', () => {
  it('opens the passcode and 2-step fallback without an error when no passkey is registered', async () => {
    for (const options of [{}, { passkey: true, emptyOptions: true }]) {
      const p = await load(options);
      if (options.passkey) {
        assert.equal(p.visible('#accountPasskeyUnlock'), true);
        assert.equal(p.visible('#accountFallbackPass'), false);
        await p.click('#accountPasskeyUnlock');
      } else {
        assert.equal(p.calls.some((c) => c.path === OPTIONS), false);
        assert.equal(p.visible('#accountPasskeyUnlock'), false);
        assert.equal(p.visible('#accountPasskeyNote'), false);
      }
      assert.equal(p.el('#accountFallback').open, true);
      assert.equal(p.visible('#accountFallbackPass'), true);
      assert.equal(p.visible('#accountFallbackCode'), true);
      assert.equal(p.el('#accountFallbackMethod').value, 'totp');
      assert.equal(p.focused(), 'accountFallbackPass');
      assert.equal(p.el('#accountPasskeyMsg').textContent, '');
      assert.equal(p.visible('#securityCards'), false);
      noRawError(p);

      p.el('#accountFallbackPass').value = 'correct horse battery 42';
      p.el('#accountFallbackCode').value = '123456';
      await p.click('#accountFallbackGo');
      assert.equal(p.visible('#securityCards'), true);
      assert.equal(p.visible('#accountPasskeyGate'), false);

      if (!options.passkey) {
        p.state.passkey = true;
        p.state.unlocked = false;
        await p.restorePage();
        assert.equal(p.visible('#accountPasskeyUnlock'), true);
        assert.equal(p.visible('#accountPasskeyNote'), true);
        await p.click('#accountPasskeyUnlock');
        assert.equal(p.visible('#securityCards'), true);
      }
    }
  });

  it('keeps the verification gate closed and usable when the session lookup fails', async () => {
    const p = await load({ failures: { '/v1/account/session': ['offline', [503, 'account_security_unavailable'], [503, 'account_security_unavailable']] } });
    assert.equal(p.visible('#accountPasskeyGate'), true);
    assert.equal(p.visible('#securityCards'), false);
    assert.equal(p.visible('#accountFallbackPass'), true);
    p.el('#accountFallbackPass').value = 'correct horse battery 42';
    p.el('#accountFallbackCode').value = '123456';
    await p.click('#accountFallbackGo');
    assert.equal(p.visible('#securityCards'), true);
  });

  it('shows the existing enabled state in place of the setup note after turning on 2-step verification', async () => {
    const initial = 'Add at least one. An authenticator app (6-digit codes every 30 seconds) is the strongest; email and SMS codes expire in 10 minutes.';
    const p = await load({ unlocked: true, passcodeOk: true, twoFactor: false });
    assert.equal(p.visible('#twoEnroll'), true);
    assert.equal(p.el('#twoEnrollNote').textContent, initial);

    p.el('#totpCode').value = '123456';
    await p.click('#totpConfirm');
    assert.equal(p.visible('#twoEnroll'), true);
    assert.equal(p.el('#stTwo').textContent, 'On · verified');
    assert.equal(p.el('#twoEnrollNote').textContent, 'On · verified');

    const saved = await load({ unlocked: true, passcodeOk: true, twoFactor: true });
    assert.equal(saved.el('#twoEnrollNote').textContent, 'On · verified');
  });

  it('shows the existing new-passcode form when there is neither a passkey nor a passcode, then completes 2-step verification', async () => {
    const p = await load({ passcode: false, method: 'email' });
    const home = p.initialHome;
    const next = p.initialNext;
    assert.equal(p.visible('#accountPasskeyUnlock'), false);
    assert.equal(p.visible('#passSet'), true);
    assert.equal(p.focused(), 'pass1');
    assert.equal(p.visible('#securityCards'), false);
    assert.equal(p.el('#accountPasskeyMsg').textContent, '');
    noRawError(p);

    p.el('#pass1').value = 'correct horse battery 42';
    p.el('#pass2').value = 'correct horse battery 42';
    await p.click('#passSetBtn');
    assert.equal(p.state.passcode, true);
    assert.equal(p.visible('#securityCards'), false, 'a new passcode alone does not open settings');
    assert.equal(p.visible('#accountFallbackCode'), true);
    assert.equal(p.el('#accountFallbackMethod').value, 'email');
    assert.equal(p.focused(), 'accountFallbackCode');
    assert.equal(p.el('#passSet').parentNode, home);
    assert.equal(p.el('#passSet').nextSibling, next);

    p.el('#accountFallbackCode').value = '123456';
    await p.click('#accountFallbackGo');
    assert.equal(p.visible('#securityCards'), true);
    noRawError(p);
  });

  it('recovers a manually opened fallback when the account has no passcode', async () => {
    const p = await load({ passcode: false });
    p.el('#accountFallback').open = true;
    p.el('#accountFallbackPass').value = 'correct horse battery 42';
    p.el('#accountFallbackCode').value = '123456';
    await p.click('#accountFallbackGo');
    assert.equal(p.visible('#passSet'), true);
    assert.equal(p.focused(), 'pass1');
    noRawError(p);
  });

  it('checks the entered passcode and sends an email code in one step', async () => {
    const p = await load({ method: 'email' });
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.el('#accountFallbackMethod').value, 'email');
    p.el('#accountFallbackPass').value = 'correct horse battery 42';
    await p.click('#accountFallbackSend');
    assert.match(p.el('#accountPasskeyMsg').textContent, /Code sent to/);
    assert.equal(p.focused(), 'accountFallbackCode');
    assert.equal(p.visible('#securityCards'), false);
  });

  it('retries temporary failures and opens settings after a registered passkey verifies', async () => {
    const p = await load({ passkey: true, failures: { [OPTIONS]: ['offline', [503, 'account_security_unavailable']] } });
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#securityCards'), true);
    assert.equal(p.calls.filter((c) => c.path === OPTIONS).length, 3);
    noRawError(p);
  });

  it('keeps a usable fallback and hides raw codes for passkey and step-up errors', async () => {
    for (const failure of [
      [OPTIONS, [503, 'webauthn_unavailable']],
      [OPTIONS, [502, null]],
      [OPTIONS, [400, 'unknown_internal_error']],
      [OPTIONS, [400, 'toString']],
      [VERIFY, [403, 'passkey_verification_failed']],
      [VERIFY, [400, 'webauthn_challenge_invalid']],
    ]) {
      const p = await load({ passkey: true, failures: { [failure[0]]: [failure[1], failure[1], failure[1]] } });
      await p.click('#accountPasskeyUnlock');
      assert.equal(p.visible('#accountFallbackPass'), true);
      assert.equal(p.visible('#securityCards'), false);
      assert.notEqual(p.el('#accountPasskeyMsg').textContent, '');
      noRawError(p);
    }

    for (const failure of [
      [403, 'code_already_used'],
      [400, 'unknown_internal_error'],
      [503, null],
      [429, 'another_limit'],
    ]) {
      const p = await load({ failures: { '/v1/account/2fa/verify': [failure] } });
      await p.click('#accountPasskeyUnlock');
      p.el('#accountFallbackPass').value = 'correct horse battery 42';
      p.el('#accountFallbackCode').value = '123456';
      await p.click('#accountFallbackGo');
      assert.equal(p.visible('#securityCards'), false);
      assert.equal(p.visible('#accountFallbackPass'), true);
      assert.notEqual(p.el('#accountPasskeyMsg').textContent, '');
      noRawError(p);
    }
  });

  it('sends a new email code automatically when the previous one expired', async () => {
    const p = await load({ method: 'email', failures: { '/v1/account/2fa/verify': [[410, 'code_expired']] } });
    await p.click('#accountPasskeyUnlock');
    p.el('#accountFallbackPass').value = 'correct horse battery 42';
    await p.click('#accountFallbackSend');
    p.el('#accountFallbackCode').value = '123456';
    await p.click('#accountFallbackGo');
    assert.equal(p.calls.filter((c) => c.path === '/v1/account/2fa/send').length, 3);
    assert.match(p.el('#accountPasskeyMsg').textContent, /Code sent to/);
    p.el('#accountFallbackCode').value = '654321';
    await p.click('#accountFallbackGo');
    assert.equal(p.visible('#securityCards'), true);
  });

  it('keeps the gate available when settings fail to load after verification and opens them when back online', async () => {
    const p = await load({ passkey: true });
    p.state.failures['/v1/account/security'] = ['offline', 'offline', 'offline'];
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#accountPasskeyGate'), true);
    assert.equal(p.visible('#securityCards'), false);
    noRawError(p);
    await p.online();
    assert.equal(p.visible('#securityCards'), true);
  });

  it('returns to sign-in when the session expired', async () => {
    const p = await load({ failures: { [OPTIONS]: [[401, 'device_proof_required']] } });
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#signinCard'), true);
    assert.equal(p.visible('#securityCards'), false);
    assert.equal(p.el('#signinMsg').textContent, 'Your session ended. Sign in again.');
    noRawError(p);
  });

  it('opens the fallback in a browser without passkey support', async () => {
    const p = await load({ unsupported: true });
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#accountFallbackPass'), true);
    assert.equal(p.focused(), 'accountFallbackPass');
    noRawError(p);
  });

  for (const failure of [[503, 'account_security_unavailable'], 'offline']) {
    it('retries quietly and opens passcode and 2-step verification after ' + (failure === 'offline' ? 'going offline' : 'a server error'), async () => {
      const p = await load({ failures: { '/v1/account/session': [failure, failure, failure] } });
      assert.equal(p.calls.filter((c) => c.path === '/v1/account/session').length, 3);
      assert.equal(p.visible('#accountPasskeyGate'), true);
      assert.equal(p.visible('#securityCards'), false);
      assert.equal(p.visible('#accountPasskeyUnlock'), false);
      assert.equal(p.visible('#accountPasskeyNote'), false);
      assert.equal(p.visible('#accountFallbackPass'), true);
      assert.equal(p.visible('#accountFallbackCode'), true);
      assert.equal(p.el('#accountFallbackMethod').value, 'totp');
      assert.equal(p.el('#accountPasskeyMsg').textContent, '');
      assert.equal(p.calls.some((c) => c.path === OPTIONS), false);
      noRawError(p);

      p.el('#accountFallbackPass').value = 'correct horse battery 42';
      p.el('#accountFallbackCode').value = '123456';
      await p.click('#accountFallbackGo');
      assert.equal(p.visible('#securityCards'), true);
      assert.equal(p.visible('#accountPasskeyGate'), false);
      const before = p.calls.length;
      await p.retryTimer();
      assert.equal(p.calls.length, before);
      assert.equal(p.visible('#securityCards'), true);
    });
  }

  it('recovers the registered passkey automatically after repeated server errors and preserves entered fallback details', async () => {
    const error = [503, 'account_security_unavailable'];
    const p = await load({ passkey: true, failures: { '/v1/account/session': [error, error, error, error] } });
    assert.equal(p.visible('#accountFallbackPass'), true);
    assert.equal(p.visible('#accountPasskeyUnlock'), false);
    p.el('#accountFallbackPass').value = 'correct horse battery 42';
    await p.retryTimer();
    assert.equal(p.visible('#accountFallbackPass'), true);
    assert.equal(p.visible('#securityCards'), false);
    assert.equal(p.el('#accountPasskeyMsg').textContent, '');

    await p.retryTimer();
    assert.equal(p.visible('#accountPasskeyUnlock'), true);
    assert.equal(p.visible('#accountFallbackPass'), true);
    assert.equal(p.el('#accountFallbackPass').value, 'correct horse battery 42');
    assert.equal(p.visible('#securityCards'), false);
    await p.click('#accountPasskeyUnlock');
    assert.equal(p.visible('#securityCards'), true);
  });

  it('restores the setup flow on reconnect when the lookup failed for an account without a passcode', async () => {
    const p = await load({ passcode: false, failures: { '/v1/account/session': ['offline', 'offline', 'offline'] } });
    assert.equal(p.visible('#accountFallbackPass'), true);
    await p.online();
    assert.equal(p.visible('#passSet'), true);
    assert.equal(p.visible('#accountPasskeyUnlock'), false);
    assert.equal(p.visible('#securityCards'), false);
    noRawError(p);
  });

  it('recovers automatically for a temporary failure and selects the account verification method', async () => {
    const p = await load({ method: 'email', failures: { '/v1/account/session': [[503, 'account_security_unavailable']] } });
    assert.equal(p.calls.filter((c) => c.path === '/v1/account/session').length, 2);
    assert.equal(p.visible('#accountFallbackPass'), true);
    assert.equal(p.el('#accountFallbackMethod').value, 'email');

    const q = await load({ method: 'email', failures: { '/v1/account/session': [[429, 'rate_limited']] } });
    assert.equal(q.visible('#accountFallbackPass'), true);
    assert.equal(q.visible('#accountPasskeyUnlock'), false);
    assert.equal(q.el('#accountPasskeyMsg').textContent, '');
    await q.retryTimer();
    assert.equal(q.el('#accountFallbackMethod').value, 'email');
    assert.equal(q.visible('#securityCards'), false);
  });

});
