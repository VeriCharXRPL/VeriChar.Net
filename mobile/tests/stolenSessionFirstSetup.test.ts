/**
 * First-time setup on the phone: a remembered session re-verifies the sign-in contact, keeps the same code
 * while the user leaves to read it, and then continues setup.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import * as signInSteps from '../src/auth/signInSteps.ts';
import { plain, say, codeOf } from '../src/ui/copy.ts';
import { securitySummary } from '../src/flows/accountSecurity.ts';
import { GOOD_ENV, TOKEN } from './helpers.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;
function stub(name: string) { const f: Any = function Stub() { return null; }; f.displayName = name; return f; }
let sequence = 0;

async function mount(screen: 'signin' | 'settings', opts: { stale?: boolean; passcode?: boolean } = {}) {
  const id = 'account-' + (++sequence);
  const state = {
    stale: opts.stale !== false, passcode: opts.passcode === true, second: false,
    token: TOKEN, signedIn: true, sentCodes: 0, expireNext: false, role: screen === 'settings' ? 'donor' : 'charity',
  };
  const sent: { path: string; body: Any }[] = [];
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const refusal = () => reply(403, { error: 'step_up_required', reverifySignIn: true });
  const security = () => ({
    signedIn: true, passkeyRegistered: false,
    account: { id, role: state.role, address: null, signInContact: { method: 'email', sentTo: 'c...@example.org' } },
    passcode: { set: state.passcode, lockedUntil: null },
    secondFactor: { enabled: state.second, totp: state.second },
    vault: { present: false },
    session: { passcodeOk: state.passcode, secondFactorOk: state.second, expiresAt: new Date(Date.now() + 3600_000).toISOString() },
    setupNeedsReverify: state.stale && (!state.passcode || !state.second),
  });
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : undefined;
    sent.push({ path, body });
    if (path === '/v1/account/session' || path === '/v1/account/security') return reply(200, security());
    if (path === '/v1/account/contact/reverify') {
      state.sentCodes++;
      return reply(202, { challengeId: 'reverify-' + id + '-' + state.sentCodes, method: 'email', sentTo: 'c...@example.org', expiresAt: new Date(Date.now() + 600_000).toISOString() });
    }
    if (path === '/v1/account/contact/reverify/finish') {
      if (state.expireNext) { state.expireNext = false; return reply(410, { error: 'code_expired' }); }
      assert.equal(body.challengeId, 'reverify-' + id + '-' + state.sentCodes);
      assert.equal(body.code, '123456');
      state.stale = false;
      return reply(201, { ...security(), token: 'vcas_' + 'c'.repeat(64), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
    }
    if (path === '/v1/account/passcode') {
      if (state.stale) return refusal();
      state.passcode = true;
      return reply(200, security());
    }
    if (path === '/v1/account/2fa/totp/enroll') {
      if (state.stale) return refusal();
      assert.equal(state.passcode, true);
      return reply(201, { secret: 'JBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/x' });
    }
    return reply(404, { error: 'not_found' });
  };
  const session = () => ({ token: state.token, expiresAt: new Date(Date.now() + 3600_000).toISOString() });
  const sessions = {
    account: () => state.signedIn ? session() : null,
    accountGeneration: () => 0,
    set: async (_kind: string, s: Any) => { state.token = s.token; },
  };
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => state.signedIn ? state.token : null,
    getPortalToken: () => null, getRole: () => state.role as 'charity' | 'donor',
    onAccountTokenRotated: (s) => { state.token = s.token; },
  });

  let slots: Any[] = [];
  let effects: Array<() => void> = [];
  let i = 0;
  const React = {
    useState(init: Any) {
      const k = i++;
      if (!(k in slots)) slots[k] = typeof init === 'function' ? init() : init;
      const own = slots;
      return [slots[k], (v: Any) => { own[k] = typeof v === 'function' ? v(own[k]) : v; }];
    },
    useRef(init: Any) { const k = i++; if (!(k in slots)) slots[k] = { current: init }; return slots[k]; },
    useContext() { i++; return false; },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const k = i++;
      const prev = slots[k];
      if (!prev || !deps || deps.length !== prev.deps.length || deps.some((d, j) => !Object.is(d, prev.deps[j]))) {
        const entry = { deps: deps ?? [] };
        slots[k] = entry;
        effects.push(() => { fn(); });
      }
    },
    createElement(type: Any, props: Any, ...children: Any[]) { return { type, props: { ...(props || {}), children: children.length === 1 ? children[0] : children } }; },
    Fragment: 'Fragment',
  };
  const ui: Record<string, Any> = { FOOTER_LINE: '' };
  for (const n of ['Body', 'Button', 'Check', 'Choice', 'Choices', 'Field', 'Note', 'RecoveryCodes', 'Row', 'Steps', 'Title', 'Workspace']) ui[n] = stub(n);
  const crypto = {
    MIN_PASSCODE_LENGTH: 12,
    newPasscodeVerifier: async () => ({ authVerifier: 'verifier', kdf: {} }),
    deriveAuthVerifier: async () => 'verifier',
    isVaultOpen: () => false,
  };
  const mocks: Record<string, Any> = {
    react: { ...React, default: React },
    'react-native': { Platform: { OS: 'android' }, View: stub('View'), Share: {}, StyleSheet: { create: (s: Any) => s } },
    'expo-linking': {},
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain, say, codeOf },
    '../ui/kit.tsx': ui,
    '../state/sessions.ts': { sessions },
    '../platform/privacyScreen.ts': { usePrivateScreen: () => {} },
    '../auth/signInSteps.ts': signInSteps,
    '../crypto/vault.ts': crypto,
    './LockScreen.tsx': { AppLockedContext: {} },
    '../flows/signer.tsx': { useSigner: () => ({}), useXamanRecovered: () => null, recoveredLink: () => null },
    '../flows/accountSecurity.ts': {
      securitySummary,
      saveAccountPasscode: async () => {
        try { await api.setPasscode('verifier', {} as Any); return { ok: true }; }
        catch (e) { return { ok: false, code: codeOf(e) }; }
      },
    },
    '../auth/passkeys.ts': { passkeysSupported: () => false, isIosPasskeysUnavailable: () => false },
    '../auth/securityUnlock.ts': { unlockAccountSecurity: async () => ({ ok: true }) },
    '../crypto/shared/keyVault.js': { __esModule: true, default: {} },
  };
  const file = screen === 'signin' ? 'src/screens/AccountSignIn.tsx' : 'src/screens/SettingsScreen.tsx';
  const module = { exports: {} as Any };
  const code = ts.transpileModule(readFileSync(root + file, 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
  }).outputText;
  vm.runInNewContext(code, {
    module, exports: module.exports, console, Date, Promise, Error, setTimeout, clearTimeout, React,
    require: (name: string) => name in mocks ? mocks[name] : new Proxy({}, { get: (_t, k) => k === '__esModule' ? true : stub(String(k)) }),
  });
  const Screen = screen === 'signin' ? module.exports.AccountSignIn : module.exports.SettingsScreen;
  let tree: Any;
  const settle = async () => {
    for (let n = 0; n < 8; n++) {
      await new Promise((r) => setTimeout(r, 5));
      i = 0;
      tree = Screen({
        role: state.role, api, authenticate: async () => ({ success: true }), remembered: true,
        onAccount() {}, onReady() {}, onBack() {}, onSignOut() {},
      });
      while (effects.length) effects.shift()!();
    }
  };
  const walk = (node: Any, fn: (p: Any) => void) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) { for (const n of node) walk(n, fn); return; }
    if (node.props) { fn(node.props); walk(node.props.children, fn); walk(node.props.footer, fn); }
  };
  const text = (node: Any = tree): string => {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (Array.isArray(node)) return node.map((n) => text(n)).filter(Boolean).join('\n');
    if (node.props) return text(node.props.children);
    return '';
  };
  const find = (label: string | RegExp, kind: 'button' | 'field' = 'button') => {
    let found: Any;
    walk(tree, (p) => {
      const match = typeof label === 'string' ? p.label === label : typeof p.label === 'string' && label.test(p.label);
      if (match && (kind === 'button' ? typeof p.onPress === 'function' : typeof p.onChangeText === 'function')) found = p;
    });
    assert.ok(found, '"' + String(label) + '" is on screen. Screen text: ' + text());
    return found;
  };
  const click = async (label: string) => { find(label).onPress(); await settle(); };
  const fill = async (label: string | RegExp, value: string) => { find(label, 'field').onChangeText(value); await settle(); };
  const setPasscode = async () => {
    await fill(/^New passcode/, 'correct horse battery 42');
    await fill('Type it again', 'correct horse battery 42');
    await click(screen === 'signin' ? 'Save passcode' : 'Save passcode');
  };
  const remount = async () => { slots = []; effects = []; await settle(); };
  const verify = async () => { await fill('6-digit code', '123456'); await click('Continue'); };
  await settle();
  return { state, sent, click, fill, setPasscode, remount, verify, text: () => text() };
}

test('a new mobile sign-in sets the first passcode and starts 2-step without another code', async () => {
  const m = await mount('signin', { stale: false });
  await m.setPasscode();
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /JBSWY3DPEHPK3PXP/);
  assert.equal(m.state.sentCodes, 0);
});

test('a remembered mobile session re-verifies automatically and keeps the same code after the app locks', async () => {
  const m = await mount('signin');
  assert.match(m.text(), /Enter your code/);
  assert.equal(m.state.sentCodes, 1);
  // The user leaves to read the email; the app locks and the sign-in screen mounts again.
  await m.remount();
  await m.remount();
  assert.match(m.text(), /Enter your code/);
  assert.equal(m.state.sentCodes, 1, 'returning to the app must not replace the code');
  await m.verify();
  await m.setPasscode();
  assert.equal(m.state.passcode, true);
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /JBSWY3DPEHPK3PXP/);
});

test('mobile setup that becomes stale asks for the sign-in code and replaces an expired code', async () => {
  const m = await mount('signin', { stale: false, passcode: true });
  m.state.stale = true;
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /Enter your code/);
  m.state.expireNext = true;
  await m.verify();
  assert.equal(m.state.sentCodes, 2);
  await m.verify();
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /JBSWY3DPEHPK3PXP/);
});

test('mobile Settings returns to 2-step setup after re-verifying the sign-in contact', async () => {
  const m = await mount('settings', { passcode: true });
  await m.click('Set up or manage 2-step verification');
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /Enter your code/);
  m.state.expireNext = true;
  await m.verify();
  assert.equal(m.state.sentCodes, 2);
  await m.verify();
  assert.equal(m.state.token, 'vcas_' + 'c'.repeat(64));
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /JBSWY3DPEHPK3PXP/);
});
