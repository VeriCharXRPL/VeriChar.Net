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
import { saveAccountPasscode } from '../src/flows/accountSecurity.ts';
import * as scopeGuard from '../src/security/scopeGuard.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import * as proofHash from '../src/security/proofHash.ts';
import { securitySummary } from '../src/flows/accountSecurity.ts';
import { GOOD_ENV, TOKEN } from './helpers.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;
function stub(name: string) { const f: Any = function Stub() { return null; }; f.displayName = name; return f; }
let sequence = 0;

const WALLET_ADDRESS = 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY';
const compile = (file: string) => ts.transpileModule(readFileSync(root + file, 'utf8'), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
}).outputText;

async function mount(screen: 'signin' | 'settings', opts: {
  stale?: boolean; passcode?: boolean; wallet?: boolean; passcodeError?: Record<string, unknown>; cancelWalletOnce?: boolean; deferWalletOnce?: boolean; persistent?: boolean; killBeforeSave?: boolean;
} = {}) {
  const id = 'account-' + (++sequence);
  const state = {
    stale: opts.stale !== false, passcode: opts.passcode === true, second: false,
    token: TOKEN, signedIn: true, sentCodes: 0, expireNext: false, role: screen === 'settings' ? 'donor' : 'charity',
    passcodeLocked: false, continued: 0, walletCancelled: false,
  };
  const sent: { path: string; body: Any }[] = [];
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const refusal = () => reply(403, { error: 'step_up_required', reverifySignIn: true });
  const security = () => ({
    signedIn: true, passkeyRegistered: false,
    account: { id, role: state.role, address: opts.wallet ? WALLET_ADDRESS : null, signInContact: opts.wallet ? null : { method: 'email', sentTo: 'c...@example.org' } },
    passcode: { set: state.passcode, lockedUntil: null },
    secondFactor: { enabled: state.second, totp: state.second },
    vault: { present: false },
    session: { passcodeOk: state.passcode && !state.passcodeLocked, secondFactorOk: state.second, expiresAt: new Date(Date.now() + 3600_000).toISOString() },
    setupNeedsReverify: state.stale && (!state.passcode || !state.second),
  });
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : undefined;
    sent.push({ path, body });
    if (path === '/v1/account/session' || path === '/v1/account/security') return reply(200, security());
    if (path === '/v1/account/contact/reverify' && opts.wallet) {
      return reply(409, { error: 'contact_unavailable', wallet: { id, role: state.role, address: WALLET_ADDRESS } });
    }
    if (path === '/v1/account/signin/challenge') {
      if (body.reverify === true) {
        assert.equal(init.headers.authorization, 'Bearer ' + state.token);
        assert.equal(body.address, undefined);
      } else assert.equal(body.address, WALLET_ADDRESS);
      assert.equal(body.via, 'xaman');
      return reply(201, { challengeId: 'wallet-' + id, requestSecret: 'secret', expiresAt: new Date(Date.now() + 300_000).toISOString(), xaman: { signUrl: 'https://xumm.app/sign/wallet' } });
    }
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
      if (opts.passcodeError) { const error = opts.passcodeError; delete opts.passcodeError; return reply(403, error); }
      if (state.stale) return refusal();
      state.passcode = true;
      return reply(200, security());
    }
    if (path === '/v1/account/passcode/kdf') return reply(200, { kdf: { salt: 'salt', iterations: 1 } });
    if (path === '/v1/account/passcode/verify') {
      state.passcodeLocked = false;
      return reply(200, security());
    }
    if (path === '/v1/account/2fa/totp/enroll') {
      if (state.stale) return refusal();
      if (state.passcodeLocked) return reply(403, { error: 'passcode_verification_required' });
      assert.equal(state.passcode, true);
      return reply(201, { secret: 'JBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/x' });
    }
    return reply(404, { error: 'not_found' });
  };
  const session = () => ({ token: state.token, expiresAt: new Date(Date.now() + 3600_000).toISOString() });
  const disk = new Map<string, string>();
  const storageModules = new Map<string, Any>();
  const savedAtResponse: Array<string | null> = [];
  let savedWhenSessionSet: Array<string | null> = [];
  const loadStorage = (file: string): Any => {
    if (storageModules.has(file)) return storageModules.get(file);
    const mod = { exports: {} as Any };
    const deps: Record<string, Any> = {
      'expo-secure-store': {
        WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
        getItemAsync: async (k: string) => disk.get(k) ?? null,
        setItemAsync: async (k: string, v: string) => { disk.set(k, v); },
        deleteItemAsync: async (k: string) => { disk.delete(k); },
      },
      '../security/seedGuard.ts': seedGuard,
      '../auth/xamanRecords.ts': xamanRecords,
      '../security/proofHash.ts': proofHash,
    };
    vm.runInNewContext(compile(file), {
      module: mod, exports: mod.exports, console, Date, Promise, Error, JSON, TextEncoder,
      require: (name: string) => {
        if (name in deps) return deps[name];
        if (name === '../storage/sessionStore.ts') return loadStorage('src/storage/sessionStore.ts');
        throw new Error('Unexpected import: ' + name);
      },
    });
    storageModules.set(file, mod.exports);
    return mod.exports;
  };
  const store = opts.persistent ? loadStorage('src/storage/sessionStore.ts') : null;
  const realSessions = opts.persistent ? loadStorage('src/state/sessions.ts').sessions : null;
  if (realSessions) await realSessions.set('account', session());
  const sessions: Any = realSessions ? {
    ...realSessions,
    set: async (kind: 'account' | 'portal', value: Any) => {
      savedWhenSessionSet.push(disk.get('vc.contactReverify') ?? null);
      if (opts.killBeforeSave) await new Promise<void>(() => {});
      await realSessions.set(kind, value);
      if (kind === 'account') state.token = value.token;
    },
  } : {
    account: () => state.signedIn ? session() : null,
    accountGeneration: () => 0,
    set: async (_kind: string, s: Any) => { state.token = s.token; },
  };
  const screenFetch: FetchLike = async (url, init) => {
    if (opts.persistent && new URL(url).pathname === '/v1/account/contact/reverify/finish') {
      savedAtResponse.push(disk.get('vc.contactReverify') ?? null);
    }
    return fetchImpl(url, init);
  };
  savedWhenSessionSet = [];
  const api = createApiClient({
    ...(store ? {
      pendingContactReverification: {
        save: store.savePendingContactReverification,
        load: store.loadPendingContactReverification,
        clear: store.clearPendingContactReverification,
      },
      getPendingWalletReverifications: async () => [],
      getAccountGeneration: sessions.accountGeneration,
    } : {}),
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl: screenFetch, getAccountToken: () => state.signedIn ? state.token : null,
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
  const recoveryHandlers: Array<(e: Any) => boolean | Promise<boolean>> = [];
  const signed: Any[] = [];
  const finishWallet = async () => {
    state.stale = false;
    // Like contact re-verification, a session-bound wallet re-verification keeps the unlock checks already passed.
    if (!signed.at(-1)?.ctx?.bound) state.passcodeLocked = state.passcode;
    state.token = 'vcas_' + 'd'.repeat(64);
    return { ...security(), token: state.token, expiresAt: new Date(Date.now() + 1800_000).toISOString() };
  };
  const signer: Any = {
    async sign(input: Any) {
      signed.push(input);
      await input.start();
      if (opts.cancelWalletOnce) { opts.cancelWalletOnce = false; state.walletCancelled = true; return { state: 'cancelled' }; }
      if (opts.deferWalletOnce) { opts.deferWalletOnce = false; return { state: 'deferred' }; }
      return { state: 'done', result: await finishWallet() };
    },
    confirmItsYou: async () => true,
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
    '../flows/signer.tsx': {
      useSigner: () => signer, useOptionalSigner: () => signer,
      useXamanRecovered: (handler: Any) => { recoveryHandlers.push(handler); }, recoveredLink: () => null,
    },
    '../flows/accountSecurity.ts': { securitySummary, saveAccountPasscode },
    '../auth/passkeys.ts': { passkeysSupported: () => false, isIosPasskeysUnavailable: () => false },
    '../auth/securityUnlock.ts': { unlockAccountSecurity: async () => ({ ok: true }) },
    '../crypto/shared/keyVault.js': { __esModule: true, default: {} },
  };
  const file = screen === 'signin' ? 'src/screens/AccountSignIn.tsx' : 'src/screens/SettingsScreen.tsx';
  const module = { exports: {} as Any };
  const code = compile(file);
  vm.runInNewContext(code, {
    module, exports: module.exports, console, Date, Promise, Error, setTimeout, clearTimeout, React,
    require: (name: string) => {
      if (name in mocks) return mocks[name];
      if (name === '../flows/walletReverify.ts') {
        const helper = { exports: {} as Any };
        vm.runInNewContext(compile('src/flows/walletReverify.ts'), {
          module: helper, exports: helper.exports, console, Date, Promise, Error,
          require: (dep: string) => {
            if (dep === 'react') return mocks.react;
            if (dep === '../api/client.ts') return { ApiError };
            if (dep === '../security/scopeGuard.ts') return scopeGuard;
            if (dep === '../state/sessions.ts') return { sessions };
            if (dep === '../ui/copy.ts') return { plain };
            if (dep === './signer.tsx') return mocks['../flows/signer.tsx'];
            throw new Error('Unexpected import: ' + dep);
          },
        });
        mocks[name] = helper.exports;
        return helper.exports;
      }
      return new Proxy({}, { get: (_t, k) => k === '__esModule' ? true : stub(String(k)) });
    },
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
        onContinueSignIn() { state.continued++; },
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
  const recoverWallet = async () => {
    const input = signed[signed.length - 1];
    assert.ok(input && recoveryHandlers.length);
    const event = { request: { kind: input.kind, ctx: input.ctx }, result: await finishWallet() };
    for (const handler of [...recoveryHandlers].reverse()) if (await handler(event)) break;
    await settle();
  };
  const restart = async () => {
    storageModules.clear();
    const store = loadStorage('src/storage/sessionStore.ts');
    const restarted = loadStorage('src/state/sessions.ts').sessions;
    await restarted.restore();
    const recovered = createApiClient({
      config: loadRuntimeConfig(GOOD_ENV),
      fetchImpl: async (url, init) => {
        const path = new URL(url).pathname;
        if (path === '/v1/account/session/refresh') {
          return restarted.account()?.token === TOKEN ? reply(401, { error: 'account_session_required' }) : reply(200, security());
        }
        return fetchImpl(url, init);
      },
      getAccountToken: () => restarted.account()?.token ?? null,
      getAccountGeneration: restarted.accountGeneration,
      onAccountTokenRotated: (value) => restarted.set('account', { token: value.token, expiresAt: value.expiresAt! }),
      getPendingWalletReverifications: async () => [],
      pendingContactReverification: {
        save: store.savePendingContactReverification,
        load: store.loadPendingContactReverification,
        clear: store.clearPendingContactReverification,
      },
      getPortalToken: () => null,
      getRole: () => state.role as 'charity' | 'donor',
    });
    return { sessions: restarted, api: recovered };
  };
  return { state, sent, signed, click, fill, setPasscode, remount, verify, recoverWallet, disk, savedAtResponse, savedWhenSessionSet, restart, text: () => text() };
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

test('mobile Settings sends a sign-in code for the first passcode only when the server asks for re-verification', async () => {
  const other = await mount('settings', { stale: false, passcodeError: { error: 'step_up_required', maxAgeSeconds: 300 } });
  await other.click('Set passcode');
  await other.setPasscode();
  assert.equal(other.state.sentCodes, 0, 'an ordinary step-up refusal must not send a sign-in code');
  assert.doesNotMatch(other.text(), /Enter your code/);
  assert.ok(other.text().includes(plain('step_up_required')), other.text());

  const stringFlag = await mount('settings', { stale: false, passcodeError: { error: 'step_up_required', reverifySignIn: 'true' } });
  await stringFlag.click('Set passcode');
  await stringFlag.setPasscode();
  assert.equal(stringFlag.state.sentCodes, 0);

  const needed = await mount('settings', { stale: true });
  await needed.click('Set passcode');
  await needed.setPasscode();
  assert.equal(needed.state.sentCodes, 1);
  assert.match(needed.text(), /Enter your code/);
  await needed.verify();
  await needed.setPasscode();
  assert.equal(needed.state.passcode, true);
});

test('a wallet-only mobile account signs in with its linked wallet and continues first-time setup', async () => {
  const m = await mount('signin', { wallet: true, cancelWalletOnce: true });
  assert.match(m.text(), /Sign in with Xaman/);
  assert.ok(m.text().includes(WALLET_ADDRESS));
  assert.equal(m.state.sentCodes, 0);
  assert.equal(m.signed.length, 0, 'wallet signing starts when the user taps the button');

  // The wallet screen shows its title and one button with the same existing label.
  await m.click('Sign in with Xaman');
  assert.equal(m.state.walletCancelled, true);
  assert.equal(m.state.stale, true);
  await m.click('Sign in with Xaman');
  assert.equal(m.signed[1].kind, 'account');
  assert.match(m.text(), /Create your passcode/);
  await m.setPasscode();
  assert.equal(m.state.passcode, true);

  m.state.stale = true;
  await m.click('Set up an authenticator app');
  await m.click('Sign in with Xaman');
  // The passcode was already entered in this session, as with contact re-verification.
  assert.match(m.text(), /Turn on 2-step/);
  await m.click('Set up an authenticator app');
  assert.match(m.text(), /JBSWY3DPEHPK3PXP/);

  const locked = await mount('signin', { wallet: true });
  await locked.click('Sign in with Xaman');
  await locked.setPasscode();
  locked.state.stale = true;
  await locked.click('Set up an authenticator app');
  locked.state.passcodeLocked = true;
  await locked.click('Sign in with Xaman');
  assert.match(locked.text(), /Your passcode/);
  await locked.fill('VeriChar passcode', 'correct horse battery 42');
  await locked.click('Continue');
  await locked.click('Set up an authenticator app');
  assert.match(locked.text(), /JBSWY3DPEHPK3PXP/);
});

test('mobile Settings lets a wallet-only account finish wallet sign-in after returning to the app', async () => {
  const m = await mount('settings', { wallet: true, deferWalletOnce: true });
  await m.click('Set passcode');
  await m.setPasscode();
  assert.ok(m.text().includes(WALLET_ADDRESS));
  await m.click('Sign in with Xaman');
  assert.equal(m.state.stale, true);
  await m.recoverWallet();
  assert.match(m.text(), /Set your passcode/);
  await m.setPasscode();
  assert.equal(m.state.passcode, true);

  const second = await mount('settings', { wallet: true, passcode: true });
  await second.click('Set up or manage 2-step verification');
  await second.click('Set up an authenticator app');
  await second.click('Sign in with Xaman');
  assert.equal(second.state.continued, 0);
  await second.click('Set up an authenticator app');
  assert.match(second.text(), /JBSWY3DPEHPK3PXP/);
});

for (const screen of ['signin', 'settings'] as const) {
  test('mobile ' + screen + ' clears the saved contact re-verification when its code screen finishes', async () => {
    const m = await mount(screen, { persistent: true, passcode: screen === 'settings' });
    if (screen === 'settings') {
      await m.click('Set up or manage 2-step verification');
      await m.click('Set up an authenticator app');
    }
    assert.match(m.text(), /Enter your code/);

    m.state.expireNext = true;
    await m.verify();
    assert.ok(m.savedAtResponse[0], 'the request saved its recovery record before sending');
    assert.equal(m.state.sentCodes, 2);
    assert.equal(m.disk.has('vc.contactReverify'), false, 'expired code leaves nothing saved');

    await m.verify();
    assert.ok(m.savedAtResponse[1], 'the successful request also saved a recovery record');
    assert.equal(m.state.token, 'vcas_' + 'c'.repeat(64));
    assert.deepEqual(m.savedWhenSessionSet, [m.savedAtResponse[1]], 'the record remains until the screen saves the session');
    assert.equal(JSON.parse(m.disk.get('vc.session')!).token, m.state.token);
    assert.equal(m.disk.has('vc.contactReverify'), false);
  });

  test('mobile ' + screen + ' recovers silently after the app stops between a successful finish and saving the session', async () => {
    const m = await mount(screen, { persistent: true, passcode: screen === 'settings', killBeforeSave: true });
    if (screen === 'settings') {
      await m.click('Set up or manage 2-step verification');
      await m.click('Set up an authenticator app');
    }
    assert.match(m.text(), /Enter your code/);
    await m.verify();
    assert.equal(m.savedWhenSessionSet.length, 1, 'the finish succeeded and the app stopped before saving');
    assert.equal(JSON.parse(m.disk.get('vc.session')!).token, TOKEN);

    const restarted = await m.restart();
    const unlocked = await restarted.api.refreshSession();
    assert.equal(unlocked.signedIn, true);
    assert.equal(restarted.sessions.account()?.token, 'vcas_' + 'c'.repeat(64));
    assert.equal(JSON.parse(m.disk.get('vc.session')!).token, 'vcas_' + 'c'.repeat(64));
    assert.equal(m.disk.has('vc.contactReverify'), false);
  });
}
