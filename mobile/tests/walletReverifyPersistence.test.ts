/**
 * Wallet re-verification through the real screens, shared signer and SecureStore wrapper:
 * returning to the Settings panel, leaving with Back, and binding the request to the current session.
 */
import { sha256Hex as testSha256Hex } from '../src/security/proofHash.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomUUID, randomBytes } from 'node:crypto';
import path from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import * as signInSteps from '../src/auth/signInSteps.ts';
import * as copy from '../src/ui/copy.ts';
import * as scopeGuard from '../src/security/scopeGuard.ts';
import * as accountSecurity from '../src/flows/accountSecurity.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import * as xamanSession from '../src/auth/xamanSession.ts';
import { GOOD_ENV, TOKEN } from './helpers.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;
const ADDRESS = 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY';
const ID = 'account-wallet';
function stub(name: string) { const f: Any = function Stub() { return null; }; f.displayName = name; return f; }

function appReturn(env: Record<string, unknown>) {
  const source = ts.createSourceFile('App.tsx', readFileSync(root + 'src/App.tsx', 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let expression: ts.Expression | undefined;
  const visit = (node: ts.Node) => {
    if (ts.isJsxAttribute(node) && node.name.getText(source) === 'onSettingsReverify'
        && node.initializer && ts.isJsxExpression(node.initializer)) expression = node.initializer.expression;
    ts.forEachChild(node, visit);
  };
  visit(source);
  if (!expression) return undefined;
  const js = ts.transpileModule('result = (' + expression.getText(source) + ');', {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  const context: Any = { ...env, result: undefined };
  vm.runInNewContext(js, context);
  return context.result;
}

async function app(initial: 'settings' | 'signin') {
  const storage = new Map<string, string>();
  const sent: { path: string; body: Any; auth?: string }[] = [];
  const server = {
    result: 'pending' as 'pending' | 'signed' | 'expired' | 'declined',
    stale: true, passcode: false, token: TOKEN as string | null,
    holdChallenge: false, releaseChallenge: null as null | (() => void),
    goneFinishes: 0, loseFinish: false,
  };
  let route: 'settings' | 'signin' | 'away' = initial;
  const security = () => ({
    signedIn: true, passkeyRegistered: false,
    account: { id: ID, role: 'charity', address: ADDRESS, signInContact: null },
    passcode: { set: server.passcode, lockedUntil: null },
    secondFactor: { enabled: false, totp: false },
    vault: { present: false },
    session: { passcodeOk: server.passcode, secondFactorOk: false, expiresAt: new Date(Date.now() + 3600_000).toISOString() },
    setupNeedsReverify: server.stale,
  });
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const fetchImpl: FetchLike = async (url, init) => {
    const p = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : undefined;
    sent.push({ path: p, body, auth: init.headers.authorization });
    if (p === '/v1/account/session' || p === '/v1/account/security') return reply(200, security());
    if (p === '/v1/account/contact/reverify') return reply(409, { error: 'contact_unavailable', wallet: { id: ID, role: 'charity', address: ADDRESS } });
    if (p === '/v1/account/passcode') return server.stale
      ? reply(403, { error: 'step_up_required', reverifySignIn: true })
      : (server.passcode = true, reply(200, security()));
    if (p === '/v1/account/passcode/kdf') return reply(200, { kdf: { salt: 'salt', iterations: 1 } });
    if (p === '/v1/account/2fa/totp/enroll') return server.stale
      ? reply(403, { error: 'step_up_required', reverifySignIn: true })
      : reply(201, { secret: 'JBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/x' });
    if (p === '/v1/account/signin/challenge') {
      if (server.holdChallenge) await new Promise<void>((r) => { server.releaseChallenge = r; });
      const id = randomUUID();
      return reply(201, { challengeId: id, requestSecret: randomBytes(32).toString('hex'),
        expiresAt: new Date(Date.now() + 300_000).toISOString(), xaman: { signUrl: 'https://xumm.app/sign/' + id } });
    }
    if (p === '/v1/account/signin/finish') {
      if (server.goneFinishes > 0) {
        server.goneFinishes -= 1;
        return reply(410, { error: 'challenge_expired' });
      }
      if (server.loseFinish) {
        server.loseFinish = false;
        throw new TypeError('Network request failed');
      }
      if (server.result === 'pending') return reply(202, { state: 'waiting_for_signature' });
      if (server.result === 'expired') return reply(410, { error: 'challenge_expired' });
      if (server.result === 'declined') return reply(409, { error: 'signature_declined' });
      server.stale = false;
      return reply(201, { ...security(), token: 'vcas_' + 'd'.repeat(64), expiresAt: new Date(Date.now() + 1800_000).toISOString() });
    }
    return reply(404, { error: 'not_found' });
  };
  const sessions = {
    account: () => server.token ? { token: server.token, expiresAt: new Date(Date.now() + 3600_000).toISOString() } : null,
    accountGeneration: () => 0,
    endedByExpiry: () => false,
    set: async (_kind: string, s: Any) => { server.token = s.token; },
  };
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl,
    getAccountToken: () => server.token, getPortalToken: () => null, getRole: () => 'charity',
  });

  type Instance = { hooks: Any[]; index: number; queue: (() => void)[] };
  const instance = (): Instance => ({ hooks: [], index: 0, queue: [] });
  let provider = instance();
  let screen = instance();
  let active = provider;
  const listeners = new Set<(s: string) => void>();
  let resolveReturn: ((o: Any) => void) | null = null;
  let xaman: Any = null;
  const opened: string[] = [];

  const React: Any = {
    useState(init: Any) {
      const own = active; const k = own.index++;
      if (!(k in own.hooks)) own.hooks[k] = typeof init === 'function' ? init() : init;
      return [own.hooks[k], (v: Any) => { own.hooks[k] = typeof v === 'function' ? v(own.hooks[k]) : v; }];
    },
    useRef(init: Any) { const own = active; const k = own.index++; if (!(k in own.hooks)) own.hooks[k] = { current: init }; return own.hooks[k]; },
    useMemo(fn: () => Any, deps?: unknown[]) {
      const own = active; const k = own.index++; const prev = own.hooks[k];
      if (!prev || !deps || deps.some((d, j) => !Object.is(d, prev.deps[j]))) own.hooks[k] = { value: fn(), deps: deps ?? [] };
      return own.hooks[k].value;
    },
    useCallback(fn: Any, deps: unknown[]) { return React.useMemo(() => fn, deps); },
    useContext(ctx: Any) { return ctx === lockedContext ? false : (active === screen ? signerValue : false); },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const own = active; const k = own.index++; const prev = own.hooks[k];
      if (!prev || !deps || deps.length !== prev.deps.length || deps.some((d, j) => !Object.is(d, prev.deps[j]))) {
        const entry: Any = { deps: deps ?? [], cleanup: undefined, effect: true };
        own.hooks[k] = entry;
        own.queue.push(() => { if (prev?.cleanup) prev.cleanup(); entry.cleanup = fn() || undefined; });
      }
    },
    createContext(value: Any) { return { Provider: 'ContextProvider', value }; },
    createElement(type: Any, props: Any, ...children: Any[]) { return { type, props: { ...(props || {}), children: children.length === 1 ? children[0] : children } }; },
    Fragment: 'Fragment',
  };
  let signerValue: Any = null;
  const lockedContext = {};

  const ui: Record<string, Any> = { FOOTER_LINE: '' };
  for (const n of ['Body', 'Button', 'Check', 'Choice', 'Choices', 'Field', 'Note', 'RecoveryCodes', 'Row', 'Steps', 'Title', 'Workspace']) ui[n] = stub(n);
  const XamanSheet = stub('XamanSheet');

  let modules = new Map<string, Any>();
  const external: Record<string, Any> = {
    react: { ...React, default: React },
    'react/jsx-runtime': {
      jsx: (type: Any, props: Any) => ({ type, props: { ...(props || {}) } }),
      jsxs: (type: Any, props: Any) => ({ type, props: { ...(props || {}) } }),
      Fragment: 'Fragment',
    },
    'react-native': {
      Platform: { OS: 'android' }, View: stub('View'), Share: {}, StyleSheet: { create: (s: Any) => s },
      BackHandler: { addEventListener: () => ({ remove() {} }) },
      AppState: { addEventListener: (_: string, fn: (s: string) => void) => { listeners.add(fn); return { remove: () => listeners.delete(fn) }; } },
    },
    'expo-linking': {},
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
      getItemAsync: async (k: string) => storage.get(k) ?? null,
      setItemAsync: async (k: string, v: string) => { storage.set(k, v); },
      deleteItemAsync: async (k: string) => { storage.delete(k); },
    },
  };
  const byPath: Record<string, Any> = {
    'src/api/client.ts': { ApiError },
    'src/ui/copy.ts': copy,
    'src/ui/kit.tsx': ui,
    'src/state/sessions.ts': { sessions },
    'src/platform/privacyScreen.ts': { usePrivateScreen() {} },
    'src/platform/device.ts': { openUrl: async (url: string) => { opened.push(url); } },
    'src/auth/signInSteps.ts': signInSteps,
    'src/security/scopeGuard.ts': scopeGuard,
    'src/security/seedGuard.ts': seedGuard,
    'src/security/proofHash.ts': { sha256Hex: testSha256Hex },
    'src/auth/xamanRecords.ts': xamanRecords,
    'src/auth/xamanSession.ts': {
      ...xamanSession,
      createXamanSession: (deps: Any) => { const created = xamanSession.createXamanSession(deps); xaman = created; return created; },
    },
    'src/auth/useXamanReturn.ts': { useXamanReturn: (_s: Any, cb: Any) => { resolveReturn = cb; } },
    'src/sheets/XamanSheet.tsx': { XamanSheet },
    'src/sheets/StepUpSheet.tsx': { StepUpSheet: stub('StepUpSheet') },
    'src/crypto/vault.ts': {
      MIN_PASSCODE_LENGTH: 12,
      newPasscodeVerifier: async () => ({ authVerifier: 'verifier', kdf: {} }),
      deriveAuthVerifier: async () => 'verifier',
      isVaultOpen: () => false,
    },
    'src/screens/LockScreen.tsx': { AppLockedContext: lockedContext },
    'src/flows/accountSecurity.ts': accountSecurity,
    'src/auth/passkeys.ts': { passkeysSupported: () => false, isIosPasskeysUnavailable: () => false },
    'src/auth/securityUnlock.ts': { unlockAccountSecurity: async () => ({ ok: true }) },
    'src/crypto/shared/keyVault.js': { __esModule: true, default: {} },
  };
  const real = new Set(['src/flows/signer.tsx', 'src/flows/walletReverify.ts', 'src/storage/sessionStore.ts',
    'src/screens/SettingsScreen.tsx', 'src/screens/AccountSignIn.tsx']);

  function load(file: string): Any {
    if (file in byPath) return byPath[file];
    if (!real.has(file)) return new Proxy({}, { get: (_t, k) => k === '__esModule' ? true : stub(String(k)) });
    if (modules.has(file)) return modules.get(file).exports;
    const module = { exports: {} as Any };
    modules.set(file, module);
    const js = ts.transpileModule(readFileSync(root + file, 'utf8'), {
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React, esModuleInterop: true },
    }).outputText;
    vm.runInNewContext(js, {
      module, exports: module.exports, console, Date, Promise, Error, setTimeout, clearTimeout, React,
      setInterval, clearInterval,
      require: (name: string) => {
        if (name in external) return external[name];
        if (name.startsWith('.')) return load(path.posix.normalize(path.posix.join(path.posix.dirname(file), name)));
        throw new Error('Unexpected import: ' + name);
      },
    });
    return module.exports;
  }

  let tree: Any;
  let providerTree: Any;
  const walk = (node: Any, fn: (n: Any) => void) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) { for (const n of node) walk(n, fn); return; }
    fn(node);
    if (node.props) {
      for (const [key, value] of Object.entries(node.props)) {
        if (key === 'children' || key === 'footer') walk(value, fn);
      }
    }
  };
  const unmount = (own: Instance) => { for (const h of own.hooks) if (h && h.effect && h.cleanup) { h.cleanup(); h.cleanup = undefined; } };
  const render = () => {
    active = provider; provider.index = 0;
    const onSettingsReverify = appReturn({
      appLock: { isBlocked: () => false }, sessions, route: { at: route }, coldRestore: { current: false },
      setRoute: () => { if (route !== 'settings') { unmount(screen); screen = instance(); route = 'settings'; } },
    });
    providerTree = load('src/flows/signer.tsx').SignerProvider({
      api, accountId: ID, role: 'charity', hardware: null, children: null,
      isAuthenticated: () => !!sessions.account(),
      recoverSession: { isAuthenticated: () => !!sessions.account(), onSignInRequired() {} },
      onSettingsReverify,
    });
    signerValue = providerTree.props.value;
    while (provider.queue.length) provider.queue.shift()!();
    active = screen; screen.index = 0;
    if (route === 'away') tree = null;
    else {
      const Screen = route === 'settings' ? load('src/screens/SettingsScreen.tsx').SettingsScreen : load('src/screens/AccountSignIn.tsx').AccountSignIn;
      tree = Screen({
        role: 'charity', api, authenticate: async () => ({ success: true }), remembered: true,
        onAccount() {}, onReady() {}, onBack() {}, onSignOut() {},
        onContinueSignIn() {},
      });
    }
    while (screen.queue.length) screen.queue.shift()!();
  };
  const settle = async () => {
    for (let n = 0; n < 12; n++) {
      await new Promise((r) => setTimeout(r, 5));
      render();
    }
  };
  const text = (node: Any = tree): string => {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (Array.isArray(node)) return node.map((n) => text(n)).filter(Boolean).join('\n');
    return node.props ? text(node.props.children) : '';
  };
  const button = (label: string) => {
    let found: Any;
    walk(tree, (n) => { if (n.props && n.props.label === label && typeof n.props.onPress === 'function') found = n.props; });
    assert.ok(found, '"' + label + '" is on screen. Screen text: ' + text());
    assert.equal(Boolean(found.disabled), false, '"' + label + '" is enabled');
    return found;
  };
  const click = async (label: string) => { button(label).onPress(); await settle(); };
  const fill = async (label: RegExp, value: string) => {
    let found: Any;
    walk(tree, (n) => { if (n.props && typeof n.props.label === 'string' && label.test(n.props.label) && n.props.onChangeText) found = n.props; });
    assert.ok(found, 'field ' + label + '. Screen text: ' + text());
    found.onChangeText(value);
    await settle();
  };
  const sheet = () => {
    let found: Any;
    walk(providerTree, (n) => { if (n.type === XamanSheet) found = n.props; });
    return found;
  };
  const go = async (next: typeof route) => { unmount(screen); screen = instance(); route = next; await settle(); };
  const coldStart = async () => {
    unmount(screen); unmount(provider);
    screen = instance(); provider = instance(); modules = new Map();
    route = 'signin';
    await settle();
  };
  const check = async () => {
    const o = await xaman.resolvePending('manual');
    if (o.state !== 'none') resolveReturn?.(o);
    await xaman.checkLater();
    await xaman.replayRecovered();
    await settle();
  };
  const beginSettings = async () => {
    await click('Set passcode');
    await fill(/^New passcode/, 'correct horse battery 42');
    await fill(/^Type it again$/, 'correct horse battery 42');
    await click('Save passcode');
    assert.ok(text().includes(ADDRESS), text());
    await click('Sign in with Xaman');
    assert.equal(sheet().visible, true);
  };
  await settle();
  return {
    storage, sent, server, opened, settle, click, fill, sheet, go, coldStart, check, beginSettings,
    route: () => route, text: () => text(),
    stored: () => [...storage.entries()].filter(([k]) => k === 'vc.xamanPending' || k === 'vc.xamanCheckLater').map(([, v]) => v).join('\n'),
    stop: () => { unmount(screen); unmount(provider); },
    hasButton: (label: string) => { let yes = false; walk(tree, (n) => { if (n.props?.label === label && n.props.onPress) yes = true; }); return yes; },
  };
}

test('Settings restores the saved passcode panel after the screen remounts during Xaman', async () => {
  const m = await app('settings');
  try {
    await m.beginSettings();
    const pending = JSON.parse(m.storage.get('vc.xamanPending') || 'null');
    assert.equal(pending.ctx.panel, 'passcode', 'the originating panel is saved with the pending request');
    m.sheet().onCancel();
    await m.settle();
    assert.match(m.stored(), /"panel":"passcode"/, 'a deferred request keeps its panel');

    await m.go('settings');
    assert.match(m.text(), /Account & Security/);
    m.server.result = 'signed';
    await m.check();
    assert.match(m.text(), /Set your passcode/);
    assert.equal(m.stored(), '', 'completion clears the saved panel');

    await m.go('settings');
    assert.doesNotMatch(m.text(), /Set your passcode/, 'a completed return does not reopen later');
  } finally { m.stop(); }
});

test('a cold start returns from Xaman to the 2-step panel in Settings', async () => {
  const m = await app('settings');
  try {
    await m.go('away');
    m.server.passcode = true;
    await m.go('settings');
    await m.click('Set up or manage 2-step verification');
    await m.click('Set up an authenticator app');
    await m.click('Sign in with Xaman');
    assert.equal(JSON.parse(m.storage.get('vc.xamanPending')!).ctx.panel, 'twostep');

    m.server.result = 'signed';
    await m.coldStart();
    await m.settle();
    assert.equal(m.route(), 'settings');
    assert.match(m.text(), /2-step verification/);
    assert.equal(m.stored(), '');
    const finish = m.sent.filter((s) => s.path === '/v1/account/signin/finish').at(-1)!;
    assert.equal(finish.auth, 'Bearer ' + TOKEN);
    const challenge = m.sent.find((s) => s.path === '/v1/account/signin/challenge')!;
    assert.equal(challenge.body.reverify, true);
    assert.equal(challenge.body.address, undefined);
    assert.equal(challenge.auth, 'Bearer ' + TOKEN);
  } finally { m.stop(); }
});

test('cancelling or expiring a Settings wallet sign-in clears its saved panel', async () => {
  for (const ending of ['cancel', 'expired', 'declined'] as const) {
    const m = await app('settings');
    try {
      await m.beginSettings();
      assert.match(m.stored(), /"panel":"passcode"/);
      if (ending === 'cancel') {
        await m.click('Back to Account & Security');
        assert.doesNotMatch(m.stored(), /"panel"/);
      }
      await m.go('away');
      m.server.result = ending === 'cancel' ? 'signed' : ending;
      await m.check();
      await m.settle();
      assert.equal(m.route(), 'away', ending + ' must not reopen Settings');
      assert.equal(m.opened.length, 1, ending + ' must not open Xaman automatically');
      if (ending === 'expired') {
        assert.match(m.stored(), /"gone":true/);
      } else {
        assert.equal(m.stored(), '', ending + ' clears the saved request');
      }
      await m.go('settings');
      if (ending === 'expired') {
        assert.match(m.text(), /That request expired/);
        assert.equal(m.opened.length, 1);
        assert.equal(m.stored(), '');
      }
      assert.doesNotMatch(m.text(), /Set your passcode/);
    } finally { m.stop(); }
  }
});

test('Back on the sign-in wallet screen defers a pending Xaman request and lets the user return', async () => {
  const m = await app('signin');
  try {
    assert.match(m.text(), /Sign in with Xaman/);
    await m.click('Back');
    assert.match(m.text(), /Send me a code|Welcome back/);
    await m.click('Sign in with Xaman');

    await m.click('Sign in with Xaman');
    assert.equal(m.sheet().visible, true);
    await m.click('Back');
    assert.equal(m.sheet().visible, false);
    assert.match(m.text(), /Welcome back/);
    assert.equal(m.storage.has('vc.xamanPending'), false, 'the active request no longer holds the signing sheet');
    assert.equal(m.stored().includes('"dismissed":true'), true, 'the unresolved request is deferred without returning the user');

    // The user can start again from the previous screen.
    await m.click('Sign in with Xaman');
    assert.ok(m.text().includes(ADDRESS), m.text());
    m.server.result = 'signed';
    await m.click('Sign in with Xaman');
    await m.check();
    assert.match(m.text(), /Create your passcode/);
  } finally { m.stop(); }
});

test('Back while the wallet challenge is loading does not open Xaman afterwards', async () => {
  const m = await app('signin');
  try {
    m.server.holdChallenge = true;
    await m.click('Sign in with Xaman');
    await m.click('Back');
    assert.match(m.text(), /Welcome back/);
    m.server.holdChallenge = false;
    m.server.releaseChallenge?.();
    await m.settle();
    assert.equal(m.opened.length, 0);
    assert.equal(m.sheet().visible, false);
    assert.equal(m.storage.has('vc.xamanPending'), false);
    assert.match(m.text(), /Welcome back/);
    await m.click('Sign in with Xaman');
    m.server.result = 'signed';
    await m.click('Sign in with Xaman');
    await m.check();
    assert.match(m.text(), /Create your passcode/);
  } finally { m.stop(); }
});

test('a lost wallet finish response retries automatically and continues setup', async () => {
  const m = await app('settings');
  try {
    await m.beginSettings();
    m.server.result = 'signed';
    m.server.loseFinish = true;
    await m.check();
    await new Promise((r) => setTimeout(r, 400));
    await m.settle();
    const finishes = m.sent.filter((s) => s.path === '/v1/account/signin/finish');
    assert.equal(finishes.length, 2);
    assert.equal(finishes[0]!.body.challengeId, finishes[1]!.body.challengeId);
    assert.equal(finishes[1]!.auth, 'Bearer ' + TOKEN);
    assert.equal(m.server.token, 'vcas_' + 'd'.repeat(64));
    assert.match(m.text(), /Set your passcode/);
    assert.equal(m.sent.filter((s) => s.path === '/v1/account/signin/challenge').length, 1);
    assert.equal(m.opened.length, 1);
    assert.equal(m.stored(), '');
  } finally { m.stop(); }
});

for (const screen of ['signin', 'settings'] as const) {
  test('a 410 automatically restarts wallet sign-in once on the ' + screen + ' screen', async () => {
    const m = await app(screen);
    try {
      if (screen === 'settings') await m.beginSettings();
      else await m.click('Sign in with Xaman');
      assert.equal(m.opened.length, 1);
      m.server.goneFinishes = 1;
      m.server.result = 'signed';
      await m.check();
      await m.settle();
      const challenges = m.sent.filter((s) => s.path === '/v1/account/signin/challenge');
      assert.equal(challenges.length, 2, m.text());
      assert.equal(challenges[1]!.body.reverify, true);
      assert.equal(m.opened.length, 2);
      assert.equal(m.sheet().visible, true);
      const pending = JSON.parse(m.storage.get('vc.xamanPending')!);
      assert.equal(pending.ctx.restarted, true);
      if (screen === 'settings') assert.equal(pending.ctx.panel, 'passcode');
      await m.check();
      await m.settle();
      assert.match(m.text(), screen === 'settings' ? /Set your passcode/ : /Create your passcode/);
      assert.equal(m.stored(), '');
    } finally { m.stop(); }
  });
}

test('a cold start that finds a 410 waits for the person to open Settings and start again', async () => {
  const m = await app('settings');
  try {
    await m.beginSettings();
    m.server.result = 'signed';
    m.server.goneFinishes = 1;
    await m.coldStart();
    await m.settle();
    assert.equal(m.route(), 'signin', m.text());
    assert.equal(m.opened.length, 1);
    assert.equal(m.sheet().visible, false);
    await m.go('settings');
    assert.match(m.text(), /That request expired\. Start again to get a fresh one\./);
    assert.equal(m.sent.filter((s) => s.path === '/v1/account/signin/challenge').length, 1);
    assert.equal(m.opened.length, 1);
    await m.click('Sign in with Xaman');
    assert.equal(m.opened.length, 2);
    await m.check();
    await m.settle();
    assert.match(m.text(), /Set your passcode/);
    assert.equal(m.stored(), '');
  } finally { m.stop(); }
});

for (const screen of ['settings', 'signin'] as const) {
  test('a deferred 410 on ' + screen + ' leaves the person where they are and shows expiry on return', async () => {
    const m = await app(screen);
    try {
      if (screen === 'settings') await m.beginSettings();
      else await m.click('Sign in with Xaman');
      assert.equal(m.opened.length, 1);
      m.sheet().onCancel();
      await m.settle();
      await m.go('away');
      m.server.goneFinishes = 1;
      m.server.result = 'signed';
      await m.check();
      await m.settle();
      assert.equal(m.route(), 'away');
      assert.equal(m.opened.length, 1);
      assert.equal(m.sheet().visible, false);
      assert.equal(m.sent.filter((s) => s.path === '/v1/account/signin/challenge').length, 1);

      await m.go(screen);
      await m.settle();
      assert.equal(m.route(), screen);
      assert.match(m.text(), /That request expired\. Start again to get a fresh one\./);
      assert.equal(m.opened.length, 1);
      await m.click('Sign in with Xaman');
      assert.equal(m.opened.length, 2);
      await m.check();
      await m.settle();
      assert.match(m.text(), screen === 'settings' ? /Set your passcode/ : /Create your passcode/);
      assert.equal(m.stored(), '');
    } finally { m.stop(); }
  });
}

test('a cold start already on the sign-in screen does not reopen Xaman for a previous attempt', async () => {
  const m = await app('signin');
  try {
    await m.click('Sign in with Xaman');
    m.server.result = 'signed';
    m.server.goneFinishes = 1;
    await m.coldStart();
    await m.settle();
    assert.equal(m.route(), 'signin');
    assert.equal(m.opened.length, 1, m.text());
    assert.equal(m.sheet().visible, false);
    assert.match(m.text(), /That request expired\. Start again to get a fresh one\./);
    await m.click('Sign in with Xaman');
    assert.equal(m.opened.length, 2);
  } finally { m.stop(); }
});

test('navigating away while an automatic restart loads its challenge does not open Xaman', async () => {
  const m = await app('settings');
  try {
    await m.beginSettings();
    m.server.holdChallenge = true;
    m.server.goneFinishes = 1;
    m.server.result = 'signed';
    await m.check();
    assert.ok(m.server.releaseChallenge, 'the automatic restart requested a new challenge');
    await m.go('away');
    m.server.holdChallenge = false;
    m.server.releaseChallenge!();
    await m.settle();
    assert.equal(m.route(), 'away');
    assert.equal(m.opened.length, 1);
    await m.go('settings');
    assert.match(m.text(), /That request expired\. Start again to get a fresh one\./);
    await m.click('Sign in with Xaman');
    assert.equal(m.opened.length, 2);
  } finally { m.stop(); }
});

test('a lost contact re-verification response retries the same code automatically', async () => {
  const sent: Any[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    sent.push({ path: new URL(url).pathname, body: JSON.parse(String(init.body)) });
    if (sent.length === 1) throw new TypeError('Network request failed');
    return { status: 201, text: async () => JSON.stringify({ token: 'vcas_' + 'e'.repeat(64), expiresAt: new Date(Date.now() + 600_000).toISOString() }) };
  };
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl,
    getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'charity',
  });
  const result = await api.contactReverifyFinish('contact-challenge', '123456');
  assert.equal(result.token, 'vcas_' + 'e'.repeat(64));
  assert.equal(sent.length, 2);
  assert.deepEqual(sent[0], sent[1]);
  assert.equal(sent[1].path, '/v1/account/contact/reverify/finish');
});
