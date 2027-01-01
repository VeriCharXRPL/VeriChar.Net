import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import ts from 'typescript';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const ROOT = path.resolve(import.meta.dirname, '..');
const sleep = (ms = 10) => new Promise((r) => setTimeout(r, ms));
const compiled = new Map<string, string>();

function mountVeriPro(initialStorage: Record<string, string> = {}) {
  const instances = new Map<string, Any>();
  let current: Any;
  let visited = new Set<string>();
  const pending: Array<() => void> = [];
  const timers = new Set<Any>();
  const storage = new Map<string, string>(Object.entries(initialStorage));
  const appListeners = new Set<(s: string) => void>();
  const linkListeners = new Set<(e: { url: string }) => void>();
  const accessibilityFocus: Any[] = [];
  let delayedProofRead: Promise<void> | null = null;
  const control: {
    xamanOutcome: 'pending' | 'not_linked' | 'not_linked_proof' | 'rejected' | 'expired' | 'signed';
    reqId: string;
    provenAddress: string;
    provenToken: string;
    registerBodies: Any[];
    verifyEmailBodies: Any[];
    accountSessionExpired: boolean;
    accountCalls: string[];
    accountStage: 'passcode' | 'done';
    jobs: Any[];
  } = {
    xamanOutcome: 'pending',
    reqId: '11111111-1111-4111-8111-111111111111',
    provenAddress: 'rProvenProWallet11111111111111111',
    provenToken: 'vpwp_test_server_proven_token_1234567890',
    registerBodies: [],
    verifyEmailBodies: [],
    accountSessionExpired: false,
    accountCalls: [],
    accountStage: 'passcode',
    jobs: [],
  };
  const slot = (init: () => Any) => {
    const s = current, k = s.index++;
    if (!s.slots[k]) s.slots[k] = init();
    return s.slots[k];
  };
  const same = (a: Any[] | undefined, b: Any[] | undefined) => !!a && !!b && a.length === b.length && a.every((v, i) => Object.is(v, b[i]));
  const contexts: Any[] = [];
  const React: Any = {
    Fragment: 'Fragment',
    createElement(type: Any, props: Any, ...children: Any[]) {
      return { type, props: { ...(props || {}), ...(children.length ? { children: children.length === 1 ? children[0] : children } : {}) } };
    },
    createContext(value: Any) { const c: Any = { value }; c.Provider = { context: c }; return c; },
    useState(init: Any) {
      const s = slot(() => ({ value: typeof init === 'function' ? init() : init }));
      if (!s.set) s.set = (v: Any) => { s.value = typeof v === 'function' ? v(s.value) : v; };
      return [s.value, s.set];
    },
    useReducer(fn: Any, init: Any) { const [v, set] = React.useState(init); return [v, (a: Any) => set((old: Any) => fn(old, a))]; },
    useRef: (v: Any) => slot(() => ({ current: v })),
    useEffect(fn: Any, deps?: Any[]) {
      const s = current, k = s.index++;
      const old = s.slots[k];
      if (!old || !same(old.deps, deps)) {
        const next: Any = { deps };
        s.slots[k] = next;
        pending.push(() => { if (old?.cleanup) old.cleanup(); next.cleanup = fn(); });
      }
    },
    useMemo(fn: Any, deps?: Any[]) {
      const s = current, k = s.index++;
      const old = s.slots[k];
      if (!old || !same(old.deps, deps)) s.slots[k] = { value: fn(), deps };
      return s.slots[k].value;
    },
    useCallback(fn: Any, deps?: Any[]) { return React.useMemo(() => fn, deps); },
    useContext(c: Any) {
      current.index++;
      for (let i = contexts.length - 1; i >= 0; i--) if (contexts[i].context === c) return contexts[i].value;
      return c.value;
    },
    useSyncExternalStore(sub: Any, snap: Any) {
      const [, bump] = React.useState(0);
      React.useEffect(() => sub(() => bump((n: number) => n + 1)), [sub]);
      return snap();
    },
    Children: { toArray: (c: Any) => (Array.isArray(c) ? c.flat() : c == null ? [] : [c]).filter((x) => x != null && typeof x !== 'boolean') },
    cloneElement: (el: Any, props: Any) => ({ ...el, props: { ...el.props, ...props } }),
  };
  const jsx = (type: Any, props: Any) => ({ type, props: props || {} });
  const json = (status: number, body: unknown) => ({ status, ok: status >= 200 && status < 300, text: async () => JSON.stringify(body) });

  const fetchImpl = async (url: string, init?: { method?: string; body?: string; headers?: Record<string, string> }) => {
    const u = new URL(url);
    const method = (init?.method || 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(init.body) : null;
    if (u.pathname === '/healthz') return json(200, { status: 'ok' });
    if (u.pathname === '/v1/mainnet/readiness') return json(200, { active_network: 'testnet', network: 'testnet' });
    if (u.pathname === '/v1/veripro/status') return json(200, { network: 'testnet', gate: { allowed: true, reason: 'ok' }, tradeCategories: [], memberRoles: [], shippingTiers: {} });
    if (u.pathname === '/v1/veripro/jobs') {
      if (control.jobs.length) return json(200, { network: 'testnet', jobs: control.jobs });
      return json(200, { network: 'testnet', jobs: [] });
    }
    if (u.pathname === '/v1/veripro/jobs/77777777-7777-4777-8777-777777777777') {
      return json(200, { network: 'testnet', job: { id: '77777777-7777-4777-8777-777777777777', posterMemberId: '88888888-8888-4888-8888-888888888888', jobTitle: 'Panel fix', tradeCategory: 'electrical', status: 'funded', acceptedProId: '22222222-2222-4222-8222-222222222222' } });
    }
    if (u.pathname === '/v1/veripro/jobs/77777777-7777-4777-8777-777777777777/escrow') {
      return json(200, { network: 'testnet', escrow: { id: '99999999-9999-4999-8999-999999999999', status: 'funded', amountXrp: '50' } });
    }
    if (u.pathname === '/v1/veripro/auth/xaman/start') {
      return json(201, {
        network: 'testnet',
        requestId: control.reqId,
        requestSecret: 'a'.repeat(64),
        signUrl: 'https://xumm.app/sign/' + control.reqId,
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
      });
    }
    if (u.pathname === '/v1/veripro/members' && method === 'POST') {
      control.registerBodies.push(body);
      return json(201, {
        network: 'testnet',
        member: {
          id: '44444444-4444-4444-8444-444444444444',
          memberRole: body.memberRole,
          organizationName: body.organizationName,
          tradeCategory: body.tradeCategory,
          jurisdiction: body.jurisdiction,
          xrplAddress: body.walletProofToken ? control.provenAddress : body.xrplAddress,
          status: 'pending',
          contactEmail: { address: body.contactEmail, verified: false },
        },
        emailVerification: { delivery: 'sent', expiresAt: new Date(Date.now() + 900_000).toISOString() },
      });
    }
    if (u.pathname === '/v1/veripro/members/44444444-4444-4444-8444-444444444444/verify-email' && method === 'POST') {
      control.verifyEmailBodies.push(body);
      return json(200, {
        network: 'testnet',
        member: {
          id: '44444444-4444-4444-8444-444444444444',
          memberRole: 'professional',
          organizationName: 'Breezy Pro',
          tradeCategory: 'electrical',
          jurisdiction: 'IL',
          xrplAddress: control.provenAddress,
          status: 'pending',
          contactEmail: { address: 'pro@example.com', verified: true },
        },
      });
    }
    if (u.pathname === '/v1/veripro/members/22222222-2222-4222-8222-222222222222' && method === 'GET') {
      return json(200, { network: 'testnet', member: { id: '22222222-2222-4222-8222-222222222222', memberRole: 'pro', status: 'verified', organizationName: 'Apex Electric', tradeCategory: 'electrical', xrplAddress: 'rTestPro1111111111111111111111111' } });
    }
    if (u.pathname === '/v1/veripro/earnings') return json(200, { network: 'testnet', scope: 'member', taxYear: 2026, orders: [], totals: { count: 0, amountUsdCents: 0, amountXrp: '0' }, nextCursor: null, hasMore: false });
    if (u.pathname === '/v1/veripro/payout-range') return json(200, { network: 'testnet', payoutMinUsd: null, payoutMaxUsd: null });
    if (u.pathname === '/v1/account/session') {
      control.accountCalls.push('getSession');
      if (control.accountSessionExpired) return json(401, { error: 'session_expired_or_invalid' });
      return json(200, {
        network: 'testnet',
        account: { id: '55555555-5555-4555-8555-555555555555', role: 'vendor', contact: 'pro@example.com' },
        session: { passcodeOk: control.accountStage === 'done', secondFactorOk: control.accountStage === 'done' },
        passcode: { set: control.accountStage === 'done' },
        secondFactor: { enabled: control.accountStage === 'done' },
        wallet: { linked: true, address: 'rTestPro1111111111111111111111111' },
      });
    }
    if (u.pathname === '/v1/account/contact/start' && method === 'POST') {
      control.accountCalls.push('signinStart');
      return json(201, { network: 'testnet', challengeId: '66666666-6666-4666-8666-666666666666', expiresAt: new Date(Date.now() + 300_000).toISOString() });
    }
    if (u.pathname === '/v1/account/contact/finish' && method === 'POST') {
      control.accountCalls.push('signinVerify');
      control.accountSessionExpired = false;
      control.accountStage = 'done';
      return json(200, {
        network: 'testnet',
        token: 'vcas_' + 'c'.repeat(64),
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        session: { token: 'vcas_' + 'c'.repeat(64), expiresAt: new Date(Date.now() + 3_600_000).toISOString() },
        account: { id: '55555555-5555-4555-8555-555555555555', role: 'vendor' },
      });
    }
    if ((u.pathname === '/v1/account/passcode/set' || u.pathname === '/v1/account/passcode' || u.pathname === '/v1/account/passcode/setup' || u.pathname === '/v1/account/passcode/verify') && method === 'POST') {
      control.accountCalls.push('passcodeSet');
      if (control.accountSessionExpired) return json(401, { error: 'session_expired_or_invalid' });
      return json(200, { network: 'testnet', ok: true });
    }
    if (u.pathname.startsWith('/v1/veripro/auth/xaman/')) {
      if (control.xamanOutcome === 'not_linked_proof') {
        return json(403, {
          error: 'wallet_not_linked',
          registration: {
            xrplAddress: control.provenAddress,
            walletProofToken: control.provenToken,
            expiresAt: new Date(Date.now() + 1_800_000).toISOString(),
          },
        });
      }
      if (control.xamanOutcome === 'not_linked') return json(403, { error: 'wallet_not_linked' });
      if (control.xamanOutcome === 'rejected') return json(401, { error: 'xaman_rejected' });
      if (control.xamanOutcome === 'expired') return json(410, { error: 'xaman_expired' });
      if (control.xamanOutcome === 'signed') {
        return json(201, {
          network: 'testnet',
          session: { token: 'vcs_' + 'b'.repeat(64), expiresAt: new Date(Date.now() + 3_600_000).toISOString(), address: 'rTestPro1111111111111111111111111', authMethod: 'wallet' },
          member: { id: '22222222-2222-4222-8222-222222222222', memberRole: 'pro', status: 'verified', organizationName: 'Apex Electric', tradeCategory: 'electrical' },
        });
      }
      return json(202, { status: 'pending' });
    }
    return json(404, { error: 'not_found' });
  };

  const stubs: Record<string, Any> = {
    react: { ...React, default: React },
    'react/jsx-runtime': { jsx, jsxs: jsx, Fragment: React.Fragment },
    'react/jsx-dev-runtime': { jsxDEV: jsx, Fragment: React.Fragment },
    'react-native': {
      AccessibilityInfo: {
        sendAccessibilityEvent: (handle: Any, event: string) => { if (event === 'focus') accessibilityFocus.push(handle); },
      },
      View: 'View', Text: 'Text', Pressable: 'Pressable', ScrollView: 'ScrollView',
      TextInput: 'TextInput', Modal: 'Modal', Image: 'Image', ActivityIndicator: 'ActivityIndicator',
      StyleSheet: { create: (s: Any) => s, flatten: (s: Any) => Object.assign({}, ...(Array.isArray(s) ? s.flat() : [s]).filter(Boolean)) },
      Platform: { OS: 'android' },
      useWindowDimensions: () => ({ width: 390, height: 844, fontScale: 1 }),
      AppState: { addEventListener: (_: string, fn: Any) => { appListeners.add(fn); return { remove: () => appListeners.delete(fn) }; } },
      Share: { share: async () => ({}) },
      Linking: { openURL: async () => undefined },
    },
    'react-native-safe-area-context': { SafeAreaView: 'SafeAreaView', SafeAreaProvider: 'SafeAreaProvider', useSafeAreaInsets: () => ({ top: 0, bottom: 0, left: 0, right: 0 }) },
    'expo-status-bar': { StatusBar: () => null },
    'expo-font': { useFonts: () => [true] },
    '@expo-google-fonts/instrument-sans/400Regular': { InstrumentSans_400Regular: 'InstrumentSans_400Regular' },
    '@expo-google-fonts/instrument-sans/500Medium': { InstrumentSans_500Medium: 'InstrumentSans_500Medium' },
    '@expo-google-fonts/instrument-sans/600SemiBold': { InstrumentSans_600SemiBold: 'InstrumentSans_600SemiBold' },
    '@expo-google-fonts/instrument-sans/700Bold': { InstrumentSans_700Bold: 'InstrumentSans_700Bold' },
    'expo-local-authentication': { hasHardwareAsync: async () => false, isEnrolledAsync: async () => false, authenticateAsync: async () => ({ success: true }) },
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 1, WHEN_PASSCODE_SET_THIS_DEVICE_ONLY: 2,
      canUseBiometricAuthentication: () => false,
      getItemAsync: async (k: string) => {
        const value = storage.get(k) ?? null;
        if (k === 'vc.veriproWalletProof' && delayedProofRead) await delayedProofRead;
        return value;
      },
      setItemAsync: async (k: string, v: string) => { storage.set(k, v); },
      deleteItemAsync: async (k: string) => { storage.delete(k); },
    },
    'expo-linking': {
      openURL: async () => undefined,
      getInitialURL: async () => null,
      addEventListener: (_: string, fn: Any) => { linkListeners.add(fn); return { remove: () => linkListeners.delete(fn) }; },
    },
    'expo-crypto': { CryptoDigestAlgorithm: { SHA256: 'SHA-256' }, digest: async (_: string, b: Uint8Array) => webcrypto.subtle.digest('SHA-256', b) },
    'expo-screen-capture': { preventScreenCaptureAsync: async () => undefined, allowScreenCaptureAsync: async () => undefined, enableAppSwitcherProtectionAsync: async () => undefined, disableAppSwitcherProtectionAsync: async () => undefined },
    'expo-image-picker': { requestCameraPermissionsAsync: async () => ({ granted: true }), launchCameraAsync: async () => ({ canceled: false, assets: [{ uri: 'file:///tmp/p.jpg', width: 100, height: 100 }] }) },
    'expo-document-picker': { getDocumentAsync: async () => ({ canceled: false, assets: [{ uri: 'file:///tmp/inv.pdf' }] }) },
    'expo-file-system': { File: class { uri: string; constructor(u: string) { this.uri = u; } async bytes() { return new Uint8Array([1, 2, 3, 4]); } delete() {} } },
    'expo-location': { Accuracy: { High: 4 }, requestForegroundPermissionsAsync: async () => ({ granted: true }), getCurrentPositionAsync: async () => ({ coords: { latitude: 41.88, longitude: -87.63, accuracy: 12 }, timestamp: Date.now() }) },
    'expo-print': { printAsync: async () => undefined },
    'expo-constants': { default: { expoConfig: { extra: {} } } },
    'react-native-passkeys': { isSupported: () => false },
    'react-native-quick-crypto': { default: {} },
    'react-native-quick-base64': { toByteArray: () => new Uint8Array(), fromByteArray: () => '' },
  };

  const cache = new Map<string, Any>();
  const ctx = vm.createContext({
    console, URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, Uint8Array, ArrayBuffer, crypto: webcrypto, btoa, atob,
    fetch: fetchImpl,
    process: { env: { EXPO_PUBLIC_NETWORK: 'testnet', EXPO_PUBLIC_API_BASE_URL: 'https://api.verichar.net', APP_VARIANT: 'veripro', APP_BUILD_PROFILE: 'preview' } },
    setTimeout: (fn: Any, ms: number) => { const t = setTimeout(fn, ms); timers.add(t); return t; },
    clearTimeout: (t: Any) => { timers.delete(t); clearTimeout(t); },
    setInterval: (fn: Any, ms: number) => { const t = setInterval(fn, ms); timers.add(t); return t; },
    clearInterval: (t: Any) => { timers.delete(t); clearInterval(t); },
  });

  function resolveFile(from: string, spec: string): string {
    const base = path.resolve(path.dirname(from), spec);
    for (const c of [base, base + '.ts', base + '.tsx', base + '.js', path.join(base, 'index.ts')]) if (existsSync(c)) return c;
    throw new Error('Cannot resolve ' + spec + ' from ' + from);
  }
  function load(file: string): Any {
    if (cache.has(file)) return cache.get(file).exports;
    if (file.endsWith('src/config/runtimeConfig.ts')) {
      const m = { exports: { getRuntimeConfig: () => ({ network: 'testnet', apiBaseUrl: 'https://api.verichar.net', variant: 'preview' }), assertTestnetRuntimeConfig: (c: Any) => c } };
      cache.set(file, m); return m.exports;
    }
    if (file.endsWith('src/crypto/vault.ts')) {
      const m = { exports: { MIN_PASSCODE_LENGTH: 8, lockVault() {}, isVaultOpen: () => false, openVaultWithPasscode: async () => true, setOpen() {}, wipe() {}, newPasscodeVerifier: async () => ({ authVerifier: 'a'.repeat(64), kdf: { algorithm: 'argon2id', salt: 'b'.repeat(32), m: 65536, t: 3, p: 1 } }), deriveAuthVerifier: async () => 'a'.repeat(64) } };
      cache.set(file, m); return m.exports;
    }
    if (file.endsWith('.png')) { const m = { exports: 'img.png' }; cache.set(file, m); return m.exports; }
    let code = compiled.get(file);
    if (!code) {
      code = ts.transpileModule(readFileSync(file, 'utf8'), { fileName: file, compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX } }).outputText;
      compiled.set(file, code);
    }
    const mod = { exports: {} };
    cache.set(file, mod);
    vm.runInContext('(function(require,module,exports){' + code + '\n})', ctx, { filename: file })(
      (spec: string) => (spec in stubs ? stubs[spec] : load(resolveFile(file, spec))), mod, mod.exports
    );
    return mod.exports;
  }

  const appMod = load(path.join(ROOT, 'src/veripro/VeriProApp.tsx'));
  let tree: Any = null;
  function renderNode(node: Any, keyPath: string): Any {
    if (node == null || typeof node === 'boolean' || typeof node === 'string' || typeof node === 'number') return node;
    if (Array.isArray(node)) return node.map((c, i) => renderNode(c, keyPath + '.' + i));
    if (node.type?.context) {
      contexts.push({ context: node.type.context, value: node.props.value });
      const out = renderNode(node.props.children, keyPath);
      contexts.pop();
      return out;
    }
    if (typeof node.type === 'function') {
      const id = keyPath + ':' + (node.type.name || 'fn') + ':' + (node.props?.key ?? '');
      visited.add(id);
      let inst = instances.get(id);
      if (!inst) { inst = { slots: [], index: 0 }; instances.set(id, inst); }
      const prev = current;
      inst.index = 0; current = inst;
      const out = node.type(node.props);
      current = prev;
      return renderNode(out, id);
    }
    if (node.type === React.Fragment) return renderNode(node.props?.children, keyPath);
    const props = { ...node.props };
    if (props.children !== undefined) props.children = renderNode(props.children, keyPath + '/' + String(node.type));
    if (props.ref && typeof props.ref === 'object') {
      if (node.type === 'ScrollView') {
        props.ref.current = { scrollTo: (o: Any) => { props.ref.current.lastScroll = o; }, lastScroll: props.ref.current?.lastScroll };
      } else props.ref.current = { type: node.type, accessibilityLabel: props.accessibilityLabel };
    }
    return { type: node.type, props };
  }
  async function flush(rounds = 8) {
    for (let i = 0; i < rounds; i++) {
      visited = new Set();
      tree = renderNode(React.createElement(appMod.VeriProApp), 'root');
      for (const [id, inst] of [...instances.entries()]) {
        if (!visited.has(id)) {
          for (const s of inst.slots) if (s?.cleanup) s.cleanup();
          instances.delete(id);
        }
      }
      while (pending.length) { const fn = pending.shift()!; fn(); }
      await sleep(15);
    }
    return tree;
  }
  function findAll(n: Any, pred: (x: Any) => boolean, out: Any[] = []): Any[] {
    if (!n || typeof n !== 'object') return out;
    if (Array.isArray(n)) { for (const c of n) findAll(c, pred, out); return out; }
    if (pred(n)) out.push(n);
    if (n.props?.children) findAll(n.props.children, pred, out);
    return out;
  }
  function textOf(n: Any): string {
    if (typeof n === 'string' || typeof n === 'number') return String(n);
    if (!n || typeof n !== 'object') return '';
    if (Array.isArray(n)) return n.map(textOf).join(' ');
    return textOf(n.props?.children);
  }
  function cleanup() {
    for (const t of timers) { clearTimeout(t); clearInterval(t); }
    for (const inst of instances.values()) for (const s of inst.slots) if (s?.cleanup) s.cleanup();
  }
  return { flush, findAll, textOf, control, storage, appListeners, linkListeners, accessibilityFocus, cleanup,
    delayProofRead(wait: Promise<void>) { delayedProofRead = wait; } };
}

test('VeriPro Xaman return with wallet_not_linked does not trigger SignerProvider sheet and shows VeriPro message above Register', async () => {
  const m = mountVeriPro();
  try {
    let tree = await m.flush(10);
    // Tap "Sign in" bottom tab
    const signInTab = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in')[0];
    assert.ok(signInTab, 'Sign in tab should exist');
    signInTab.props.onPress();
    tree = await m.flush(6);

    // Tap "Sign in with Xaman" button
    const startBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in with Xaman')[0];
    assert.ok(startBtn, 'Sign in with Xaman button should exist');
    startBtn.props.onPress();
    tree = await m.flush(6);

    // Simulate Xaman returning via veripro:// link + foreground resume with 403 wallet_not_linked
    m.control.xamanOutcome = 'not_linked';
    for (const fn of m.linkListeners) fn({ url: 'veripro://xaman/return?k=portal&r=' + m.control.reqId });
    for (const fn of m.appListeners) fn('active');
    tree = await m.flush(12);

    // 1. No visible Modal (SignerProvider must NOT hijack veripro-signin or open a second XamanSheet)
    const visibleModals = m.findAll(tree, (n) => n.type === 'Modal' && n.props?.visible === true);
    assert.equal(visibleModals.length, 0, 'No XamanSheet modal should remain open after wallet_not_linked');

    // 2. Exact VeriPro copy (not Companion charity copy!) is shown
    const fullText = m.textOf(tree);
    const expected = 'That Xaman account is not registered with VeriPro yet. Register first, then sign in after review.';
    assert.ok(fullText.includes(expected), 'Should show VeriPro wallet_not_linked copy; got: ' + fullText.slice(0, 500));
    assert.ok(!fullText.includes('not linked to this charity'), 'Must not show Companion charity copy');

    // 3. The message appears ABOVE Register (immediately below Sign in with Xaman)
    const normText = fullText.replace(/\s+/g, ' ');
    const msgIdx = normText.indexOf(expected);
    const regIdx = normText.indexOf('Register I am a');
    assert.ok(msgIdx > -1 && regIdx > -1 && msgIdx < regIdx, 'Sign-in message must appear above the Register section');
  } finally {
    m.cleanup();
  }
});

test('VeriPro cold-start pending sign-in is restored by AccountTab without SignerProvider hijacking it', async () => {
  const reqId = '33333333-3333-4333-8333-333333333333';
  const m = mountVeriPro({
    'vc.xamanPending': JSON.stringify({
      kind: 'portal',
      requestId: reqId,
      requestSecret: 'a'.repeat(64),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      ctx: { screen: 'veripro-signin' },
      signUrl: 'https://xumm.app/sign/' + reqId,
    }),
  });
  m.control.reqId = reqId;
  m.control.xamanOutcome = 'pending';
  try {
    let tree = await m.flush(10);
    // Switch to Sign in tab to see AccountTab's restored XamanSheet
    const signInTab = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in')[0];
    signInTab.props.onPress();
    tree = await m.flush(8);

    // Exactly ONE modal should be visible (AccountTab's), and it must NOT show an unsupported error from SignerProvider
    const visibleModals = m.findAll(tree, (n) => n.type === 'Modal' && n.props?.visible === true);
    assert.equal(visibleModals.length, 1, 'AccountTab should restore its XamanSheet on cold start without SignerProvider opening a second sheet');
    const modalText = m.textOf(visibleModals[0]);
    assert.ok(modalText.includes('Approve the sign-in in Xaman'), 'Restored modal should be AccountTab sign-in sheet');

    // Now finish signing -> modal closes and member is signed in
    m.control.xamanOutcome = 'signed';
    for (const fn of m.appListeners) fn('active');
    tree = await m.flush(12);
    const modalsAfter = m.findAll(tree, (n) => n.type === 'Modal' && n.props?.visible === true);
    assert.equal(modalsAfter.length, 0, 'Modal should close once signed in');
    assert.ok(m.textOf(tree).includes('Apex Electric'), 'Should render signed-in member name');
  } finally {
    m.cleanup();
  }
});

test('VeriPro Open jobs renders trade filters in a single horizontal ScrollView and TestnetBanner never truncates', async () => {
  const m = mountVeriPro();
  try {
    const tree = await m.flush(10);
    // Trade chips live inside a horizontal ScrollView
    const horizScrolls = m.findAll(tree, (n) => n.type === 'ScrollView' && n.props?.horizontal === true);
    assert.ok(horizScrolls.length >= 1, 'Open jobs must render a horizontal ScrollView for trade filter chips');
    const chipText = m.textOf(horizScrolls[0]);
    assert.ok(chipText.includes('All trades') && chipText.includes('Electrical') && chipText.includes('Plumbing'), 'Horizontal ScrollView must contain the trade filter chips');

    // TestnetBanner text has flexShrink: 0 and compact font size so Android does not truncate "Testnet only"
    const testnetNodes = m.findAll(tree, (n) => n.type === 'Text' && m.textOf(n).trim() === 'Testnet only');
    assert.ok(testnetNodes.length >= 1, 'Testnet only pill must be rendered');
    const style = Array.isArray(testnetNodes[0].props?.style) ? Object.assign({}, ...testnetNodes[0].props.style) : (testnetNodes[0].props?.style || {});
    assert.equal(style.flexShrink, 0, 'Testnet only text must have flexShrink: 0');
    assert.ok(typeof style.fontSize === 'number' && style.fontSize <= 13, 'Testnet only fontSize should be <= 13 so it fits cleanly on narrow Android screens');
  } finally {
    m.cleanup();
  }
});

test('VeriPro Xaman wallet_not_linked with server proof flows straight into prefilled Register without an error banner', async () => {
  const m = mountVeriPro();
  try {
    let tree = await m.flush(10);
    const signInTab = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in')[0];
    signInTab.props.onPress();
    tree = await m.flush(6);

    const startBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in with Xaman')[0];
    startBtn.props.onPress();
    tree = await m.flush(6);

    // Xaman returns 403 wallet_not_linked with server-proven registration payload
    m.control.xamanOutcome = 'not_linked_proof';
    for (const fn of m.linkListeners) fn({ url: 'veripro://xaman/return?k=portal&r=' + m.control.reqId });
    for (const fn of m.appListeners) fn('active');
    tree = await m.flush(12);

    // No modal open, no error banner, Register is moved to top with prefilled read-only Xaman address
    const visibleModals = m.findAll(tree, (n) => n.type === 'Modal' && n.props?.visible === true);
    assert.equal(visibleModals.length, 0);
    const fullText = m.textOf(tree);
    assert.ok(!fullText.includes('not registered with VeriPro yet'), 'Should flow straight into Register without an error message');
    assert.ok(fullText.indexOf('Register') < fullText.indexOf('Sign in with Xaman'), 'Register section should move to the top');

    const addressInput = m.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === 'Your Xaman address')[0];
    assert.ok(addressInput, 'Your Xaman address field should exist');
    assert.equal(addressInput.props.value, m.control.provenAddress, 'Address should be prefilled with server-proven wallet');
    assert.equal(addressInput.props.editable, false, 'Proven address should be read-only');

    // Fill remaining registration fields and submit
    const setField = (label: string, val: string) => {
      const inp = m.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === label)[0];
      assert.ok(inp, 'Field should exist: ' + label);
      inp.props.onChangeText(val);
    };
    setField('Name', 'Breezy Pro');
    setField('State or area', 'Cook County, IL');
    setField('Public record number', 'IL-EL-1234');
    setField('Email', 'pro@example.com');
    tree = await m.flush(4);

    const regBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Register')[0];
    regBtn.props.onPress();
    tree = await m.flush(8);

    // Server received walletProofToken (not a client-supplied xrplAddress)
    assert.equal(m.control.registerBodies.length, 1);
    assert.equal(m.control.registerBodies[0].walletProofToken, m.control.provenToken);
    assert.equal(m.control.registerBodies[0].xrplAddress, undefined, 'Should rely on server-proven walletProofToken, not client xrplAddress');
    assert.ok(m.textOf(tree).includes('Registration received. Confirm your email, then wait for review.'));

    // Confirm email shows pending reviewer state
    const codeInput = m.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === 'Email code')[0];
    assert.ok(codeInput, 'Email code field should appear');
    codeInput.props.onChangeText('a'.repeat(48));
    tree = await m.flush(4);
    const confirmBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Confirm email')[0];
    confirmBtn.props.onPress();
    tree = await m.flush(8);
    assert.equal(m.control.verifyEmailBodies.length, 1);
    assert.ok(m.textOf(tree).includes('Email confirmed. A reviewer checks your public record before you can sign in.'));
  } finally {
    m.cleanup();
  }
});

test('VeriPro embedded AccountSignIn setup recovers cleanly from 401 session expiry without looping', async () => {
  const m = mountVeriPro({
    'vc.portalSession': JSON.stringify({
      token: 'vcs_' + 'b'.repeat(64),
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      address: 'rTestPro1111111111111111111111111',
      memberId: '22222222-2222-4222-8222-222222222222',
      memberRole: 'pro',
      organizationName: 'Apex Electric',
    }),
    'vc.session': JSON.stringify({
      token: 'vcas_' + 'd'.repeat(64),
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    }),
  });
  m.control.jobs = [{
    id: '77777777-7777-4777-8777-777777777777',
    needId: '77777777-7777-4777-8777-777777777777',
    posterMemberId: '88888888-8888-4888-8888-888888888888',
    jobTitle: 'Panel fix',
    tradeCategory: 'electrical',
    status: 'funded',
    acceptedProId: '22222222-2222-4222-8222-222222222222',
  }];
  try {
    let tree = await m.flush(10);
    // Open Proof tab
    let proofTab = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Proof')[0];
    if (!proofTab) {
      const menu = m.findAll(tree, (n) => n.props?.accessibilityLabel === 'Open menu')[0];
      assert.ok(menu, 'Open menu should exist');
      menu.props.onPress();
      tree = await m.flush(6);
      proofTab = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Proof')[0];
    }
    assert.ok(proofTab, 'Proof should exist');
    proofTab.props.onPress();
    tree = await m.flush(10);

    // Select the funded job so ProofTab loads its escrow
    const jobBtn = m.findAll(tree, (n) => n.type === 'Pressable' && m.textOf(n).includes('Panel fix'))[0];
    assert.ok(jobBtn, 'Funded job card should exist');
    jobBtn.props.onPress();
    tree = await m.flush(8);

    // Tick consent, take photo, add invoice, tap Send proof -> opens embedded AccountSignIn gate
    const agreeCheck = m.findAll(tree, (n) => n.type === 'Pressable' && typeof n.props?.accessibilityLabel === 'string' && n.props.accessibilityLabel.includes('agree'))[0];
    assert.ok(agreeCheck, 'Consent checkbox should exist');
    agreeCheck.props.onPress();
    tree = await m.flush(4);

    const photoBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Take drop-off photo')[0];
    assert.ok(photoBtn, 'Take drop-off photo button should exist');
    photoBtn.props.onPress();
    tree = await m.flush(6);

    const invBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Add invoice')[0];
    assert.ok(invBtn, 'Add invoice button should exist');
    invBtn.props.onPress();
    tree = await m.flush(6);

    const sendBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Send proof')[0];
    assert.ok(sendBtn, 'Send proof button should exist');
    sendBtn.props.onPress();
    tree = await m.flush(10);

    // Embedded AccountSignIn should now be on the passcode setup stage
    const passInput = m.findAll(tree, (n) => n.type === 'TextInput' && typeof n.props?.accessibilityLabel === 'string' && n.props.accessibilityLabel.startsWith('New passcode'))[0];
    assert.ok(passInput, 'Embedded AccountSignIn should advance to passcode setup; text: ' + m.textOf(tree).slice(0, 500));

    // Expire the account session while user is in setup, then submit passcode
    m.control.accountSessionExpired = true;
    const passInputs = m.findAll(tree, (n) => n.type === 'TextInput' && typeof n.props?.accessibilityLabel === 'string' && (n.props.accessibilityLabel.startsWith('New passcode') || n.props.accessibilityLabel === 'Type it again'));
    assert.equal(passInputs.length, 2, 'Both new passcode fields should exist');
    for (const inp of passInputs) inp.props.onChangeText('VeriCharPass9284!');
    tree = await m.flush(4);
    const savePassBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Save passcode')[0];
    assert.ok(savePassBtn, 'Save passcode button should exist');
    const callsBefore = m.control.accountCalls.length;
    savePassBtn.props.onPress();
    tree = await m.flush(10);
    assert.ok(m.control.accountCalls.slice(callsBefore).includes('passcodeSet'), 'Saving the passcode must reach the server and receive the 401');

    // Account session must be cleared and embedded AccountSignIn must return to sign-in contact stage with no loop
    assert.equal(m.storage.get('vc.session'), undefined, 'Expired account session must be cleared from storage');
    const sendCodeBtn = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Send me a code')[0];
    assert.ok(sendCodeBtn, 'Embedded AccountSignIn should return to sign-in contact stage; text: ' + m.textOf(tree).slice(0, 500));
    assert.equal(m.findAll(tree, (n) => n.type === 'TextInput' && typeof n.props?.accessibilityLabel === 'string' && n.props.accessibilityLabel.startsWith('New passcode')).length, 0, 'Expired setup must not stay on passcode setup');
    tree = await m.flush(8);
    assert.ok(m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Send me a code')[0], 'Recovery must stay on sign-in and not loop back into setup');

    // Signing in again works cleanly and closes the embedded gate (onReady)
    const contactInput = m.findAll(tree, (n) => n.type === 'TextInput' && typeof n.props?.accessibilityLabel === 'string' && (n.props.accessibilityLabel.toLowerCase().includes('email') || n.props.accessibilityLabel.toLowerCase().includes('mobile')))[0];
    assert.ok(contactInput, 'Contact input should exist');
    contactInput.props.onChangeText('pro@example.com');
    tree = await m.flush(4);
    const sendCodeBtnEnabled = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Send me a code')[0];
    assert.ok(sendCodeBtnEnabled && typeof sendCodeBtnEnabled.props.onPress === 'function', 'Send me a code button should be enabled');
    sendCodeBtnEnabled.props.onPress();
    tree = await m.flush(6);

    const codeInput = m.findAll(tree, (n) => n.type === 'TextInput' && typeof n.props?.accessibilityLabel === 'string' && n.props.accessibilityLabel.toLowerCase().includes('code'))[0];
    assert.ok(codeInput, 'Code input should exist');
    codeInput.props.onChangeText('123456');
    tree = await m.flush(4);
    const verifyBtn = m.findAll(tree, (n) => n.type === 'Pressable' && (n.props?.accessibilityLabel === 'Sign in' || n.props?.accessibilityLabel === 'Continue' || n.props?.accessibilityLabel === 'Verify'))[0];
    assert.ok(verifyBtn, 'Verify sign-in button should exist');
    verifyBtn.props.onPress();
    tree = await m.flush(10);

    assert.ok(m.textOf(tree).includes('Signed in. Tap Send proof again.'), 'Fresh sign-in should close embedded gate cleanly; got: ' + m.textOf(tree).slice(0, 500));
  } finally {
    m.cleanup();
  }
});

test('VeriPro cold start restores the prefilled Register from the saved wallet proof until it expires', async () => {
  const saved = {
    address: 'rProvenProWallet11111111111111111',
    walletProofToken: 'vpwp_test_server_proven_token_1234567890',
    expiresAt: new Date(Date.now() + 1_200_000).toISOString(),
  };
  const m = mountVeriPro({ 'vc.veriproWalletProof': JSON.stringify(saved) });
  try {
    let tree = await m.flush(12);
    const signInTab = m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in')[0];
    signInTab.props.onPress();
    tree = await m.flush(8);
    const addressInput = m.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === 'Your Xaman address')[0];
    assert.ok(addressInput, 'Your Xaman address field should exist');
    assert.equal(addressInput.props.value, saved.address, 'Cold start should restore the proven wallet');
    assert.equal(addressInput.props.editable, false, 'Restored proven address should stay read-only');
    const text = m.textOf(tree).replace(/\s+/g, ' ');
    assert.ok(text.indexOf('Register') < text.indexOf('Sign in with Xaman'), 'Restored Register should be at the top');
  } finally {
    m.cleanup();
  }

  const expired = mountVeriPro({ 'vc.veriproWalletProof': JSON.stringify({ ...saved, expiresAt: new Date(Date.now() - 1000).toISOString() }) });
  try {
    let tree = await expired.flush(12);
    const signInTab = expired.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in')[0];
    signInTab.props.onPress();
    tree = await expired.flush(8);
    const text = expired.textOf(tree).replace(/\s+/g, ' ');
    assert.ok(text.indexOf('Sign in with Xaman') < text.indexOf('Register'), 'An expired proof should fall back to Xaman sign-in');
    const addressInput = expired.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === 'Your Xaman address')[0];
    assert.notEqual(addressInput?.props?.value, saved.address, 'An expired proof must not prefill the address');
    assert.equal(expired.storage.get('vc.veriproWalletProof'), undefined, 'An expired proof should be cleared from SecureStore');
  } finally {
    expired.cleanup();
  }
});

test('VeriPro signed-out Open jobs shows no Accept button and keeps the trade chips', async () => {
  const m = mountVeriPro();
  m.control.jobs = [{
    needId: '77777777-7777-4777-8777-777777777777',
    jobTitle: 'Panel fix',
    tradeCategory: 'electrical',
    status: 'open',
    preview: true,
  }];
  try {
    const tree = await m.flush(10);
    const text = m.textOf(tree);
    assert.ok(text.includes('Panel fix'), 'signed-out feed still lists open jobs');
    assert.ok(text.includes('All trades'), 'signed-out feed keeps the existing trade chips');
    const accepts = m.findAll(tree, (n) => (n.type === 'Pressable' || n.props?.accessibilityRole === 'button') && m.textOf(n).trim() === 'Accept');
    assert.equal(accepts.length, 0, 'signed-out Open jobs must not show Accept');
  } finally {
    m.cleanup();
  }
});

test('VeriPro signed-in pro Open jobs hides the All trades chip row', async () => {
  const m = mountVeriPro({
    'vc.portalSession': JSON.stringify({
      token: 'vcs_' + 'b'.repeat(64),
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      address: 'rTestPro1111111111111111111111111',
      memberId: '22222222-2222-4222-8222-222222222222',
      memberRole: 'professional',
      organizationName: 'Apex Electric',
    }),
  });
  m.control.jobs = [{
    needId: '77777777-7777-4777-8777-777777777777',
    jobTitle: 'Panel fix',
    tradeCategory: 'electrical',
    status: 'open',
    preview: true,
  }];
  try {
    const tree = await m.flush(10);
    const text = m.textOf(tree);
    assert.ok(text.includes('Panel fix') || text.includes('Open jobs'), 'signed-in pro reaches Open jobs');
    assert.equal(text.includes('All trades'), false, 'signed-in pro must not see All trades');
  } finally {
    m.cleanup();
  }
});

const signedInStorage = () => ({
  'vc.portalSession': JSON.stringify({
    token: 'vcs_' + 'b'.repeat(64),
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    address: 'rTestPro1111111111111111111111111',
    memberId: '22222222-2222-4222-8222-222222222222',
    memberRole: 'professional',
    organizationName: 'Apex Electric',
  }),
});

async function navigate(m: ReturnType<typeof mountVeriPro>, label: string) {
  let tree = await m.flush(4);
  const menu = m.findAll(tree, (n) => n.props?.accessibilityLabel === 'Open menu')[0];
  assert.ok(menu, 'VeriPro must show Companion hamburger');
  menu.props.onPress();
  tree = await m.flush(6);
  const drawer = m.findAll(tree, (n) => n.type === 'Modal' && n.props?.visible === true && m.findAll(n, (c) => c.props?.accessibilityLabel === 'Close menu').length > 0)[0];
  assert.ok(drawer, 'Companion Sidebar must open from the hamburger');
  drawer.props.onShow?.();
  const item = m.findAll(drawer, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === label)[0];
  assert.ok(item, 'Drawer must include ' + label);
  item.props.onPress();
  return m.flush(8);
}

for (const signedIn of [false, true]) {
  test('VeriPro renders Companion Sidebar navigation and no bottom tab bar' + (signedIn ? ' when signed in' : ''), async () => {
    const m = mountVeriPro(signedIn ? signedInStorage() : {});
    try {
      let tree = await m.flush(10);
      const tabs = m.findAll(tree, (n) => n.props?.accessibilityRole === 'tablist' || n.props?.accessibilityRole === 'tab');
      assert.equal(tabs.length, 0, 'VeriPro must not render a bottom tab bar');
      const menu = m.findAll(tree, (n) => n.props?.accessibilityLabel === 'Open menu')[0];
      assert.ok(menu, 'VeriPro must show Companion hamburger');
      menu.props.onPress();
      tree = await m.flush(10);
      const openDrawer = () => m.findAll(tree, (n) => n.type === 'Modal' && n.props?.visible === true && m.findAll(n, (c) => c.props?.accessibilityLabel === 'Close menu').length > 0)[0];
      const drawer = openDrawer();
      assert.ok(drawer, 'Companion Sidebar must open from the hamburger');
      const text = m.textOf(drawer);
      for (const label of ['Jobs', 'Post', 'Proof', 'Earnings', signedIn ? 'Account' : 'Sign in']) {
        assert.ok(m.findAll(drawer, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === label).length > 0, 'Drawer must include ' + label + ': ' + text);
      }
      if (signedIn) assert.equal(m.findAll(drawer, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign in').length, 0);
      const panel = m.findAll(drawer, (n) => n.props?.accessibilityViewIsModal === true)[0];
      assert.ok(panel, 'Drawer panel must be modal for screen readers');
      assert.ok(m.accessibilityFocus.some((f) => f?.accessibilityLabel === 'Close menu'), 'Opening the drawer must move accessibility focus into it');

      const close = m.findAll(panel, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Close menu')[0];
      assert.ok(close, 'Drawer panel must contain its close button');
      close.props.onPress();
      tree = await m.flush(4);
      assert.equal(openDrawer(), undefined, 'Close menu must close the drawer');

      m.accessibilityFocus.length = 0;
      tree = await navigate(m, signedIn ? 'Account' : 'Sign in');
      assert.ok(m.accessibilityFocus.length > 0, 'Reopening the drawer must move focus again');
      assert.equal(openDrawer(), undefined, 'Choosing a destination must close the drawer');
      assert.ok(m.textOf(tree).includes(signedIn ? 'Apex Electric' : 'Sign in with Xaman'));
      const logo = m.findAll(tree, (n) => n.type === 'View' && n.props?.accessibilityRole === 'header' && m.textOf(n).includes('VeriPro'))[0];
      assert.ok(logo, 'VeriPro logo lockup should render');
      assert.equal(logo.props.accessibilityLabel, 'VeriPro');
      assert.equal(m.findAll(tree, (n) => n.props?.accessibilityRole === 'tablist' || n.props?.accessibilityRole === 'tab').length, 0);
    } finally {
      m.cleanup();
    }
  });
}

test('VeriPro sign-out deletes the saved wallet proof and clears it from memory', async () => {
  const saved = {
    address: 'rProvenProWallet11111111111111111',
    walletProofToken: 'vpwp_test_server_proven_token_1234567890',
    expiresAt: new Date(Date.now() + 1_200_000).toISOString(),
  };

  // A proof left on the phone alongside a signed-in session is removed by Sign out.
  const leftover = mountVeriPro({ ...signedInStorage(), 'vc.veriproWalletProof': JSON.stringify(saved) });
  try {
    await leftover.flush(10);
    assert.ok(leftover.storage.has('vc.veriproWalletProof'));
    let tree = await navigate(leftover, 'Account');
    const out = leftover.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign out')[0];
    assert.ok(out, 'Sign out should exist');
    out.props.onPress();
    tree = await leftover.flush(12);
    assert.equal(leftover.storage.get('vc.veriproWalletProof'), undefined, 'Sign out must delete the saved wallet proof');
    assert.equal(leftover.storage.get('vc.portalSession'), undefined, 'Sign out must end the session');
  } finally {
    leftover.cleanup();
  }

  // A restore that read the proof before sign-out must not put it back in memory afterwards.
  const racing = mountVeriPro({ ...signedInStorage(), 'vc.veriproWalletProof': JSON.stringify(saved) });
  let release!: () => void;
  racing.delayProofRead(new Promise<void>((resolve) => { release = resolve; }));
  try {
    await racing.flush(10);
    let tree = await navigate(racing, 'Account');
    const out = racing.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Sign out')[0];
    assert.ok(out, 'Sign out should exist');
    out.props.onPress();
    tree = await racing.flush(10);
    release();
    tree = await racing.flush(10);
    const address = racing.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === 'Your Xaman address')[0];
    assert.ok(address);
    assert.equal(address.props.value, '', 'Sign out must clear the previous wallet address');
    assert.notEqual(address.props.editable, false, 'Sign out must clear the in-memory wallet proof');
    assert.equal(racing.storage.get('vc.veriproWalletProof'), undefined);
  } finally {
    release();
    racing.cleanup();
  }
});

test('VeriPro successful registration clears the saved and in-memory wallet proof', async () => {
  const saved = {
    address: 'rProvenProWallet11111111111111111',
    walletProofToken: 'vpwp_test_server_proven_token_1234567890',
    expiresAt: new Date(Date.now() + 1_200_000).toISOString(),
  };
  const m = mountVeriPro({ 'vc.veriproWalletProof': JSON.stringify(saved) });
  try {
    await m.flush(12);
    let tree = await navigate(m, 'Sign in');
    const field = (label: string) => m.findAll(tree, (n) => n.type === 'TextInput' && n.props?.accessibilityLabel === label)[0];
    assert.equal(field('Your Xaman address').props.editable, false);
    for (const [label, val] of [['Name', 'Breezy Pro'], ['State or area', 'Cook County, IL'], ['Public record number', 'IL-EL-1234'], ['Email', 'pro@example.com']] as const) {
      field(label).props.onChangeText(val);
    }
    tree = await m.flush(4);
    m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Register')[0].props.onPress();
    tree = await m.flush(8);
    assert.equal(m.control.registerBodies.length, 1);
    assert.equal(m.storage.get('vc.veriproWalletProof'), undefined, 'Successful registration must delete the saved wallet proof');
    assert.notEqual(field('Your Xaman address').props.editable, false, 'Successful registration must clear the in-memory wallet proof');
    assert.ok(field('Email code'), 'Email confirmation must remain available');

    // A later submission must not reuse the consumed proof.
    m.findAll(tree, (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Register')[0].props.onPress();
    tree = await m.flush(8);
    assert.ok(m.control.registerBodies.slice(1).every((b) => b.walletProofToken === undefined), 'Consumed wallet proof must not be submitted again');
  } finally {
    m.cleanup();
  }
});

test('VeriPro overflowing chip rows show a scroll indicator that follows the row', async () => {
  const m = mountVeriPro();
  try {
    await m.flush(12);
    let tree = await navigate(m, 'Sign in');
    const findRow = () => m.findAll(tree, (n) => n.type === 'ScrollView' && n.props?.horizontal === true && m.textOf(n).includes('Roofing & Structural'))
      .filter((n) => !m.textOf(n).includes('All trades'))[0];
    let row = findRow();
    assert.ok(row, 'Register trade chips should be in a horizontal row');
    assert.equal(m.findAll(tree, (n) => n.props?.testID === 'chips-scroll-indicator').length, 0);
    row.props.onLayout?.({ nativeEvent: { layout: { width: 300, height: 44 } } });
    row.props.onContentSizeChange?.(1200, 44);
    tree = await m.flush(4);
    const chips = m.findAll(row, (n) => n.type === 'Pressable' && typeof n.props?.onLayout === 'function');
    let x = 0;
    for (const chip of chips) {
      chip.props.onLayout({ nativeEvent: { layout: { x, width: 110 } } });
      x += 114;
    }
    tree = await m.flush(4);
    let indicator = m.findAll(tree, (n) => n.props?.testID === 'chips-scroll-indicator')[0];
    assert.ok(indicator, 'Overflowing trade chips must show that the row scrolls');
    const before = indicator.props.children.props.style[1].marginLeft;
    row = findRow();
    const third = m.findAll(row, (n) => n.type === 'Pressable' && typeof n.props?.onLayout === 'function')[2];
    assert.ok(third.props.style({ pressed: false }).some((v: Any) => v && v.opacity === 0), 'A label crossing the edge must not be shown cut off');
    row.props.onScroll({ nativeEvent: { contentOffset: { x: 684 } } });
    tree = await m.flush(4);
    indicator = m.findAll(tree, (n) => n.props?.testID === 'chips-scroll-indicator')[0];
    assert.ok(indicator.props.children.props.style[1].marginLeft > before, 'Indicator must follow the scrolled row');
    assert.ok(m.findAll(findRow(), (n) => n.type === 'Pressable' && n.props?.accessibilityLabel === 'Roofing & Structural')[0]);
  } finally {
    m.cleanup();
  }
});
