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
  const control: { xamanOutcome: 'pending' | 'not_linked' | 'rejected' | 'expired' | 'signed'; reqId: string } = {
    xamanOutcome: 'pending',
    reqId: '11111111-1111-4111-8111-111111111111',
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

  const fetchImpl = async (url: string) => {
    const u = new URL(url);
    if (u.pathname === '/healthz') return json(200, { status: 'ok' });
    if (u.pathname === '/v1/mainnet/readiness') return json(200, { active_network: 'testnet', network: 'testnet' });
    if (u.pathname === '/v1/veripro/status') return json(200, { network: 'testnet', gate: { allowed: true, reason: 'ok' }, tradeCategories: [], memberRoles: [], shippingTiers: {} });
    if (u.pathname === '/v1/veripro/jobs') return json(200, { network: 'testnet', jobs: [] });
    if (u.pathname === '/v1/veripro/auth/xaman/start') {
      return json(201, {
        network: 'testnet',
        requestId: control.reqId,
        requestSecret: 'a'.repeat(64),
        signUrl: 'https://xumm.app/sign/' + control.reqId,
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
      });
    }
    if (u.pathname.startsWith('/v1/veripro/auth/xaman/')) {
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
      getItemAsync: async (k: string) => storage.get(k) ?? null,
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
    'expo-image-picker': { requestCameraPermissionsAsync: async () => ({ granted: false }), launchCameraAsync: async () => ({ canceled: true }) },
    'expo-document-picker': { getDocumentAsync: async () => ({ canceled: true }) },
    'expo-file-system': { File: class { uri: string; constructor(u: string) { this.uri = u; } async bytes() { return new Uint8Array(); } delete() {} } },
    'expo-location': { Accuracy: { High: 4 }, requestForegroundPermissionsAsync: async () => ({ granted: false }), getCurrentPositionAsync: async () => { throw new Error('denied'); } },
    'expo-print': { printAsync: async () => undefined },
    'expo-constants': { default: { expoConfig: { extra: {} } } },
    'react-native-passkeys': { isSupported: () => false },
    'react-native-quick-crypto': { default: {} },
    'react-native-quick-base64': { toByteArray: () => new Uint8Array(), fromByteArray: () => '' },
  };

  const cache = new Map<string, Any>();
  const ctx = vm.createContext({
    console, URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, Uint8Array, ArrayBuffer, crypto: webcrypto,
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
      const m = { exports: { MIN_PASSCODE_LENGTH: 8, lockVault() {}, isVaultOpen: () => false, openVaultWithPasscode: async () => true, setOpen() {}, wipe() {} } };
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
  return { flush, findAll, textOf, control, appListeners, linkListeners, cleanup };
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
    const msgIdx = fullText.indexOf(expected);
    const regIdx = fullText.indexOf('Register I am a');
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
