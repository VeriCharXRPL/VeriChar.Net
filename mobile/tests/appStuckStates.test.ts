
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

function mount(product: 'verichar' | 'veripro' = 'verichar') {
  const instances = new Map<string, Any>();
  let current: Any;
  let visited = new Set<string>();
  const pending: Array<() => void> = [];
  const timers = new Set<Any>();
  const storage = new Map<string, string>();
  const listeners = new Map<string, Set<(s: string) => void>>();
  const requests: string[] = [];
  const control = { boot: 'ok', expired: false, xaman: 'pending', passcode: false };
  let offset = 0;
  class Clock extends Date {
    constructor(...args: Any[]) {
      if (args.length) super(...args as [Any]); else super(Date.now() + offset);
    }
    static override now() { return Date.now() + offset; }
  }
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
    createContext(value: Any) {
      const c: Any = { value };
      c.Provider = { context: c };
      return c;
    },
    useState(init: Any) {
      const s = slot(() => ({ value: typeof init === 'function' ? init() : init }));
      if (!s.set) s.set = (v: Any) => { s.value = typeof v === 'function' ? v(s.value) : v; };
      return [s.value, s.set];
    },
    useReducer(fn: Any, init: Any) {
      const [v, set] = React.useState(init);
      return [v, (a: Any) => set((old: Any) => fn(old, a))];
    },
    useRef: (v: Any) => slot(() => ({ current: v })),
    useEffect(fn: Any, deps?: Any[]) {
      const s = current, k = s.index++;
      const old = s.slots[k];
      if (!old || !same(old.deps, deps)) {
        const next: Any = { deps };
        s.slots[k] = next;
        pending.push(() => {
          if (old?.cleanup) old.cleanup();
          next.cleanup = fn();
        });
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
      for (let i = contexts.length - 1; i >= 0; i--) if (contexts[i].c === c) return contexts[i].v;
      return c?.value;
    },
    useSyncExternalStore(_sub: Any, get: Any) { current.index++; return get(); },
    useId() { return slot(() => 'id-1'); },
  };
  React.useLayoutEffect = React.useEffect;
  React.memo = (f: Any) => f;
  React.forwardRef = (f: Any) => f;
  React.Children = { map: (c: Any, f: Any) => Array.isArray(c) ? c.map(f) : f(c), toArray: (c: Any) => Array.isArray(c) ? c : [c] };

  const fetchImpl = async (url: string, init: Any = {}) => {
    const p = new URL(url).pathname;
    requests.push((init.method || 'GET') + ' ' + p);
    const reply = (status: number, body: Any = {}) => ({ status, text: async () => JSON.stringify({ network: 'testnet', ...body }) });
    if (p === '/healthz') {
      if (control.boot === 'offline') throw new TypeError('Failed to fetch');
      if (control.boot === 'server') return reply(503, { error: 'unavailable' });
      return reply(200, { status: 'ok' });
    }
    if (p === '/v1/mainnet/readiness') return reply(200, { active_network: 'testnet' });
    if (p === '/v1/veripro/status') return reply(200, { gate: { allowed: true }, tradeCategories: [], memberRoles: [] });
    if (p === '/v1/veripro/jobs') return reply(200, { jobs: [], nextCursor: null });
    if (p === '/v1/veripro/auth/xaman/start') return reply(201, {
      requestId: '4f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c' + String(10 + requests.filter((r) => r.endsWith('/auth/xaman/start')).length),
      requestSecret: 'a'.repeat(64), signUrl: 'https://xumm.app/sign/b1454f91-ff10-4259-b250-dc14aded2648', expiresAt: new Date(Clock.now() + 300000).toISOString(),
    });
    if (/^\/v1\/veripro\/auth\/xaman\//.test(p)) {
      if (control.xaman === 'pending') return reply(202, { status: 'pending' });
      if (control.xaman === 'declined') { control.xaman = 'consumed'; return reply(401, { error: 'xaman_rejected' }); }
      if (control.xaman === 'consumed') return reply(409, { error: 'xaman_request_used', outcome: 'rejected' });
    }
    if (p === '/v1/account/contact/start') return reply(202, {
      challengeId: '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', sentTo: 'a…@example.org', expiresAt: new Date(Clock.now() + 600000).toISOString(),
    });
    if (p === '/v1/account/contact/finish') {
      control.expired = false;
      return reply(201, { token: 'vcas_' + 'a'.repeat(64), expiresAt: new Date(Clock.now() + 1800000).toISOString() });
    }
    if (p.startsWith('/v1/account/')) {
      if (control.expired) return reply(401, { error: 'session_expired_or_invalid' });
      if (p === '/v1/account/session') return reply(200, {
        account: { id: '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', role: 'charity', address: null },
        passcode: { set: control.passcode, lockedUntil: null },
        secondFactor: { enabled: false },
        session: { passcodeOk: control.passcode, secondFactorOk: false, expiresAt: new Date(Clock.now() + 1800000).toISOString() },
      });
    }
    return reply(404, { error: 'not_found' });
  };

  const hostCache = new Map<string, Any>();
  const hostModule = (name: string): Any => {
    if (hostCache.has(name)) return hostCache.get(name);
    const specific: Record<string, Any> = {
      'react': { ...React, default: React },
      'react-native': {
        StyleSheet: { create: (s: Any) => s, flatten: (s: Any) => Array.isArray(s) ? Object.assign({}, ...s.flat(Infinity).filter(Boolean)) : s, absoluteFill: {}, absoluteFillObject: {}, hairlineWidth: 1 },
        Platform: { OS: 'android', select: (o: Any) => o.android ?? o.native ?? o.default },
        AppState: {
          currentState: 'active',
          addEventListener(_t: string, fn: (s: string) => void) {
            if (!listeners.has('app')) listeners.set('app', new Set());
            listeners.get('app')!.add(fn);
            return { remove() { listeners.get('app')!.delete(fn); } };
          },
        },
        BackHandler: { addEventListener: () => ({ remove() {} }) },
        Keyboard: { addListener: () => ({ remove() {} }), dismiss() {} },
        AccessibilityInfo: { addEventListener: () => ({ remove() {} }), isReduceMotionEnabled: async () => false, announceForAccessibility() {} },
        Dimensions: { get: () => ({ width: 390, height: 844, scale: 2, fontScale: 1 }), addEventListener: () => ({ remove() {} }) },
        useWindowDimensions: () => ({ width: 390, height: 844, scale: 2, fontScale: 1 }),
        PanResponder: { create: () => ({ panHandlers: {} }) },
      },
      'expo-secure-store': {
        WHEN_UNLOCKED_THIS_DEVICE_ONLY: 1, WHEN_PASSCODE_SET_THIS_DEVICE_ONLY: 2,
        getItemAsync: async (k: string) => storage.get(k) ?? null,
        setItemAsync: async (k: string, v: string) => { storage.set(k, v); },
        deleteItemAsync: async (k: string) => { storage.delete(k); },
        canUseBiometricAuthentication: () => false,
      },
      'expo-constants': { default: { expoConfig: { extra: { product } } } },
      'expo-font': { useFonts: () => [true] },
      'expo-crypto': {
        randomUUID: () => webcrypto.randomUUID(),
        CryptoDigestAlgorithm: { SHA256: 'SHA-256' },
        digest: async (a: string, b: Any) => webcrypto.subtle.digest(a, ArrayBuffer.isView(b) ? new Uint8Array(b.buffer as ArrayBuffer, b.byteOffset, b.byteLength) : b),
        getRandomBytes: (n: number) => webcrypto.getRandomValues(new Uint8Array(n)),
      },
      'expo-local-authentication': { authenticateAsync: async () => ({ success: true }), hasHardwareAsync: async () => false, isEnrolledAsync: async () => false },
      'expo-linking': { openURL: async () => {}, getInitialURL: async () => null, addEventListener: () => ({ remove() {} }) },
      'react-native-passkeys': { isSupported: () => false, create: async () => null, get: async () => null },
      'react-native-safe-area-context': { useSafeAreaInsets: () => ({ top: 0, bottom: 0, left: 0, right: 0 }) },
    };
    const target: Any = { __esModule: true, ...(specific[name] || {}) };
    const mod = new Proxy(target, {
      get(t, k: Any) {
        if (k in t) return t[k];
        if (k === 'then') return undefined;
        if (typeof k === 'symbol') return undefined;
        if (/^[A-Z]/.test(k) || k === 'default') return (t[k] = String(k));
        return (t[k] = async () => null);
      },
    });
    hostCache.set(name, mod);
    return mod;
  };

  const cache = new Map<string, Any>();
  const env = { EXPO_PUBLIC_NETWORK: 'testnet', EXPO_PUBLIC_API_BASE_URL: 'https://api.verichar.net', EXPO_PUBLIC_APP_VARIANT: 'preview', ...(product === 'veripro' ? { EXPO_PUBLIC_APP_PRODUCT: 'veripro' } : {}) };
  function load(file: string): Any {
    if (!existsSync(file)) {
      const found = ['.ts', '.tsx', '.js', '/index.ts', '/index.tsx'].map((e) => file + e).find((f) => existsSync(f));
      if (!found) throw new Error('Cannot resolve ' + file);
      file = found;
    }
    if (cache.has(file)) return cache.get(file).exports;
    if (file.endsWith('.json')) return JSON.parse(readFileSync(file, 'utf8'));
    let code = compiled.get(file);
    if (code === undefined) {
      code = file.endsWith('.js') ? readFileSync(file, 'utf8') : ts.transpileModule(readFileSync(file, 'utf8'), {
        compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React, esModuleInterop: true },
        fileName: file,
      }).outputText;
      compiled.set(file, code);
    }
    const module = { exports: {} as Any };
    cache.set(file, module);
    const req = (name: string): Any => {
      if (name.startsWith('.')) return load(path.resolve(path.dirname(file), name));
      return hostModule(name);
    };
    const context: Any = {
      module, exports: module.exports, require: req, React, console, Date: Clock, process: { env },
      Error, TypeError, RangeError, Promise, JSON, Math, Object, Array, String, Number, Boolean, Set, Map, WeakMap, WeakSet, Symbol,
      URL, URLSearchParams, AbortController, fetch: fetchImpl, crypto: webcrypto, Buffer,
      TextEncoder, TextDecoder, Uint8Array, Uint16Array, Uint32Array, Int8Array, Int16Array, Int32Array, Float32Array, Float64Array,
      BigInt, BigUint64Array, BigInt64Array, DataView, ArrayBuffer, btoa, atob, queueMicrotask, structuredClone, performance,
      setTimeout(fn: Any, ms = 0, ...args: Any[]) {
        const t = setTimeout(() => { timers.delete(t); fn(...args); }, Math.min(ms, 30));
        timers.add(t); return t;
      },
      clearTimeout(t: Any) { timers.delete(t); clearTimeout(t); },
      setInterval() { return 0; }, clearInterval() {},
    };
    context.globalThis = context;
    context.window = context;
    context.self = context;
    context.global = context;
    try {
      vm.runInNewContext(code, context, { filename: file });
    } catch (e) {
      cache.delete(file);
      throw e;
    }
    return module.exports;
  }

  let tree: Any;
  function expand(node: Any, key: string): Any {
    if (node == null || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map((n, i) => expand(n, key + '.' + i));
    const props = node.props || {};
    if (node.type && typeof node.type === 'object' && node.type.context) {
      contexts.push({ c: node.type.context, v: props.value });
      try { return { type: 'Context', props: { ...props, children: expand(props.children, key + '.c') } }; }
      finally { contexts.pop(); }
    }
    if (typeof node.type === 'function') {
      const k = key + ':' + node.type.name + ':' + String(props.key ?? '');
      visited.add(k);
      if (!instances.has(k)) instances.set(k, { slots: [], index: 0 });
      const s = instances.get(k);
      const prev = current;
      current = s; s.index = 0;
      let out;
      try { out = node.type(props); } finally { current = prev; }
      return expand(out, k);
    }
    const next: Any = { ...props };
    if (node.type === 'Modal' && props.visible === false) return null;
    for (const [k, v] of Object.entries(props)) {
      if (k === 'children' || (v && typeof v === 'object' && !Array.isArray(v) && 'type' in v && 'props' in v)) next[k] = expand(v, key + '.' + k);
    }
    return { type: node.type, props: next };
  }
  const cleanup = (s: Any) => { for (const x of s.slots) if (x && typeof x.cleanup === 'function') { try { x.cleanup(); } catch { /* unmount */ } } };
  function render() {
    visited = new Set(); contexts.length = 0;
    const App = load(path.join(ROOT, 'src/App.tsx')).default;
    tree = expand(React.createElement(App, null), 'root');
    for (const [k, s] of instances) if (!visited.has(k)) { cleanup(s); instances.delete(k); }
    while (pending.length) pending.shift()!();
    return tree;
  }
  function all() {
    const out: Any[] = [];
    const walk = (n: Any, blocked: boolean) => {
      if (n == null || typeof n !== 'object') return;
      if (Array.isArray(n)) { n.forEach((c) => walk(c, blocked)); return; }
      const b = blocked || n.props?.pointerEvents === 'none';
      out.push({ node: n, blocked: b });
      for (const [k, v] of Object.entries(n.props || {})) {
        if (k === 'children' || (v && typeof v === 'object' && !Array.isArray(v) && 'type' in v && 'props' in v)) walk(v, b);
      }
    };
    walk(tree, false);
    return out;
  }
  function text(n: Any = tree): string {
    if (n == null || typeof n === 'boolean') return '';
    if (typeof n !== 'object') return String(n);
    if (Array.isArray(n)) return n.map((c) => text(c)).join(' ');
    if (n.props?.accessibilityElementsHidden) return '';
    return [typeof n.props?.label === 'string' ? n.props.label : '', text(n.props?.children ?? ''), text(n.props?.footer ?? '')].filter(Boolean).join(' ');
  }
  const h = {
    control, requests, storage, load, render, text: () => { render(); return text(); },
    async settle() { for (let i = 0; i < 12; i++) { render(); await sleep(5); } render(); },
    async tap(label: string, last = false) {
      render();
      const nodes = all().filter(({ node }) => {
        const p = node.props || {};
        if (typeof p.onPress !== 'function') return false;
        return p.accessibilityLabel === label || p.label === label || text(p.children ?? '').replace(/\s+/g, ' ').trim() === label;
      });
      assert.ok(nodes.length, 'missing control ' + label + ': ' + text());
      const item = last ? nodes[nodes.length - 1]! : nodes[0]!;
      assert.equal(item.blocked, false, label + ' is covered or disabled');
      assert.ok(!item.node.props.disabled, label + ' is disabled');
      void item.node.props.onPress();
      await h.settle();
    },
    async fill(label: string, value: string) {
      render();
      const item = all().find(({ node }) => typeof node.props?.onChangeText === 'function' && (node.props.accessibilityLabel === label || node.props.label === label));
      assert.ok(item, 'missing field ' + label + ': ' + text());
      item!.node.props.onChangeText(value);
      await h.settle();
    },
    advance(ms: number) { offset += ms; },
    close() { for (const s of instances.values()) cleanup(s); instances.clear(); for (const t of timers) clearTimeout(t); },
  };
  return h;
}

async function withApp(product: 'verichar' | 'veripro', fn: (h: ReturnType<typeof mount>) => Promise<void>, before?: (h: ReturnType<typeof mount>) => void) {
  const h = mount(product);
  try { before?.(h); await h.settle(); await fn(h); } finally { h.close(); }
}

for (const failure of ['offline', 'server']) {
  test('Companion startup retries and opens sign-in after ' + failure, async () => {
    await withApp('verichar', async (h) => {
      await h.tap('Try again');
      assert.match(h.text(), /Not available right now/);
      h.control.boot = 'ok';
      await h.tap('Try again');
      assert.match(h.text(), /Send me a code/);
      assert.doesNotMatch(h.text(), /Not available right now/);
    }, (h) => { h.control.boot = failure; });
  });
}

async function startSetup(h: ReturnType<typeof mount>) {
  await h.fill('Email or mobile number', 'alex@example.org');
  await h.tap('Send me a code');
  await h.fill('6-digit code', '123456');
  await h.tap('Continue');
  assert.match(h.text(), /Create your passcode/);
}

test('Companion menu returns to sign-in when the session expires during first-time setup', async () => {
  await withApp('verichar', async (h) => {
    await startSetup(h);
    h.advance(31 * 60 * 1000);
    h.control.expired = true;
    await h.tap('Open menu');
    await h.tap('Sign in');
    assert.doesNotMatch(h.text(), /Create your passcode/);
    assert.match(h.text(), /Send me a code/);
    await startSetup(h);
  });
});

test('Companion returns to sign-in when the server ends the session during first-time setup', async () => {
  await withApp('verichar', async (h) => {
    await startSetup(h);
    h.control.expired = true;
    await h.fill('New passcode (at least 12 characters)', 'correct horse battery 42');
    await h.fill('Type it again', 'correct horse battery 42');
    await h.tap('Save passcode');
    for (let i = 0; i < 50 && !h.requests.includes('POST /v1/account/passcode'); i++) { await sleep(20); h.render(); }
    await h.settle();
    assert.ok(h.requests.includes('POST /v1/account/passcode'), h.requests.join(', '));
    assert.doesNotMatch(h.text(), /Create your passcode/);
    assert.match(h.text(), /Send me a code/);
    assert.equal(h.storage.has('vc.session'), false);
    await startSetup(h);
  });
});

test('VeriPro returns directly to sign-in when Xaman declines', async () => {
  await withApp('veripro', async (h) => {
    await h.tap('Open menu');
    await h.tap('Sign in');
    await h.tap('Sign in with Xaman');
    assert.match(h.text(), /I've signed, continue/);
    h.control.xaman = 'declined';
    await h.tap("I've signed, continue");
    for (let i = 0; i < 250 && h.text().includes("Approve in Xaman"); i++) await sleep(20);
    assert.doesNotMatch(h.text(), /I've signed, continue/);
    assert.match(h.text(), /Signing was cancelled\. You can start again\./);
    h.control.xaman = 'pending';
    await h.tap('Sign in with Xaman');
    assert.equal(h.requests.filter((r) => r === 'POST /v1/veripro/auth/xaman/start').length, 2);
  });
});
