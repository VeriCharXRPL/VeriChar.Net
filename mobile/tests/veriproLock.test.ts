import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const ROOT = path.resolve(import.meta.dirname, '..');
const MEMBER = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const NEED = '4f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const sleep = (ms = 10) => new Promise((r) => setTimeout(r, ms));

function mount({ signedIn = true } = {}) {
  const instances = new Map<string, Any>();
  let current: Any;
  let visited = new Set<string>();
  const pending: Array<() => void> = [];
  const timers = new Set<Any>();
  const listeners = new Set<(s: string) => void>();
  const storage = new Map<string, string>();
  const capture = new Set<string>();
  const requests: Array<{ method: string; path: string; auth?: string }> = [];
  const control = { auth: false, authCalls: 0, serverStatus: 200, offset: 0, memberStatus: 'verified' };
  const token = 'vcs_' + 'a'.repeat(64);
  const saved = { token, expiresAt: new Date(Date.now() + 3600_000).toISOString(), address: 'rWallet', memberId: MEMBER, memberRole: 'professional', organizationName: 'Private member' };
  if (signedIn) storage.set('vc.portalSession', JSON.stringify(saved));
  const job = {
    needId: NEED, item: 'Filters', quantity: 1, jobTitle: 'Filters', tradeCategory: 'plumbing',
    acceptedProId: MEMBER, posterMemberId: null, status: 'open', sourceWing: 'verichar',
    posterOrganization: 'Protected charity name', scopeSummary: 'Protected delivery address', jurisdiction: 'Texas',
  };

  const slot = (init: () => Any) => {
    const s = current, k = s.index++;
    if (!s.slots[k]) s.slots[k] = init();
    return s.slots[k];
  };
  const React: Any = {
    Fragment: 'Fragment',
    createElement: (type: Any, props: Any, ...children: Any[]) => ({ type, props: { ...(props || {}), children } }),
    createContext: (value: Any) => ({ Provider: 'ContextProvider', value }),
    useState(init: Any) {
      const s = slot(() => ({ value: typeof init === 'function' ? init() : init }));
      return [s.value, (v: Any) => { s.value = typeof v === 'function' ? v(s.value) : v; }];
    },
    useRef: (init: Any) => slot(() => ({ current: init })),
    useEffect(fn: Any, deps?: Any[]) {
      const s = current, k = s.index++;
      const old = s.slots[k];
      if (!old || !deps || deps.some((d, i) => !Object.is(d, old.deps[i]))) {
        const next = { deps, cleanup: old && old.cleanup };
        s.slots[k] = next;
        pending.push(() => {
          if (old && old.cleanup) old.cleanup();
          next.cleanup = fn();
        });
      }
    },
    useMemo(fn: Any, deps?: Any[]) {
      const s = current, k = s.index++;
      const old = s.slots[k];
      if (!old || !deps || deps.some((d, i) => !Object.is(d, old.deps[i]))) s.slots[k] = { value: fn(), deps };
      return s.slots[k].value;
    },
    useCallback(fn: Any, deps?: Any[]) { return React.useMemo(() => fn, deps); },
    useContext() { current.index++; return null; },
    useSyncExternalStore(_sub: Any, get: Any) { current.index++; return get(); },
  };
  class ApiError extends Error {
    status: number;
    code: string;
    constructor(status: number, code: string) { super(code); this.status = status; this.code = code; }
  }
  const fallback = () => null;
  const generic: Any = new Proxy({}, {
    get(target: Any, key: Any) {
      if (key === '__esModule') return true;
      if (key === 'default') return fallback;
      if (key === 'then') return undefined;
      if (typeof key === 'symbol') return undefined;
      return target[key] || (target[key] = /^[A-Z]/.test(String(key)) ? String(key) : fallback);
    },
  });
  const native = {
    StyleSheet: { create: (s: Any) => s, absoluteFill: {}, absoluteFillObject: {} },
    Text: 'Text', View: 'View', ScrollView: 'ScrollView', Pressable: 'Pressable',
    Platform: { OS: 'android' },
    BackHandler: { addEventListener: () => ({ remove() {} }) },
    AppState: {
      currentState: 'active',
      addEventListener: (_: string, fn: (s: string) => void) => {
        listeners.add(fn);
        return { remove() { listeners.delete(fn); } };
      },
    },
  };
  const fetchImpl = async (url: string, init: Any = {}) => {
    const u = new URL(url);
    requests.push({ method: init.method || 'GET', path: u.pathname, auth: init.headers?.authorization });
    let status = 200;
    let body: Any = { network: 'testnet' };
    if (u.pathname === '/v1/veripro/members/' + MEMBER) {
      status = control.serverStatus;
      body = status === 200 ? { network: 'testnet', member: { id: MEMBER, memberRole: 'professional', organizationName: 'Private member', status: control.memberStatus } }
        : { network: 'testnet', error: status === 401 ? 'unauthorized' : 'unavailable' };
    } else if (u.pathname === '/v1/veripro/jobs' || u.pathname === '/v1/veripro/status') {
      if (u.pathname.endsWith('/jobs') && control.memberStatus !== 'verified') {
        body = {
          network: 'testnet', memberStatus: control.memberStatus, message: 'Application ' + control.memberStatus,
          jobs: [{ needId: NEED, item: 'Filters', quantity: 1, tradeCategory: 'plumbing', status: 'open', preview: true }],
          nextCursor: null,
        };
      } else {
        body = u.pathname.endsWith('/jobs') ? { network: 'testnet', jobs: [job], nextCursor: null } : { network: 'testnet', gate: { allowed: true } };
      }
    } else if (u.pathname === '/v1/veripro/jobs/' + NEED) {
      body = { network: 'testnet', job };
    } else if (u.pathname === '/v1/veripro/earnings') {
      body = { network: 'testnet', scope: 'veripro', orders: [], totals: { count: 0, amountUsdCents: 0, amountXrp: '0' }, nextCursor: null };
    } else if (u.pathname === '/v1/veripro/confidentiality') {
      status = 500;
      body = { network: 'testnet', error: 'unavailable' };
    }
    return { status, text: async () => JSON.stringify(body) };
  };
  class Clock extends Date {
    static override now() { return Date.now() + control.offset; }
  }
  let account: Any = null;
  const sessions = {
    account: () => account, accountGeneration: () => 0,
    restore: async () => {},
    clear: async () => { account = null; storage.delete('vc.portalSession'); },
    clearAccount: async () => { account = null; },
    set: async () => {},
  };
  const storageApi = {
    loadItem: async (key: string) => storage.get(key) ?? null,
    saveItem: async (key: string, value: string) => { storage.set(key, value); },
    deleteItem: async (key: string) => { storage.delete(key); },
    clearAllXamanRequests: async () => {},
  };
  const screenCapture = {
    preventScreenCaptureAsync: async (key: string) => { capture.add(key); },
    allowScreenCaptureAsync: async (key: string) => { capture.delete(key); },
    enableAppSwitcherProtectionAsync: async () => {},
    disableAppSwitcherProtectionAsync: async () => {},
  };
  const xaman = { onRecovered: () => () => {}, load: async () => null, clear: async () => {} };
  const cache = new Map<string, Any>();
  const load = (file: string): Any => {
    if (cache.has(file)) return cache.get(file);
    let source = readFileSync(file, 'utf8');
    if (file.endsWith('VeriProApp.tsx')) source += '\nexport { ProofTab, AccountTab };\n';
    const code = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.React },
      fileName: file,
    }).outputText;
    const module = { exports: {} };
    cache.set(file, module.exports);
    const req = (name: string): Any => {
      if (name === 'react') return { ...React, default: React };
      if (name === 'react-native') return native;
      if (name === 'expo-font') return { useFonts: () => [true] };
      if (name === 'expo-screen-capture') return screenCapture;
      if (name === 'expo-local-authentication') return {
        authenticateAsync: async () => { control.authCalls++; return control.auth ? { success: true } : { success: false, error: 'user_cancel' }; },
      };
      if (!name.startsWith('.')) return generic;
      const resolved = path.resolve(path.dirname(file), name);
      if (/\/(veripro\/(model|client|ConfidentialityScreen|VeriProEarnings)|auth\/(appLock|credentialOperation)|platform\/privacyScreen|screens\/LockScreen|ui\/theme|ui\/money)\.tsx?$/.test(resolved)) return load(resolved);
      if (resolved.endsWith('/ui/Sidebar.tsx')) {
        return { Sidebar: (props: Any) => React.createElement('Sidebar', null, props.open ? (props.links || []).map((link: Any) => React.createElement('Pressable', { key: link.label, accessibilityLabel: link.label, accessibilityRole: 'button', onPress: () => { props.onClose(); link.onPress(); } }, link.label)) : null) };
      }
      if (resolved.endsWith('/ui/kit.tsx')) {
        const kit = generic;
        return new Proxy({}, { get: (_t: Any, key: Any) => {
          if (key === 'Workspace') return (props: Any) => React.createElement('Workspace', null, props.onMenu ? React.createElement('Pressable', { accessibilityLabel: 'Open menu', accessibilityRole: 'button', onPress: props.onMenu }) : null, props.children, props.footer ?? null);
          if (key === '__esModule') return true;
          return kit[key];
        } });
      }
      if (resolved.endsWith('/config/runtimeConfig.ts')) {
        const config = { network: 'testnet', apiBaseUrl: 'https://api.verichar.net' };
        return { assertTestnetRuntimeConfig() {}, getRuntimeConfig: () => config };
      }
      if (resolved.endsWith('/boot/bootGate.ts')) return { bootGate: async () => ({ ok: true }), BOOT_COPY: {} };
      if (resolved.endsWith('/api/client.ts')) return { ApiError, NetworkRefusedError: class extends Error {}, createApiClient: () => ({ getSession: async () => ({}), logout: async () => ({}) }) };
      if (/\/security\/(scopeGuard|proofHash)\.ts$/.test(resolved)) {
        return { normalizePath: (p: string) => p, ScopeError: class extends Error {}, assertSafeOutbound() {}, setSha256Provider() {} };
      }
      if (resolved.endsWith('/state/sessions.ts')) return { sessions };
      if (resolved.endsWith('/storage/sessionStore.ts')) {
        return new Proxy(storageApi, { get: (t: Any, k: Any) => k === '__esModule' ? true : k in t ? t[k] : async () => null });
      }
      if (resolved.endsWith('/auth/xamanSession.ts')) {
        return { createXamanSession: () => xaman, isTerminalXamanOutcome: () => false, outcomeCopy: () => '' };
      }
      if (resolved.endsWith('/flows/signer.tsx')) {
        return { SignerProvider: ({ children }: Any) => React.createElement('SignerProvider', null, children), useSigner: () => ({}), useXamanRecovered() {}, XamanStepUpContext: {} };
      }
      if (resolved.endsWith('/security/evidence.ts')) return { CONSENT_TEXT: { vendor: { title: 'Consent', note: '' } } };
      if (resolved.endsWith('/crypto/hardwareSlot.ts')) return { createHardwareSlot: () => ({ available: async () => false }) };
      return generic;
    };
    vm.runInNewContext(code, {
      module, exports: module.exports, require: req, React, console, Date: Clock, Error, Promise, JSON, Math,
      Object, Array, String, Number, Boolean, Set, Map, URL, URLSearchParams, AbortController, fetch: fetchImpl, process,
      setTimeout(fn: Any, ms: number) { const t = setTimeout(() => { timers.delete(t); fn(); }, ms); timers.add(t); return t; },
      clearTimeout(t: Any) { timers.delete(t); clearTimeout(t); },
      setInterval, clearInterval,
    }, { filename: file });
    cache.set(file, module.exports);
    return module.exports;
  };

  // The root renders several siblings; unwrap fragments and signing providers into one host view.
  const app = load(path.join(ROOT, 'src/veripro/VeriProApp.tsx'));
  let rootType = app.VeriProApp;
  let rootProps: Any = {};
  let tree: Any;

  function expand(node: Any, key: string): Any {
    if (node == null || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map((n, i) => expand(n, key + '.' + i));
    if (typeof node.type === 'function') {
      const k = key + ':' + node.type.name + ':' + String(node.props.key ?? '');
      visited.add(k);
      if (!instances.has(k)) instances.set(k, { slots: [], index: 0 });
      const s = instances.get(k);
      const prev = current;
      current = s; s.index = 0;
      let out;
      try { out = node.type(node.props); } finally { current = prev; }
      return expand(out, k);
    }
    return { type: node.type, props: { ...node.props, children: expand(node.props.children, key + '.c') } };
  }
  const cleanup = (s: Any) => { for (const x of s.slots) if (x && typeof x.cleanup === 'function') x.cleanup(); };
  function render() {
    visited = new Set();
    tree = expand(React.createElement(rootType, rootProps), 'root');
    for (const [k, s] of instances) if (!visited.has(k)) { cleanup(s); instances.delete(k); }
    while (pending.length) pending.shift()!();
    return tree;
  }
  function all(node: Any = tree, out: Any[] = [], hidden = false): Any[] {
    if (node == null || typeof node !== 'object') return out;
    if (Array.isArray(node)) { node.forEach((n) => all(n, out, hidden)); return out; }
    const isHidden = hidden || node.props?.style?.display === 'none';
    out.push({ ...node, hidden: isHidden });
    all(node.props?.children, out, isHidden);
    return out;
  }
  function text(node: Any = tree): string {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node !== 'object') return String(node);
    if (Array.isArray(node)) return node.map(text).join(' ');
    if (node.props?.style?.display === 'none' || node.props?.accessibilityElementsHidden) return '';
    return [node.props?.label || '', node.props?.children == null ? '' : text(node.props.children)].join(' ');
  }
  const h = {
    app, load, control, capture, requests, storage, saved, job,
    render,
    text() { render(); return text(); },
    locked() {
      render();
      return all().some((n) => n.type === 'Title' && text(n.props.children).trim() === 'VeriChar is locked');
    },
    async settle() { for (let i = 0; i < 4; i++) { render(); await sleep(); } render(); },
    async tab(label: string) {
      render();
      let b = all().find((n) => n.type === 'Pressable' && n.props.accessibilityRole === 'tab' && n.props.accessibilityLabel === label);
      if (!b) {
        const menu = all().find((n) => n.props?.accessibilityLabel === 'Open menu' && typeof n.props?.onPress === 'function');
        if (menu) { menu.props.onPress(); await h.settle(); }
        b = all().find((n) => !n.hidden && typeof n.props?.onPress === 'function' && n.props.accessibilityLabel === label);
      }
      assert.ok(b, 'missing tab ' + label + ': ' + text());
      b.props.onPress();
      await h.settle();
    },
    async press(label: string) {
      render();
      const b = all().find((n) => !n.hidden && n.type === 'Button' && n.props.label === label);
      assert.ok(b, 'missing button ' + label + ': ' + text());
      await b.props.onPress();
      await h.settle();
    },
    async appState(state: string) { for (const fn of [...listeners]) fn(state); await h.settle(); },
    show(type: Any, props: Any) { rootType = type; rootProps = props; render(); },
    checks() { return requests.filter((r) => r.path === '/v1/veripro/members/' + MEMBER); },
    close() {
      for (const s of instances.values()) cleanup(s);
      instances.clear();
      for (const t of timers) clearTimeout(t);
    },
  };
  return h;
}

function covered(h: ReturnType<typeof mount>): boolean {
  const tree = h.render();
  const nodes: Any[] = [];
  const walk = (n: Any) => {
    if (!n || typeof n !== 'object') return;
    if (Array.isArray(n)) { n.forEach(walk); return; }
    nodes.push(n);
    walk(n.props?.children);
  };
  walk(tree);
  const data = nodes.find((n) => textOf(n).includes('Protected charity name') && n.props?.pointerEvents !== undefined);
  return nodes.some((n) => n.props?.accessibilityViewIsModal) && (!data || data.props.pointerEvents === 'none');
}
function textOf(n: Any): string {
  if (n == null) return '';
  if (typeof n !== 'object') return String(n);
  if (Array.isArray(n)) return n.map(textOf).join(' ');
  return textOf(n.props?.children);
}

test('mounting VeriProApp with a saved session requires local unlock and a server session check', async () => {
  const h = mount();
  try {
    await h.settle();
    assert.equal(h.locked(), true, h.text());
    assert.equal(h.control.authCalls, 1);
    assert.equal(h.text().includes('Protected charity name'), false);
    assert.equal(h.checks().length, 0);

    h.control.auth = true;
    h.control.serverStatus = 503;
    await h.press('Unlock');
    assert.equal(h.locked(), true);
    assert.equal(h.text().includes('Protected charity name'), false);
    assert.equal(h.checks().length, 1);

    h.control.serverStatus = 200;
    await h.press('Unlock');
    assert.equal(h.locked(), false, h.text());
    assert.equal(h.checks().length, 2);
    assert.equal(h.checks()[1]?.auth, 'Bearer ' + h.saved.token);
    assert.equal(h.text().includes('Protected charity name'), true, h.text());
  } finally { h.close(); }
});

test('resuming VeriProApp after the timeout locks it again until local and server checks pass', async () => {
  const h = mount();
  try {
    h.control.auth = true;
    await h.settle();
    assert.equal(h.locked(), false, h.text());
    assert.equal(h.text().includes('Protected charity name'), true, h.text());
    const before = h.checks().length;

    h.control.auth = false;
    await h.appState('background');
    assert.equal(covered(h), true);
    h.control.offset += 61_000;
    await h.appState('active');
    assert.equal(h.locked(), true, h.text());
    assert.equal(covered(h), true);
    assert.equal(h.text().includes('Protected charity name'), false);
    assert.equal(h.checks().length, before);

    h.control.auth = true;
    await h.press('Unlock');
    assert.equal(h.locked(), false, h.text());
    assert.equal(h.checks().length, before + 1);

    await h.appState('background');
    h.control.serverStatus = 401;
    await h.appState('active');
    assert.equal(h.locked(), false, h.text());
    assert.equal(h.storage.has('vc.portalSession'), false);
    assert.equal(h.text().includes('Protected charity name'), false);
  } finally { h.close(); }
});

test('signing out from the VeriPro lock screen clears the saved session', async () => {
  const h = mount();
  try {
    await h.settle();
    assert.equal(h.locked(), true);
    await h.press('Sign out and sign in again');
    assert.equal(h.locked(), false, h.text());
    assert.equal(h.storage.has('vc.portalSession'), false);
    assert.equal(h.text().includes('Protected charity name'), false);
  } finally { h.close(); }
});

test('VeriPro private-screen protection is active on accepted jobs, proof, earnings and sign-in', async () => {
  const h = mount();
  try {
    h.control.auth = true;
    await h.settle();
    assert.equal(h.capture.has('veripro-accepted-jobs'), true, [...h.capture].join(','));
    assert.equal(h.capture.has('veripro-proof'), false);

    await h.press('Live status');
    assert.equal(h.text().includes('Protected delivery address'), true, h.text());
    assert.equal(h.capture.has('veripro-accepted-job'), true, [...h.capture].join(','));
    assert.equal(h.capture.has('veripro-proof'), true, [...h.capture].join(','));
    assert.equal(h.capture.has('veripro-accepted-jobs'), false);

    await h.tab('Earnings');
    assert.equal(h.capture.has('veripro-earnings'), true, [...h.capture].join(','));
    assert.equal(h.capture.has('veripro-proof'), false);
    assert.equal(h.capture.has('veripro-accepted-job'), false);
  } finally { h.close(); }

  const out = mount({ signedIn: false });
  try {
    await out.settle();
    assert.equal(out.locked(), false, out.text());
    assert.equal(out.control.authCalls, 0);
    assert.equal(out.capture.has('veripro-signin'), false);
    await out.tab('Sign in');
    assert.equal(out.capture.has('veripro-signin'), true, [...out.capture].join(','));
    await out.tab('Jobs');
    assert.equal(out.capture.has('veripro-signin'), false);
  } finally { out.close(); }
});

test('VeriPro confidentiality agreement enables private-screen protection while shown', async () => {
  const h = mount({ signedIn: false });
  try {
    const { ConfidentialityScreen } = h.load(path.join(ROOT, 'src/veripro/ConfidentialityScreen.tsx'));
    const api = { confidentiality: async () => ({ accepted: false, current: null }) };
    h.show(ConfidentialityScreen, { api, readOnly: true, onAgree() {}, onCancel() {} });
    assert.equal(h.capture.has('veripro-confidentiality'), true);
    h.show(() => null, {});
    assert.equal(h.capture.has('veripro-confidentiality'), false);
  } finally { h.close(); }
});

for (const status of ['pending', 'rejected']) {
  test('VeriProApp shows a ' + status + ' member only the masked list of their own jobs', async () => {
    const h = mount();
    try {
      h.control.memberStatus = status;
      await h.settle();
      assert.equal(h.locked(), true, h.text());
      assert.equal(h.text().includes('Filters'), false);
      h.control.auth = true;
      await h.press('Unlock');
      assert.equal(h.locked(), false, h.text());
      const shown = h.text();
      assert.ok(shown.includes('Application ' + status), shown);
      assert.ok(shown.includes('Filters'), shown);
      for (const secret of ['Protected charity name', 'Protected delivery address', 'Texas', 'Live status']) {
        assert.equal(shown.includes(secret), false, secret + ': ' + shown);
      }
      assert.equal(h.capture.has('veripro-accepted-jobs'), false);
    } finally { h.close(); }
  });
}
