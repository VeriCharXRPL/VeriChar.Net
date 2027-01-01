import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { buildConfig } from '../app.config.ts';
import * as themeModule from '../src/ui/theme.ts';
import { ApiError } from '../src/api/client.ts';
import { plain, say, codeOf } from '../src/ui/copy.ts';
import * as signInSteps from '../src/auth/signInSteps.ts';
import { securitySummary, saveAccountPasscode } from '../src/flows/accountSecurity.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;

test('only development builds include the Expo development client', () => {
  for (const product of ['verichar', 'veripro']) {
    for (const variant of ['development', 'preview', 'production']) {
      const env = {
        APP_VARIANT: product === 'veripro' ? 'veripro' : variant,
        APP_BUILD_PROFILE: variant,
        EXPO_PUBLIC_NETWORK: 'testnet',
        EXPO_PUBLIC_API_BASE_URL: 'https://api.verichar.net',
        VERICHAR_STORE_RELEASE_APPROVED: 'true',
      };
      const config = buildConfig(env);
      const plugins = (config.plugins ?? []).map((p) => Array.isArray(p) ? p[0] : p);
      assert.equal(plugins.includes('expo-dev-client'), variant === 'development', product + ' ' + variant);
    }
  }
});

function stub(name: string) {
  const f: Any = function Stub() { return null; };
  f.displayName = name;
  return f;
}

function harness(uri = 'otpauth://totp/VeriChar:user?secret=JBSWY3DPEHPK3PXP') {
  type Instance = { fn: Any; index: number; slots: Any[] };
  let instances = new Map<string, Instance>();
  let current: Instance;
  let seen = new Set<string>();
  let effects: Array<() => void> = [];
  const slot = () => ({ inst: current, k: current.index++ });
  const React: Any = {
    useState(init: Any) {
      const { inst, k } = slot();
      if (!(k in inst.slots)) inst.slots[k] = typeof init === 'function' ? init() : init;
      return [inst.slots[k], (v: Any) => { inst.slots[k] = typeof v === 'function' ? v(inst.slots[k]) : v; }];
    },
    useRef(init: Any) {
      const { inst, k } = slot();
      if (!(k in inst.slots)) inst.slots[k] = { current: init };
      return inst.slots[k];
    },
    useContext() { slot(); return false; },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const { inst, k } = slot();
      const prev = inst.slots[k];
      if (!prev || !deps || !prev.deps || deps.length !== prev.deps.length || deps.some((d, j) => !Object.is(d, prev.deps[j]))) {
        const entry: Any = { deps };
        inst.slots[k] = entry;
        effects.push(() => {
          if (prev && typeof prev.cleanup === 'function') prev.cleanup();
          entry.cleanup = fn();
        });
      }
    },
    createElement(type: Any, props: Any, ...children: Any[]) {
      return { type, props: { ...(props || {}), children: children.length === 1 ? children[0] : children } };
    },
    Fragment: 'Fragment',
  };
  const capture: string[] = [];
  const protectedScreens = new Set<string>();
  const opened: unknown[] = [];
  const prompts: Any[] = [];
  const verified: Any[] = [];
  let rpId: unknown = 'verichar.net';
  const security = {
    signedIn: true, passkeyRegistered: false,
    account: { id: 'acct', role: 'charity', address: null, signInContact: { method: 'email', sentTo: 'c...@example.org' } },
    passcode: { set: true, lockedUntil: null },
    secondFactor: { enabled: false, totp: false },
    vault: { present: false },
    session: { passcodeOk: true, secondFactorOk: false, expiresAt: new Date(Date.now() + 3600_000).toISOString() },
  };
  const api: Any = {
    getSession: async () => security,
    getSecurity: async () => security,
    getVault: async () => { throw new ApiError(404, 'vault_not_found'); },
    enrollTotp: async () => ({ secret: 'JBSWY3DPEHPK3PXP', otpauthUri: uri }),
    passkeyStepUpOptions: async () => ({ challengeId: 's1', publicKey: { challenge: 'abc', rpId } }),
    passkeyStepUpVerify: async (...args: Any[]) => { verified.push(args); return { steppedUp: true }; },
  };
  const signer: Any = { sign: async () => ({ state: 'cancelled' }), confirmItsYou: async () => true };
  const ui: Record<string, Any> = { FOOTER_LINE: '' };
  for (const n of ['Body', 'Button', 'Check', 'Choice', 'Choices', 'Field', 'Note', 'RecoveryCodes', 'Row', 'Steps', 'Title', 'Workspace']) ui[n] = stub(n);
  const cache = new Map<string, Any>();
  const mocks: Record<string, Any> = {
    react: { ...React, default: React },
    'react-native': { Platform: { OS: 'android' }, View: stub('View'), Modal: stub('Modal'), Share: {}, StyleSheet: { create: (s: Any) => s } },
    'expo-linking': { openURL: async (u: unknown) => { opened.push(u); } },
    'expo-screen-capture': {
      preventScreenCaptureAsync: async (key: string) => { capture.push('on:' + key); protectedScreens.add(key); },
      allowScreenCaptureAsync: async (key: string) => { capture.push('off:' + key); protectedScreens.delete(key); },
      enableAppSwitcherProtectionAsync: async () => {},
      disableAppSwitcherProtectionAsync: async () => {},
    },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'preview' } } } },
    'react-native-passkeys': {
      isSupported: () => true,
      create: async () => null,
      get: async (opts: Any) => { prompts.push(opts); return { id: 'cred', rawId: 'cred', response: { clientDataJSON: 'c', authenticatorData: 'a', signature: 's' } }; },
    },
    'src/api/client.ts': { ApiError },
    'src/ui/copy.ts': { plain, say, codeOf },
    'src/ui/kit.tsx': ui,
    'src/ui/theme.ts': themeModule,
    'src/state/sessions.ts': { sessions: { account: () => ({ token: 'token' }), accountGeneration: () => 0, set: async () => {} } },
    'src/auth/signInSteps.ts': signInSteps,
    'src/crypto/vault.ts': { isVaultOpen: () => true, MIN_PASSCODE_LENGTH: 12 },
    'src/screens/LockScreen.tsx': { AppLockedContext: {} },
    'src/flows/signer.tsx': { useSigner: () => signer, useOptionalSigner: () => signer, useXamanRecovered: () => null, recoveredLink: () => null },
    'src/flows/accountSecurity.ts': { securitySummary, saveAccountPasscode },
    'src/auth/securityUnlock.ts': { unlockAccountSecurity: async () => ({ ok: true }) },
    'src/crypto/shared/keyVault.js': { __esModule: true, default: {} },
    'src/flows/walletReverify.ts': {
      useWalletReverify: () => ({ wallet: null }),
      walletFromRefusal: () => null,
    },
  };
  const real = new Set(['src/sheets/StepUpSheet.tsx', 'src/platform/privacyScreen.ts', 'src/screens/SettingsScreen.tsx', 'src/screens/AccountSignIn.tsx', 'src/auth/passkeys.ts', 'src/auth/credentialOperation.ts']);

  function load(file: string): Any {
    if (file in mocks) return mocks[file];
    if (cache.has(file)) return cache.get(file);
    const module = { exports: {} as Any };
    cache.set(file, module.exports);
    const code = ts.transpileModule(readFileSync(root + file, 'utf8'), {
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
    }).outputText;
    vm.runInNewContext(code, {
      module, exports: module.exports, console, Date, Promise, Error, setTimeout, clearTimeout, React,
      process: { env: {} }, crypto, btoa, atob, Uint8Array,
      require: (name: string) => {
        if (name in mocks) return mocks[name];
        if (name.startsWith('.')) {
          const parts = file.split('/').slice(0, -1);
          for (const part of name.split('/')) {
            if (part === '..') parts.pop();
            else if (part !== '.') parts.push(part);
          }
          const resolved = parts.join('/');
          if (resolved in mocks || real.has(resolved)) return load(resolved);
        }
        if (name.endsWith('.png') || name.endsWith('.jpg')) return 1;
        const key = 'stub:' + name;
        if (!cache.has(key)) {
          const stubs = new Map<PropertyKey, Any>();
          cache.set(key, new Proxy({}, { get: (_t, k) => {
            if (k === '__esModule') return true;
            if (!stubs.has(k)) {
              const value: Any = stub(String(k));
              stubs.set(k, value);
            }
            return stubs.get(k);
          } }));
        }
        return cache.get(key);
      },
    });
    cache.set(file, module.exports);
    return module.exports;
  }

  function cleanup(inst: Instance) {
    for (const entry of inst.slots) {
      if (entry && typeof entry === 'object' && 'deps' in entry && typeof entry.cleanup === 'function') {
        entry.cleanup();
        entry.cleanup = undefined;
      }
    }
  }
  const testComponents = new Map<string, Any>();
  function expand(node: Any, path: string): Any {
    if (!node || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map((n, i) => expand(n, path + '.' + i));
    if (typeof node.type === 'function' && testComponents.has(node.type.name) && testComponents.get(node.type.name) === node.type) {
      const id = path + ':' + node.type.name;
      seen.add(id);
      let inst = instances.get(id);
      if (!inst || inst.fn !== node.type) {
        if (inst) cleanup(inst);
        inst = { fn: node.type, index: 0, slots: [] };
        instances.set(id, inst);
      }
      const previous = current;
      current = inst;
      inst.index = 0;
      let result: Any;
      try { result = node.type(node.props); } finally { current = previous; }
      return expand(result, id);
    }
    if (!node.props) return node;
    return { ...node, props: { ...node.props, children: expand(node.props.children, path + '.children'), footer: expand(node.props.footer, path + '.footer') } };
  }

  async function mount(file: string, name: string, props: Any) {
    const mod = load(file);
    const Screen = mod[name];
    testComponents.set(Screen.name, Screen);
    let propsNow = { api, ...props };
    let tree: Any;
    // Private child components are local to their module; recognize them by name only when
    // they are reached from this module's rendered output.
    const register = (node: Any, visited = new Set<Any>()): void => {
      if (!node || typeof node !== 'object' || visited.has(node)) return;
      visited.add(node);
      if (Array.isArray(node)) { node.forEach((n: Any) => register(n, visited)); return; }
      if (typeof node.type === 'function' && ['StepUpPrivacy', 'PrivateSecretBlock'].includes(node.type.name)) testComponents.set(node.type.name, node.type);
      if (node.props) { register(node.props.children); register(node.props.footer); }
    };
    const create = React.createElement;
    React.createElement = (...args: Any[]) => { const n = create(...args); register(n); return n; };
    const render = () => {
      seen = new Set();
      tree = expand(create(Screen, propsNow), 'root');
      for (const [id, inst] of instances) {
        if (!seen.has(id)) { cleanup(inst); instances.delete(id); }
      }
      const pending = effects; effects = [];
      for (const fn of pending) fn();
    };
    const settle = async () => {
      for (let n = 0; n < 6; n++) {
        await new Promise((r) => setImmediate(r));
        render();
      }
    };
    const all = (node: Any = tree, out: Any[] = []): Any[] => {
      if (!node || typeof node !== 'object') return out;
      if (Array.isArray(node)) {
        for (const n of node) all(n, out);
        return out;
      }
      if (out.includes(node.props)) return out;
      if (node.props) { out.push(node.props); all(node.props.children, out); all(node.props.footer, out); }
      return out;
    };
    const click = async (label: string) => {
      const b = all().find((p) => p.label === label && typeof p.onPress === 'function');
      assert.ok(b, 'Missing button ' + label + '; available: ' + all().map((p) => p.label).filter(Boolean).join(' | '));
      await b.onPress();
      await settle();
    };
    await settle();
    return {
      click,
      async update(next: Any) { propsNow = { ...propsNow, ...next }; await settle(); },
      unmount() { for (const inst of instances.values()) cleanup(inst); instances = new Map(); },
    };
  }
  return { load, mount, api, capture, protectedScreens, opened, prompts, verified, setRpId: (v: unknown) => { rpId = v; } };
}

test('step-up sheet blocks screen capture only while it is visible', async () => {
  const h = harness();
  const view = await h.mount('src/sheets/StepUpSheet.tsx', 'StepUpSheet', { visible: false, accountId: 'acct', hardware: null, onDone() {}, onCancel() {} });
  assert.deepEqual(h.capture, []);
  await view.update({ visible: true });
  assert.deepEqual([...h.protectedScreens], ['step-up-sheet']);
  await view.update({ visible: true });
  assert.deepEqual(h.capture, ['on:step-up-sheet']);
  await view.update({ visible: false });
  assert.deepEqual([...h.protectedScreens], []);
  await view.update({ visible: true });
  assert.deepEqual([...h.protectedScreens], ['step-up-sheet']);
  view.unmount();
  assert.deepEqual([...h.protectedScreens], []);
});

for (const screen of [
  { file: 'src/screens/SettingsScreen.tsx', name: 'SettingsScreen' },
  { file: 'src/screens/AccountSignIn.tsx', name: 'AccountSignIn' },
]) {
  test(screen.name + ' opens only authenticator links for two-step setup', async () => {
    const cases: Array<[unknown, boolean]> = [
      ['otpauth://totp/VeriChar:user?secret=JBSWY3DPEHPK3PXP&issuer=VeriChar', true],
      ['OTPAUTH://TOTP/VeriChar:user?secret=JBSWY3DPEHPK3PXP', true],
      ['https://example.com/', false],
      ['javascript:void(0)', false],
      ['otpauth://hotp/VeriChar:user?secret=JBSWY3DPEHPK3PXP', false],
      ['intent://totp/VeriChar', false],
      ['https://example.com/otpauth://totp/user', false],
      [null, false],
    ];
    for (const [uri, allowed] of cases) {
      const h = harness(uri as string);
      const view = await h.mount(screen.file, screen.name, {
        role: 'charity', authenticate: async () => ({ success: true }),
        onAccount() {}, onReady() {}, onBack() {}, onSignOut() {},
      });
      if (screen.name === 'SettingsScreen') await view.click('Set up or manage 2-step verification');
      await view.click('Set up an authenticator app');
      await view.click('Open my authenticator app');
      assert.deepEqual(h.opened, allowed ? [uri] : [], String(uri));
      view.unmount();
    }
  });
}

test('passkey step-up refuses a relying party other than verichar.net before prompting', async () => {
  for (const bad of ['example.com', 'verichar.net.example.com', 'www.verichar.net', '', undefined]) {
    const h = harness();
    h.setRpId(bad);
    const result = await h.load('src/auth/passkeys.ts').stepUpWithPasskey(h.api);
    assert.equal(result.ok, false, String(bad));
    assert.equal(h.prompts.length, 0);
    assert.equal(h.verified.length, 0);
  }
  const h = harness();
  const result = await h.load('src/auth/passkeys.ts').stepUpWithPasskey(h.api);
  assert.equal(result.ok, true);
  assert.equal(h.prompts.length, 1);
  assert.equal(h.prompts[0].rpId, 'verichar.net');
  assert.equal(h.verified.length, 1);
});
