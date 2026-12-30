/**
 * Account & Security -> "Add a passkey" on a phone that already holds this account's passkey.
 * Android Credential Manager answers InvalidStateError because the server's excludeCredentials lists it.
 * That means the passkey is already set up, so the tap must end in the existing "Passkey added." state,
 * not "Could not add a passkey. Try again." Runs the screen's own addPasskey handler.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { plain, say } from '../src/ui/copy.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;
const read = (f: string) => readFileSync(root + f, 'utf8');
const compile = (s: string) => ts.transpileModule(s, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
}).outputText;

const CRED = 'bqA4p4pneGvendorpasskey';

function loadPasskeys(createError: unknown) {
  const calls = { create: 0, options: 0, verify: 0 };
  const mocks: Record<string, Any> = {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'preview' } } } },
    'react-native-passkeys': {
      isSupported: () => true,
      create: async () => { calls.create++; throw createError; },
      get: async () => { throw createError; },
    },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: { wipe: () => {} } },
  };
  const module = { exports: {} as Any };
  vm.runInNewContext(compile(read('src/auth/passkeys.ts')), {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process,
    require: (name: string) => { if (name in mocks) return mocks[name]; throw new Error('Unexpected import: ' + name); },
  });
  return { mod: module.exports, calls };
}

/** Minimal hook runtime so SettingsScreen can render and run its handlers in node. */
function hookRuntime() {
  const slots: Any[] = [];
  const effects: Array<() => void> = [];
  let i = 0;
  const React = {
    useState(init: Any) {
      const k = i++;
      if (!(k in slots)) slots[k] = typeof init === 'function' ? init() : init;
      return [slots[k], (v: Any) => { slots[k] = typeof v === 'function' ? v(slots[k]) : v; }];
    },
    useRef(init: Any) { const k = i++; if (!(k in slots)) slots[k] = { current: init }; return slots[k]; },
    useEffect(fn: () => void) { const k = i++; if (!(k in slots)) { slots[k] = true; effects.push(fn); } },
    useCallback(fn: Any) { i++; return fn; },
    useMemo(fn: Any) { i++; return fn(); },
    createElement(type: Any, props: Any, ...children: Any[]) {
      return { type, props: { ...(props || {}), children: children.length === 1 ? children[0] : children } };
    },
    Fragment: 'Fragment',
  };
  return { React, begin: () => { i = 0; }, flush: () => { while (effects.length) effects.shift()!(); } };
}

function findButtons(node: Any, out: Any[] = []): Any[] {
  if (!node || typeof node !== 'object') return out;
  if (Array.isArray(node)) { for (const n of node) findButtons(n, out); return out; }
  if (node.props) {
    if (typeof node.props.label === 'string' && typeof node.props.onPress === 'function') out.push(node.props);
    findButtons(node.props.children, out);
  }
  return out;
}
function collectText(node: Any, out: string[] = []): string[] {
  if (node == null || typeof node === 'boolean') return out;
  if (typeof node === 'string') { out.push(node); return out; }
  if (Array.isArray(node)) { for (const n of node) collectText(n, out); return out; }
  if (typeof node === 'object' && node.props) collectText(node.props.children, out);
  return out;
}

async function tapAddPasskey(createError: unknown, { exclude = true, vaultHasSlot = true } = {}) {
  const { mod, calls } = loadPasskeys(createError);
  const hooks = hookRuntime();
  const api = {
    passkeyRegisterOptions: async () => {
      calls.options++;
      return { challengeId: 'c1', publicKey: { challenge: 'abc', rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: 'u', name: 'VeriChar vendor', displayName: 'VeriChar vendor' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], authenticatorSelection: { residentKey: 'preferred' }, excludeCredentials: exclude ? [{ type: 'public-key', id: CRED }] : [] } };
    },
    passkeyRegisterVerify: async () => { calls.verify++; return {}; },
    getSession: async () => ({ passkeyRegistered: true, account: { id: 'acct', role: 'vendor' } }),
    getSecurity: async () => props_sec,
    getVault: async () => ({ vault: { slots: vaultHasSlot ? [{ kind: 'passcode' }, { kind: 'webauthn_prf', credentialId: CRED, prfSalt: 's', rpId: 'verichar.net' }] : [{ kind: 'passcode' }] }, vaultVersion: 2 }),
    saveVault: async () => ({ vaultVersion: 3, keyVersion: 1 }),
  };
  const stub = (name: string) => {
    const f: Any = function Stub() { return null; };
    f.displayName = name;
    return f;
  };
  const ui: Record<string, Any> = {};
  for (const n of ['Body', 'Button', 'Field', 'Note', 'Row', 'Title', 'Workspace']) ui[n] = stub(n);
  const mocks: Record<string, Any> = {
    react: { ...hooks.React, default: hooks.React },
    'react-native': { Platform: { OS: 'android' }, View: stub('View'), StyleSheet: { create: (s: Any) => s } },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain, say },
    '../ui/kit.tsx': ui,
    '../state/sessions.ts': { sessions: { account: () => ({ token: 'vcas_' + 'a'.repeat(64), expiresAt: new Date(Date.now() + 3600_000).toISOString() }) } },
    '../platform/privacyScreen.ts': { usePrivateScreen: () => {} },
    '../auth/signInSteps.ts': { linkedAddress: () => null, parseContact: () => null },
    '../flows/signer.tsx': { useSigner: () => ({}), useXamanRecovered: () => null, recoveredLink: () => null },
    'expo-linking': {},
    '../auth/passkeys.ts': mod,
    '../crypto/vault.ts': {
      deriveAuthVerifier: async () => '', isVaultOpen: () => true, lockVault: () => {}, MIN_PASSCODE_LENGTH: 8,
      openVaultDek: () => new Uint8Array(32), openVaultPayload: () => ({ keys: {} }), openVaultWithPasscode: async () => null,
      setOpen: () => {}, wipe: () => {},
    },
    '../crypto/shared/keyVault.js': { __esModule: true, default: { hasPasscodeSlot: (r: Any) => r.slots.some((s: Any) => s.kind === 'passcode'), wipe: () => {} } },
  };
  const module = { exports: {} as Any };
  const src = read('src/screens/SettingsScreen.tsx');
  vm.runInNewContext(compile(src), {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process, setTimeout, clearTimeout, React: hooks.React,
    require: (name: string) => {
      if (name in mocks) return mocks[name];
      if (name.endsWith('.png') || name.endsWith('.jpg')) return 1;
      // Unknown UI imports render nothing.
      return new Proxy({}, { get: (_t, k) => (k === '__esModule' ? true : k === 'default' ? stub(String(k)) : stub(String(k))) });
    },
  });
  const Screen = module.exports.SettingsScreen || module.exports.default;
  const props_sec = { passcode: { set: true }, secondFactor: { enabled: true }, account: { id: 'acct', role: 'vendor', address: 'rVendor' }, vault: { present: true, passkeys: 1 }, passkeyRegistered: true };
  const props = {
    api, role: 'vendor', accountId: 'acct', unlocked: true,
    acct: { expiresAt: new Date(Date.now() + 3600_000).toISOString() },
    sec: { passcode: { set: true }, secondFactor: { enabled: true }, account: { id: 'acct', role: 'vendor', address: 'rVendor' }, vault: { present: true, passkeys: 1 }, passkeyRegistered: true },
    onBack: () => {}, onMenu: () => {}, onSignOut: () => {}, vaultChanged: () => {},
  };
  const render = () => { hooks.begin(); return Screen(props); };
  let tree = render();
  hooks.flush();
  await new Promise((r) => setTimeout(r, 20));
  tree = render();
  const button = findButtons(tree).find((b) => b.label === 'Add a passkey');
  assert.ok(button, 'Add a passkey button is on screen: ' + findButtons(tree).map((b) => b.label).join(' | '));
  await button.onPress();
  await new Promise((r) => setTimeout(r, 20));
  tree = render();
  return { text: collectText(tree).join('\n'), calls };
}

const androidAlreadyExists = () => Object.assign(new Error('DomError: InvalidStateError - The passkey already exists'), { code: 'Passkey Create' });

test('Add a passkey when this account\'s passkey is already on this phone ends as Passkey added', async () => {
  const out = await tapAddPasskey(androidAlreadyExists());
  assert.equal(out.calls.create, 1);
  assert.ok(out.text.includes('Passkey added.'), out.text);
  assert.ok(!out.text.includes('Could not add a passkey'), out.text);
  assert.ok(!out.text.includes('did not let it open your vault'), out.text);
});

test('Add a passkey: InvalidStateError with no registered passkey on the server is still a failure', async () => {
  const out = await tapAddPasskey(androidAlreadyExists(), { exclude: false });
  assert.ok(out.text.includes('Could not add a passkey. Try again.'), out.text);
});

test('Add a passkey: cancelling the prompt still says it was cancelled', async () => {
  const out = await tapAddPasskey(Object.assign(new Error('UserCancelled'), { code: 'Passkey Create' }));
  assert.ok(out.text.includes('The passkey prompt was cancelled.'), out.text);
});
