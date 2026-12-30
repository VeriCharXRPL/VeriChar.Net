/**
 * Account & Security, no server passkey, 5-minute step-up window expired.
 * One tap on "Add a passkey", then the passcode + 2-step fallback, must finish the registration by itself.
 * Rendered SettingsScreen, real passkey module, real cryptography and the real createApiClient; only the
 * HTTP transport and the phone's passkey sheet are replaced.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import * as vaultCrypto from '../src/crypto/vault.ts';
import Vault from '../src/crypto/shared/keyVault.js';
import { securitySummary } from '../src/flows/accountSecurity.ts';
import { plain, say } from '../src/ui/copy.ts';
import { GOOD_ENV, TOKEN, UUID_A, UUID_B } from './helpers.ts';

// The passkey module and the app lock import the shared prompt tracker; load the real one in the sandbox.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function loadCredentialOperation(): any {
  const m = { exports: {} as any };
  const code = ts.transpileModule(readFileSync(new URL('../src/auth/credentialOperation.ts', import.meta.url).pathname, 'utf8'), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  vm.runInNewContext(code, { module: m, exports: m.exports, process, setTimeout, clearTimeout, Date });
  return m.exports;
}


// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;
const b64u = (n: number) => randomBytes(n).toString('base64url');
function stub(name: string) {
  const f: Any = function Stub() { return null; };
  f.displayName = name;
  return f;
}
const load = (f: string, mocks: Record<string, Any>) => {
  const module = { exports: {} as Any };
  const code = ts.transpileModule(readFileSync(root + f, 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
  }).outputText;
  vm.runInNewContext(code, {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process, setTimeout, clearTimeout,
    React: mocks.react,
    require: (name: string) => {
      if (name === './credentialOperation.ts') return loadCredentialOperation(); if (name in mocks) return mocks[name];
      if (f === 'src/auth/passkeys.ts') throw new Error('Unexpected import: ' + name);
      if (name.endsWith('.png') || name.endsWith('.jpg')) return 1;
      return new Proxy({}, { get: (_t, k) => (k === '__esModule' ? true : stub(String(k))) });
    },
  });
  return module.exports;
};
function walk(node: Any, fn: (props: Any) => void) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) { for (const n of node) walk(n, fn); return; }
  if (node.props) { fn(node.props); walk(node.props.children, fn); walk(node.props.footer, fn); }
}
function collectText(node: Any, out: string[] = []): string[] {
  if (node == null || typeof node === 'boolean') return out;
  if (typeof node === 'string') { out.push(node); return out; }
  if (Array.isArray(node)) { for (const n of node) collectText(n, out); return out; }
  if (typeof node === 'object' && node.props) collectText(node.props.children, out);
  return out;
}

const PASS = 'charity-test-passcode';
const kdf = Vault.newKdf(600000);
const verifier = await vaultCrypto.deriveAuthVerifier(PASS, kdf);

async function mount(opts: { vault?: boolean; initialExpired?: boolean } = {}) {
  vaultCrypto.lockVault();
  let serverVault: Any = null;
  let vaultVersion = 1;
  if (opts.vault) {
    const made = await Vault.createVaultForPasskey({ accountId: 'acct', kdf });
    const withPrf: Any = await (Vault as Any).addPrfSlot(made.record, {
      dek: made.dek, payload: made.payload, prfOutput: new Uint8Array(randomBytes(32)), credentialId: b64u(32),
      prfSalt: b64u(32), rpId: 'verichar.net', accountId: 'acct',
    });
    const record = withPrf.record ?? withPrf;
    const kit = await Vault.addRecoverySlot(record, { dek: made.dek, payload: made.payload, accountId: 'acct' });
    serverVault = await Vault.sealAsNewVault(kit.record, { dek: made.dek, payload: made.payload, accountId: 'acct' });
    vaultCrypto.setOpen(made.payload, serverVault.publicKeys.keyId, new Date(Date.now() + 3600_000).toISOString(), made.dek);
  }

  const state = {
    fresh: !opts.initialExpired,
    registered: false,
    accountId: 'acct',
    signedIn: true,
    generation: 0,
    token: TOKEN,
    create: 'ok' as 'ok' | 'cancel' | 'error',
    rejectVerify: false,
    neverFresh: false,
    refreshFailures: 0,
    gate: null as null | Promise<void>,
  };
  const sent: { method: string; path: string; body: Any }[] = [];
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const security = () => ({
    signedIn: true, passkeyRegistered: state.registered,
    passcode: { set: true }, secondFactor: { enabled: true, totp: true },
    account: { id: state.accountId, role: 'charity' },
    vault: { present: Boolean(serverVault) },
    session: { passcodeOk: true, secondFactorOk: true, expiresAt: new Date(Date.now() + 3600_000).toISOString(), stepUpFresh: state.fresh },
  });
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : undefined;
    sent.push({ method: init.method, path, body });
    if (path === '/v1/account/session') return reply(200, security());
    if (path === '/v1/account/security') {
      if (!state.fresh && opts.initialExpired && !state.registered) return reply(403, { error: 'passkey_step_up_required' });
      if (state.fresh && state.refreshFailures > 0 && sent.some((c) => c.path === '/v1/account/2fa/verify')) {
        state.refreshFailures--;
        return reply(503, { error: 'testnet_unavailable' });
      }
      return reply(200, security());
    }
    if (path === '/v1/account/vault' && init.method === 'GET') return serverVault ? reply(200, { vault: serverVault, vaultVersion }) : reply(404, { error: 'vault_not_found' });
    if (path === '/v1/account/vault' && init.method === 'POST') { serverVault = body.record; vaultVersion++; return reply(200, { vaultVersion, keyVersion: 1 }); }
    if (path === '/v1/account/passcode/kdf') return reply(200, { kdf });
    if (path === '/v1/account/passcode/verify') return body.authVerifier === verifier ? reply(200, { passcodeOk: true, secondFactorRequired: true }) : reply(403, { error: 'passcode_incorrect' });
    if (path === '/v1/account/2fa/verify') {
      if (state.gate) await state.gate;
      if (body.code !== '123456') return reply(403, { error: 'invalid_code' });
      if (!state.neverFresh) state.fresh = true;
      return reply(200, { verified: true, sessionToken: 'vcas_' + 'b'.repeat(64) });
    }
    if (path === '/v1/account/security/webauthn/register/options') {
      if (!state.fresh) return reply(403, { error: 'step_up_required' });
      return reply(200, { challengeId: UUID_A, publicKey: { challenge: b64u(32), rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: b64u(16), name: 'n', displayName: 'n' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], excludeCredentials: [] } });
    }
    if (path === '/v1/account/security/webauthn/register/verify') {
      if (state.rejectVerify) return reply(400, { error: 'webauthn_verification_failed' });
      state.registered = true;
      return reply(201, { credential: { id: UUID_B } });
    }
    throw new Error('Unexpected request: ' + init.method + ' ' + path);
  };
  const active = new Set<Promise<unknown>>();
  const track = (p: unknown) => {
    const q = Promise.resolve(p);
    active.add(q);
    void q.finally(() => active.delete(q));
    return q;
  };
  const trackedFetch: FetchLike = (url, init) => {
    const result = Promise.resolve().then(async () => {
      const res = await fetchImpl(url, init);
      const text = await res.text();
      return { ...res, text: async () => text };
    });
    track(result.catch(() => undefined));
    return result;
  };
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl: trackedFetch, getAccountToken: () => (state.signedIn ? state.token : null),
    getPortalToken: () => null, getRole: () => 'charity', onAccountTokenRotated: (s) => { state.token = s.token; },
  });

  let created = 0;
  let lastCredential: Any = null;
  const passkeys = load('src/auth/passkeys.ts', {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'production' } } } },
    'react-native-passkeys': {
      isSupported: () => true,
      create: async () => {
        created++;
        if (state.create === 'cancel') throw Object.assign(new Error('UserCancelled'), { code: 'Passkey Create' });
        if (state.create === 'error') throw new Error('native failure');
        const id = b64u(32);
        lastCredential = {
          id, rawId: id, type: 'public-key',
          response: { clientDataJSON: b64u(100), attestationObject: b64u(220) },
          clientExtensionResults: { prf: { enabled: true, results: { first: b64u(32) } } },
        };
        return lastCredential;
      },
      get: async () => { throw new Error('This account has no passkey'); },
    },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: Vault },
  });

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
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const k = i++;
      const prev = slots[k];
      const changed = !prev || !deps || deps.length !== prev.deps.length || deps.some((d, j) => !Object.is(d, prev.deps[j]));
      if (changed) {
        const entry = { deps: deps ?? [], cleanup: prev?.cleanup as undefined | (() => void) };
        slots[k] = entry;
        effects.push(() => {
          if (entry.cleanup) entry.cleanup();
          const c = fn();
          entry.cleanup = typeof c === 'function' ? c : undefined;
        });
      }
    },
  };
  Object.assign(React, {
    createElement(type: Any, props: Any, ...children: Any[]) {
      return { type, props: { ...(props || {}), children: children.length === 1 ? children[0] : children } };
    },
    Fragment: 'Fragment',
  });
  const ui: Record<string, Any> = {};
  for (const n of ['Body', 'Button', 'Check', 'Field', 'Note', 'Row', 'Title', 'Workspace']) ui[n] = stub(n);
  let left = 0;
  const session = { token: TOKEN, expiresAt: new Date(Date.now() + 3600_000).toISOString() };
  const Screen = load('src/screens/SettingsScreen.tsx', {
    react: { ...React, default: React },
    'react-native': { Platform: { OS: 'android' }, View: stub('View'), Share: {}, StyleSheet: { create: (s: Any) => s } },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain, say },
    '../ui/kit.tsx': ui,
    '../state/sessions.ts': { sessions: { account: () => (state.signedIn ? session : null), accountGeneration: () => state.generation } },
    '../platform/privacyScreen.ts': { usePrivateScreen: () => {} },
    '../auth/signInSteps.ts': { linkedAddress: () => null, parseContact: () => null },
    '../flows/signer.tsx': { useSigner: () => ({}), useXamanRecovered: () => null, recoveredLink: () => null },
    '../flows/accountSecurity.ts': { securitySummary, saveAccountPasscode: async () => ({ ok: true }) },
    'expo-linking': {},
    '../auth/passkeys.ts': passkeys,
    '../auth/securityUnlock.ts': { unlockAccountSecurity: async () => ({ ok: true }) },
    '../crypto/vault.ts': { ...vaultCrypto, deriveAuthVerifier: (...args: Parameters<typeof vaultCrypto.deriveAuthVerifier>) => track(vaultCrypto.deriveAuthVerifier(...args)) },
    '../crypto/shared/keyVault.js': { __esModule: true, default: Vault },
  }).SettingsScreen;

  let tree: Any;
  const settle = async () => {
    let quiet = 0;
    do {
      if (active.size) await Promise.allSettled([...active]);
      await new Promise((r) => setTimeout(r, 10));
      quiet = active.size ? 0 : quiet + 1;
      i = 0;
      tree = Screen({
        role: 'charity', api, authenticate: async () => ({ success: true }),
        onBack: () => { left++; }, onSignOut: () => {},
      });
      while (effects.length) effects.shift()!();
    } while (active.size || quiet < 3);
  };
  const find = (label: string, kind: 'button' | 'field' = 'button') => {
    let found: Any;
    walk(tree, (p) => {
      if (p.label === label && (kind === 'button' ? typeof p.onPress === 'function' : typeof p.onChangeText === 'function')) found = p;
    });
    return found;
  };
  const requireButton = (label: string) => {
    const b = find(label);
    assert.ok(b, '"' + label + '" is on screen. Screen text: ' + collectText(tree).join(' | '));
    return b;
  };
  const click = async (label: string) => { track(requireButton(label).onPress()); await settle(); };
  const fill = async (pass = PASS, code = '123456') => {
    const a = find('Your VeriChar passcode', 'field');
    assert.ok(a, 'passcode fallback is open: ' + collectText(tree).join(' | '));
    a.onChangeText(pass);
    await settle();
    find('2-step code', 'field').onChangeText(code);
    await settle();
  };
  await settle();
  await settle();

  const count = (suffix: string, method?: string) => sent.filter((c) => c.path.endsWith(suffix) && (!method || c.method === method)).length;
  const CONTINUE = 'Continue with passcode and 2-step code';
  const m = {
    state, sent, click, fill, find, requireButton, settle, track, count, CONTINUE,
    text: () => collectText(tree).join('\n'),
    created: () => created,
    credential: () => lastCredential,
    left: () => left,
    async startExpired(vaultSetup = false) {
      if (vaultSetup) {
        await click('Key vault and Vault Recovery Kit');
        await click('Create my vault');
      }
      state.fresh = false;
      await click(vaultSetup ? 'Add a passkey for your vault' : 'Add a passkey');
      assert.ok(find('Your VeriChar passcode', 'field'), collectText(tree).join(' | '));
      assert.ok(collectText(tree).includes(plain('step_up_required')), collectText(tree).join(' | '));
    },
    async submit(pass = PASS, code = '123456') { await fill(pass, code); await click(CONTINUE); },
    close() {
      for (const s of slots) if (s && typeof s === 'object' && 'deps' in s && s.cleanup) { s.cleanup(); s.cleanup = undefined; }
      vaultCrypto.lockVault();
    },
  };
  return m;
}

type Mounted = Awaited<ReturnType<typeof mount>>;
const scenario = (name: string, opts: Parameters<typeof mount>[0], fn: (m: Mounted) => Promise<void>) =>
  test(name, { timeout: 15000 }, async () => {
    const m = await mount(opts);
    try { await fn(m); } finally { m.close(); }
  });

scenario('no passkey, expired window: one tap and a successful fallback register once and show Passkey added', {}, async (m) => {
  await m.startExpired();
  assert.equal(m.created(), 0);
  await m.fill();
  const submit = m.requireButton(m.CONTINUE).onPress;
  m.track(submit());
  m.track(submit());
  await m.settle();
  assert.equal(m.count('/2fa/verify'), 1);
  assert.equal(m.created(), 1, m.text());
  assert.equal(m.count('/register/options'), 2, 'one expired attempt and one automatic continuation');
  assert.equal(m.count('/register/verify'), 1, m.text());
  const verify = m.sent.find((c) => c.path.endsWith('/register/verify'))!;
  assert.equal(verify.body.credential.response.attestationObject, m.credential().response.attestationObject);
  assert.ok(m.sent.indexOf(verify) > m.sent.findIndex((c) => c.path === '/v1/account/2fa/verify'));
  assert.equal(m.state.registered, true);
  assert.ok(m.text().split('\n').includes('Passkey added.'), m.text());
  await m.settle();
  assert.equal(m.count('/register/verify'), 1);
});

scenario('charity with an open vault: the automatic continuation saves the vault and registers once', { vault: true }, async (m) => {
  await m.startExpired();
  m.state.refreshFailures = 1;
  await m.submit();
  assert.equal(m.count('/v1/account/vault', 'POST'), 1, m.text());
  assert.equal(m.count('/register/verify'), 1, m.text());
  assert.ok(m.text().includes('Passkey added. It can open your vault on every device where the passkey syncs.'), m.text());
});

scenario('new vault setup: the automatic continuation finishes the vault passkey step', {}, async (m) => {
  await m.startExpired(true);
  await m.submit();
  assert.equal(m.count('/register/verify'), 1, m.text());
  assert.ok(m.text().includes('Passkey added. Now create your Vault Recovery Kit.'), m.text());
});

scenario('wrong passcode or wrong 2-step code: existing error, no registration, no false success', {}, async (m) => {
  await m.startExpired();
  await m.submit('wrong-passcode', '123456');
  assert.ok(m.text().includes(plain('passcode_incorrect')), m.text());
  assert.equal(m.count('/2fa/verify'), 0);
  await m.submit(PASS, '000000');
  assert.ok(m.text().includes(plain('invalid_code')), m.text());
  assert.equal(m.count('/2fa/verify'), 1);
  assert.equal(m.count('/register/options'), 1);
  assert.equal(m.created(), 0);
  assert.ok(!m.text().includes('Passkey added.'), m.text());
  // Correcting the entry completes the same request once.
  await m.submit();
  assert.equal(m.count('/register/verify'), 1, m.text());
  assert.ok(m.text().includes('Passkey added.'), m.text());
});

scenario('leaving the fallback: nothing is registered, even if a verification is still in flight', {}, async (m) => {
  await m.startExpired();
  await m.fill();
  let release!: () => void;
  m.state.gate = new Promise<void>((r) => { release = r; });
  const p = m.requireButton(m.CONTINUE).onPress();
  for (let n = 0; n < 300 && m.count('/2fa/verify') === 0; n++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(m.count('/2fa/verify'), 1);
  await m.requireButton('Back').onPress();
  assert.equal(m.left(), 1);
  m.close();
  release();
  await p;
  assert.equal(m.created(), 0);
  assert.equal(m.count('/register/verify'), 0);
});

scenario('cancelling the fallback from the vault panel: later unlock only opens settings', {}, async (m) => {
  await m.startExpired(true);
  await m.click('Back to Account & Security');
  assert.ok(m.text().includes(plain('step_up_required')), m.text());
  await m.submit();
  assert.equal(m.created(), 0);
  assert.equal(m.count('/register/options'), 1);
  assert.ok(!m.text().includes('Passkey added.'), m.text());
  assert.ok(m.find('Add a passkey'), m.text());
});

for (const mode of ['cancel', 'error'] as const) {
  scenario('passkey prompt ' + mode + ' after fallback: existing message, no retry, no false success', {}, async (m) => {
    await m.startExpired();
    m.state.create = mode;
    await m.submit();
    const expected = mode === 'cancel' ? 'The passkey prompt was cancelled.' : 'Could not add a passkey. Try again.';
    assert.ok(m.text().includes(expected), m.text());
    assert.equal(m.created(), 1);
    assert.equal(m.count('/register/options'), 2);
    assert.equal(m.count('/register/verify'), 0);
    assert.ok(!m.text().includes('Passkey added.'), m.text());
  });
}

scenario('server refuses the continuation: existing message and no loop', {}, async (m) => {
  await m.startExpired();
  m.state.neverFresh = true;
  await m.submit();
  assert.ok(m.text().includes(plain('step_up_required')), m.text());
  assert.equal(m.find('Your VeriChar passcode', 'field'), undefined, 'fallback does not reopen by itself');
  assert.equal(m.count('/register/options'), 2);
  assert.equal(m.created(), 0);
  assert.ok(!m.text().includes('Passkey added.'), m.text());
});

scenario('server verification fails after fallback: not shown as added', {}, async (m) => {
  await m.startExpired();
  m.state.rejectVerify = true;
  await m.submit();
  assert.equal(m.count('/register/verify'), 1, m.text());
  assert.ok(m.text().includes('Could not add a passkey. Try again.'), m.text());
  assert.ok(!m.text().includes('Passkey added.'), m.text());
});

scenario('account changes during the fallback: no passkey is added', {}, async (m) => {
  await m.startExpired();
  m.state.generation++;
  await m.submit();
  assert.equal(m.created(), 0);
  assert.equal(m.count('/register/options'), 1);
});

scenario('initial settings unlock with the fallback opens settings without starting a registration', { initialExpired: true }, async (m) => {
  assert.ok(m.find('Your VeriChar passcode', 'field'), m.text());
  await m.submit();
  assert.ok(m.find('Add a passkey'), m.text());
  assert.equal(m.count('/register/options'), 0);
  assert.equal(m.created(), 0);
});
