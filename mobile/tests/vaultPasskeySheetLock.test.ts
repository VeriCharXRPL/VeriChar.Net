/**
 * Account & Security -> vault -> "Add a passkey for your vault" on Android.
 * Google's passkey sheet pauses the app (AppState background) and the return is AppState active.
 * The app lock must not lock or open its own fingerprint prompt for that, and when this account already
 * has a passkey on the server, the vault slot is made by reusing it with get() instead of a second create().
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { plain } from '../src/ui/copy.ts';
import Vault from '../src/crypto/shared/keyVault.js';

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
const read = (f: string) => readFileSync(root + f, 'utf8');
const compile = (s: string) => ts.transpileModule(s, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function loadPasskeys(native: { create: (req: Any) => Promise<Any>; get: (req: Any) => Promise<Any> }) {
  const mocks: Record<string, Any> = {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'preview' } } } },
    'react-native-passkeys': { isSupported: () => true, create: native.create, get: native.get },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: Vault },
  };
  const module = { exports: {} as Any };
  vm.runInNewContext(compile(read('src/auth/passkeys.ts')), {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process, setTimeout, clearTimeout,
    require: (name: string) => { if (name === './credentialOperation.ts') return loadCredentialOperation(); if (name in mocks) return mocks[name]; throw new Error('Unexpected import: ' + name); },
  });
  return module.exports;
}

/** The app lock loaded in the same sandbox as the passkey module, as on the phone where both share one globalThis. */
function loadLockIn(mod: Any) {
  const module = { exports: {} as Any };
  vm.runInNewContext(compile(read('src/auth/appLock.ts')), {
    module, exports: module.exports, console, Promise, process, setTimeout, clearTimeout,
    require: (name: string) => { if (name === './credentialOperation.ts') return loadCredentialOperation(); throw new Error('Unexpected import: ' + name); },
  });
  void mod;
  return module.exports.createAppLock;
}

function unlockedLock(createAppLock: Any) {
  const counts = { authenticate: 0 };
  const lock = createAppLock({
    authenticate: async () => { counts.authenticate++; return { success: true }; },
    currentSession: () => 'vcas_' + 'a'.repeat(64),
    currentSessionGeneration: () => 1,
    verifySession: async () => {},
    onExpired: () => {},
    onSignOut: async () => {},
  });
  lock.restored();
  lock.appState('active');
  return { lock, counts };
}

const CRED = b64u(crypto.getRandomValues(new Uint8Array(16)));
const USER = b64u(crypto.getRandomValues(new Uint8Array(16)));

async function legacyVault() {
  const accountId = 'acct-vault-sheet';
  const made = await Vault.createVault({ passcode: 'correct horse 42', accountId });
  return { accountId, made };
}

test('vault passkey: Google sheet pausing and resuming the app does not lock it or open the fingerprint prompt', async () => {
  let release: (v: Any) => void = () => {};
  const mod = loadPasskeys({
    create: () => new Promise((resolve) => { release = resolve; }),
    get: async () => null,
  });
  const { lock } = unlockedLock(loadLockIn(mod));
  await lock.unlock().catch(() => undefined);
  // Start signed in and unlocked.
  lock.signedIn();
  assert.equal(lock.getState().phase, 'unlocked');
  const { accountId, made } = await legacyVault();
  const api = {
    passkeyRegisterOptions: async () => ({ challengeId: 'c1', publicKey: { challenge: b64u(new Uint8Array(32)), rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: USER }, pubKeyCredParams: [], authenticatorSelection: {}, excludeCredentials: [] } }),
    passkeyRegisterVerify: async () => ({}),
    saveVault: async () => ({}),
  };
  const pending = mod.addAccountPasskey(api, { record: made.record, vaultVersion: 1, dek: made.dek, payload: made.payload, accountId }, { deferSave: true });
  await sleep(10);
  // The sheet opens: Android pauses the app.
  lock.appState('background');
  assert.equal(lock.getState().phase, 'unlocked', 'the passkey sheet must not lock the app');
  // LockScreen only prompts while locked; mimic its check.
  if (lock.getState().phase === 'locked') await lock.unlock();
  release({ id: CRED, rawId: CRED, response: { clientDataJSON: 'x', attestationObject: 'y' }, clientExtensionResults: { prf: { enabled: true, results: { first: b64u(crypto.getRandomValues(new Uint8Array(32))) } } } });
  const out = await pending;
  // The sheet closes: the app resumes.
  const away = lock.appState('active');
  assert.equal(lock.getState().phase, 'unlocked', 'returning from the passkey sheet must not show the lock');
  assert.equal(away, 0, 'time in the passkey sheet is not time away, so the vault is not locked');
  assert.equal(out.ok, true, JSON.stringify(out));
  assert.equal(out.vaultSlot, true);
});

test('vault passkey: the fingerprint unlock never opens while a passkey sheet is open', async () => {
  let release: (v: Any) => void = () => {};
  const mod = loadPasskeys({ create: async () => null, get: () => new Promise((resolve) => { release = resolve; }) });
  const { lock, counts } = unlockedLock(loadLockIn(mod));
  const pending = mod.unlockVaultWithAccountPasskey({ slots: [{ kind: 'webauthn_prf', credentialId: CRED, prfSalt: b64u(new Uint8Array(32)), rpId: 'verichar.net' }] }, 'acct');
  await sleep(10);
  // App already locked (for example it was locked before), and something asks to unlock.
  lock.restored();
  lock.appState('background');
  lock.appState('active');
  assert.equal(lock.getState().phase, 'locked');
  const unlocking = lock.unlock();
  await sleep(400);
  assert.equal(counts.authenticate, 0, 'no biometric prompt while the passkey sheet is open');
  release(null);
  await pending;
  assert.equal(await unlocking, true, 'the waiting unlock continues once the sheet closes');
  assert.equal(counts.authenticate, 1);
  assert.equal(lock.getState().phase, 'unlocked');
});

test('vault passkey: leaving the app for real still locks it after the passkey prompt grace', async () => {
  const mod = loadPasskeys({ create: async () => null, get: async () => null });
  const { lock } = unlockedLock(loadLockIn(mod));
  lock.signedIn();
  await mod.addAccountPasskey({ passkeyRegisterOptions: async () => ({ challengeId: 'c', publicKey: { challenge: 'a', rp: { id: 'verichar.net' }, user: { id: USER }, pubKeyCredParams: [], authenticatorSelection: {}, excludeCredentials: [] } }), passkeyRegisterVerify: async () => ({}) }, null);
  await sleep(3100);
  lock.appState('background');
  assert.equal(lock.getState().phase, 'locked');
});

test('vault passkey: an account that already has a passkey reuses it with get() and adds the vault slot', async () => {
  const { accountId, made } = await legacyVault();
  const prfOut = crypto.getRandomValues(new Uint8Array(32));
  const calls = { create: 0, get: 0, verify: 0 };
  let getReq: Any = null;
  const mod = loadPasskeys({
    create: async () => { calls.create++; throw Object.assign(new Error('UnknownError'), { code: 'Passkey Create' }); },
    get: async (req: Any) => {
      calls.get++; getReq = req;
      const authData = new Uint8Array(37); authData[32] = 0x05;
      return { id: CRED, rawId: CRED, response: { clientDataJSON: 'x', authenticatorData: b64u(authData), signature: 's', userHandle: USER }, clientExtensionResults: { prf: { results: { first: b64u(prfOut) } } } };
    },
  });
  const api = {
    passkeyRegisterOptions: async () => ({ challengeId: 'c1', publicKey: { challenge: b64u(new Uint8Array(32)), rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: USER }, pubKeyCredParams: [], authenticatorSelection: {}, excludeCredentials: [{ type: 'public-key', id: CRED }] } }),
    passkeyRegisterVerify: async () => { calls.verify++; return {}; },
    saveVault: async () => ({}),
  };
  const out = await mod.addAccountPasskey(api, { record: made.record, vaultVersion: 1, dek: made.dek, payload: made.payload, accountId }, { deferSave: true });
  assert.equal(calls.create, 0, 'no second create() for an account that already has a passkey');
  assert.equal(calls.get, 1);
  assert.deepEqual(getReq.allowCredentials.map((c: Any) => c.id), [CRED]);
  assert.equal(out.ok, true, JSON.stringify(out));
  assert.equal(out.vaultSlot, true);
  assert.equal(out.oneTap, true);
  const slot = out.record.slots.find((s: Any) => s.kind === 'webauthn_prf' && s.credentialId === CRED);
  assert.ok(slot, 'vault PRF slot for the existing passkey');
  const opened = await Vault.unlockWithPrf(out.record, { prfOutput: prfOut, credentialId: CRED, accountId });
  assert.ok(opened.dek instanceof Uint8Array, 'the existing passkey opens the vault');
});

test('vault passkey: existing passkey not on this phone falls back to creating one', async () => {
  const { accountId, made } = await legacyVault();
  const calls = { create: 0, get: 0 };
  const mod = loadPasskeys({
    create: async () => { calls.create++; return { id: 'newcred', rawId: 'newcred', response: {}, clientExtensionResults: { prf: { results: { first: b64u(crypto.getRandomValues(new Uint8Array(32))) } } } }; },
    get: async () => { calls.get++; throw Object.assign(new Error('NoCredentials'), { code: 'Passkey Get' }); },
  });
  const api = {
    passkeyRegisterOptions: async () => ({ challengeId: 'c1', publicKey: { challenge: 'abc', rp: { id: 'verichar.net' }, user: { id: USER }, pubKeyCredParams: [], authenticatorSelection: {}, excludeCredentials: [{ type: 'public-key', id: CRED }] } }),
    passkeyRegisterVerify: async () => ({}),
  };
  const out = await mod.addAccountPasskey(api, { record: made.record, vaultVersion: 1, dek: made.dek, payload: made.payload, accountId }, { deferSave: true });
  assert.equal(calls.get, 1);
  assert.equal(calls.create, 1);
  assert.equal(out.ok, true, JSON.stringify(out));
});

test('vault passkey: cancelling the reuse prompt stops, with no create() after it', async () => {
  const { accountId, made } = await legacyVault();
  const calls = { create: 0 };
  const mod = loadPasskeys({
    create: async () => { calls.create++; return null; },
    get: async () => { throw Object.assign(new Error('UserCancelled'), { code: 'Passkey Get' }); },
  });
  const api = {
    passkeyRegisterOptions: async () => ({ challengeId: 'c1', publicKey: { challenge: 'abc', rp: { id: 'verichar.net' }, user: { id: USER }, pubKeyCredParams: [], authenticatorSelection: {}, excludeCredentials: [{ type: 'public-key', id: CRED }] } }),
    passkeyRegisterVerify: async () => ({}),
  };
  const out = await mod.addAccountPasskey(api, { record: made.record, vaultVersion: 1, dek: made.dek, payload: made.payload, accountId }, { deferSave: true });
  assert.equal(calls.create, 0);
  assert.equal(out.ok, false);
  assert.match(out.message, /^The passkey prompt was cancelled\./);
});
