/**
 * One passkey prompt per tap, account-specific fallback, and passkey diagnostics only in preview builds.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { plain, say } from '../src/ui/copy.ts';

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
const compile = (s: string) => ts.transpileModule(s, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
}).outputText;

function fixture(variant: string | undefined, error: unknown) {
  const calls = { create: 0, get: 0 };
  const mocks: Record<string, Any> = {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: variant === undefined ? {} : { expoConfig: { extra: { variant } } } },
    'react-native-passkeys': {
      isSupported: () => true,
      create: async () => { calls.create++; throw error; },
      get: async () => { calls.get++; throw error; },
    },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: { wipe: () => {} } },
  };
  const module = { exports: {} as Any };
  vm.runInNewContext(compile(read('src/auth/passkeys.ts')), {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process,
    require: (name: string) => {
      if (name === './credentialOperation.ts') return loadCredentialOperation(); if (name in mocks) return mocks[name];
      throw new Error('Unexpected import: ' + name);
    },
  });
  const api = {
    passkeyStepUpOptions: async () => ({ challengeId: 'c', publicKey: { challenge: 'abc', rpId: 'verichar.net', allowCredentials: [{ type: 'public-key', id: 'cred' }] } }),
    passkeyStepUpVerify: async () => ({ steppedUp: true }),
    passkeyRegisterOptions: async () => ({
      challengeId: 'c',
      publicKey: { challenge: 'abc', rp: { id: 'verichar.net' }, user: { id: 'u' }, pubKeyCredParams: [], authenticatorSelection: {} },
    }),
    passkeyRegisterVerify: async () => ({}),
  };
  const record = { slots: [{ kind: 'webauthn_prf', credentialId: 'cred', prfSalt: 'salt', rpId: 'verichar.net' }] };
  const vault = { record, vaultVersion: 1, dek: new Uint8Array(32) };
  return { mod: module.exports, api, record, vault, calls };
}

async function allFailures(f: ReturnType<typeof fixture>) {
  let thrown: unknown;
  try { await f.mod.stepUpWithPasskey(f.api); } catch (e) { thrown = e; }
  const unlock = f.mod.passkeyPromptFailureMessage(thrown);
  const add = await f.mod.addAccountPasskey(f.api, f.vault);
  const addWithoutVault = await f.mod.addAccountPasskey(f.api, null);
  const vault = await f.mod.unlockVaultWithAccountPasskey(f.record, 'acct');
  const oneTap = await f.mod.passkeyStepUpAndUnlockVault(f.api, f.record, 'acct');
  return {
    unlock,
    add: add.message,
    addWithoutVault: addWithoutVault.message,
    vault: f.mod.appendPasskeyDiagnostic('The passkey prompt was cancelled.', vault),
    oneTap: f.mod.appendPasskeyDiagnostic('The passkey prompt was cancelled.', oneTap),
  };
}

const secret = 'private-user-data-token-and-prf';

for (const withVault of [false, true]) {
  test('adding a passkey opens one prompt per tap after any failure; vault=' + withVault, async () => {
    const errors = [
      Object.assign(new Error('UnknownError'), { code: 'Passkey Create' }),
      Object.assign(new Error('DomError: NotSupported - unsupported'), { code: 'Passkey Create' }),
      Object.assign(new Error('Already exists'), { name: 'InvalidStateError' }),
      Object.assign(new Error('UserCancelled'), { code: 'Passkey Create' }),
    ];
    for (const error of errors) {
      const f = fixture('production', error);
      const out = await f.mod.addAccountPasskey(f.api, withVault ? f.vault : null);
      assert.equal(out.ok, false);
      assert.equal(f.calls.create, 1);
      assert.equal(f.calls.get, 0);
    }
  });
}

for (const variant of ['production', 'development', undefined]) {
  test('passkey diagnostics are hidden for variant ' + String(variant), async () => {
    const error = Object.assign(new Error('DomError: SecurityError - ' + secret), { code: 'Passkey Get', token: secret, prf: secret });
    const out = await allFailures(fixture(variant, error));
    assert.deepEqual(out, {
      unlock: 'Could not confirm with your passkey.',
      add: 'Could not add a passkey. Try again.',
      addWithoutVault: 'Could not add a passkey. Try again.',
      vault: 'The passkey prompt was cancelled.',
      oneTap: 'The passkey prompt was cancelled.',
    });
    const failure = Object.assign(new Error(secret), { name: 'NotAllowedError', code: 'Passkey Create' });
    const created = await allFailures(fixture(variant, failure));
    assert.equal(created.add, 'The passkey prompt was cancelled.');
    assert.equal(created.unlock, 'Could not confirm with your passkey.');
  });
}

test('preview builds show only the passkey error name and code', async () => {
  const error = Object.assign(new Error(secret), { name: 'NotAllowedError', code: 'Passkey Get', token: secret, prf: secret });
  const out = await allFailures(fixture('preview', error));
  assert.equal(out.unlock, 'Could not confirm with your passkey. (Code: NotAllowedError / Passkey Get)');
  assert.equal(out.add, 'The passkey prompt was cancelled. (Code: NotAllowedError / Passkey Get)');
  assert.equal(out.addWithoutVault, out.add);
  assert.equal(out.vault, 'The passkey prompt was cancelled. (Code: NotAllowedError / Passkey Get)');
  assert.equal(out.oneTap, out.vault);
  assert.ok(!JSON.stringify(out).includes(secret));

  const android = await allFailures(fixture('preview', Object.assign(new Error('DomError: SecurityError - ' + secret), { code: 'Passkey Create' })));
  assert.equal(android.add, 'Could not add a passkey. Try again. (Code: SecurityError / Passkey Create)');
  const unknownAndroid = await allFailures(fixture('preview', Object.assign(new Error('UnknownError'), { code: 'Passkey Create' })));
  assert.equal(unknownAndroid.add, 'Could not add a passkey. Try again. (Code: UnknownError / Passkey Create)');

  const unsafe = await allFailures(fixture('preview', Object.assign(new Error('DomError: ' + secret + ' - ' + secret), { name: secret, code: secret })));
  assert.equal(unsafe.unlock, 'Could not confirm with your passkey. (Code: Error / Unknown)');
  assert.ok(!JSON.stringify(unsafe).includes(secret));

  const f = fixture('preview', error);
  const serverError = new ApiError(500, 'unknown_server_error');
  f.api.passkeyStepUpOptions = async () => { throw serverError; };
  await assert.rejects(f.mod.stepUpWithPasskey(f.api), (e) => e === serverError);
  assert.equal(f.mod.promptDiagnostic(serverError), '');
});

async function openSettings(passkeyRegistered: boolean, secondFactor: Record<string, boolean>, error?: unknown) {
  const settings = read('src/screens/SettingsScreen.tsx');
  const f = fixture('production', new Error('unused'));
  const source = settings.slice(settings.indexOf('  /** Pick a 2-step method'), settings.indexOf('  useEffect(() => {\n    if (!acct || prompted.current) return;'));
  assert.ok(source.includes('const openSecurity'));
  const state = { fallbackMethod: 'totp', lockMsg: null as string | null, fallback: false, unlocked: false };
  const context = {
    api: {
      getSession: async () => ({ passkeyRegistered, secondFactor }),
      getSecurity: async () => { throw new ApiError(403, 'passkey_step_up_required'); },
    },
    stepUpWithPasskey: async () => { throw error ?? new Error('unused'); },
    unlockAccountSecurity: async () => ({ ok: false, message: 'The passkey prompt was cancelled.' }),
    authenticate: () => {},
    ApiError, plain, say,
    passkeyPromptFailureMessage: f.mod.passkeyPromptFailureMessage,
    setUnlocking: () => {},
    setLockMsg: (v: string | null) => { state.lockMsg = v; },
    setFallback: (v: boolean) => { state.fallback = v; },
    setFallbackMethod: (v: string) => { state.fallbackMethod = v; },
    setUnlocked: (v: boolean) => { state.unlocked = v; },
  } as Any;
  vm.runInNewContext(compile(source + '\nopenSecurity();'), context);
  for (let i = 0; i < 8; i++) await new Promise<void>((resolve) => setImmediate(resolve));
  return state;
}

for (const passkeyRegistered of [false, true]) {
  test('fallback starts on an enrolled 2-step method; passkey=' + passkeyRegistered, async () => {
    assert.equal((await openSettings(passkeyRegistered, { email: true })).fallbackMethod, 'email');
    assert.equal((await openSettings(passkeyRegistered, { sms: true })).fallbackMethod, 'sms');
    assert.equal((await openSettings(passkeyRegistered, { totp: true, email: true })).fallbackMethod, 'totp');
  });
}

test('a step-up API error shows an existing specific message and opens the fallback', async () => {
  const unknown = await openSettings(true, { email: true }, new ApiError(403, 'passkey_verification_failed'));
  assert.equal(unknown.lockMsg, 'Could not confirm with your passkey.');
  assert.equal(unknown.fallback, true);
  assert.equal(unknown.unlocked, false);
  const offline = await openSettings(true, { email: true }, new ApiError(0, 'network'));
  assert.equal(offline.lockMsg, plain('network'));
  assert.equal(offline.fallback, true);
});
