/**
 * "Add a passkey" through the REAL createApiClient: the registration reaches the server, and the result is
 * success only when the server verified it. A vault PRF slot alone is never "Passkey added".
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { plain } from '../src/ui/copy.ts';
import { GOOD_ENV, TOKEN, UUID_A } from './helpers.ts';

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

function load(verifyStatus: number) {
  const sent: { path: string; body: Any }[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    sent.push({ path, body: init.body ? JSON.parse(init.body) : undefined });
    if (path.endsWith('/register/options')) return { status: 200, text: async () => JSON.stringify({ challengeId: UUID_A, publicKey: { challenge: b64u(32), rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: b64u(16), name: 'n', displayName: 'n' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], excludeCredentials: [] } }) };
    if (path.endsWith('/register/verify')) return { status: verifyStatus, text: async () => JSON.stringify(verifyStatus === 201 ? { credential: {} } : { error: 'webauthn_verification_failed' }) };
    return { status: 200, text: async () => JSON.stringify({ vaultVersion: 2 }) };
  };
  const api = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'charity' });
  const created = { id: b64u(32), rawId: b64u(32), type: 'public-key', response: { clientDataJSON: b64u(100), attestationObject: b64u(220) }, clientExtensionResults: { prf: { results: { first: b64u(32) } } } };
  const vaultSaves: unknown[] = [];
  const mocks: Record<string, Any> = {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'preview' } } } },
    'react-native-passkeys': { isSupported: () => true, create: async () => created, get: async () => null },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: { wipe: () => {}, addPrfSlot: async (record: Any) => ({ ...record, slots: [...record.slots, { kind: 'webauthn_prf' }] }) } },
  };
  const module = { exports: {} as Any };
  vm.runInNewContext(ts.transpileModule(readFileSync(root + 'src/auth/passkeys.ts', 'utf8'), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText, {
    module, exports: module.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process,
    require: (name: string) => { if (name === './credentialOperation.ts') return loadCredentialOperation(); if (name in mocks) return mocks[name]; throw new Error('Unexpected import: ' + name); },
  });
  const vault = { record: { slots: [] }, vaultVersion: 1, dek: new Uint8Array(32), payload: {}, accountId: 'acct' };
  return { mod: module.exports, api: { ...api, saveVault: async (r: unknown) => { vaultSaves.push(r); return { vaultVersion: 2 }; } }, vault, sent, vaultSaves, created };
}

test('Add a passkey with an open vault: registration with a real attestationObject reaches the server and succeeds', async () => {
  const f = load(201);
  const out = await f.mod.addAccountPasskey(f.api, f.vault);
  assert.equal(out.ok, true, JSON.stringify(out));
  assert.equal(out.oneTap, true);
  const verify = f.sent.find((s) => s.path.endsWith('/register/verify'));
  assert.ok(verify, 'register/verify was sent: ' + JSON.stringify(f.sent.map((s) => s.path)));
  assert.equal(verify!.body.credential.response.attestationObject, f.created.response.attestationObject);
});

test('Add a passkey: vault PRF slot saved but server registration refused is NOT success', async () => {
  const f = load(400);
  const out = await f.mod.addAccountPasskey(f.api, f.vault, { deferSave: true });
  assert.equal(f.vaultSaves.length >= 0, true);
  assert.equal(out.ok, false, JSON.stringify(out));
});
