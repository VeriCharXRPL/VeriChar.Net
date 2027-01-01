/**
 * Runtime tests for mobile one-tap passkey sign-in:
 *  - scopeGuard allows signin/options and signin/verify
 *  - createApiClient sends signed-out requests (no bearer) and attaches DPoP proof on signin/verify
 *  - signInWithPasskey prompts once (usernameless, no allowCredentials) and returns full session
 *  - cancel, no passkey, offline, 5xx, and server refusal fall back cleanly with no throw/loop
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError, authFor, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { assertCompanionRoute } from '../src/security/scopeGuard.ts';
import { nextStep } from '../src/auth/signInSteps.ts';
import { plain } from '../src/ui/copy.ts';
import { GOOD_ENV, TOKEN, UUID_A } from './helpers.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const rootDir = new URL('..', import.meta.url).pathname;
const b64u = (n: number) => randomBytes(n).toString('base64url');

function loadCredentialOperation(): Any {
  const m = { exports: {} as Any };
  const code = ts.transpileModule(readFileSync(new URL('../src/auth/credentialOperation.ts', import.meta.url).pathname, 'utf8'), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  vm.runInNewContext(code, { module: m, exports: m.exports, process, setTimeout, clearTimeout, Date });
  return m.exports;
}

function loadPasskeysModule(opts: {
  supported?: boolean;
  os?: 'android' | 'ios';
  getImpl?: (req: Any) => Promise<Any>;
}) {
  const getCalls: Any[] = [];
  const mocks: Record<string, Any> = {
    'react-native': { Platform: { OS: opts.os ?? 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'production' } } } },
    'react-native-passkeys': {
      isSupported: () => opts.supported ?? true,
      create: async () => null,
      get: async (req: Any) => {
        getCalls.push(req);
        if (opts.getImpl) return opts.getImpl(req);
        return {
          id: b64u(32),
          rawId: b64u(32),
          type: 'public-key',
          response: {
            clientDataJSON: b64u(100),
            authenticatorData: b64u(37),
            signature: b64u(64),
            userHandle: b64u(16),
          },
          clientExtensionResults: { prf: { results: { first: b64u(32) } } },
        };
      },
    },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: { wipe: () => {} } },
  };
  const mod = { exports: {} as Any };
  const code = ts.transpileModule(readFileSync(rootDir + 'src/auth/passkeys.ts', 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  vm.runInNewContext(code, {
    module: mod, exports: mod.exports, console, crypto, btoa, atob, Uint8Array, Error, Promise, process,
    require: (name: string) => {
      if (name === './credentialOperation.ts') return loadCredentialOperation();
      if (name in mocks) return mocks[name];
      throw new Error('Unexpected import: ' + name);
    },
  });
  return { mod: mod.exports, getCalls };
}

test('scopeGuard and authFor allow signed-out passkey sign-in routes, and client attaches DPoP on verify', async () => {
  for (const role of ['charity', 'vendor', 'donor'] as const) {
    assertCompanionRoute(role, 'POST', '/v1/account/security/webauthn/signin/options');
    assertCompanionRoute(role, 'POST', '/v1/account/security/webauthn/signin/verify');
  }
  assert.equal(authFor('POST', '/v1/account/security/webauthn/signin/options'), 'none');
  assert.equal(authFor('POST', '/v1/account/security/webauthn/signin/verify'), 'none');

  const seen: { path: string; headers: Record<string, string>; body: Any }[] = [];
  const dpopCalls: { method: string; path: string; accessToken?: string }[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    seen.push({ path, headers: init.headers, body: init.body ? JSON.parse(init.body) : undefined });
    if (path.endsWith('/signin/options')) {
      return { status: 200, text: async () => JSON.stringify({ challengeId: UUID_A, publicKey: { challenge: b64u(32), rpId: 'verichar.net', timeout: 120000, userVerification: 'required' } }) };
    }
    return {
      status: 200,
      text: async () => JSON.stringify({
        signedIn: true,
        method: 'passkey',
        token: TOKEN,
        expiresAt: '2027-01-31T00:00:00.000Z',
        absoluteExpiresAt: '2027-04-01T00:00:00.000Z',
        remembered: true,
        deviceBound: true,
        account: { id: UUID_A, role: 'charity', address: null, walletLinked: false },
        session: { passcodeOk: true, secondFactorOk: true, expiresAt: '2027-01-31T00:00:00.000Z', stepUpFresh: true },
        passcode: { set: true },
        secondFactor: { enabled: true },
      }),
    };
  };

  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV),
    fetchImpl,
    getAccountToken: () => null,
    getPortalToken: () => null,
    getRole: () => 'charity',
    signDeviceProof: async (input) => { dpopCalls.push(input); return 'proof.jwt.sig'; },
  });

  const { mod, getCalls } = loadPasskeysModule({});
  const res = await mod.signInWithPasskey(api);
  assert.equal(res.ok, true);
  assert.equal(res.token, TOKEN);
  assert.equal(getCalls.length, 1, 'single passkey prompt');
  assert.equal(getCalls[0].allowCredentials, undefined, 'usernameless discoverable credential');
  assert.equal(getCalls[0].userVerification, 'required');
  assert.equal(getCalls[0].rpId, 'verichar.net');

  // Verify DPoP attached on signin/verify and NO PRF output sent
  assert.equal(seen.length, 2);
  assert.equal(seen[0]!.headers['authorization'], undefined);
  assert.equal(seen[1]!.headers['x-verichar-device-proof'], 'proof.jwt.sig');
  assert.equal(dpopCalls.length, 1);
  assert.equal(dpopCalls[0]!.path, '/v1/account/security/webauthn/signin/verify');
  assert.deepEqual(seen[1]!.body.credential.clientExtensionResults, {});

  // Returned full session skips passcode and 2-step completely (nextStep === 'done')
  assert.equal(nextStep(res.status), 'done');
});

test('mobile passkey sign-in handles cancel, no passkey, offline, and 5xx cleanly without throwing', async () => {
  const mkApi = (fetchImpl: FetchLike) => createApiClient({
    config: loadRuntimeConfig(GOOD_ENV),
    fetchImpl,
    getAccountToken: () => null,
    getPortalToken: () => null,
    getRole: () => 'charity',
  });
  const okOptions: FetchLike = async (url) => {
    const path = new URL(url).pathname;
    if (path.endsWith('/signin/options')) {
      return { status: 200, text: async () => JSON.stringify({ challengeId: UUID_A, publicKey: { challenge: b64u(32), rpId: 'verichar.net', timeout: 120000 } }) };
    }
    return { status: 503, text: async () => JSON.stringify({ error: 'account_security_unavailable' }) };
  };

  // 1. User cancels prompt
  {
    const { mod } = loadPasskeysModule({ getImpl: async () => { const e: Any = new Error('User cancelled'); e.code = 'UserCancelled'; throw e; } });
    const r = await mod.signInWithPasskey(mkApi(okOptions));
    assert.equal(r.ok, false);
    assert.equal(r.cancelled, true);
    assert.equal(r.message, 'The passkey prompt was cancelled.');
  }

  // 2. No discoverable passkey on device (null / NoCredentials)
  {
    const { mod } = loadPasskeysModule({ getImpl: async () => { const e: Any = new Error('No credentials'); e.code = 'NoCredentials'; throw e; } });
    const r = await mod.signInWithPasskey(mkApi(okOptions));
    assert.equal(r.ok, false);
    assert.equal(r.message, 'Could not confirm with your passkey.');
  }

  // 3. Offline on options request
  {
    const { mod } = loadPasskeysModule({});
    const r = await mod.signInWithPasskey(mkApi(async () => { throw new TypeError('Network request failed'); }));
    assert.equal(r.ok, false);
    assert.ok(r.message.length > 0);
  }

  // 4. 5xx on verify request
  {
    const { mod } = loadPasskeysModule({});
    const r = await mod.signInWithPasskey(mkApi(okOptions));
    assert.equal(r.ok, false);
    assert.ok(r.message.length > 0);
  }

  // 5. Passkeys unsupported on device
  {
    const { mod } = loadPasskeysModule({ supported: false });
    const r = await mod.signInWithPasskey(mkApi(okOptions));
    assert.equal(r.ok, false);
    assert.match(r.message, /cannot use a passkey/);
  }
});
