
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import vm from 'node:vm';
import ts from 'typescript';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import * as proofHash from '../src/security/proofHash.ts';
import { GOOD_ENV } from './helpers.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const OLD = 'vcas_' + '1'.repeat(64);
const OTHER = 'vcas_' + '9'.repeat(64);
const NEW = 'vcas_' + '2'.repeat(64);
const ID = '5d5ea8a4-7e18-4c5b-9f53-5b1f6d4e8c11';
const KEY = 'vc.contactReverify';
const expiresAt = new Date(Date.now() + 1_800_000).toISOString();
const hash = (v: string) => createHash('sha256').update(v).digest('hex');

function phone(data = new Map<string, string>()) {
  const modules = new Map<string, Any>();
  const mocks: Record<string, Any> = {
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
      getItemAsync: async (k: string) => data.get(k) ?? null,
      setItemAsync: async (k: string, v: string) => { data.set(k, v); },
      deleteItemAsync: async (k: string) => { data.delete(k); },
    },
    '../security/seedGuard.ts': seedGuard,
    '../auth/xamanRecords.ts': xamanRecords,
    '../security/proofHash.ts': proofHash,
  };
  const load = (file: string): Any => {
    if (modules.has(file)) return modules.get(file);
    const source = readFileSync(join(import.meta.dirname, '..', file), 'utf8');
    const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
    const module = { exports: {} as Any };
    vm.runInNewContext(js, {
      module, exports: module.exports, console, Date, Promise, Error, JSON, TextEncoder,
      require: (name: string) => {
        if (name in mocks) return mocks[name];
        if (name === '../storage/sessionStore.ts') return load('src/storage/sessionStore.ts');
        throw new Error('Unexpected import: ' + name);
      },
    });
    modules.set(file, module.exports);
    return module.exports;
  };
  const store = load('src/storage/sessionStore.ts');
  const { sessions } = load('src/state/sessions.ts');
  const server = { lose: true };
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV),
    fetchImpl: (async (url: string) => {
      const path = new URL(url).pathname;
      const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
      if (path === '/v1/account/contact/reverify/finish') {
        if (server.lose) throw new TypeError('network lost');
        return reply(201, { token: NEW, expiresAt, account: { id: 'account-1' } });
      }
      if (path === '/v1/account/session/refresh') {
        if (sessions.account()?.token === OLD) return reply(401, { error: 'account_session_required' });
        return reply(200, { signedIn: true, network: 'testnet' });
      }
      if (path === '/v1/account/session') return reply(200, { signedIn: true, network: 'testnet' });
      return reply(404, { error: 'not_found' });
    }) as FetchLike,
    getAccountToken: () => sessions.account()?.token ?? null,
    getAccountGeneration: sessions.accountGeneration,
    onAccountTokenRotated: (s) => sessions.set('account', { token: s.token, expiresAt: s.expiresAt || expiresAt }),
    getPendingWalletReverifications: async () => [],
    pendingContactReverification: {
      save: store.savePendingContactReverification,
      load: store.loadPendingContactReverification,
      clear: store.clearPendingContactReverification,
    },
    getPortalToken: () => null,
    getRole: () => 'charity',
  });
  const interrupted = async () => {
    await sessions.set('account', { token: OLD, expiresAt });
    server.lose = true;
    await assert.rejects(api.contactReverifyFinish(ID, '123456'));
    assert.ok(data.has(KEY), 'lost response leaves a recovery record');
    server.lose = false;
  };
  return { data, store, sessions, api, interrupted };
}

test('SecureStore keeps only a hash of the previous session and recovers after a cold start', async () => {
  const m = phone();
  await m.interrupted();
  const raw = m.data.get(KEY)!;
  assert.equal(raw.includes(OLD), false);
  assert.equal(JSON.parse(raw).previousHash, hash(OLD));
  const restarted = phone(m.data);
  await restarted.sessions.restore();
  assert.equal(m.data.has(KEY), true, 'a current record survives startup');
  const recovered = createRecovery(restarted);
  assert.equal((await recovered.refreshSession()).signedIn, true);
  assert.equal(restarted.sessions.account()?.token, NEW);
  assert.equal(m.data.has(KEY), false);
});

function createRecovery(m: ReturnType<typeof phone>) {
  return createApiClient({
    config: loadRuntimeConfig(GOOD_ENV),
    fetchImpl: async (url) => {
      const path = new URL(url).pathname;
      const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
      if (path === '/v1/account/contact/reverify/finish') return reply(201, { token: NEW, expiresAt, account: { id: 'account-1' } });
      if (path === '/v1/account/session/refresh') return reply(401, { error: 'account_session_required' });
      return reply(200, { signedIn: true, network: 'testnet' });
    },
    getAccountToken: () => m.sessions.account()?.token ?? null,
    getAccountGeneration: m.sessions.accountGeneration,
    onAccountTokenRotated: (s) => m.sessions.set('account', { token: s.token, expiresAt: s.expiresAt || expiresAt }),
    getPendingWalletReverifications: async () => [],
    pendingContactReverification: {
      save: m.store.savePendingContactReverification,
      load: m.store.loadPendingContactReverification,
      clear: m.store.clearPendingContactReverification,
    },
    getPortalToken: () => null,
    getRole: () => 'charity',
  });
}

test('switching the saved account session clears the previous contact re-verification', async () => {
  const m = phone();
  await m.interrupted();
  const saved = m.data.get(KEY)!;
  await m.sessions.set('portal', { token: 'portal', expiresAt });
  await m.sessions.set('account', { token: OLD, expiresAt });
  assert.equal(m.data.get(KEY), saved, 'saving the same account session keeps its recovery record');
  const generation = m.sessions.accountGeneration();
  await m.sessions.set('account', { token: OTHER, expiresAt });
  assert.equal(m.sessions.account()?.token, OTHER);
  assert.equal(m.data.has(KEY), false);
  assert.equal(m.sessions.accountGeneration(), generation, 'ordinary token replacement keeps the generation');
});

test('startup removes an expired contact re-verification from SecureStore', async () => {
  const m = phone();
  await m.interrupted();
  const rec = JSON.parse(m.data.get(KEY)!);
  m.data.set(KEY, JSON.stringify({ ...rec, at: Date.now() - 120_001 }));
  const restarted = phone(m.data);
  await restarted.sessions.restore();
  assert.equal(restarted.sessions.account()?.token, OLD);
  assert.equal(m.data.has(KEY), false);
});

test('startup replaces a legacy saved session token with its hash', async () => {
  const m = phone();
  await m.sessions.set('account', { token: OLD, expiresAt });
  m.data.set(KEY, JSON.stringify({ challengeId: ID, code: '123456', previous: OLD, at: Date.now() }));
  const restarted = phone(m.data);
  await restarted.sessions.restore();
  const raw = m.data.get(KEY)!;
  assert.equal(raw.includes(OLD), false);
  assert.equal(JSON.parse(raw).previousHash, hash(OLD));
  await createRecovery(restarted).refreshSession();
  assert.equal(restarted.sessions.account()?.token, NEW);
});

test('a credential conflict still saves the rotated session returned with the error', async () => {
  const m = phone();
  await m.sessions.set('account', { token: OLD, expiresAt });
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV),
    fetchImpl: async () => ({ status: 409, text: async () => JSON.stringify({ error: 'credential_exists', sessionToken: NEW, sessionExpiresAt: expiresAt }) }),
    getAccountToken: () => m.sessions.account()?.token ?? null,
    onAccountTokenRotated: (s) => m.sessions.set('account', { token: s.token, expiresAt: s.expiresAt || expiresAt }),
    getPendingWalletReverifications: async () => [],
    getPortalToken: () => null,
    getRole: () => 'charity',
  });
  await assert.rejects(api.passkeyRegisterVerify('challenge', {}));
  assert.equal(m.sessions.account()?.token, NEW);
});
