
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

type Faults = {
  dead: boolean;
  read?: (key: string) => void;
  write?: (key: string) => Promise<void>;
  remove?: (key: string) => Promise<void>;
};

function phone(data = new Map<string, string>()) {
  const modules = new Map<string, Any>();
  const faults: Faults = { dead: false };
  const alive = () => { if (faults.dead) throw new Error('app process ended'); };
  const mocks: Record<string, Any> = {
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
      getItemAsync: async (k: string) => { alive(); faults.read?.(k); return data.get(k) ?? null; },
      setItemAsync: async (k: string, v: string) => {
        alive();
        if (faults.write) await faults.write(k);
        alive();
        data.set(k, v);
      },
      deleteItemAsync: async (k: string) => {
        alive();
        if (faults.remove) await faults.remove(k);
        alive();
        data.delete(k);
      },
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
  return { data, store, sessions, api, interrupted, faults, server };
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
  restarted.server.lose = false;
  await restarted.sessions.restore();
  assert.equal(restarted.sessions.account()?.token, OLD);
  assert.equal(m.data.has(KEY), false);
});

test('startup replaces a legacy saved session token with its hash', async () => {
  const m = phone();
  await m.sessions.set('account', { token: OLD, expiresAt });
  m.data.set(KEY, JSON.stringify({ challengeId: ID, code: '123456', previous: OLD, at: Date.now() }));
  const restarted = phone(m.data);
  restarted.server.lose = false;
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

function gate() {
  let open!: () => void;
  const promise = new Promise<void>((resolve) => { open = resolve; });
  return { promise, open };
}
const settleStorage = () => new Promise<void>((resolve) => setTimeout(resolve, 20));

test('a crash between a successful contact finish and saving the session recovers silently after restart', async () => {
  for (const stage of ['before save', 'during save'] as const) {
    const m = phone();
    await m.sessions.set('account', { token: OLD, expiresAt });
    m.server.lose = false;
    const result = await m.api.contactReverifyFinish(ID, '123456');
    assert.equal(result.token, NEW);

    const held = gate();
    const entered = gate();
    let saving: Promise<void> | undefined;
    if (stage === 'during save') {
      m.faults.write = async (key) => {
        if (key === 'vc.session') {
          entered.open();
          await held.promise;
        }
      };
      saving = m.sessions.set('account', { token: result.token, expiresAt: result.expiresAt });
      await Promise.race([entered.promise, saving]);
    }

    // Kill the process: it can no longer write to the restarted app's storage.
    m.faults.dead = true;
    held.open();
    await saving?.catch(() => undefined);

    assert.equal(JSON.parse(m.data.get('vc.session')!).token, OLD, stage);
    const restarted = phone(m.data);
    restarted.server.lose = false;
    await restarted.sessions.restore();
    const unlocked = await restarted.api.refreshSession();
    assert.equal(unlocked.signedIn, true, stage);
    assert.equal(restarted.sessions.account()?.token, NEW, stage);
    assert.equal(JSON.parse(m.data.get('vc.session')!).token, NEW, stage);
    assert.equal(m.data.has(KEY), false, stage);
  }
});

test('a successful contact finish clears its record only after the new session is durably saved', async () => {
  const m = phone();
  await m.sessions.set('account', { token: OLD, expiresAt });
  m.server.lose = false;
  const result = await m.api.contactReverifyFinish(ID, '123456');
  const held = gate();
  const entered = gate();
  const deletedAfter: Array<string> = [];
  m.faults.write = async (key) => {
    if (key === 'vc.session') { entered.open(); await held.promise; }
  };
  m.faults.remove = async (key) => {
    if (key === KEY) deletedAfter.push(JSON.parse(m.data.get('vc.session')!).token);
  };
  const saving = m.sessions.set('account', { token: result.token, expiresAt: result.expiresAt });
  await Promise.race([entered.promise, saving]);
  await settleStorage();
  try {
    assert.ok(m.data.has(KEY), 'record remains while the session write is pending');
    assert.equal(JSON.parse(m.data.get('vc.session')!).token, OLD);
    assert.deepEqual(deletedAfter, []);
  } finally { held.open(); }
  await saving;
  assert.deepEqual(deletedAfter, [NEW]);
  assert.equal(m.data.has(KEY), false);
  assert.equal(JSON.parse(m.data.get('vc.session')!).token, NEW);
});

test('a failed session save keeps the recovery record and a transient failure is retried', async () => {
  for (const failures of [1, 2]) {
    const m = phone();
    await m.sessions.set('account', { token: OLD, expiresAt });
    m.server.lose = false;
    const result = await m.api.contactReverifyFinish(ID, '123456');
    let remaining = failures;
    m.faults.write = async (key) => {
      if (key === 'vc.session' && remaining > 0) {
        remaining--;
        throw new Error('storage unavailable');
      }
    };
    const saving = m.sessions.set('account', { token: result.token, expiresAt: result.expiresAt });
    if (failures === 1) {
      await saving;
      assert.equal(JSON.parse(m.data.get('vc.session')!).token, NEW);
      assert.equal(m.data.has(KEY), false);
    } else {
      await assert.rejects(saving);
      assert.ok(m.data.has(KEY));
      assert.equal(JSON.parse(m.data.get('vc.session')!).token, OLD);
      m.faults.dead = true;
      const restarted = phone(m.data);
      restarted.server.lose = false;
      await restarted.sessions.restore();
      assert.equal((await restarted.api.refreshSession()).signedIn, true);
      assert.equal(restarted.sessions.account()?.token, NEW);
      assert.equal(m.data.has(KEY), false);
    }
  }
});

test('a restart after the new session was saved but before cleanup removes the leftover record', async () => {
  const m = phone();
  await m.sessions.set('account', { token: OLD, expiresAt });
  m.server.lose = false;
  const result = await m.api.contactReverifyFinish(ID, '123456');
  const held = gate();
  const entered = gate();
  m.faults.remove = async (key) => {
    if (key === KEY) { entered.open(); await held.promise; }
  };
  const saving = m.sessions.set('account', { token: result.token, expiresAt: result.expiresAt });
  await Promise.race([entered.promise, saving]);
  m.faults.dead = true;
  held.open();
  await saving.catch(() => undefined);
  assert.equal(JSON.parse(m.data.get('vc.session')!).token, NEW);
  assert.ok(m.data.has(KEY));

  const unreadable = phone(m.data);
  unreadable.faults.read = (key) => { if (key === 'vc.session') throw new Error('storage unavailable'); };
  await unreadable.sessions.restore();
  assert.ok(m.data.has(KEY), 'a failed session read does not guess which record to remove');

  const restarted = phone(m.data);
  await restarted.sessions.restore();
  assert.equal(restarted.sessions.account()?.token, NEW);
  assert.equal(m.data.has(KEY), false);
});
