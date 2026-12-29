import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { createAppLock, renderLockGate } from '../src/auth/appLock.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import { isVaultOpen, lockVault, setOpen } from '../src/crypto/vault.ts';
import type { Session } from '../src/state/sessions.ts';
import { GOOD_ENV } from './helpers.ts';

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const FOREVER = '9999-12-31T23:59:59.000Z';
const DAY = 24 * 60 * 60_000;
const FIRST = 'vcas_' + 'ab'.repeat(32);
const SECOND = 'vcas_' + 'cd'.repeat(32);


function load(file: string, mocks: Record<string, Any>, clock: { now: number }): Any {
  const src = readFileSync(join(import.meta.dirname, '..', file), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText;
  const module = { exports: {} as Any };
  class ClockDate extends Date { static override now() { return clock.now; } }
  vm.runInNewContext(js, { module, exports: module.exports, console, Date: ClockDate, Promise, Error, JSON,
    require: (name: string) => { if (name in mocks) return mocks[name]; throw new Error('Unexpected import: ' + name); } });
  return module.exports;
}

function device() {
  const clock = { now: Date.now() };
  const data = new Map<string, string>();
  const server = { valid: true, offline: false };
  const calls: { path: string; headers: Record<string, string> }[] = [];

  // A new set of modules is a cold start. Updating the app keeps the same SecureStore data.
  function launch(_build: string) {
    const store = load('src/storage/sessionStore.ts', {
      'expo-secure-store': {
        WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
        getItemAsync: async (k: string, o: Any) => { assert.equal(o.keychainAccessible, 'device'); return data.get(k) ?? null; },
        setItemAsync: async (k: string, v: string, o: Any) => { assert.equal(o.keychainAccessible, 'device'); data.set(k, v); },
        deleteItemAsync: async (k: string) => { data.delete(k); },
      },
      '../security/seedGuard.ts': seedGuard, '../auth/xamanRecords.ts': xamanRecords,
    }, clock);
    const s = load('src/state/sessions.ts', { '../storage/sessionStore.ts': store }, clock).sessions as typeof import('../src/state/sessions.ts').sessions;
    let biometric = false;
    let prompts = 0;
    const fetchImpl: FetchLike = async (url, init) => {
      const path = new URL(url).pathname;
      calls.push({ path, headers: init.headers });
      if (server.offline) throw new TypeError('offline');
      if (path === '/v1/account/passcode/verify') {
        return { status: 200, text: async () => JSON.stringify({ network: 'testnet', sessionToken: SECOND, sessionExpiresAt: FOREVER }) };
      }
      if (path === '/v1/account/session/logout') {
        server.valid = false;
        return { status: 200, text: async () => JSON.stringify({ network: 'testnet', signedOut: true }) };
      }
      return server.valid
        ? { status: 200, text: async () => JSON.stringify({ network: 'testnet', signedIn: true, session: { passcodeOk: true, secondFactorOk: true, expiresAt: FOREVER } }) }
        : { status: 401, text: async () => JSON.stringify({ network: 'testnet', error: 'account_session_required' }) };
    };
    const api = createApiClient({
      config: loadRuntimeConfig(GOOD_ENV), fetchImpl, rememberAccountSession: true,
      getAccountToken: () => s.account()?.token ?? null,
      onAccountTokenRotated: async (r) => { const cur = s.account(); await s.set('account', { ...(cur || {}), token: r.token, expiresAt: r.expiresAt || cur?.expiresAt || '' }); },
      onAccountSessionChecked: s.updateAccountExpiry,
      getPortalToken: () => null, getRole: () => 'vendor',
    });
    const lock = createAppLock({
      authenticate: async () => { prompts++; return biometric ? { success: true } : { success: false, error: 'user_cancel' }; },
      currentSession: () => s.account()?.token ?? null,
      verifySession: async () => { await api.getSession(); },
      onExpired: async () => { await s.clear({ keepXaman: true }); lock.cleared(); },
      onSignOut: async () => { try { await api.logout(); } finally { await s.clear(); } },
      now: () => clock.now,
    });
    return {
      s, api, lock,
      async start() { await s.restore(); lock.restored(); },
      setBiometric(ok: boolean) { biometric = ok; },
      prompts: () => prompts,
    };
  }
  return { clock, data, server, calls, launch };
}

test('remembered sign-in survives an app update and restarts, always behind biometric unlock', async (t) => {
  const d = device();
  t.mock.timers.enable({ apis: ['Date'], now: d.clock.now });
  const advance = (ms: number) => { d.clock.now += ms; t.mock.timers.setTime(d.clock.now); };

  const first = d.launch('initial');
  await first.start();
  assert.equal(first.lock.getState().phase, 'signedOut');
  await first.s.set('account', { token: FIRST, expiresAt: new Date(d.clock.now + 30 * 60_000).toISOString() });
  await first.api.verifyPasscode('test-verifier');
  assert.equal((JSON.parse(d.data.get('vc.session')!) as Session).expiresAt, FOREVER);
  assert.equal(d.calls[0]!.headers['x-verichar-remember-session'], '1');

  for (const build of ['updated', 'updated', 'later-update']) {
    advance(3 * DAY);
    const app = d.launch(build);
    await app.start();
    assert.equal(app.s.account()?.token, SECOND);
    assert.equal(app.lock.getState().phase, 'locked');
    assert.equal(renderLockGate(app.lock, 'vendor-orders', () => 'content'), null);

    assert.equal(await app.lock.unlock(), false);
    assert.equal(app.lock.getState().phase, 'locked');
    assert.equal(app.prompts(), 1);
    assert.ok(d.data.has('vc.session'));

    app.setBiometric(true);
    assert.equal(await app.lock.unlock(), true);
    assert.equal(app.prompts(), 2);
    assert.equal(renderLockGate(app.lock, 'vendor-orders', () => 'content'), 'content');

    app.lock.appState('background');
    app.lock.appState('active');
    assert.equal(app.lock.getState().phase, 'locked');
  }

  const last = d.launch('later-update');
  await last.start();
  await last.lock.signOut();
  assert.equal(d.server.valid, false);
  assert.equal(d.data.has('vc.session'), false);
  const afterSignOut = d.launch('later-update');
  await afterSignOut.start();
  assert.equal(afterSignOut.lock.getState().phase, 'signedOut');
});

test('updating saves the extended expiry of an existing valid session after biometric unlock', async () => {
  const d = device();
  d.data.set('vc.session', JSON.stringify({ token: FIRST, expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() }));
  const app = d.launch('updated');
  await app.start();
  assert.equal(d.calls.length, 0, 'no session check before biometric unlock');
  app.setBiometric(true);
  assert.equal(await app.lock.unlock(), true);
  assert.equal((JSON.parse(d.data.get('vc.session')!) as Session).expiresAt, FOREVER);
  d.clock.now += DAY;
  const restarted = d.launch('updated');
  await restarted.start();
  assert.equal(restarted.s.account()?.token, FIRST);
});

test('offline unlock retains the session and stays locked; server revocation ends it', async () => {
  const d = device();
  d.data.set('vc.session', JSON.stringify({ token: FIRST, expiresAt: FOREVER }));
  const app = d.launch('updated');
  await app.start();
  app.setBiometric(true);
  d.server.offline = true;
  assert.equal(await app.lock.unlock(), false);
  assert.equal(app.lock.getState().phase, 'locked');
  assert.ok(d.data.has('vc.session'));

  d.server.offline = false;
  d.server.valid = false;
  assert.equal(await app.lock.unlock(), false);
  assert.equal(app.lock.getState().phase, 'signedOut');
  assert.equal(d.data.has('vc.session'), false);
});

test('a delayed expiry update cannot restore a signed-out session or overwrite another session', async () => {
  const d = device();
  const app = d.launch('initial');
  await app.s.set('account', { token: FIRST, expiresAt: new Date(Date.now() + 60_000).toISOString() });
  await app.s.updateAccountExpiry(SECOND, FOREVER);
  assert.notEqual(app.s.account()?.expiresAt, FOREVER);
  const pending = app.s.updateAccountExpiry(FIRST, FOREVER);
  await Promise.all([pending, app.s.clear()]);
  assert.equal(d.data.has('vc.session'), false);
  await app.s.updateAccountExpiry(FIRST, FOREVER);
  assert.equal(app.s.account(), null);
  assert.equal(d.data.has('vc.session'), false);
});

test('expired legacy sessions are still removed and default clients do not request remembered sessions', async () => {
  const d = device();
  d.data.set('vc.session', JSON.stringify({ token: FIRST, expiresAt: new Date(Date.now() - 1000).toISOString() }));
  const app = d.launch('updated');
  await app.start();
  assert.equal(app.lock.getState().phase, 'signedOut');
  assert.equal(d.data.has('vc.session'), false);

  let sent: Record<string, string> = {};
  const api = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV),
    fetchImpl: async (_url, init) => { sent = init.headers; return { status: 200, text: async () => '{"network":"testnet"}' }; },
    getAccountToken: () => FIRST, getPortalToken: () => null, getRole: () => 'vendor',
  });
  await api.getSession();
  assert.equal(sent['x-verichar-remember-session'], undefined);
  assert.match(readFileSync(join(import.meta.dirname, '..', 'src/App.tsx'), 'utf8'), /rememberAccountSession: true, onAccountSessionChecked: sessions.updateAccountExpiry/);
});

test('an opened vault still locks after 30 minutes when the sign-in is remembered', (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: Date.now() });
  try {
    setOpen({ keys: [] } as never, 'key', FOREVER, new Uint8Array([1, 2, 3]));
    t.mock.timers.tick(30 * 60_000 - 1);
    assert.equal(isVaultOpen(), true);
    t.mock.timers.tick(1);
    assert.equal(isVaultOpen(), false);
    setOpen({ keys: [] } as never, 'key', new Date(Date.now() + 1000).toISOString());
    t.mock.timers.tick(1000);
    assert.equal(isVaultOpen(), false);
  } finally { lockVault(); }
});
