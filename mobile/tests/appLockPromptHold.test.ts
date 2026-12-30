/**
 * App lock and vault lock around Google's passkey prompt (PR #129 follow-up).
 * Runtime tests: the real app lock, prompt tracker and passkey module run in one sandbox, and the real
 * AppState effect from App.tsx is executed with a mocked AppState, so the vault lock is observed as it runs.
 * Android can delay timers while the app is in the background, so the settle timer is held back on purpose
 * in the "no settle timer" cases.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { plain } from '../src/ui/copy.ts';
import Vault from '../src/crypto/shared/keyVault.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const root = new URL('..', import.meta.url).pathname;
const read = (f: string) => readFileSync(root + f, 'utf8');
const compile = (s: string, jsx = false) => ts.transpileModule(s, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: jsx ? ts.JsxEmit.React : undefined } }).outputText;
const flush = async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); };

/** A clock and timers the test controls, so background timers can be held back like Android may do. */
function fakeClock() {
  let now = 1_000_000;
  let seq = 0;
  const timers = new Map<number, { at: number; fn: () => void; every: number | null }>();
  const setT = (fn: () => void, ms = 0, every: number | null = null) => { const id = ++seq; timers.set(id, { at: now + Math.max(0, ms), fn, every }); return id; };
  const clock = {
    Date: { now: () => now },
    setTimeout: (fn: () => void, ms?: number) => setT(fn, ms),
    clearTimeout: (id: number) => { timers.delete(id); },
    setInterval: (fn: () => void, ms?: number) => setT(fn, ms, Math.max(1, ms ?? 1)),
    clearInterval: (id: number) => { timers.delete(id); },
    now: () => now,
    pending: () => timers.size,
    /** Move time forward without running timers (a delayed background timer). */
    skip(ms: number) { now += ms; },
    /** Move time forward, running due timers in order. */
    async advance(ms: number) {
      const end = now + ms;
      for (;;) {
        let nextId: number | null = null;
        for (const [id, t] of timers) if (t.at <= end && (nextId === null || t.at < timers.get(nextId)!.at)) nextId = id;
        if (nextId === null) break;
        const t = timers.get(nextId)!;
        now = Math.max(now, t.at);
        if (t.every !== null) t.at = now + t.every; else timers.delete(nextId);
        t.fn();
        await flush();
      }
      now = end;
      await flush();
    },
  };
  return clock;
}

function sandboxGlobals(clock: ReturnType<typeof fakeClock>) {
  return { console, Promise, process, Date: clock.Date, setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout, setInterval: clock.setInterval, clearInterval: clock.clearInterval };
}

function loadAll(clock: ReturnType<typeof fakeClock>, native: { create: (r: Any) => Promise<Any>; get: (r: Any) => Promise<Any> }) {
  delete (process as Any).__vericharCredentialPrompt;
  const load = (file: string, mocks: Record<string, Any>) => {
    const module = { exports: {} as Any };
    vm.runInNewContext(compile(read(file)), {
      module, exports: module.exports, ...sandboxGlobals(clock), crypto, btoa, atob, Uint8Array, Error,
      require: (name: string) => { if (name in mocks) return mocks[name]; throw new Error('Unexpected import: ' + name); },
    });
    return module.exports;
  };
  const tracker = load('src/auth/credentialOperation.ts', {});
  const passkeys = load('src/auth/passkeys.ts', {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'preview' } } } },
    'react-native-passkeys': { isSupported: () => true, create: native.create, get: native.get },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain },
    '../crypto/shared/keyVault.js': { __esModule: true, default: Vault },
    './credentialOperation.ts': tracker,
  });
  const lockMod = load('src/auth/appLock.ts', { './credentialOperation.ts': tracker });
  return { tracker, passkeys, createAppLock: lockMod.createAppLock };
}

/** Runs the AppState effect exactly as App.tsx declares it. */
function extractAppStateEffect(): string {
  const src = read('src/App.tsx');
  const sf = ts.createSourceFile('App.tsx', src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let found: string | null = null;
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && n.expression.getText(sf) === 'useEffect' && n.arguments[0]) {
      const body = n.arguments[0].getText(sf);
      if (body.includes('AppState.addEventListener') && body.includes('lockVault')) found = body;
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  if (!found) throw new Error('AppState effect not found in App.tsx');
  return found;
}

async function mountApp(clock: ReturnType<typeof fakeClock>, mods: ReturnType<typeof loadAll>) {
  const counts = { authenticate: 0, vaultLocks: 0 };
  const lock = mods.createAppLock({
    authenticate: async () => { counts.authenticate++; return { success: true }; },
    currentSession: () => 'vcas_' + 'a'.repeat(64),
    currentSessionGeneration: () => 1,
    verifySession: async () => {},
    onExpired: () => {},
    onSignOut: async () => {},
    now: () => clock.now(),
  });
  lock.restored();
  lock.appState("active");
  await lock.unlock();
  lock.signedIn();
  assert.equal(lock.getState().phase, 'unlocked');
  const listeners: Array<(s: string) => void> = [];
  const AppState = { addEventListener: (_e: string, fn: (s: string) => void) => { listeners.push(fn); return { remove() {} }; } };
  const module = { exports: {} as Any };
  vm.runInNewContext(compile('exports.run = ' + extractAppStateEffect() + ';'), {
    module, exports: module.exports, ...sandboxGlobals(clock),
    AppState, appLock: lock,
    lockVault: () => { counts.vaultLocks++; },
    setRoute: () => {}, setMenuOpen: () => {},
    subscribeCredentialPrompt: mods.tracker.subscribeCredentialPrompt,
  });
  const cleanup = module.exports.run();
  return {
    lock, counts,
    send(s: string) { for (const l of listeners) l(s); },
    cleanup,
  };
}

const never = () => new Promise<Any>(() => {});
const registerApi = () => ({
  passkeyRegisterOptions: async () => ({ challengeId: 'c1', publicKey: { challenge: 'abc', rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: 'dXNlcg' }, pubKeyCredParams: [], authenticatorSelection: {}, excludeCredentials: [] } }),
  passkeyRegisterVerify: async () => ({}),
});

/** Opens Google's passkey prompt through the real passkey module, then Android pauses the app. */
async function openPromptAndLeave(app: Awaited<ReturnType<typeof mountApp>>, mods: ReturnType<typeof loadAll>) {
  const pending = mods.passkeys.addAccountPasskey(registerApi(), null);
  await flush();
  app.send('background');
  assert.equal(app.lock.getState().phase, 'unlocked', 'the passkey prompt itself does not lock the app');
  return { pending };
}

test('returning after the grace with no settle timer locks the app and the vault', async () => {
  const clock = fakeClock();
  let release: (v: Any) => void = () => {};
  const mods = loadAll(clock, { create: () => new Promise((r) => { release = r; }), get: async () => null });
  const app = await mountApp(clock, mods);
  const { pending } = await openPromptAndLeave(app, mods);
  release(null);
  await pending;
  await flush();
  // The prompt closed while the app was away; the person comes back 3.2 s later, and the grace timer never ran.
  clock.skip(3200);
  app.send('active');
  assert.equal(app.lock.getState().phase, 'locked', 'back after the grace: the app is locked');
  assert.equal(app.counts.vaultLocks, 1, 'back after the grace: the vault is locked');
});

test('returning within the grace stays unlocked, app and vault', async () => {
  const clock = fakeClock();
  let release: (v: Any) => void = () => {};
  const mods = loadAll(clock, { create: () => new Promise((r) => { release = r; }), get: async () => null });
  const app = await mountApp(clock, mods);
  const { pending } = await openPromptAndLeave(app, mods);
  release(null);
  await pending;
  await flush();
  clock.skip(1500);
  app.send('active');
  assert.equal(app.lock.getState().phase, 'unlocked', 'back within the grace: still unlocked');
  assert.equal(app.counts.vaultLocks, 0, 'back within the grace: the vault stays open');
});

test('returning while the passkey prompt is still open stays unlocked', async () => {
  const clock = fakeClock();
  const mods = loadAll(clock, { create: never, get: never });
  const app = await mountApp(clock, mods);
  void openPromptAndLeave(app, mods);
  await flush();
  clock.skip(20_000);
  app.send('active');
  assert.equal(app.lock.getState().phase, 'unlocked');
  assert.equal(app.counts.vaultLocks, 0);
});

test('a passkey prompt that never settles still lets the app and vault lock after the 120 s cap', async () => {
  const clock = fakeClock();
  const mods = loadAll(clock, { create: never, get: never });
  const app = await mountApp(clock, mods);
  await openPromptAndLeave(app, mods);
  await clock.advance(119_000);
  assert.equal(app.lock.getState().phase, 'unlocked', 'within the cap the open prompt still holds the lock');
  await clock.advance(2_000);
  assert.equal(app.lock.getState().phase, 'locked', 'after the cap the background lock applies');
  assert.equal(app.counts.vaultLocks, 1, 'after the cap the vault locks too');
  // Later backgrounds lock straight away as well.
  app.send('active');
  await app.lock.unlock();
});

test('a passkey prompt that never settles: coming back after the cap locks even if no timer ran', async () => {
  const clock = fakeClock();
  const mods = loadAll(clock, { create: never, get: never });
  const app = await mountApp(clock, mods);
  await openPromptAndLeave(app, mods);
  clock.skip(125_000);
  app.send('active');
  assert.equal(app.lock.getState().phase, 'locked');
  assert.equal(app.counts.vaultLocks, 1);
});

test('unlock waiting on a passkey prompt that never settles stops at the cap and continues to the biometric unlock', async () => {
  const clock = fakeClock();
  const mods = loadAll(clock, { create: never, get: never });
  const app = await mountApp(clock, mods);
  const pend = mods.passkeys.addAccountPasskey(registerApi(), null);
  await flush();
  app.lock.restored();
  assert.equal(app.lock.getState().phase, 'locked');
  let settled = false;
  const before = app.counts.authenticate;
  const unlocking = app.lock.unlock().then((v: boolean) => { settled = true; return v; });
  await clock.advance(60_000);
  assert.equal(settled, false, 'waits while the prompt is open');
  assert.equal(app.counts.authenticate, before, 'no biometric prompt while the passkey prompt is open');
  await clock.advance(61_000);
  assert.equal(settled, true, 'the wait ends at the cap');
  assert.equal(await unlocking, true);
  assert.equal(app.counts.authenticate, before + 1, 'continues to the normal biometric unlock');
});

test('a late finish from a prompt that passed the cap does not clear a newer prompt', async () => {
  const clock = fakeClock();
  let releaseOld: (v: Any) => void = () => {};
  let releaseNew: (v: Any) => void = () => {};
  let calls = 0;
  const mods = loadAll(clock, {
    create: () => { calls++; return calls === 1 ? new Promise((r) => { releaseOld = r; }) : new Promise((r) => { releaseNew = r; }); },
    get: async () => null,
  });
  const app = await mountApp(clock, mods);
  const old = mods.passkeys.addAccountPasskey(registerApi(), null);
  await flush();
  clock.skip(121_000);
  assert.equal(mods.tracker.credentialPromptOpen(), false, 'the stuck prompt no longer counts as open');
  const fresh = mods.passkeys.addAccountPasskey(registerApi(), null);
  await flush();
  assert.equal(mods.tracker.credentialPromptOpen(), true, 'the newer prompt is open');
  releaseOld(null);
  await old;
  await flush();
  assert.equal(mods.tracker.credentialPromptOpen(), true, 'the late finish does not close the newer prompt');
  app.send('background');
  assert.equal(app.lock.getState().phase, 'unlocked', 'the newer prompt still holds the background lock');
  releaseNew(null);
  await fresh;
  await flush();
  assert.equal(mods.tracker.credentialPromptOpen(), false);
  // And the depth is not left negative: a real background with no prompt locks.
  await clock.advance(3_100);
  app.send('active');
  app.send('background');
  assert.equal(app.lock.getState().phase, 'locked');
});

test('a late finish after the cap, with no newer prompt, leaves the tracking clean', async () => {
  const clock = fakeClock();
  let release: (v: Any) => void = () => {};
  const mods = loadAll(clock, { create: () => new Promise((r) => { release = r; }), get: async () => null });
  const app = await mountApp(clock, mods);
  const p = mods.passkeys.addAccountPasskey(registerApi(), null);
  await flush();
  clock.skip(121_000);
  release(null);
  await p;
  await flush();
  await clock.advance(3_100);
  app.send('background');
  assert.equal(app.lock.getState().phase, 'locked', 'background with no prompt locks');
});

test('grace ending while the app stays in the background locks the vault as well as the app', async () => {
  const clock = fakeClock();
  let release: (v: Any) => void = () => {};
  const mods = loadAll(clock, { create: () => new Promise((r) => { release = r; }), get: async () => null });
  const app = await mountApp(clock, mods);
  const { pending } = await openPromptAndLeave(app, mods);
  release(null);
  await pending;
  await flush();
  await clock.advance(1_000);
  assert.equal(app.lock.getState().phase, 'unlocked', 'within the grace the held lock waits');
  assert.equal(app.counts.vaultLocks, 0);
  await clock.advance(2_100);
  assert.equal(app.lock.getState().phase, 'locked', 'grace over in the background: app locked');
  assert.equal(app.counts.vaultLocks, 1, 'grace over in the background: vault locked');
});

test('returning within the grace and leaving for real afterwards locks normally', async () => {
  const clock = fakeClock();
  let release: (v: Any) => void = () => {};
  const mods = loadAll(clock, { create: () => new Promise((r) => { release = r; }), get: async () => null });
  const app = await mountApp(clock, mods);
  const { pending } = await openPromptAndLeave(app, mods);
  release(null);
  await pending;
  await flush();
  clock.skip(1_000);
  app.send('active');
  assert.equal(app.lock.getState().phase, 'unlocked');
  await clock.advance(5_000);
  app.send('background');
  assert.equal(app.lock.getState().phase, 'locked', 'a real background after the grace locks');
});
