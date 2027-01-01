import { sha256Hex as testSha256Hex } from '../src/security/proofHash.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { createXamanSession, type DeferredRequest, type Outcome, type PendingRequest, type RecoveredSignature, type XamanDeps, type XamanOwner } from '../src/auth/xamanSession.ts';
import { linkAccount } from '../src/flows/linkAccount.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import { UUID_A, UUID_B } from './helpers.ts';

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const mobile = join(import.meta.dirname, '..');
const source = (file: string) => readFileSync(join(mobile, file), 'utf8');
async function settle() { for (let i = 0; i < 20; i++) await new Promise<void>((r) => setImmediate(r)); }
const ADDRESS = 'r' + '1'.repeat(33);
const uuid = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const ownerA: XamanOwner = { accountId: 'account-a', role: 'donor' };
function rec(id = UUID_A, kind: PendingRequest['kind'] = 'gift', screen = 'donor-needs'): PendingRequest {
  return { kind, requestId: id, requestSecret: 'a'.repeat(64), expiresAt: new Date(Date.now() + 300_000).toISOString(), ctx: { screen, id: 'item-1' }, signUrl: 'https://xumm.app/sign/' + id };
}
function deferred<T = void>() {
  let resolve!: (v: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

function harness(initial: PendingRequest | null = rec()) {
  const h = {
    active: initial,
    later: [] as DeferredRequest[],
    time: Date.now(),
    owner: { ...ownerA } as XamanOwner | undefined,
    finish: (async () => ({ pending: true })) as XamanDeps['finish'],
    stepUp: (async () => false) as (r: PendingRequest) => Promise<boolean>,
    events: [] as RecoveredSignature[],
    reset: () => {},
    beforeSaveLater: async () => {},
    afterSaveLater: async () => {},
    session: null as unknown as ReturnType<typeof createXamanSession>,
  };
  h.session = createXamanSession({
    save: async (r) => { h.active = structuredClone(r); },
    load: async () => h.active ? structuredClone(h.active) : null,
    clear: async () => { throw new Error('unconditional clear'); },
    clearIf: async (id) => { if (h.active?.requestId === id) h.active = null; },
    identity: () => h.owner,
    now: () => h.time,
    openUrl: async () => {},
    finish: (r) => h.finish(r),
    requestStepUp: (r) => h.stepUp(r),
    checkLater: {
      load: async () => structuredClone(h.later),
      save: async (items) => { await h.beforeSaveLater(); h.later = structuredClone(items); await h.afterSaveLater(); },
      onReset: (fn) => { h.reset = () => { h.later = []; h.active = null; fn(); }; },
    },
  });
  h.session.onRecovered((e) => h.events.push(e));
  return h;
}

function loadModule(file: string, mocks: Record<string, Any>): Any {
  const js = ts.transpileModule(source(file), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText;
  const module = { exports: {} as Any };
  vm.runInNewContext(js, { module, exports: module.exports, console, Date, Promise, Error, JSON, setTimeout, clearTimeout, TextEncoder,
    require: (name: string) => { if (name in mocks) return mocks[name]; if (name === '../security/proofHash.ts') return { sha256Hex: testSha256Hex }; throw new Error('Unexpected import: ' + name); } });
  return module.exports;
}
function secureStore(data = new Map<string, string>()) {
  let gate: Promise<void> | null = null;
  let entered: (() => void) | null = null;
  const secure = {
    WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
    getItemAsync: async (k: string) => {
      const value = data.get(k) ?? null;
      if (k === 'vc.xamanPending' && gate) {
        const g = gate; gate = null;
        entered?.();
        await g;
      }
      return value;
    },
    setItemAsync: async (k: string, v: string) => { data.set(k, v); },
    deleteItemAsync: async (k: string) => { data.delete(k); },
  };
  const store = loadModule('src/storage/sessionStore.ts', { 'expo-secure-store': secure, '../security/seedGuard.ts': seedGuard, '../auth/xamanRecords.ts': xamanRecords });
  return {
    data, store,
    pauseNextActiveRead() {
      const g = deferred();
      const e = deferred();
      gate = g.promise;
      entered = () => e.resolve();
      return { entered: e.promise, release: () => g.resolve() };
    },
  };
}

function extract(file: string, name: string, occurrence = 0): string {
  const text = source(file);
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const found: string[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && n.name.getText(sf) === name && n.initializer) found.push('(' + n.initializer.getText(sf) + ')');
    else if (ts.isFunctionDeclaration(n) && n.name?.text === name) found.push('(' + (text.slice(n.getStart(sf), n.name.pos).includes('async') ? 'async ' : '') + 'function ' + n.name.text + text.slice(n.name.end, n.end) + ')');
    else if (name === 'useXamanRecovered' && ts.isCallExpression(n) && n.expression.getText(sf) === name) found.push('(' + n.arguments[0]!.getText(sf) + ')');
    ts.forEachChild(n, visit);
  };
  visit(sf);
  assert.ok(found[occurrence], file + ': ' + name + ' #' + occurrence);
  return found[occurrence]!;
}
function evaluate(code: string, context: Record<string, Any>): Any {
  const js = ts.transpileModule('result = ' + code, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  const c: Any = new Proxy(context, {
    has(target, key) { return key in target || !(key in globalThis); },
    get(target, key) {
      if (key === Symbol.unscopables) return undefined;
      if (key in target) return target[key as string];
      if (key in globalThis) return (globalThis as Any)[key];
      return undefined;
    },
    set(target, key, value) { target[key as string] = value; return true; },
  });
  vm.runInNewContext('with (scope) { ' + js + ' }', { scope: c });
  return context.result;
}

test('check-later storage retains unresolved records and removes only records past seven days', async () => {
  const h = harness(null);
  for (let n = 1; n <= 20; n++) {
    const r = rec(uuid(n));
    if (n === 3) r.expiresAt = new Date(h.time - 1).toISOString();
    await h.session.start(r, r.signUrl);
    h.time++;
    assert.equal((await h.session.tryCancel()).state, 'deferred');
  }
  assert.equal(h.later.length, 20);
  const next = rec(uuid(21));
  await assert.rejects(h.session.start(next, next.signUrl), (e: Any) => e.code === 'xaman_busy');
  assert.equal(h.later.length, 20);
  h.time += 7 * 24 * 60 * 60_000;
  await h.session.start(next, next.signUrl);
  assert.deepEqual(h.later, []);

  const { store, data } = secureStore();
  const old = Date.now() - 8 * 24 * 60 * 60_000;
  const legacy = Array.from({ length: 21 }, (_, i) => ({
    request: rec(uuid(i + 1)), attempts: 0, ...ownerA, savedAt: i === 0 ? old : Date.now(),
  }));
  await assert.rejects(store.saveXamanCheckLater(legacy), /xaman_busy/);
  assert.equal(data.has('vc.xamanCheckLater'), false);
  data.set('vc.xamanCheckLater', JSON.stringify(legacy));
  await store.saveXamanCheckLater([{ request: rec(uuid(30), 'portal', 'veripro-signin'), attempts: 0, savedAt: Date.now() }], 'veripro');
  const saved = JSON.parse(data.get('vc.xamanCheckLater')!) as DeferredRequest[];
  assert.equal(saved.length, 21);
  assert.equal(saved.some((item) => item.request.requestId === uuid(1)), false);
});

for (const signed of [true, false]) {
  test('payload expiry ' + (signed ? 'delivers a signed result until acknowledgement' : 'keeps an unsigned result until the server ends it'), async (t) => {
    const h = harness();
    assert.equal((await h.session.tryCancel()).state, 'deferred');
    let calls = 0;
    h.finish = async () => { calls++; return signed ? { pending: false, gift: {} } : { pending: true }; };
    h.time = Date.parse(h.later[0]!.request.expiresAt);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const p = h.session.checkLater();
    await settle();
    t.mock.timers.tick(20_000);
    await settle();
    await p;
    assert.equal(calls, signed ? 1 : 2);
    assert.equal(h.later.length, 1);
    assert.equal(h.events.length, signed ? 1 : 0);
    if (signed) {
      await h.session.acknowledge(UUID_A);
      assert.deepEqual(h.later, []);
    }
  });
}

for (const code of ['wrong_wallet', 'wrong_network', 'grant_wrong_owner']) {
  test('409 discards the permanently rejected check-later request and deletes it after acknowledgement: ' + code, async (t) => {
    const h = harness();
    await h.session.tryCancel();
    assert.equal(h.later.length, 1);
    h.finish = async () => { throw new ApiError(409, code); };
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const p = h.session.checkLater();
    await settle();
    t.mock.timers.tick(20_000);
    await settle();
    await p;
    assert.equal(h.later.length, 1);
    assert.equal(h.later[0]!.request.requestSecret, undefined);
    assert.equal(h.active, null);
    assert.equal(h.events.length, 1);
    assert.equal(h.events[0]!.discarded, 'error');
    assert.equal(h.events[0]!.reason, code);
    await h.session.acknowledge(UUID_A);
    assert.deepEqual(h.later, []);
  });
}

test('check-later records store account and role, and another account or role cannot recover them', async () => {
  for (const next of [{ accountId: 'account-b', role: 'donor' }, { accountId: 'account-a', role: 'vendor' }]) {
    const h = harness();
    await h.session.tryCancel();
    assert.equal(h.later[0]!.accountId, 'account-a');
    assert.equal(h.later[0]!.role, 'donor');

    let finishCalls = 0;
    const restored = createXamanSession({
      save: async () => {}, load: async () => null, clear: async () => {}, openUrl: async () => {},
      identity: () => next,
      finish: async () => { finishCalls++; return { pending: false }; },
      checkLater: { load: async () => structuredClone(h.later), save: async (items) => { h.later = structuredClone(items); } },
    });
    const events: RecoveredSignature[] = [];
    restored.onRecovered((e) => events.push(e));
    await restored.checkLater();
    assert.equal(finishCalls, 0);
    assert.equal(h.later.length, 1);
    assert.equal(h.later[0]!.accountId, 'account-a');
    assert.deepEqual(events, []);
  }
});

test('explicit sign-out clears Xaman requests while session expiry and restore preserve them', async () => {
  const data = new Map<string, string>();
  const { store } = secureStore(data);
  const { sessions } = loadModule('src/state/sessions.ts', { '../storage/sessionStore.ts': store });
  const seed = async (expiresAt = new Date(Date.now() + 60_000).toISOString()) => {
    await sessions.set('account', { token: 'token-a', expiresAt });
    data.set('vc.xamanPending', JSON.stringify(rec()));
    data.set('vc.xamanCheckLater', JSON.stringify([{ request: rec(UUID_B), attempts: 0, ...ownerA }]));
  };
  const empty = () => {
    assert.equal(data.has('vc.xamanPending'), false);
    assert.equal(data.has('vc.xamanCheckLater'), false);
  };
  await seed(); await sessions.clear(); empty();
  await seed(); await sessions.clearAccount(); empty();
  const retained = () => {
    assert.equal(data.has('vc.xamanPending'), true);
    assert.equal(data.has('vc.xamanCheckLater'), true);
  };
  await seed(new Date(Date.now() - 1).toISOString());
  assert.equal(sessions.account(), null); await settle(); retained();
  await seed(new Date(Date.now() - 1).toISOString());
  await sessions.restore(); retained();
});

test('every Companion and VeriPro sign-out, expiry, and role-switch path clears Xaman storage', async () => {
  const calls = [
    ['src/App.tsx', 'signOut', []],
    ['src/App.tsx', 'selectRole', ['vendor']],
    ['src/App.tsx', 'clearThisPhone', []],
    ['src/veripro/VeriProApp.tsx', 'signOut', []],
  ] as const;
  for (const [file, name, args] of calls) {
    const data = new Map<string, string>();
    const { store } = secureStore(data);
    data.set('vc.xamanPending', JSON.stringify(rec()));
    data.set('vc.xamanCheckLater', JSON.stringify([{ request: rec(UUID_B), attempts: 0, ...ownerA }]));
    const { sessions } = loadModule('src/state/sessions.ts', { '../storage/sessionStore.ts': store });
    await sessions.set('account', { token: 'token-a', expiresAt: new Date(Date.now() + 60_000).toISOString() });
    const context: Any = {
      ...store, sessions, role: 'charity', profile: null, session: { token: 'portal' }, accountId: 'account-a',
      lockVault() {}, appLock: { cleared() {} }, setMenuOpen() {}, clearRememberedProfile: async () => {},
      devicePush: { forget() {}, revokeOnSignOut: async () => {} },
      api: { logout: async () => {}, charityLogout: async () => {} },
      accountApi: { logout: async () => {} }, hardware: { disable: async () => {} }, deviceKey: { clear: async () => {} },
      onSession: async () => {}, persistProfile: async () => {},
      setPendingTap() {}, setFocusId() {}, setAccountId() {}, setProfile() {}, setServerIdentity() {},
      setRole() {}, setRoute() {}, setMsg() {}, signInRevision: { current: 0 },
      clearAllXamanRequests: store.clearAllXamanRequests,
      setReadAgreement() {},
      WALLET_PROOF_KEY: 'vc.veriproWalletProof',
      setProvenWallet(next: unknown) { assert.equal(next, null); void store.deleteItem('vc.veriproWalletProof'); },
      setRegisteredWithProof() {}, setAddress() {},
    };
    await evaluate(extract(file, name), context)(...args);
    await settle();
    assert.equal(data.has('vc.xamanCheckLater'), false, file + ' ' + name);
    assert.equal(data.has('vc.xamanPending'), false, file + ' ' + name);
  }

  const app = source('src/App.tsx');
  const appAst = ts.createSourceFile('App.tsx', app, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let body = '';
  const visitApp = (n: ts.Node) => {
    if (ts.isPropertyAssignment(n) && n.name.getText(appAst) === 'expired') body = n.initializer.getText(appAst);
    ts.forEachChild(n, visitApp);
  };
  visitApp(appAst);
  assert.ok(body);
  const data = new Map([['vc.xamanCheckLater', '[]'], ['vc.xamanPending', JSON.stringify(rec())]]);
  const { store } = secureStore(data);
  const { sessions } = loadModule('src/state/sessions.ts', { '../storage/sessionStore.ts': store });
  await evaluate('(' + body + ')', {
    ...store, sessions, lockVault() {}, setMenuOpen() {}, setServerIdentity() {}, setAccountId() {},
    setPendingTap() {}, setFocusId() {}, setRoute() {}, appLock: { cleared() {} },
  })();
  assert.equal(data.size, 2);
});

async function veriproRecovery(options: { session?: Any; stored?: string; newer?: boolean; changeDuringRead?: boolean } = {}) {
  const h = harness(rec(UUID_A, 'portal', 'veripro-signin'));
  h.owner = { accountId: null, role: 'veripro' };
  await h.session.tryCancel();
  h.finish = async () => ({ pending: false, session: { token: 'old-sign-in', expiresAt: new Date(Date.now() + 60_000).toISOString(), address: ADDRESS }, member: { id: 'm1' } });
  await h.session.checkLater();
  const event = h.events[0]!;
  assert.ok(event);
  if (options.newer) {
    const next = rec(UUID_B, 'portal', 'veripro-signin');
    await h.session.start(next, next.signUrl);
  }
  const delivered: Outcome[] = [];
  const currentSession = { current: options.session ?? null };
  const signInRevision = { current: 0 };
  const file = source('src/veripro/VeriProApp.tsx');
  const sf = ts.createSourceFile('VeriProApp.tsx', file, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let assignment = '';
  const visit = (n: ts.Node) => {
    if (ts.isBinaryExpression(n) && n.left.getText(sf) === 'recoverSignIn.current') assignment = n.right.getText(sf);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  assert.ok(assignment);
  const fn = evaluate('(' + assignment + ')', {
    xamanSession: h.session, currentSession, signInRevision, signingIn: { current: false }, mountedAccount: { current: true },
    onXamanCheckLaterReset: () => () => {},
    loadItem: async () => {
      if (options.changeDuringRead) signInRevision.current++;
      return options.stored ?? null;
    },
    onXamanOutcome: async (o: Outcome) => { delivered.push(o); },
    setMsg: () => {}, ApiError,
    api: { getMember: async (id: string) => ({ member: { id } }) },
  });
  await fn(event);
  return delivered;
}

test('VeriPro recovery applies a sign-in only when no session or newer request exists', async () => {
  assert.equal((await veriproRecovery()).length, 1);
  assert.deepEqual(await veriproRecovery({ session: { token: 'newer' } }), []);
  assert.deepEqual(await veriproRecovery({ stored: '{"token":"newer"}' }), []);
  assert.deepEqual(await veriproRecovery({ newer: true }), []);
  assert.deepEqual(await veriproRecovery({ changeDuringRead: true }), []);
});

test('reset during recovered persistence never delivers the old signature', async () => {
  const h = harness();
  await h.session.tryCancel();
  const gate = deferred();
  const entered = deferred();
  h.afterSaveLater = async () => { h.afterSaveLater = async () => {}; entered.resolve(); await gate.promise; };
  h.finish = async () => ({ pending: false, linked: true });
  const checking = h.session.checkLater();
  await entered.promise;
  h.reset();
  h.active = rec(UUID_B);
  gate.resolve();
  await checking;
  await settle();
  assert.deepEqual(h.events, []);
  assert.equal(h.active?.requestId, UUID_B);
});

for (const mode of ['tryCancel', 'cancel'] as const) {
  test('reset during ' + mode + ' does not restore the previous account request', async () => {
    const h = harness();
    const gate = deferred();
    const entered = deferred();
    h.beforeSaveLater = async () => { h.beforeSaveLater = async () => {}; entered.resolve(); await gate.promise; };
    const p: Promise<Any> = mode === 'tryCancel' ? h.session.tryCancel() : h.session.cancel();
    await entered.promise;
    // Simulate the serialized production store rejecting a write from an earlier generation.
    h.beforeSaveLater = async () => {};
    h.reset();
    const newer = rec(UUID_B);
    h.active = newer;
    gate.resolve();
    const out = await p;
    if (mode === 'tryCancel') assert.equal(out.state, 'none');
    assert.equal(h.active?.requestId, UUID_B);
    assert.deepEqual(h.events, []);
  });

  test('reset before ' + mode + ' stores anything prevents saving the old request', async () => {
    const h = harness();
    const gate = deferred();
    const entered = deferred();
    h.finish = async () => { entered.resolve(); await gate.promise; return { pending: true }; };
    if (mode === 'tryCancel') {
      const p = h.session.tryCancel();
      await entered.promise;
      h.reset();
      h.active = rec(UUID_B);
      gate.resolve();
      assert.equal((await p).state, 'none');
    } else {
      const p = h.session.cancel();
      h.reset();
      h.active = rec(UUID_B);
      await p;
    }
    assert.deepEqual(h.later, []);
    assert.equal(h.active?.requestId, UUID_B);
  });
}

test('SecureStore compare-and-delete serializes a new save so an older request cannot delete it', async () => {
  const data = new Map([['vc.xamanPending', JSON.stringify(rec(UUID_A))]]);
  const s = secureStore(data);
  const paused = s.pauseNextActiveRead();
  const deleting = s.store.clearXamanPending(UUID_A);
  await paused.entered;
  const saving = s.store.saveItem('vc.xamanPending', JSON.stringify(rec(UUID_B)));
  paused.release();
  await Promise.all([deleting, saving]);
  assert.equal(JSON.parse(data.get('vc.xamanPending')!).requestId, UUID_B);
  await s.store.clearXamanPending(UUID_A);
  assert.equal(JSON.parse(data.get('vc.xamanPending')!).requestId, UUID_B);
  await s.store.clearXamanPending(UUID_B);
  assert.equal(data.has('vc.xamanPending'), false);
});

test('cancelling a step-up request defers it; dismissing recovery step-up prompts only once per launch', async () => {
  const h = harness(rec(uuid(101), 'decision', 'charity-confirm'));

  h.finish = async () => { throw new ApiError(403, 'step_up_required'); };
  assert.equal((await h.session.tryCancel()).state, 'deferred');
  assert.equal(h.later[0]!.request.requestSecret, 'a'.repeat(64));
  let prompts = 0;
  h.stepUp = async () => { prompts++; return false; };
  await h.session.checkLater();
  assert.equal(prompts, 1);
  assert.equal(h.later.length, 1);
  h.stepUp = async () => {
    prompts++;
    h.finish = async () => ({ pending: false, confirmed: true });
    return true;
  };
  await h.session.checkLater();
  assert.equal(prompts, 1);
  assert.equal(h.later.length, 1);
  assert.deepEqual(h.events, []);

  h.finish = async () => ({ pending: false, confirmed: true });
  await h.session.checkLater();
  assert.equal(h.later.length, 1);
  assert.equal(h.events.length, 1);
  await h.session.acknowledge(uuid(101));
  assert.deepEqual(h.later, []);
  const recovered = h.events[0] as RecoveredSignature | undefined;
  assert.equal(recovered?.request.ctx.screen, 'charity-confirm');
});

test('a dismissed deferred step-up remains after payload expiry until the server reports expiry', async () => {
  const h = harness(rec(uuid(102), 'decision', 'charity-confirm'));
  h.finish = async () => { throw new ApiError(403, 'step_up_required'); };
  h.stepUp = async () => false;
  await h.session.tryCancel();
  await h.session.checkLater();
  assert.equal(h.later.length, 1);
  h.time = Date.parse(h.later[0]!.request.expiresAt) + 1;
  await h.session.checkLater();
  assert.equal(h.later.length, 1);
  h.finish = async () => { throw new ApiError(410, 'signature_expired'); };
  await h.session.checkLater();
  assert.equal(h.events[0]?.discarded, 'expired');
  assert.equal(h.events[0]?.reason, 'signature_expired');
  assert.equal(h.later.length, 1);
  await h.session.acknowledge(uuid(102));
  assert.deepEqual(h.later, []);
});

interface ScreenCase {
  name: string; file: string; run: string; recovery: number;
  kind: PendingRequest['kind']; screen: string; args?: Any[];
  success: (state: Record<string, Any>) => void;
}
const screenCases: ScreenCase[] = [
  { name: 'VendorOrders', file: 'src/screens/vendor/VendorOrders.tsx', run: 'link', recovery: 0, kind: 'link', screen: 'vendor-orders',
    success: (s) => { assert.equal(s.address, ADDRESS); assert.equal(s.saved, ADDRESS); } },
  { name: 'Settings', file: 'src/screens/SettingsScreen.tsx', run: 'link', recovery: 0, kind: 'link', screen: 'settings',
    success: (s) => { assert.equal(s.msg.text, 'Your signing account is connected.'); assert.equal(s.panel, 'home'); } },
  { name: 'DonorHome link', file: 'src/screens/donor/DonorHome.tsx', run: 'linkWallet', recovery: 0, kind: 'link', screen: 'donor-needs',
    success: (s) => assert.equal(s.note, 'Signing account connected.') },
  { name: 'DonorHome gift', file: 'src/screens/donor/DonorHome.tsx', run: 'give', recovery: 0, kind: 'gift', screen: 'donor-needs',
    args: [{ id: 'item-1', releaseKeys: { vendor: 'v', charity: 'c' }, vendor: { address: 'vendor' }, destinationTag: 1, totalDrops: '10' }],
    success: (s) => { assert.equal(s.note, 'Your gift is locked.'); assert.equal(s.chosen, null); assert.equal(s.giftsLoaded, 1); } },
  { name: 'ProofWorkspace', file: 'src/screens/vendor/ProofWorkspace.tsx', run: 'send', recovery: 0, kind: 'proof', screen: 'vendor-proof',
    success: (s) => assert.equal(s.sent, 1) },
  { name: 'ConfirmWorkspace', file: 'src/screens/charity/ConfirmWorkspace.tsx', run: 'confirm', recovery: 0, kind: 'decision', screen: 'charity-confirm',
    success: (s) => assert.equal(s.confirmed, 1) },
  { name: 'ConfirmWorkspace dispute', file: 'src/screens/charity/ConfirmWorkspace.tsx', run: 'report', recovery: 0, kind: 'decision', screen: 'charity-dispute',
    success: (s) => assert.equal(s.msg.text, 'Reported. The gift is paused; the donor can get a refund after the refund date.') },
  { name: 'VeriPro proof link', file: 'src/veripro/VeriProApp.tsx', run: 'linkMine', recovery: 0, kind: 'link', screen: 'veripro-proof',
    success: (s) => { assert.equal(s.gate, 'none'); assert.equal(s.msg.text, 'Linked. Tap Send proof again.'); } },
];

for (const c of screenCases) {
  test(c.name + ': deferred signing never renders as cancelled, and recovery runs the screen success path', async () => {
    const state: Record<string, Any> = { messages: [] as Any[] };
    const set = (key: string) => (value: Any) => { state[key] = value; };
    const message = (key: string) => (value: Any) => { state[key] = value; state.messages.push(value); };
    let request: PendingRequest | null = null;
    const signer = {
      confirmItsYou: async () => true,
      sign: async (input: Any) => {
        const info = input.start ? await input.start() : null;
        request = { ...rec(UUID_A, input.kind, input.ctx.screen), ctx: input.ctx };
        void info;
        return { state: 'deferred' };
      },
    };
    const started = { requestId: UUID_A, challengeId: UUID_A, requestSecret: 'a'.repeat(64), expiresAt: new Date(Date.now() + 300_000).toISOString(), xaman: { signUrl: 'https://xumm.app/sign/' + UUID_A } };
    const api: Any = {
      linkChallenge: async () => started, linkChallengeDiscover: async () => started,
      startDonorGift: async () => ({
        gift: { id: UUID_A, heldUntil: started.expiresAt }, requestSecret: started.requestSecret, xaman: started.xaman,
        unsignedTx: { TransactionType: 'EscrowCreate', Condition: 'condition', Destination: 'vendor', DestinationTag: 1, Amount: '10', Account: ADDRESS },
      }),
      submitProof: async () => started, decideDelivery: async () => started,
    };
    state.chosen = { id: 'item-1' };
    const context: Any = {
      api, accountApi: api, signer, linkAccount, ApiError,
      setBusy: set('busy'), setLinking: set('linking'), setMsg: message('msg'), setErr: message('err'),
      setNote: message('note'), setNoteKind: set('noteKind'), setAddress: set('address'), setDraft: set('draft'),
      setPanel: set('panel'), setChosen: (v: Any) => { state.chosen = typeof v === 'function' ? v(state.chosen) : v; }, setGate: set('gate'),
      run: (fn: () => Promise<unknown>) => fn(), refresh: async () => {},
      loadAccount: async () => ADDRESS, loadNeeds: async () => {}, loadGifts: async () => { state.giftsLoaded = (state.giftsLoaded ?? 0) + 1; },
      saveItem: async (_: string, value: string) => { state.saved = value; },
      plain: (code: string) => code, say: () => 'error',
      linked: ADDRESS, hasPasskey: true, network: 'testnet', pq: false,
      ReleaseKit: { createVerifiedReleaseKit: async () => ({ condition: 'condition', sealedEnvelope: {}, oracleShares: [] }) },
      ready: true, currentFix: async () => ({}), getCurrentLocation: async () => ({}), currentLocation: async () => ({}),
      getLocation: async () => ({}), readLocation: async () => ({}),
      buildLocationBlock: () => ({}), clearPrivate() {}, consentAt: 'now', gps: {}, fix: {}, photoMeta: {},
      items: [], daysAgo: 0, problem: null, currentDeliveredIso: () => new Date().toISOString(), hasDeliveryDetails: false, detailsJson: '', evidenceProblem: () => null, gift: { gift: { escrowId: 'item-1' } },
      proof: { id: 'item-1' }, reason: 'reason',
      onSent: () => { state.sent = (state.sent ?? 0) + 1; },
      onConfirmed: () => { state.confirmed = (state.confirmed ?? 0) + 1; },
      onBack() {}, setTimeout: () => 0,
      session: { address: ADDRESS },
      recoveredLink: (e: RecoveredSignature) => !e.discarded ? (e.result as Any)?.account?.address ?? null : null,
    };
    // Supply location helpers used by the actual confirmation handler.
    for (const name of ['captureLocation', 'currentGps', 'readCurrentLocation', 'getLocationForConfirmation']) context[name] = async () => ({});
    await evaluate(extract(c.file, c.run), context)(...(c.args ?? []));
    assert.ok(request, c.name + ' started signing');
    const rendered = state.messages.filter((m: Any) => m != null).map((m: Any) => typeof m === 'string' ? m : m.text).join(' | ');
    assert.doesNotMatch(rendered, /cancel|Nothing was sent|not signed|Start again/i, c.name + ': ' + rendered);

    const recovery = evaluate(extract(c.file, 'useXamanRecovered', c.recovery), context);
    const req = request as PendingRequest | null;
    const unrelated = await recovery({ request: { ...req!, ctx: { screen: 'another-screen', id: 'item-1' } }, result: { account: { address: ADDRESS } } });
    assert.equal(unrelated, false);
    assert.equal(await recovery({ request: req, result: { account: { address: ADDRESS } } }), true);
    c.success(state);
    if (c.name === 'DonorHome gift') {
      state.chosen = { id: 'another-need' };
      assert.equal(await recovery({ request: req, result: {} }), true);
      assert.deepEqual(state.chosen, { id: 'another-need' });
    }
  });
}

test('VeriPro sign-in closes silently for a deferred request and never replaces its message with cancelled', async () => {
  const text = source('src/veripro/VeriProApp.tsx');
  const ast = ts.createSourceFile('VeriProApp.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let handlerText = '';
  const visit = (n: ts.Node) => {
    if (ts.isJsxAttribute(n) && n.name.getText(ast) === 'onCancel' && n.initializer && ts.isJsxExpression(n.initializer) && n.initializer.expression) {
      handlerText = n.initializer.expression.getText(ast);
    }
    ts.forEachChild(n, visit);
  };
  visit(ast);
  assert.ok(handlerText);
  const previous = { kind: 'info', text: 'Approve the sign-in in Xaman, then come back here.' };
  let message: Any = previous;
  let sheet: Any = {};
  const handler = evaluate('(' + handlerText + ')', {
    cancellingRef: { current: false }, xamanSession: { tryCancel: async () => ({ state: 'deferred', requestId: UUID_A }) },
    setChecking() {}, setSheetStatus() {}, setSheet: (v: Any) => { sheet = v; }, setMsg: (v: Any) => { message = v; },
  });
  handler();
  await settle();
  assert.equal(sheet, null);
  assert.equal(message, previous);
  assert.equal((await veriproRecovery()).length, 1);
});

for (const mode of ['tryCancel', 'cancel', 'recover'] as const) {
  test('SecureStore sign-out during ' + mode + ' leaves no stored request and delivers nothing', async () => {
    const data = new Map<string, string>();
    const { store } = secureStore(data);
    await store.saveItem('vc.xamanPending', JSON.stringify(rec()));
    const gate = deferred();
    const entered = deferred();
    let pause = mode !== 'recover';
    let signed = false;
    const events: RecoveredSignature[] = [];
    const s = createXamanSession({
      save: (r) => store.saveItem('vc.xamanPending', JSON.stringify(r)),
      load: async () => { const v = await store.loadItem('vc.xamanPending'); return v ? JSON.parse(v) : null; },
      clear: () => store.deleteItem('vc.xamanPending'),
      clearIf: (id) => store.clearXamanPending(id),
      identity: () => ownerA,
      openUrl: async () => {},
      finish: async () => signed ? { pending: false, gift: {} } : { pending: true },
      checkLater: {
        load: () => store.loadXamanCheckLater(),
        save: async (items: DeferredRequest[]) => {
          const write = store.saveXamanCheckLater(items);
          if (pause) { pause = false; entered.resolve(); await gate.promise; }
          await write;
        },
        onReset: (fn) => { store.onXamanCheckLaterReset(fn); },
      },
    });
    s.onRecovered((e) => events.push(e));
    let operation: Promise<Any>;
    if (mode === 'recover') {
      await s.tryCancel();
      signed = true;
      pause = true;
      operation = s.checkLater();
    } else operation = mode === 'tryCancel' ? s.tryCancel() : s.cancel();
    await entered.promise;
    await store.clearAllXamanRequests();
    await store.saveItem('vc.xamanPending', JSON.stringify(rec(UUID_B)));
    gate.resolve();
    await operation;
    await settle();
    assert.equal(data.has('vc.xamanCheckLater'), false);
    assert.equal(JSON.parse(data.get('vc.xamanPending')!).requestId, UUID_B);
    assert.deepEqual(events, []);
  });
}

test('SignerProvider routes recovery to its screen without adding a layout wrapper or banner', async () => {
  const signer = source('src/flows/signer.tsx');
  assert.doesNotMatch(signer, /<View\b|setRecovered/);
  assert.match(signer, /<XamanStepUpContext\.Provider/);
});
