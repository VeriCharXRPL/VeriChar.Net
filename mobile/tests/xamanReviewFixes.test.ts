import { sha256Hex as testSha256Hex } from '../src/security/proofHash.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import * as sessionModule from '../src/auth/xamanSession.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import type { Outcome, PendingRequest } from '../src/auth/xamanSession.ts';
import { UUID_A, UUID_B } from './helpers.ts';

// The passkey module and the app lock import the shared prompt tracker; load the real one in the sandbox.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function loadCredentialOperation(): any {
  const m = { exports: {} as any };
  const code = ts.transpileModule(readFileSync(new URL('../src/auth/credentialOperation.ts', import.meta.url).pathname, 'utf8'), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  vm.runInNewContext(code, { module: m, exports: m.exports, process, setTimeout, clearTimeout, Date });
  return m.exports;
}


const mobile = join(import.meta.dirname, '..');
const require = createRequire(import.meta.url);
// The component harness executes TSX with mocked React and collects rendered elements.
type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const tick = () => new Promise<void>((resolve) => setImmediate(resolve));
async function settle() { for (let i = 0; i < 8; i++) await tick(); }

function loadTsx(file: string, mocks: Record<string, Any>): Any {
  const source = readFileSync(join(mobile, file), 'utf8');
  const js = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
  }).outputText;
  const module = { exports: {} as Any };
  const context = { module, exports: module.exports, console, TextEncoder, setTimeout, clearTimeout, Date, crypto, btoa, atob, Uint8Array, Error, Promise,
    require: (name: string) => {
      if (name === './credentialOperation.ts') return loadCredentialOperation(); if (name in mocks) return mocks[name]; if (name === '../security/proofHash.ts') return { sha256Hex: testSha256Hex };
      throw new Error('Unexpected import: ' + name);
    } };
  vm.runInNewContext(js, context, { filename: file });
  return module.exports;
}

function elementFind(node: Any, type: Any): Any {
  if (!node || typeof node !== 'object') return null;
  if (Array.isArray(node)) {
    for (const n of node) { const found = elementFind(n, type); if (found) return found; }
    return null;
  }
  if (node.type === type) return node;
  return elementFind(node.props?.children, type);
}

const record = (id = UUID_A): PendingRequest => ({
  kind: 'link', requestId: id, requestSecret: 'a'.repeat(64),
  expiresAt: new Date(Date.now() + 300_000).toISOString(), ctx: { screen: 'vendor-orders' },
  signUrl: 'https://xumm.app/sign/' + id,
});

function mount(storage: Map<string, string>, answer: () => Promise<Any>, realReturn = false) {
  const hooks: Any[] = [];
  let index = 0;
  let mounted = false;
  const effects: (() => void)[] = [];
  const cleanups: (() => void)[] = [];
  const XamanSheet = () => null;
  const StepUpSheet = () => null;
  const Ctx = { Provider: Symbol('Provider') };
  const react = {
    createContext: () => Ctx,
    useRef: (v: Any) => { const i = index++; if (!(i in hooks)) hooks[i] = { current: v }; return hooks[i]; },
    useState: (v: Any) => {
      const i = index++;
      if (!(i in hooks)) hooks[i] = typeof v === 'function' ? v() : v;
      return [hooks[i], (next: Any) => { hooks[i] = typeof next === 'function' ? next(hooks[i]) : next; }];
    },
    useContext: () => false,
    useEffect: (fn: Any) => { index++; if (!mounted) effects.push(fn); },
  };
  return build();

  function build() {
    hooks.length = 0;
    const memo = (fn: Any, deps: Any[]) => {
      const i = index++;
      const old = hooks[i];
      if (old && deps.every((d, j) => Object.is(d, old.deps[j]))) return old.value;
      const value = fn();
      hooks[i] = { value, deps };
      return value;
    };
    const callback = (fn: Any, deps: Any[]) => memo(() => fn, deps);
    const hooksApi = { ...react, useMemo: memo, useCallback: callback };
    let returned: ((o: Outcome) => void) | null = null;
    const jsx = (type: Any, props: Any) => ({ type, props });
    const api = { linkFinish: answer, finishVendorSignature: answer, charityXamanFinalize: answer, finishCharitySignature: answer, finishDonorGift: answer, signInFinish: answer };
    const appListeners = new Set<(s: string) => void>();
    const actualReturn = realReturn ? loadTsx('src/auth/useXamanReturn.ts', {
      react: hooksApi,
      'react-native': { AppState: { addEventListener: (_: string, fn: (s: string) => void) => {
        appListeners.add(fn);
        return { remove: () => appListeners.delete(fn) };
      } } },
      'expo-linking': { getInitialURL: async () => null, addEventListener: () => ({ remove() {} }) },
      './xamanSession.ts': sessionModule,
    }) : null;
    const Note = () => null;
    const realStore = loadTsx('src/storage/sessionStore.ts', {
      'expo-secure-store': {
        WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
        getItemAsync: async (k: string) => storage.get(k) ?? null,
        setItemAsync: async (k: string, v: string) => { storage.set(k, v); },
        deleteItemAsync: async (k: string) => { storage.delete(k); },
      },
      '../security/seedGuard.ts': seedGuard, '../auth/xamanRecords.ts': xamanRecords,
    });
    const mod = loadTsx('src/flows/signer.tsx', {
      react: hooksApi,
      'react-native': { View: 'View', AppState: { addEventListener: (_: string, fn: (s: string) => void) => {
        appListeners.add(fn); return { remove: () => appListeners.delete(fn) };
      } } },
      '../ui/kit.tsx': { Note, Button: () => null },
      '../ui/theme.ts': { theme: { bg: '#08182e', space: { side: 16 } } },
      'react/jsx-runtime': { jsx, jsxs: jsx, Fragment: 'fragment' },
      '../screens/LockScreen.tsx': { AppLockedContext: {} },
      '../auth/xamanSession.ts': sessionModule,
      '../auth/useXamanReturn.ts': { useXamanReturn: (s: Any, cb: Any, enabled: boolean, locked: boolean) => {
        returned = cb;
        if (actualReturn) actualReturn.useXamanReturn(s, cb, enabled, locked);
      } },
      '../sheets/XamanSheet.tsx': { XamanSheet },
      '../sheets/StepUpSheet.tsx': { StepUpSheet },
      '../storage/sessionStore.ts': realStore,
      '../state/sessions.ts': { sessions: {} },
      '../platform/device.ts': { openUrl: async () => {} },
    });
    const props = { api, accountId: 'account-a' as string | null, role: 'donor', hardware: null, children: null as Any };
    const render = () => { index = 0; return mod.SignerProvider(props); };
    let tree = render();
    mounted = true;
    for (const e of effects) { const c = e() as Any; if (typeof c === 'function') cleanups.push(c); }
    let events: sessionModule.RecoveredSignature[] = [];
    return {
      sheet: () => { tree = render(); return elementFind(tree, XamanSheet).props; },
      stepUp: () => { tree = render(); return elementFind(tree, StepUpSheet).props; },
      signer: () => { tree = render(); return tree.props.value; },
      tree: () => { tree = render(); return tree; },
      store: realStore,
      changeIdentity: (accountId: string | null, role: string) => {
        props.accountId = accountId; props.role = role;
        // The lightweight renderer only runs mount effects; invoke the provider's identity effect on demand.
        return render();
      },
      emit: async (o: Outcome) => { returned?.(o); await settle(); },
      recovered: () => events,
      listen: () => {
        tree = render();
        tree.props.value.subscribeRecovered((e: sessionModule.RecoveredSignature) => {
          events.push(e);
          return true;
        });
      },
      notice: () => { tree = render(); assert.equal(elementFind(tree, Note), null); return events.length ? events[events.length - 1]!.request.kind : null; },
      foreground: async () => { for (const fn of appListeners) fn('active'); await settle(); },
      unmount: () => { for (const c of cleanups) c(); },
    };
  }
}

const cases: { name: string; answer: () => Promise<Any> }[] = [
  { name: 'network error', answer: async () => { throw new TypeError('Network request failed'); } },
  { name: '429 busy', answer: async () => { throw new ApiError(429, 'rate_limited'); } },
  { name: '503 busy', answer: async () => { throw new ApiError(503, 'xaman_unavailable'); } },
  { name: '401 expired session', answer: async () => { throw new ApiError(401, 'unauthorized'); } },
  { name: 'resolved but pending', answer: async () => ({ pending: true, payloadResolved: true }) },
];

for (const c of cases) {
  for (const boot of [false, true]) {
    test('Cancel closes the sheet and keeps unknown requests quietly: ' + c.name + (boot ? ' (restored after app kill)' : ''), async () => {
      const storage = new Map<string, string>();
      let calls = 0;
      const answer = async () => { calls++; return c.answer(); };
      if (boot) storage.set('vc.xamanPending', JSON.stringify(record()));
      const app = mount(storage, answer);
      await settle();
      let result: Promise<Any> | null = null;
      if (!boot) {
        const rec = record();
        result = app.signer().sign({ kind: 'link', purpose: 'Confirm in Xaman.', ctx: rec.ctx, start: async () => ({ requestId: rec.requestId, requestSecret: rec.requestSecret, signUrl: rec.signUrl, expiresAt: rec.expiresAt }) });
        await settle();
      }
      assert.equal(app.sheet().visible, true);
      assert.equal(storage.has('vc.xamanPending'), true);
      const before = calls;
      app.sheet().onCancel();
      await settle();
      assert.ok(calls > before, 'Cancel checks the server status first');
      assert.equal(app.sheet().visible, false);
      assert.equal(storage.has('vc.xamanPending'), false);
      const quiet = JSON.parse(storage.get('vc.xamanCheckLater')!);
      assert.equal(quiet[0].request.requestId, UUID_A);
      assert.equal(quiet[0].request.requestSecret, 'a'.repeat(64));

      // A late return/poll must not restore the dismissed sheet.
      await app.emit({ state: 'pending', payloadResolved: true });
      assert.equal(app.sheet().visible, false);

      if (result) assert.deepEqual(JSON.parse(JSON.stringify(await result)), { state: 'deferred' });
      app.unmount();

      const rebooted = mount(storage, answer);
      await settle();
      assert.equal(rebooted.sheet().visible, false, 'next app start does not restore a cancelled request');

      // The person can start again.
      const next = record(UUID_B);
      void rebooted.signer().sign({ kind: 'link', purpose: 'Confirm in Xaman.', ctx: next.ctx, start: async () => ({ requestId: next.requestId, requestSecret: next.requestSecret, signUrl: next.signUrl, expiresAt: next.expiresAt }) });
      await settle();
      assert.equal(rebooted.sheet().visible, true);
      assert.equal(JSON.parse(storage.get('vc.xamanPending')!).requestId, UUID_B);
      rebooted.unmount();
    });
  }
}

test('Cancel finishes a request that was already signed, including after a restart', async () => {
  const storage = new Map([['vc.xamanPending', JSON.stringify(record())]]);
  let signed = false;
  const app = mount(storage, async () => signed ? { pending: false, linked: true } : { pending: true });
  await settle();
  signed = true;
  app.sheet().onCancel();
  await settle();
  assert.equal(app.sheet().visible, false);
  assert.equal(storage.size, 0);

  const active = mount(storage, async () => ({ pending: false, linked: true }));
  await settle();
  const rec = record();
  const result = active.signer().sign({ kind: 'link', purpose: 'Confirm in Xaman.', ctx: rec.ctx, start: async () => ({ requestId: rec.requestId, requestSecret: rec.requestSecret, signUrl: rec.signUrl, expiresAt: rec.expiresAt }) });
  await settle();
  active.sheet().onCancel();
  const out = await result;
  assert.equal(out.state, 'done');
  app.unmount(); active.unmount();
});

test('a second Cancel press dismisses a hung status check, and its late response cannot clear a new request', async () => {
  let stored: PendingRequest | null = record();
  let release!: (v: Any) => void;
  const s = sessionModule.createXamanSession({
    save: async (r) => { stored = r; },
    load: async () => stored,
    clear: async () => { stored = null; },
    openUrl: async () => {},
    finish: () => new Promise((resolve) => { release = resolve; }),
  });
  const first = s.tryCancel();
  await settle();
  const second = s.tryCancel();
  assert.equal((await first).state, 'deferred');
  assert.equal((await second).state, 'deferred');
  assert.equal(stored, null);
  const next = record(UUID_B);
  await s.start(next, next.signUrl);
  release({ pending: false, linked: true });
  await settle();
  assert.equal((await s.load())?.requestId, UUID_B);
});

test('a hung status check times out and clears the request', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let stored: PendingRequest | null = record();
  const s = sessionModule.createXamanSession({
    save: async (r) => { stored = r; },
    load: async () => stored,
    clear: async () => { stored = null; },
    openUrl: async () => {},
    finish: () => new Promise(() => {}),
  });
  const p = s.tryCancel();
  await settle();
  t.mock.timers.tick(sessionModule.CANCEL_CHECK_MS);
  assert.equal((await p).state, 'deferred');
  assert.equal(stored, null);
});

test('a failed storage delete is retried; a persistently failing delete does not restore the request in this session', async () => {
  let stored: PendingRequest | null = record();
  let failures = 1;
  const deps = {
    save: async (r: PendingRequest) => { stored = r; },
    load: async () => stored,
    clear: async () => { if (failures-- > 0) throw new Error('SecureStore'); stored = null; },
    openUrl: async () => {},
    finish: async () => { throw new TypeError('offline'); },
  };
  const s = sessionModule.createXamanSession(deps);
  assert.equal((await s.tryCancel()).state, 'deferred');
  assert.equal(stored, null);

  stored = record(UUID_B);
  failures = 100;
  const again = sessionModule.createXamanSession(deps);
  assert.equal((await again.tryCancel()).state, 'deferred');
  assert.equal(await again.load(), null);
});

for (const c of [...cases, { name: 'signed', answer: async () => ({ pending: false, session: { token: 't' }, member: {} }) }]) {
  test('VeriPro Cancel/Back closes the sheet: ' + c.name, async () => {
    let stored: PendingRequest | null = { ...record(), kind: 'portal' };
    const xamanSession = sessionModule.createXamanSession({
      save: async (r) => { stored = r; },
      load: async () => stored,
      clear: async () => { stored = null; },
      openUrl: async () => {},
      finish: c.answer,
    });
    const source = readFileSync(join(mobile, 'src/veripro/VeriProApp.tsx'), 'utf8');
    const sheetStart = source.indexOf('<XamanSheet');
    const start = source.indexOf('onCancel={() => {', sheetStart);
    const end = source.indexOf('\n        }}\n', start);
    assert.ok(start >= 0 && end > start);
    const body = source.slice(start + 'onCancel={'.length, end) + '\n        }';
    let sheet: Any = { signUrl: 'x' };
    let message: Any = null;
    const delivered: Outcome[] = [];
    const context: Any = {
      cancellingRef: { current: false }, xamanSession, outcomeCopy: sessionModule.outcomeCopy,
      setChecking: () => {}, setSheetStatus: () => {},
      setSheet: (v: Any) => { sheet = v; },
      setMsg: (v: Any) => { message = v; },
      onXamanOutcome: async (o: Outcome) => { delivered.push(o); sheet = null; },
      deliverXamanOutcome: async (o: Outcome) => { delivered.push(o); sheet = null; },
    };
    const js = ts.transpileModule('handler = ' + body, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
    vm.runInNewContext(js, context);
    context.handler();
    await settle();
    assert.equal(sheet, null);
    assert.equal(stored, null);
    if (c.name === 'signed') assert.equal(delivered[0]?.state, 'done');
    else assert.equal(message, null);
    assert.equal(context.cancellingRef.current, false);
  });
}

test('Android Xaman visibility: the Expo plugin adds an idempotent xumm VIEW query and preserves existing queries', () => {
  const plugin = require(join(mobile, 'plugins/withXamanQueries.js'));
  const https = { action: [{ $: { 'android:name': 'android.intent.action.VIEW' } }], category: [{ $: { 'android:name': 'android.intent.category.BROWSABLE' } }], data: [{ $: { 'android:scheme': 'https' } }] };
  let cfg: Any = plugin({ name: 'VeriChar', slug: 'verichar', _internal: {} });
  cfg.modResults = { manifest: { $: {}, queries: [{ intent: [https] }] } };
  return (async () => {
    const action = cfg.mods.android.manifest;
    const first = await action(cfg);
    const second = await action(first);
    const intents = second.modResults.manifest.queries[0].intent;
    assert.equal(intents.length, 2);
    assert.deepEqual(intents[0], https);
    assert.deepEqual(intents[1], {
      action: [{ $: { 'android:name': 'android.intent.action.VIEW' } }],
      data: [{ $: { 'android:scheme': 'xumm' } }],
    });
    const app = readFileSync(join(mobile, 'app.config.ts'), 'utf8');
    assert.ok(app.includes("'./plugins/withXamanQueries.js'"));
    const device = readFileSync(join(mobile, 'src/platform/device.ts'), 'utf8');
    assert.match(device, /Linking\.openURL\(url\)/);
    assert.doesNotMatch(device, /canOpenURL/);
  })();
});

const cancellationErrors: [string, Error][] = [
  ['Android', Object.assign(new Error('UserCancelled'), { code: 'Passkey Create' })],
  ['iOS', Object.assign(new Error('The operation was cancelled.'), { code: 'ERR_USER_CANCELLED' })],
  ['WebAuthn not allowed', Object.assign(new Error('The request is not allowed.'), { name: 'NotAllowedError' })],
  ['WebAuthn abort', Object.assign(new Error('Aborted'), { name: 'AbortError' })],
];
const otherErrors: [string, Error][] = [
  ['cancellable transaction failure', Object.assign(new Error('Cancellable credential provider failed'), { code: 'Passkey Create' })],
  ['network cancellation message', new Error('Connection cancel timeout')],
  ['interrupted', Object.assign(new Error('Interrupted'), { code: 'Passkey Create' })],
  ['unknown', Object.assign(new Error('Unable to cancel previous request'), { code: 'ERR_UNKNOWN' })],
];

async function passkeyAttempt(errors: Error[], withVault: boolean) {
  let attempts = 0;
  const mod = loadTsx('src/auth/passkeys.ts', {
    'react-native': { Platform: { OS: 'android' } },
    'expo-constants': { __esModule: true, default: { expoConfig: { extra: { variant: 'production' } } } },
    'react-native-passkeys': {
      isSupported: () => true,
      create: async () => { const e = errors[attempts++]; throw e ?? errors[0]; },
      get: async () => null,
    },
    '../api/client.ts': { ApiError },
    '../ui/copy.ts': { plain: (s: string) => s },
    '../crypto/shared/keyVault.js': { __esModule: true, default: { wipe: () => {} } },
  });
  const api = {
    passkeyRegisterOptions: async () => ({
      challengeId: 'c',
      publicKey: { challenge: 'abc', rp: { id: 'verichar.net' }, user: { id: 'u' }, pubKeyCredParams: [], authenticatorSelection: {} },
    }),
  };
  const vault = withVault ? { record: {}, vaultVersion: 1, dek: new Uint8Array(32) } : null;
  const result = await mod.addAccountPasskey(api, vault);
  return { result, attempts };
}

for (const [name, error] of cancellationErrors) {
  test('passkey cancellation uses the platform code: ' + name, async () => {
    const out = await passkeyAttempt([error], true);
    assert.equal(out.result.message, 'The passkey prompt was cancelled.');
    assert.equal(out.attempts, 1, 'a real cancellation does not reopen the prompt');
  });
}
for (const [name, error] of otherErrors) {
  test('passkey error is not reported as cancellation: ' + name, async () => {
    const out = await passkeyAttempt([error], false);
    assert.equal(out.result.message, 'Could not add a passkey. Try again.');
    const retry = await passkeyAttempt([error, error], true);
    assert.equal(retry.attempts, 1, 'a failed prompt does not reopen automatically');
    assert.equal(retry.result.message, 'Could not add a passkey. Try again.');
  });
}

function startGift(app: ReturnType<typeof mount>) {
  app.listen();
  const rec = { ...record(), kind: 'gift' as const };
  return app.signer().sign({ kind: 'gift', purpose: 'Confirm in Xaman.', ctx: rec.ctx, start: async () => ({ requestId: rec.requestId, requestSecret: rec.requestSecret, signUrl: rec.signUrl, expiresAt: rec.expiresAt }) });
}
const plainResult = (v: Any) => JSON.parse(JSON.stringify(v));

test('a gift whose signed result arrives after 6.5 seconds closes the check without claiming cancellation and then shows success', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const storage = new Map<string, string>();
  const app = mount(storage, () => new Promise((resolve) => setTimeout(() => resolve({ pending: false, gift: { id: UUID_A } }), 6_500)));
  await settle();
  const result = startGift(app);
  await settle();
  app.sheet().onCancel();
  await settle();
  t.mock.timers.tick(5_000);
  await settle();
  assert.equal(app.sheet().visible, false);
  assert.deepEqual(plainResult(await result), { state: 'deferred' });
  assert.equal(JSON.parse(storage.get('vc.xamanCheckLater')!)[0].request.requestSecret, 'a'.repeat(64));
  assert.equal(app.notice(), null);

  t.mock.timers.tick(1_500);
  await settle();
  assert.equal(app.notice(), 'gift');
  assert.equal(app.sheet().visible, false);
  assert.equal(storage.size, 0);
  app.unmount();
});

test('double-tapping Cancel while a gift is being signed honors the late signature only once', async () => {
  const storage = new Map<string, string>();
  let release!: (v: Any) => void;
  let calls = 0;
  const app = mount(storage, () => { calls++; return new Promise((resolve) => { release = resolve; }); });
  await settle();
  const result = startGift(app);
  await settle();
  app.sheet().onCancel();
  await settle();
  app.sheet().onCancel();
  await settle();
  assert.equal(app.sheet().visible, false);
  assert.deepEqual(plainResult(await result), { state: 'deferred' });
  assert.equal(JSON.parse(storage.get('vc.xamanCheckLater')!)[0].request.requestId, UUID_A);

  release({ pending: false, gift: { id: UUID_A } });
  await settle();
  assert.equal(calls, 1);
  assert.equal(app.notice(), 'gift');
  assert.equal(app.sheet().visible, false);
  assert.equal(storage.size, 0);
  app.unmount();
});

test('launch after an app kill quietly checks SecureStore and finishes a signed gift', async () => {
  const storage = new Map<string, string>();
  const first = mount(storage, async () => { throw new TypeError('offline'); });
  await settle();
  const result = startGift(first);
  await settle();
  first.sheet().onCancel();
  await settle();
  assert.equal((await result).state, 'deferred');
  first.unmount();

  let finishCalls = 0;
  const relaunched = mount(storage, async () => { finishCalls++; return { pending: false, gift: { id: UUID_A } }; }, true);
  relaunched.listen();
  await settle();
  assert.equal(finishCalls, 1);
  assert.equal(relaunched.sheet().visible, false);
  assert.equal(relaunched.notice(), 'gift');
  assert.equal(storage.size, 0);
  relaunched.unmount();
});

for (const terminal of ['rejected', 'expired'] as const) {
  test('foreground recovery keeps unknown gifts and removes them after confirmed ' + terminal, async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const gift = { ...record(terminal === 'rejected' ? '00000000-0000-4000-8000-000000000201' : '00000000-0000-4000-8000-000000000202'), kind: 'gift' as const };
    const storage = new Map([['vc.xamanCheckLater', JSON.stringify([{ request: gift, attempts: 0, accountId: 'account-a', role: 'donor', savedAt: Date.now() }])]]);
    let mode: 'pending' | 'step_up' | typeof terminal = 'pending';
    const app = mount(storage, async () => {
      if (mode === 'pending') return { pending: true, payloadResolved: true };
      if (mode === 'step_up') throw new ApiError(403, 'step_up_required');
      throw new ApiError(terminal === 'expired' ? 410 : 409, terminal === 'expired' ? 'signature_expired' : 'signature_invalid');
    }, true);
    await settle();
    t.mock.timers.tick(2_000);
    await settle();
    assert.equal(JSON.parse(storage.get('vc.xamanCheckLater')!)[0].request.requestSecret, gift.requestSecret);
    assert.equal(app.sheet().visible, false);

    mode = 'step_up';
    await app.foreground();
    assert.equal(app.stepUp().visible, true);
    app.stepUp().onCancel();
    await settle();
    t.mock.timers.tick(2_000);
    await settle();
    assert.equal(storage.has('vc.xamanCheckLater'), true);
    assert.equal(app.sheet().visible, false);

    mode = terminal;
    await app.foreground();
    await settle();
    const discarded = JSON.parse(storage.get('vc.xamanCheckLater')!)[0].recovered;
    assert.equal(discarded.discarded, terminal);
    assert.equal(discarded.reason, terminal === 'expired' ? 'signature_expired' : 'signature_invalid');
    assert.equal(app.notice(), null);
    app.listen();
    await settle();
    assert.equal(storage.size, 0);
    assert.equal(app.notice(), 'gift');
    app.unmount();
  });
}

test('quiet recovery keeps retrying after payload expiry until the server ends the request or seven days pass', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let time = Date.now();
  const rec = { ...record(), expiresAt: new Date(time + 300_000).toISOString() };
  let later: Any[] = [{ request: rec, attempts: 0 }];
  let calls = 0;
  const deps = {
    save: async () => {}, load: async () => null, clear: async () => {}, openUrl: async () => {},
    now: () => time,
    checkLater: { load: async () => structuredClone(later), save: async (items: Any[]) => { later = structuredClone(items); } },
    finish: async () => { calls++; throw new TypeError('offline'); },
  };
  const s = sessionModule.createXamanSession(deps);
  const runCheck = async () => {
    const p = s.checkLater();
    await settle();
    t.mock.timers.tick(20_000);
    await settle();
    await p;
  };
  for (let i = 0; i < 8; i++) await runCheck();
  assert.equal(calls, 16);
  assert.equal(later[0].request.requestSecret, 'a'.repeat(64));
  time += 300_000;
  await runCheck();
  assert.equal(calls, 18);
  assert.equal(later.length, 1);
  time += 7 * 24 * 60 * 60_000;
  await runCheck();
  assert.deepEqual(later, []);
});

test('an unknown cancellation keeps the secret if check-later storage cannot be written', async () => {
  let stored: PendingRequest | null = record();
  const s = sessionModule.createXamanSession({
    save: async (r) => { stored = r; }, load: async () => stored, clear: async () => { stored = null; }, openUrl: async () => {},
    checkLater: { load: async () => [], save: async () => { throw new Error('SecureStore'); } },
    finish: async () => ({ pending: true, payloadResolved: true }),
  });
  assert.equal((await s.tryCancel()).state, 'deferred');
  assert.equal((stored as PendingRequest | null)?.requestSecret, 'a'.repeat(64));
  assert.equal(await s.load(), null);
  await assert.rejects(s.start(record(UUID_B), record(UUID_B).signUrl));
  assert.equal((stored as PendingRequest | null)?.requestId, UUID_A);
});

test('SecureStore keeps signer and VeriPro check-later requests separate and sign-out removes them', async () => {
  const data = new Map<string, string>();
  const store = loadTsx('src/storage/sessionStore.ts', {
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
      getItemAsync: async (k: string) => data.get(k) ?? null,
      setItemAsync: async (k: string, v: string) => { data.set(k, v); },
      deleteItemAsync: async (k: string) => { data.delete(k); },
    },
    '../security/seedGuard.ts': seedGuard, '../auth/xamanRecords.ts': xamanRecords,
  });
  let release!: (v: Any) => void;
  let active: PendingRequest | null = record();
  const recovered: Any[] = [];
  const s = sessionModule.createXamanSession({
    save: async (r) => { active = r; }, load: async () => active, clear: async () => { active = null; }, openUrl: async () => {},
    checkLater: {
      load: () => store.loadXamanCheckLater(),
      save: (items: Any[]) => store.saveXamanCheckLater(items),
      onReset: (fn: () => void) => { store.onXamanCheckLaterReset(fn); },
    },
    finish: () => new Promise((resolve) => { release = resolve; }),
  });
  s.onRecovered((e: Any) => recovered.push(e));
  const p = s.tryCancel();
  await settle();
  void s.tryCancel();
  assert.equal((await p).state, 'deferred');

  const portal = { ...record(UUID_B), kind: 'portal' as const, ctx: { screen: 'veripro-signin' } };
  await store.saveXamanCheckLater([{ request: portal, attempts: 0 }], 'veripro');
  assert.equal((await store.loadXamanCheckLater())[0].request.requestId, UUID_A);
  assert.equal((await store.loadXamanCheckLater('veripro'))[0].request.requestId, UUID_B);
  await store.saveXamanCheckLater((await store.loadXamanCheckLater()));
  assert.equal((await store.loadXamanCheckLater('veripro')).length, 1);

  await store.deleteItem('vc.xamanCheckLater');
  release({ pending: true });
  await settle();
  await s.checkLater();
  assert.equal(data.has('vc.xamanCheckLater'), false);
  assert.equal(recovered.length, 0);
});

test('Cancel on step-up closes silently, and the next foreground opens step-up and updates the originating screen', async () => {
  const storage = new Map<string, string>();
  let verified = false;
  const app = mount(storage, async () => {
    if (!verified) throw new ApiError(403, 'step_up_required');
    return { pending: false, confirmed: true };
  }, true);
  await settle();
  const rec = { ...record(UUID_B), kind: 'decision' as const, ctx: { screen: 'charity-confirm', id: 'proof-1' } };
  const result = app.signer().sign({ kind: rec.kind, purpose: 'Confirm in Xaman.', ctx: rec.ctx,
    start: async () => ({ requestId: rec.requestId, requestSecret: rec.requestSecret, signUrl: rec.signUrl, expiresAt: rec.expiresAt }) });
  await settle();
  app.sheet().onCancel();
  await settle();
  assert.deepEqual(plainResult(await result), { state: 'deferred' });
  assert.equal(app.sheet().visible, false);
  assert.equal(app.stepUp().visible, false);
  assert.equal(JSON.parse(storage.get('vc.xamanCheckLater')!)[0].accountId, 'account-a');

  app.listen();
  await app.foreground();
  assert.equal(app.stepUp().visible, true);
  verified = true;
  app.stepUp().onDone();
  await settle();
  assert.equal(app.recovered().length, 1);
  assert.equal(app.recovered()[0]!.request.ctx.screen, 'charity-confirm');
  assert.equal(storage.size, 0);
  assert.equal(app.tree().props.children[0].props.children, null, 'children are rendered without an extra layout View');
  assert.equal(app.notice(), 'decision');
  app.unmount();
});

test('an asynchronous non-originating screen leaves recovery stored until the originating screen consumes it', async () => {
  const storage = new Map<string, string>();
  const gift = { ...record(), kind: 'gift' as const, ctx: { screen: 'donor-needs', id: 'need-1' } };
  storage.set('vc.xamanCheckLater', JSON.stringify([{ request: gift, attempts: 0, accountId: 'account-a', role: 'donor', savedAt: Date.now() }]));
  let finishCalls = 0;
  const answer = async () => { finishCalls++; return { pending: false, account: { address: 'r-connected' } }; };
  const first = mount(storage, answer, true);
  let release!: () => void;
  const waiting = new Promise<void>((resolve) => { release = resolve; });
  let wrongCalls = 0;
  first.signer().subscribeRecovered(async () => { wrongCalls++; await waiting; return false; });
  await settle();
  assert.ok(wrongCalls > 0);
  release();
  await settle();
  assert.ok(storage.has('vc.xamanCheckLater'), 'false does not acknowledge the result');
  first.unmount();

  const relaunched = mount(storage, answer, true);
  let received = 0;
  relaunched.signer().subscribeRecovered(async () => false);
  await settle();
  assert.ok(storage.has('vc.xamanCheckLater'));
  relaunched.signer().subscribeRecovered(async (e: sessionModule.RecoveredSignature) => {
    assert.equal(e.request.ctx.screen, 'donor-needs');
    received++;
    assert.ok(storage.has('vc.xamanCheckLater'));
    return true;
  });
  await settle();
  assert.equal(received, 1);
  assert.equal(storage.has('vc.xamanCheckLater'), false);
  assert.equal(finishCalls, 1, 'cold launch delivers the saved result without requesting it again');
  relaunched.unmount();
});
