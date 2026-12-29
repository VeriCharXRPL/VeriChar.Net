import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import * as sessionModule from '../src/auth/xamanSession.ts';
import type { Outcome, PendingRequest } from '../src/auth/xamanSession.ts';
import { UUID_A, UUID_B } from './helpers.ts';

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
  const context = { module, exports: module.exports, console, setTimeout, clearTimeout, Date, crypto, btoa, atob, Uint8Array, Error, Promise,
    require: (name: string) => {
      if (name in mocks) return mocks[name];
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

function mount(storage: Map<string, string>, answer: () => Promise<Any>) {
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
    const mod = loadTsx('src/flows/signer.tsx', {
      react: hooksApi,
      'react/jsx-runtime': { jsx, jsxs: jsx, Fragment: 'fragment' },
      '../screens/LockScreen.tsx': { AppLockedContext: {} },
      '../auth/xamanSession.ts': sessionModule,
      '../auth/useXamanReturn.ts': { useXamanReturn: (_s: Any, cb: Any) => { returned = cb; } },
      '../sheets/XamanSheet.tsx': { XamanSheet },
      '../sheets/StepUpSheet.tsx': { StepUpSheet },
      '../storage/sessionStore.ts': {
        saveItem: async (k: string, v: string) => { storage.set(k, v); },
        loadItem: async (k: string) => storage.get(k) ?? null,
        deleteItem: async (k: string) => { storage.delete(k); },
      },
      '../platform/device.ts': { openUrl: async () => {} },
    });
    const props = { api, accountId: null, hardware: null, children: null };
    const render = () => { index = 0; return mod.SignerProvider(props); };
    let tree = render();
    mounted = true;
    for (const e of effects) { const c = e() as Any; if (typeof c === 'function') cleanups.push(c); }
    return {
      sheet: () => { tree = render(); return elementFind(tree, XamanSheet).props; },
      signer: () => { tree = render(); return tree.props.value; },
      emit: async (o: Outcome) => { returned?.(o); await settle(); },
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
    test('Cancel closes the sheet and clears storage: ' + c.name + (boot ? ' (restored after app kill)' : ''), async () => {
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

      // A late return/poll must not restore the dismissed sheet.
      await app.emit({ state: 'pending', payloadResolved: true });
      assert.equal(app.sheet().visible, false);

      if (result) assert.deepEqual(JSON.parse(JSON.stringify(await result)), { state: 'cancelled' });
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
  assert.equal((await first).state, 'cancelled');
  assert.equal((await second).state, 'cancelled');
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
  assert.equal((await p).state, 'cancelled');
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
  assert.equal((await s.tryCancel()).state, 'cancelled');
  assert.equal(stored, null);

  stored = record(UUID_B);
  failures = 100;
  const again = sessionModule.createXamanSession(deps);
  assert.equal((await again.tryCancel()).state, 'cancelled');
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
      cancellingRef: { current: false }, xamanSession,
      setChecking: () => {}, setSheetStatus: () => {},
      setSheet: (v: Any) => { sheet = v; },
      setMsg: (v: Any) => { message = v; },
      onXamanOutcome: async (o: Outcome) => { delivered.push(o); sheet = null; },
    };
    const js = ts.transpileModule('handler = ' + body, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
    vm.runInNewContext(js, context);
    context.handler();
    await settle();
    assert.equal(sheet, null);
    assert.equal(stored, null);
    if (c.name === 'signed') assert.equal(delivered[0]?.state, 'done');
    else assert.equal(message.text, 'Sign-in was cancelled. You can start again.');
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
    assert.equal(retry.attempts, 2);
    assert.equal(retry.result.message, 'Could not add a passkey. Try again.');
  });
}
