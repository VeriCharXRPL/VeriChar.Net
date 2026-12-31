import { sha256Hex as testSha256Hex } from '../src/security/proofHash.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { createXamanSession, XAMAN_MAX_AGE_MS, type DeferredRequest, type Outcome, type PendingRequest, type RecoveredSignature, type XamanDeps, type XamanOwner } from '../src/auth/xamanSession.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import * as copy from '../src/ui/copy.ts';

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const mobile = join(import.meta.dirname, '..');
const source = (file: string) => readFileSync(join(mobile, file), 'utf8');
const tick = async () => { for (let i = 0; i < 20; i++) await new Promise<void>((r) => setImmediate(r)); };
const uuid = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const ownerA: XamanOwner = { accountId: 'account-a', role: 'donor' };
const ownerB: XamanOwner = { accountId: 'account-b', role: 'donor' };
const SECRET = 'ab'.repeat(32);
const TOKEN = 'vcs_' + 'cd'.repeat(32);
const EMAIL = 'person@example.test';


function loadModule(file: string, mocks: Record<string, Any>): Any {
  const js = ts.transpileModule(source(file), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText;
  const module = { exports: {} as Any };
  vm.runInNewContext(js, { module, exports: module.exports, console, Date, Promise, Error, JSON, setTimeout, clearTimeout, TextEncoder,
    require: (name: string) => { if (name in mocks) return mocks[name]; if (name === '../security/proofHash.ts') return { sha256Hex: testSha256Hex }; throw new Error('Unexpected import: ' + name); } });
  return module.exports;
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

const signedIn = () => ({
  pending: false as const,
  token: TOKEN,
  email: EMAIL,
  session: { token: TOKEN, expiresAt: new Date(Date.now() + 60_000).toISOString(), address: 'rSignedAddress' },
  member: { id: 'member-1', memberRole: 'professional', contactEmail: { address: EMAIL, verified: true } },
  account: { address: 'rSignedAddress', email: EMAIL },
  txid: 'AB'.repeat(32),
  payloadUuid: uuid(900),
  state: { token: TOKEN },
  code: { email: EMAIL },
});

function harness(veripro = false) {
  const data = new Map<string, string>();
  const store = loadModule('src/storage/sessionStore.ts', {
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
      getItemAsync: async (k: string) => data.get(k) ?? null,
      setItemAsync: async (k: string, v: string) => { data.set(k, v); },
      deleteItemAsync: async (k: string) => { data.delete(k); },
    },
    '../security/seedGuard.ts': seedGuard,
    '../auth/xamanRecords.ts': xamanRecords,
  });
  const partition = veripro ? 'veripro' : 'signer';
  const current: { owner: XamanOwner | undefined } = { owner: veripro ? { accountId: null, role: 'veripro' } : { ...ownerA } };
  const h = {
    data, store,
    time: Date.now(),
    get owner() { return current.owner; },
    set owner(value: XamanOwner | undefined) { current.owner = value; },
    finish: (async () => ({ pending: true })) as XamanDeps['finish'],
    events: [] as RecoveredSignature[],
    rec(n: number, owner: XamanOwner | undefined = current.owner): PendingRequest {
      return {
        kind: veripro ? 'portal' : 'link', requestId: uuid(n), requestSecret: SECRET,
        expiresAt: new Date(h.time + 300_000).toISOString(),
        ctx: { screen: veripro ? 'veripro-signin' : 'settings' },
        signUrl: 'https://xumm.app/sign/' + uuid(n),
        savedAt: h.time++, createdAt: h.time - 1,
        ...(owner ? { owner: { ...owner } } : {}),
      };
    },
    later(): DeferredRequest[] { return data.has('vc.xamanCheckLater') ? JSON.parse(data.get('vc.xamanCheckLater')!) : []; },
    create() {
      h.events = [];
      const s = createXamanSession({
        persistActiveResults: true,
        save: (r) => store.saveItem('vc.xamanPending', JSON.stringify(r)),
        load: async () => { const v = await store.loadItem('vc.xamanPending'); return v ? JSON.parse(v) : null; },
        clear: () => store.deleteItem('vc.xamanPending'),
        clearIf: store.clearXamanPending,
        identity: () => h.owner,
        now: () => h.time,
        openUrl: async () => {},
        finish: (r) => h.finish(r),
        checkLater: {
          load: () => store.loadXamanCheckLater(partition),
          loadOther: () => store.loadOtherXamanCheckLater(partition),
          save: (items) => store.saveXamanCheckLater(items, partition),
          onReset: (fn) => store.onXamanCheckLaterReset(fn),
        },
      });
      s.onRecovered((e) => { h.events.push(e); });
      return s;
    },
  };
  return h;
}

function assertPrivate(json: string): void {
  for (const value of ['"token"', '"email"', '"member"', '"session"', 'vcs_', TOKEN, EMAIL, SECRET, '"requestSecret"']) {
    assert.equal(json.includes(value), false, 'persisted result contains ' + value);
  }
}

for (const mode of ['foreground', 'deferred', 'hidden'] as const) {
  test('terminal ' + mode + ' results persist only the outcome and account binding', async () => {
    const h = harness(true);
    const s = h.create();
    const r = h.rec(1);
    await s.start(r, r.signUrl);
    assert.equal(JSON.parse(h.data.get('vc.xamanPending')!).requestSecret, SECRET);
    if (mode !== 'foreground') await s.cancel();
    h.finish = async () => {
      if (mode === 'hidden') h.owner = undefined;
      return signedIn();
    };
    const out = mode === 'foreground' ? await s.resolvePending('manual') : (await s.checkLater(), undefined);
    if (out) assert.equal(out.state, 'done');
    const json = h.data.get('vc.xamanCheckLater')!;
    assert.ok(json);
    assertPrivate(json);
    assert.equal(h.data.has('vc.xamanPending'), false);
    const saved = h.later()[0]!;
    assert.equal(saved.request.kind, 'portal');
    assert.equal(saved.request.requestId, r.requestId);
    assert.equal(saved.accountId, null);
    assert.equal(saved.role, 'veripro');
    assert.deepEqual(saved.recovered, {
      result: { state: 'done', address: 'rSignedAddress', txid: 'AB'.repeat(32), payloadUuid: uuid(900) },
    });

    h.owner = { accountId: null, role: 'veripro' };
    const restarted = h.create();
    await restarted.checkLater();
    assert.equal(h.events.length, 1);
    assert.equal((h.events[0]!.result as Any).session, undefined);
    await restarted.acknowledgeDelivered(r.requestId);
    assert.deepEqual(h.later(), []);
  });
}

test('loading results saved by an earlier build removes their credentials and personal data from SecureStore', async () => {
  const h = harness(true);
  const r = h.rec(1);
  const legacy = [{
    request: { ...r, requestSecret: '' }, attempts: 2, accountId: null, role: 'veripro', savedAt: h.time,
    recovered: { result: { session: { token: TOKEN, address: 'rSignedAddress' }, member: { id: 'm', email: EMAIL } } },
  }];
  h.data.set('vc.xamanCheckLater', JSON.stringify(legacy));
  h.owner = undefined;
  const s = h.create();
  await s.checkLater();
  assertPrivate(h.data.get('vc.xamanCheckLater')!);
  assert.equal((h.later()[0]!.recovered!.result as Any).address, 'rSignedAddress');
  assert.equal(h.events.length, 0);
});

test('the limit counts deferred requests and unacknowledged results together for the current account and role', async () => {
  const h = harness();
  const s = h.create();
  for (let n = 1; n <= 10; n++) {
    const r = h.rec(n);
    await s.start(r, r.signUrl);
    h.finish = async () => ({ pending: false, account: { address: 'rSignedAddress' } });
    assert.equal((await s.resolvePending('manual')).state, 'done');
  }
  h.finish = async () => ({ pending: true });
  for (let n = 11; n <= 20; n++) {
    const r = h.rec(n);
    await s.start(r, r.signUrl);
    await s.cancel();
  }
  assert.equal(h.later().length, 20);
  assert.equal(h.later().filter((i) => i.recovered).length, 10);
  const extra = h.rec(21);
  await assert.rejects(s.start(extra, extra.signUrl), (e: Any) => e.code === 'xaman_busy');
  await assert.rejects(h.store.saveXamanCheckLater([
    ...h.later(), { request: h.rec(22), attempts: 0, ...ownerA, savedAt: h.time },
  ]), /xaman_busy/);
  assert.equal(h.later().length, 20);

  // Other accounts and roles are independent.
  for (const [n, owner] of [[30, ownerB], [31, { accountId: 'account-a', role: 'vendor' }]] as [number, XamanOwner][]) {
    h.owner = { ...owner };
    const r = h.rec(n);
    await s.start(r, r.signUrl);
    await s.cancel();
  }

  h.owner = { ...ownerA };
  const restarted = h.create();
  await assert.rejects(restarted.start(extra, extra.signUrl), (e: Any) => e.code === 'xaman_busy');
  await restarted.acknowledge(uuid(1));
  await restarted.start(extra, extra.signUrl);
  h.finish = async () => ({ pending: false, linked: true });
  await restarted.resolvePending('manual');
  assert.equal(h.later().filter((i) => i.accountId === 'account-a' && i.role === 'donor').length, 20);
});

test('repeated unacknowledged foreground results stop at twenty', async () => {
  const h = harness();
  const s = h.create();
  h.finish = async () => ({ pending: false, linked: true });
  for (let n = 1; n <= 25; n++) {
    const r = h.rec(n);
    if (n <= 20) {
      await s.start(r, r.signUrl);
      await s.resolvePending('manual');
    } else {
      await assert.rejects(s.start(r, r.signUrl), (e: Any) => e.code === 'xaman_busy');
    }
  }
  assert.equal(h.later().length, 20);
});

test('a previous active request cannot push the combined queue past twenty', async () => {
  const h = harness();
  const s = h.create();
  for (let n = 1; n <= 19; n++) {
    const r = h.rec(n);
    await s.start(r, r.signUrl);
    await s.cancel();
  }
  const twentieth = h.rec(20);
  await s.start(twentieth, twentieth.signUrl);
  const next = h.rec(21);
  await assert.rejects(s.start(next, next.signUrl), (e: Any) => e.code === 'xaman_busy');
  assert.equal(JSON.parse(h.data.get('vc.xamanPending')!).requestId, twentieth.requestId);
  await s.cancel();
  assert.equal(h.later().length, 20);
});

test('after relaunch, saved creation times decide which VeriPro sign-in is newest', async () => {
  const h = harness(true);
  let s = h.create();
  const older = h.rec(1);
  await s.start(older, older.signUrl);
  await s.cancel();
  const newer = h.rec(2);
  await s.start(newer, newer.signUrl);
  await s.cancel();
  h.finish = async (r) => r.requestId === newer.requestId ? signedIn() : { pending: true };
  await s.checkLater();
  assert.equal(h.events.length, 1);
  assert.equal((h.events[0]!.result as Any).session.token, TOKEN, 'live result is delivered in the same process');

  s = h.create();
  await s.replayRecovered();
  assert.equal(await s.canRecover(newer.requestId), true);
  assert.equal(await s.canRecover(older.requestId), false);

  const newest = h.rec(3);
  await s.start(newest, newest.signUrl);
  await s.cancel();
  s = h.create();
  assert.equal(await s.canRecover(newer.requestId), false);
});

test('different account after session expiry keeps the first account records hidden until that account returns', async () => {
  const h = harness();
  const s = h.create();
  const first = h.rec(1);
  await s.start(first, first.signUrl);
  h.finish = async () => ({ pending: false, account: { address: 'rSignedAddress' } });
  await s.resolvePending('manual'); // foreground result not yet acknowledged
  const second = h.rec(2);
  await s.start(second, second.signUrl);
  h.owner = undefined;
  s.suspendRecovered();

  h.owner = { ...ownerB };
  s.switchIdentity();
  let calls = 0;
  h.finish = async () => { calls++; return { pending: true }; };
  await s.checkLater();
  await s.replayRecovered();
  assert.equal(calls, 0);
  assert.equal(await s.load(), null);
  assert.equal(h.events.length, 0);
  assert.equal(h.data.has('vc.xamanPending'), true);
  const third = h.rec(3);
  await s.start(third, third.signUrl);
  assert.equal(h.later().length, 2);

  h.owner = { ...ownerA };
  s.switchIdentity();
  await s.checkLater();
  await s.replayRecovered();
  assert.equal(h.events.some((e) => e.request.requestId === first.requestId), true);
  assert.equal(h.later().some((i) => i.request.requestId === second.requestId && i.accountId === ownerA.accountId), true);

  h.owner = { ...ownerB };
  s.switchIdentity();
  await h.store.clearAllXamanRequests();
  assert.equal(h.data.size, 0);
});

test('other account records still expire after seven days', async () => {
  const h = harness();
  const s = h.create();
  const r = h.rec(1);
  await s.start(r, r.signUrl);
  await s.cancel();
  h.owner = { ...ownerB };
  s.switchIdentity();
  h.time += XAMAN_MAX_AGE_MS;
  await s.checkLater();
  assert.deepEqual(h.later(), []);
});


test('recovered delivery fetches the current server session and retains the result when sign-in is required', async () => {
  const h = harness();
  const r = h.rec(1);
  let s = h.create();
  await s.start(r, r.signUrl);
  await s.cancel();
  h.finish = async () => ({ pending: false, account: { address: 'rOldAddress' } });
  await s.checkLater();
  s = h.create();
  await s.checkLater();

  let authenticated = false;
  let signIns = 0;
  let fetches = 0;
  let failure: Error | null = null;
  let serverAccount = { id: ownerA.accountId, role: ownerA.role, address: 'rCurrentAddress' };
  const delivered: RecoveredSignature[] = [];
  const flush = evaluate(extract('src/flows/signer.tsx', 'flushRecovered'), {
    useCallback: (fn: Any) => fn,
    deliveryRunning: { current: false }, deliveryAgain: { current: false },
    lockedRef: { current: false }, deliveryEpoch: { current: 0 },
    recoverySession: { current: s }, recoveredQueue: { current: [...h.events] },
    identityRef: { current: {
      identityReady: true, ...ownerA,
      api: { getSession: async () => { fetches++; if (failure) throw failure; return { signedIn: true, account: serverAccount }; } },
      recoverSession: { isAuthenticated: () => authenticated, onSignInRequired: () => { signIns++; } },
    } },
    screenHandlers: { current: new Set([(e: RecoveredSignature) => { delivered.push(e); return true; }]) },
  });
  flush(); await tick();
  assert.equal(signIns, 1);
  assert.equal(fetches, 0);
  assert.equal(delivered.length, 0);
  assert.equal(h.later().length, 1);

  authenticated = true;
  failure = new ApiError(401, 'account_session_required');
  flush(); await tick();
  assert.equal(signIns, 2);
  assert.equal(h.later().length, 1);

  failure = new TypeError('offline');
  flush(); await tick();
  assert.equal(delivered.length, 0);
  assert.equal(h.later().length, 1);

  failure = null;
  serverAccount = { ...serverAccount, id: 'account-b' };
  flush(); await tick();
  assert.equal(delivered.length, 0);
  assert.equal(h.later().length, 1);

  serverAccount = { ...serverAccount, id: 'account-a' };
  flush(); await tick();
  assert.equal(delivered.length, 1);
  assert.equal((delivered[0]!.result as Any).address, 'rCurrentAddress');
  assert.deepEqual(h.later(), []);
});

test('VeriPro recovery after relaunch returns to sign-in or reads the current member from the server', async () => {
  for (const hasSession of [false, true]) {
    const h = harness(true);
    const r = h.rec(1);
    let s = h.create();
    await s.start(r, r.signUrl);
    await s.cancel();
    h.finish = async () => signedIn();
    await s.checkLater();
    s = h.create();
    await s.checkLater();

    const messages: Any[] = [];
    const applied: Outcome[] = [];
    let fetched = 0;
    let profile: Any = null;
    const current = { token: TOKEN, expiresAt: new Date(Date.now() + 60_000).toISOString(), memberId: 'member-1' };
    const recover = evaluate(extractRecovery(), {
      xamanSession: s, currentSession: { current: hasSession ? current : null },
      signInRevision: { current: 0 }, signingIn: { current: false }, mountedAccount: { current: true },
      onXamanCheckLaterReset: () => () => {},
      loadItem: async () => hasSession ? JSON.stringify(current) : null,
      api: { getMember: async (id: string) => { fetched++; return { member: { id } }; } },
      ApiError,
      setMsg: (m: Any) => messages.push(m), setSheet() {}, setSheetStatus() {},
      setProfile: (p: Any) => { profile = p; },
      onXamanOutcome: async (o: Outcome) => { applied.push(o); },
    });
    await recover(h.events[0]);
    assert.deepEqual(applied, []);
    assert.deepEqual(h.later(), []);
    if (hasSession) {
      assert.equal(fetched, 1);
      assert.equal(profile.id, 'member-1');
    } else {
      assert.equal(fetched, 0);
      assert.deepEqual(JSON.parse(JSON.stringify(messages)), [{ kind: 'warn', text: 'Sign-in did not finish. Start again.' }]);
    }
  }
});

function extractRecovery(): string {
  const file = source('src/veripro/VeriProApp.tsx');
  const sf = ts.createSourceFile('VeriProApp.tsx', file, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let found = '';
  const visit = (n: ts.Node) => {
    if (ts.isBinaryExpression(n) && n.left.getText(sf) === 'recoverSignIn.current') found = n.right.getText(sf);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  assert.ok(found);
  return found;
}

test('signing in to another account in the signer preserves saved requests', async () => {
  const h = harness();
  const s = h.create();
  const r = h.rec(1);
  await s.start(r, r.signUrl);
  await s.cancel();
  const file = source('src/flows/signer.tsx');
  const sf = ts.createSourceFile('signer.tsx', file, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let effect = '';
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && n.expression.getText(sf) === 'useEffect' && n.arguments[0]?.getText(sf).includes('const switchedAccount')) {
      effect = n.arguments[0].getText(sf);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  assert.ok(effect);
  h.owner = { ...ownerB };
  const deleted: string[] = [];
  evaluate(effect, {
    identityReady: true, accountId: ownerB.accountId, role: ownerB.role,
    previousIdentity: { current: { ...ownerA } }, deliveryEpoch: { current: 0 },
    recoveredQueue: { current: [] }, session: s, waiter: { current: null },
    setSheet() {}, setStatus() {},
    deleteItem: async (key: string) => { deleted.push(key); },
  })();
  await tick();
  assert.equal(deleted.length, 0);
  assert.equal(h.later().length, 1);
  assert.equal(h.later()[0]!.accountId, ownerA.accountId);

  const profile = extract('src/App.tsx', 'persistProfile');
  await evaluate(profile, {
    role: 'donor', accountId: null, clearAllXamanRequests: async () => { deleted.push('all'); },
    setProfile() {}, setRole() {}, setAccountId() {}, saveRememberedProfile: async () => {}, profileStorage: {},
  })({ role: 'vendor', accountId: 'account-b' });
  assert.deepEqual(deleted, []);
});

test('recovered expiry messages and donor busy messages use the existing copy', async () => {
  const h = harness();
  const request = h.rec(1);
  const expired = 'That request expired. Start again to get a fresh one.';
  for (const code of ['signature_expired', 'signature_request_expired', 'xaman_expired', 'challenge_expired']) {
    assert.equal(copy.plain(code), expired);
    for (const [file, screen, setter] of [
      ['src/screens/SettingsScreen.tsx', 'settings', 'setMsg'],
      ['src/screens/vendor/VendorOrders.tsx', 'vendor-orders', 'setErr'],
    ]) {
      let shown: Any = null;
      const handler = evaluate(extract(file!, 'useXamanRecovered'), {
        recoveredLink: () => null, plain: copy.plain,
        [setter!]: (v: Any) => { shown = v; },
      });
      assert.equal(await handler({ request: { ...request, ctx: { screen } }, discarded: 'expired', result: { state: 'expired', code } }), true);
      assert.equal(typeof shown === 'string' ? shown : shown?.text, expired);
    }
  }
  const message = evaluate(extract('src/screens/donor/DonorHome.tsx', 'message'), { ApiError, codeOf: copy.codeOf, say: copy.say });
  assert.equal(message(new ApiError(503, 'xaman_busy')), 'Xaman is busy. Try again in a minute.');
  assert.equal(message(new Error('other')), 'That did not go through. Please try again.');
});

for (const site of ['active', 'deferred'] as const) {
  test('401 Xaman rejections are discarded for ' + site + ' requests', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    for (const code of ['xaman_rejected', 'wallet_proof_failed', 'unauthorized', 'account_session_required']) {
      const h = harness();
      const s = h.create();
      const r = h.rec(1);
      await s.start(r, r.signUrl);
      if (site === 'deferred') await s.cancel();
      h.finish = async () => { throw new ApiError(401, code); };
      let finished = false;
      const p = site === 'active' ? s.resolvePending('manual') : s.checkLater();
      void p.then(() => { finished = true; });
      for (let i = 0; i < 30 && !finished; i++) { await tick(); if (!finished) t.mock.timers.tick(20_000); }
      assert.ok(finished);
      const out = await p;
      if (code === 'xaman_rejected' || code === 'wallet_proof_failed') {
        assert.equal(h.data.has('vc.xamanPending'), false, code);
        assertPrivate(h.data.get('vc.xamanCheckLater')!);
        if (out && out.state !== 'none') {
          assert.deepEqual(out, { state: 'rejected', code });
          await s.acknowledgeOutcome(out as Outcome);
        } else {
          assert.equal(h.events[0]?.discarded, 'rejected', code);
          await s.acknowledge(r.requestId);
        }
        assert.deepEqual(h.later(), [], code);
      } else {
        assert.ok(h.data.has('vc.xamanPending') || h.later().length === 1, code);
        assert.deepEqual(h.events, [], code);
      }
    }
  });
}
