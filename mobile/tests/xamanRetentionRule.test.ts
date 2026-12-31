import { sha256Hex as testSha256Hex } from '../src/security/proofHash.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import { ApiError } from '../src/api/client.ts';
import { createXamanSession, XAMAN_MAX_AGE_MS, type DeferredRequest, type Outcome, type PendingRequest, type RecoveredSignature, type XamanOwner } from '../src/auth/xamanSession.ts';
import * as seedGuard from '../src/security/seedGuard.ts';
import * as xamanRecords from '../src/auth/xamanRecords.ts';
import { UUID_A, UUID_B } from './helpers.ts';

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const tick = async () => { for (let i = 0; i < 12; i++) await new Promise<void>((r) => setImmediate(r)); };

function moduleAt(file: string, mocks: Record<string, Any>): Any {
  const src = readFileSync(join(import.meta.dirname, '..', file), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText;
  const module = { exports: {} as Any };
  vm.runInNewContext(js, { module, exports: module.exports, console, Date, Promise, Error, JSON, setTimeout, clearTimeout, TextEncoder,
    require: (name: string) => { if (name in mocks) return mocks[name]; if (name === '../security/proofHash.ts') return { sha256Hex: testSha256Hex }; throw new Error('Unexpected import: ' + name); } });
  return module.exports;
}

type Answer = { name: string; terminal?: 'done' | 'rejected' | 'expired' | 'error'; response: () => Any; expiry?: 'missing' | 'invalid' };
const fail = (status: number, code: string) => () => { throw new ApiError(status, code); };
const outcomes: Answer[] = [
  { name: 'done', terminal: 'done', response: () => ({ pending: false, account: { address: 'r-connected' } }) },
  { name: 'already used', terminal: 'done', response: fail(409, 'signature_request_used') },
  { name: 'rejected', terminal: 'rejected', response: fail(409, 'signature_invalid') },
  { name: 'declined', terminal: 'rejected', response: fail(409, 'signature_declined') },
  { name: 'expired', terminal: 'expired', response: fail(410, 'signature_expired') },
  { name: '410', terminal: 'expired', response: fail(410, 'gone') },
  { name: 'pending', response: () => ({ pending: true }) },
  { name: 'resolved but not readable', response: () => ({ pending: true, payloadResolved: true }) },
  { name: 'offline', response: () => { throw new TypeError('offline'); } },
  { name: 'busy 429', response: fail(429, 'xaman_busy') },
  { name: 'busy 503', response: fail(503, 'xaman_unavailable') },
  { name: '401', response: fail(401, 'unauthorized') },
  { name: '409 wrong wallet', terminal: 'error', response: fail(409, 'wrong_wallet') },
  { name: '400 invalid sign-in statement', terminal: 'error', response: fail(400, 'signin_statement_invalid') },
  { name: '401 xaman rejected', terminal: 'rejected', response: fail(401, 'xaman_rejected') },
  { name: '401 wallet proof failed', terminal: 'rejected', response: fail(401, 'wallet_proof_failed') },
  { name: 'step-up', response: fail(403, 'step_up_required') },
  { name: 'unknown 400', response: fail(400, 'unknown_error') },
  { name: 'timeout 408', response: fail(408, 'timeout') },
  { name: 'server error', response: fail(500, 'internal') },
  { name: 'missing expiresAt', expiry: 'missing', response: () => ({ pending: true }) },
  { name: 'invalid expiresAt', expiry: 'invalid', response: () => ({ pending: true }) },
];

const owner: XamanOwner = { accountId: 'account-a', role: 'donor' };

function fixture(site: string, answer: Answer) {
  const data = new Map<string, string>();
  const store = moduleAt('src/storage/sessionStore.ts', {
    'expo-secure-store': {
      WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device',
      getItemAsync: async (k: string) => data.get(k) ?? null,
      setItemAsync: async (k: string, v: string) => { data.set(k, v); },
      deleteItemAsync: async (k: string) => { data.delete(k); },
    },
    '../security/seedGuard.ts': seedGuard, '../auth/xamanRecords.ts': xamanRecords,
  });
  const { sessions } = moduleAt('src/state/sessions.ts', { '../storage/sessionStore.ts': store });
  let time = Date.now();
  let identity: XamanOwner | undefined = { ...owner };
  const request: PendingRequest = {
    kind: 'link', requestId: UUID_A, requestSecret: 'a'.repeat(64),
    expiresAt: answer.expiry === 'missing' ? '' : answer.expiry === 'invalid' ? 'invalid' : new Date(time + 60_000).toISOString(),
    ctx: { screen: 'settings' }, savedAt: time, owner: { ...owner },
  };
  if (answer.expiry === 'missing') delete (request as Partial<PendingRequest>).expiresAt;
  const deferredSite = site.startsWith('deferred') || site.endsWith(' deferred') || site === 'capacity' || site === 'legacy deferred';
  const items: DeferredRequest[] = [];
  if (deferredSite) {
    const item: DeferredRequest = site === 'legacy deferred'
      ? { request: { ...request }, attempts: 0 }
      : { request, attempts: 0, ...owner, savedAt: time };
    if (site === 'legacy deferred') {
      delete item.request.owner;
      delete item.request.savedAt;
    }
    items.push(item);
    if (site === 'capacity') {
      for (let n = 1; n < 20; n++) {
        items.push({
          request: { ...request, requestId: '00000000-0000-4000-8000-' + String(n).padStart(12, '0') },
          attempts: 0, accountId: 'another-account', role: 'donor', savedAt: time,
        });
      }
    }
    data.set('vc.xamanCheckLater', JSON.stringify(items));
  } else {
    if (site === 'legacy active') { delete request.owner; delete request.savedAt; }
    data.set('vc.xamanPending', JSON.stringify(request));
  }
  const events: RecoveredSignature[] = [];
  const stored = () => {
    const active = data.has('vc.xamanPending') ? JSON.parse(data.get('vc.xamanPending')!) as PendingRequest : null;
    const later = data.has('vc.xamanCheckLater') ? JSON.parse(data.get('vc.xamanCheckLater')!) as DeferredRequest[] : [];
    return { active: active?.requestId === UUID_A ? active : null, later: later.find((i) => i.request.requestId === UUID_A) };
  };
  let response = answer;
  const create = () => {
    const s = createXamanSession({
      persistActiveResults: true,
      migrateActive: store.migrateXamanPending,
      save: (r) => store.saveItem('vc.xamanPending', JSON.stringify(r)),
      load: async () => {
        const v = await store.loadItem('vc.xamanPending');
        return v ? JSON.parse(v) : null;
      },
      clear: () => store.deleteItem('vc.xamanPending'),
      clearIf: store.clearXamanPending,
      identity: () => identity,
      now: () => time,
      openUrl: async () => {},
      finish: async () => response.response(),
      requestStepUp: async () => false,
      canRequestStepUp: () => false,
      checkLater: {
        load: () => store.loadXamanCheckLater(),
        save: (v) => store.saveXamanCheckLater(v),
        onReset: (fn) => { store.onXamanCheckLaterReset(fn); },
      },
    });
    s.onRecovered((e) => events.push(e));
    return s;
  };
  return {
    data, store, sessions, request, events, stored, create,
    advance: (ms: number) => { time += ms; },
    setIdentity: (v: XamanOwner | undefined) => { identity = v; },
    setResponse: (v: Answer) => { response = v; },
  };
}

const sites = [
  'active resolve', 'active reopen', 'active tryCancel', 'active defer', 'active start another',
  'deferred check', 'deferred after payload expiry', 'deferred start another', 'capacity',
  'legacy active', 'legacy deferred', 'session expiry active', 'session expiry deferred',
  'active max age', 'deferred max age', 'explicit sign-out active', 'explicit sign-out deferred',
] as const;

test('every Xaman outcome follows the retention rule at every storage and deletion site', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });

  async function run<T>(p: Promise<T>): Promise<T> {
    let finished = false;
    void p.then(() => { finished = true; }, () => { finished = true; });
    for (let i = 0; i < 30 && !finished; i++) {
      await tick();
      if (!finished) t.mock.timers.tick(20_000);
    }
    assert.ok(finished, 'operation completed');
    return p;
  }

  for (const site of sites) {
    for (const answer of outcomes) {
      const label = site + ' / ' + answer.name;
      const h = fixture(site, answer);
      let s = h.create();

      if (site.startsWith('explicit sign-out')) {
        await h.sessions.clear();
        assert.deepEqual(h.stored(), { active: null, later: undefined }, label);
        continue;
      }

      if (site.endsWith('max age')) {
        h.advance(XAMAN_MAX_AGE_MS);
        s = h.create();
        const out = site.startsWith('active') ? await run(s.resolvePending('boot')) : undefined;
        if (site.startsWith('deferred')) await run(s.checkLater());
        const saved = h.stored();
        if (answer.terminal) {
          assert.ok(saved.later?.recovered, label + ': terminal result retained until acknowledgement');
        } else {
          // The hard age limit permits deleting an unresolved request.
          assert.equal(saved.active, null, label);
          assert.equal(saved.later, undefined, label);
        }
        if (out && (out.state === 'done' || out.state === 'rejected' || out.state === 'expired' || (out.state === 'error' && out.cleared))) await s.acknowledgeOutcome(out);
        else await s.acknowledge(UUID_A);
        assert.deepEqual(h.stored(), { active: null, later: undefined }, label);
        continue;
      }

      let direct: Outcome | Any;
      if (site === 'active resolve' || site === 'legacy active') direct = await run(s.resolvePending('manual'));
      else if (site === 'active reopen') direct = await run(s.reopen());
      else if (site === 'active tryCancel') direct = await run(s.tryCancel());
      else if (site === 'active defer') {
        await run(s.cancel());
        await run(s.checkLater());
      } else if (site === 'active start another' || site === 'deferred start another') {
        const next: PendingRequest = { ...h.request, requestId: UUID_B, expiresAt: new Date(Date.now() + 60_000).toISOString() };
        await run(s.start(next, 'https://xumm.app/sign/' + UUID_B));
        assert.ok(h.stored().later, label + ': previous request moved before overwrite');
        await run(s.checkLater());
      } else if (site === 'deferred after payload expiry') {
        h.advance(120_000);
        await run(s.checkLater());
      } else if (site.startsWith('session expiry')) {
        await h.sessions.set('account', { token: 'expired-token', expiresAt: new Date(Date.now() - 1).toISOString() });
        await h.sessions.restore();
        h.setIdentity(undefined);
        s = h.create();
        await run(s.resolvePending('boot'));
        await run(s.checkLater());
        assert.ok(h.stored().active || h.stored().later, label + ': retained while signed out');
        assert.deepEqual(h.events, [], label);

        h.setIdentity({ accountId: 'account-b', role: 'donor' });
        await run(s.resolvePending('boot'));
        await run(s.checkLater());
        assert.deepEqual(h.events, [], label + ': another account receives nothing');

        h.setIdentity({ ...owner });
        s = h.create();
        if (site.endsWith('active')) direct = await run(s.resolvePending('boot'));
        else await run(s.checkLater());
      } else {
        await run(s.checkLater());
      }

      // A forced cancellation can return before the original server check finishes.
      if (site === 'active tryCancel') {
        for (let i = 0; i < 4; i++) { await tick(); t.mock.timers.tick(800); }
        await tick();
      }
      const saved = h.stored();
      if (answer.terminal) {
        assert.ok(saved.later?.recovered, label + ': terminal result is stored before deletion');
        assert.equal('requestSecret' in saved.later!.request, false, label + ': terminal result has no request secret');
        assert.equal(saved.later!.accountId, owner.accountId, label);
        assert.equal(saved.later!.role, owner.role, label);
        if (answer.terminal === 'done') {
          assert.equal(saved.later!.recovered!.discarded, undefined, label);
        } else {
          assert.equal(saved.later!.recovered!.discarded, answer.terminal, label);
          assert.ok(saved.later!.recovered!.reason, label);
        }
        if (direct && (direct.state === 'done' || direct.state === 'rejected' || direct.state === 'expired' || (direct.state === 'error' && direct.cleared))) {
          assert.equal(direct.state, answer.terminal, label);
        } else {
          assert.equal(h.events.length, 1, label + ': recovered result delivered');
        }

        s = h.create();
        await run(s.checkLater());
        assert.ok(h.stored().later?.recovered, label + ': survives relaunch before acknowledgement');
        await s.acknowledge(UUID_A);
        const after = h.stored();
        assert.equal(after.later, undefined, label);
        assert.equal(after.active, null, label);
      } else {
        assert.ok(saved.active || saved.later, label + ': unresolved request retained');
        const retained = saved.active ?? saved.later!.request;
        assert.equal(retained.requestSecret, 'a'.repeat(64), label);
        assert.equal(saved.later?.recovered, undefined, label);
        assert.deepEqual(h.events, [], label);
        if (saved.later) {
          assert.equal(saved.later.accountId, owner.accountId, label);
          assert.equal(saved.later.role, owner.role, label);
        }

        // The next launch checks again and can deliver a later signed result.
        h.setResponse(outcomes[0]!);
        s = h.create();
        const next = h.stored().active ? await run(s.resolvePending('boot')) : (await run(s.checkLater()), undefined);
        assert.ok(h.stored().later?.recovered, label + ': later success retained');
        if (next?.state === 'done') await s.acknowledgeOutcome(next);
        else await s.acknowledge(UUID_A);
        assert.deepEqual(h.stored(), { active: null, later: undefined }, label);
      }
    }
  }
});
