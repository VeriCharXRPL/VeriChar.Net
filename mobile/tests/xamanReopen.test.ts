import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createApiClient, ApiError, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { createXamanSession, type PendingRequest } from '../src/auth/xamanSession.ts';
import { GOOD_ENV, TOKEN, UUID_A, UUID_B } from './helpers.ts';

// Vendor "Set up payments": link the wallet in Xaman. "Open Xaman" on the Approve sheet must never
// reopen a request Xaman already resolved (Xaman: "This payload has already been signed or rejected").
const SIGN = 'https://xumm.app/sign/' + UUID_B;
const NATIVE_SIGN = 'xumm://xumm.app/sign/' + UUID_B;
const SECRET = 'a'.repeat(64);

function harness(answers: Array<{ pending: true; payloadResolved?: boolean } | { pending: false; [k: string]: unknown } | Error>) {
  let stored: PendingRequest | null = null;
  const opened: string[] = [];
  let finishes = 0;
  const s = createXamanSession({
    save: async (r) => { stored = JSON.parse(JSON.stringify(r)); },
    load: async () => stored,
    clear: async () => { stored = null; },
    openUrl: async (u) => { opened.push(u); },
    finish: async () => {
      const a = answers[Math.min(finishes, answers.length - 1)]!;
      finishes++;
      if (a instanceof Error) throw a;
      return a;
    },
  });
  const rec: PendingRequest = { kind: 'link', requestId: UUID_A, requestSecret: SECRET, expiresAt: new Date(Date.now() + 300_000).toISOString(), ctx: { screen: 'vendor-orders' }, signUrl: SIGN };
  return { s, rec, opened, get stored() { return stored; }, get finishes() { return finishes; } };
}

test('vendor link: Open Xaman while still unsigned and unresolved reopens the same request', async () => {
  const h = harness([{ pending: true, payloadResolved: false }]);
  await h.s.start(h.rec, SIGN);
  assert.deepEqual(h.opened, [NATIVE_SIGN]);
  const o = await h.s.reopen();
  assert.equal(o.state, 'opened');
  assert.deepEqual(h.opened, [NATIVE_SIGN, NATIVE_SIGN]);
  assert.equal(h.stored?.requestId, UUID_A);
});

test('vendor link: signed in Xaman but result not readable yet (resolved) is never reopened; keeps waiting', async () => {
  const h = harness([{ pending: true, payloadResolved: true }]);
  await h.s.start(h.rec, SIGN);
  const o = await h.s.reopen();
  assert.equal(o.state, 'pending');
  assert.deepEqual(h.opened, [NATIVE_SIGN], 'the resolved request was not opened again');
  assert.equal(h.stored?.requestId, UUID_A, 'the saved request is kept so the poll can finish it');
});

test('vendor link: signed and readable, Open Xaman finishes the link instead of reopening', async () => {
  const h = harness([{ pending: true, payloadResolved: true }, { pending: false, linked: true, account: { address: 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz' } }]);
  await h.s.start(h.rec, SIGN);
  assert.equal((await h.s.reopen()).state, 'pending');
  const o = await h.s.reopen();
  assert.equal(o.state, 'done');
  assert.equal((o as { result: { account?: { address?: string } } }).result.account?.address, 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz');
  assert.deepEqual(h.opened, [NATIVE_SIGN]);
  assert.equal(h.stored, null);
});

test('vendor link: a rejected request is not reopened; the outcome is reported once', async () => {
  const h = harness([new ApiError(409, 'signature_declined')]);
  await h.s.start(h.rec, SIGN);
  const o = await h.s.reopen();
  assert.equal(o.state, 'rejected');
  assert.deepEqual(h.opened, [NATIVE_SIGN]);
  assert.equal(h.stored, null);
});

test('vendor link: unknown status (older server without payloadResolved, or network error) does not reopen', async () => {
  const h = harness([{ pending: true }]);
  await h.s.start(h.rec, SIGN);
  assert.equal((await h.s.reopen()).state, 'pending');
  assert.deepEqual(h.opened, [NATIVE_SIGN]);
  const n = harness([new TypeError('offline')]);
  await n.s.start(n.rec, SIGN);
  assert.equal((await n.s.reopen()).state, 'error');
  assert.deepEqual(n.opened, [NATIVE_SIGN]);
  assert.equal(n.stored?.requestId, UUID_A);
});

test('vendor link: a stale saved request from before an upgrade is checked on Open Xaman, not blindly reopened', async () => {
  const h = harness([{ pending: false, linked: true, account: { address: 'rJWGCzJ9WVuYDmQeJJ7QrSRHUaqNknb7yz' } }]);
  await h.s.start(h.rec, SIGN);
  h.opened.length = 0; // fresh process after the upgrade: nothing opened yet
  const o = await h.s.reopen();
  assert.equal(o.state, 'done');
  assert.deepEqual(h.opened, []);
});

test('the Approve sheet Open Xaman button goes through the status check and closes on cleared 4xx errors', () => {
  const signer = readFileSync(join(import.meta.dirname, '..', 'src', 'flows', 'signer.tsx'), 'utf8');
  assert.match(signer, /session\.reopen\(\)/);
  assert.doesNotMatch(signer, /onOpen=\{\(\) => \(sheet && sheet\.signUrl \? openUrl\(sheet\.signUrl\)/);
  assert.match(signer, /if \(o\.state === 'error'\) \{[\s\S]*if \(o\.cleared \|\| !\(await session\.load\(\)\)\) return finishWith\(o\);/);
});

test('vendor link resume after signing in Xaman finishes with linked address and never reports cancelled', async () => {
  const addr = 'r4GSgeMUoFkmVad7UZJFTXm61V2WJpi86y';
  const h = harness([
    { pending: true, payloadResolved: false },
    { pending: false, linked: true, account: { address: addr } },
  ]);
  await h.s.start(h.rec, SIGN);
  assert.equal((await h.s.resolvePending('poll')).state, 'pending');
  const resumed = await h.s.resolvePending('appstate');
  assert.equal(resumed.state, 'done');
  assert.deepEqual(resumed.state === 'done' ? resumed.result : null, { pending: false, linked: true, account: { address: addr } });
  assert.equal(h.stored, null);
});

test('finish responses carry payloadResolved for link and gift requests', async () => {
  let body: unknown = {};
  const fetchImpl: FetchLike = async () => ({ status: 202, text: async () => JSON.stringify(body) });
  const api = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'donor' });
  body = { state: 'waiting_for_signature', payloadResolved: true };
  assert.deepEqual(await api.linkFinish(UUID_A, SECRET), { pending: true, payloadResolved: true });
  body = { state: 'waiting_for_signature', payloadResolved: false };
  assert.deepEqual(await api.linkFinish(UUID_A, SECRET), { pending: true, payloadResolved: false });
  body = { state: 'waiting_for_signature' };
  assert.deepEqual(await api.linkFinish(UUID_A, SECRET), { pending: true });
  body = { network: 'testnet', state: 'waiting_for_ledger' };
  assert.deepEqual(await api.finishDonorGift(UUID_A, SECRET), { pending: true, payloadResolved: true });
  body = { network: 'testnet', state: 'waiting_for_signature', payloadResolved: false };
  assert.deepEqual(await api.finishDonorGift(UUID_A, SECRET), { pending: true, payloadResolved: false });
});
