import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createApiClient, ApiError, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { toNativeXamanSignUrl } from '../src/auth/xaman.ts';
import { createXamanSession, POLL_BACKOFF_MS, POLL_WINDOW_MS, type PendingRequest } from '../src/auth/xamanSession.ts';
import { GOOD_ENV, TOKEN, UUID_A, UUID_B } from './helpers.ts';

const SIGN_HTTPS = 'https://xumm.app/sign/' + UUID_B;
const SIGN_NATIVE = 'xumm://xumm.app/sign/' + UUID_B;
const SECRET = 'a'.repeat(64);

test('Item 4: toNativeXamanSignUrl converts allowlisted https URLs to xumm:// and start falls back to https if native throws', async () => {
  assert.equal(toNativeXamanSignUrl(SIGN_HTTPS), SIGN_NATIVE);
  assert.equal(toNativeXamanSignUrl('https://xaman.app/sign/' + UUID_B), SIGN_NATIVE);
  assert.equal(toNativeXamanSignUrl(SIGN_NATIVE), SIGN_NATIVE);
  assert.throws(() => toNativeXamanSignUrl('https://evil.example/sign/' + UUID_B), /xaman_sign_url_refused/);

  const opened: string[] = [];
  let stored: PendingRequest | null = null;
  const s = createXamanSession({
    save: async (r) => { stored = r; },
    load: async () => stored,
    clear: async () => { stored = null; },
    openUrl: async (u) => {
      opened.push(u);
      if (u.startsWith('xumm://')) throw new Error('no native handler');
    },
    finish: async () => ({ pending: true }),
  });
  const rec: PendingRequest = { kind: 'link', requestId: UUID_A, requestSecret: SECRET, expiresAt: new Date(Date.now() + 300_000).toISOString(), ctx: { screen: 'vendor-orders' }, signUrl: SIGN_HTTPS };
  await s.start(rec, SIGN_HTTPS);
  assert.deepEqual(opened, [SIGN_NATIVE, SIGN_HTTPS]);
});

test('Item 2: tryCancel checks payload status before cancelling (signed finishes; resolved stays pending; unresolved cancels)', async () => {
  const make = (finishAnswer: { pending: true; payloadResolved?: boolean } | { pending: false; linked: true } | Error) => {
    let stored: PendingRequest | null = {
      kind: 'link', requestId: UUID_A, requestSecret: SECRET,
      expiresAt: new Date(Date.now() + 300_000).toISOString(), ctx: { screen: 'vendor-orders' }, signUrl: SIGN_HTTPS,
    };
    const s = createXamanSession({
      save: async (r) => { stored = r; },
      load: async () => stored,
      clear: async () => { stored = null; },
      openUrl: async () => {},
      finish: async () => {
        if (finishAnswer instanceof Error) throw finishAnswer;
        return finishAnswer;
      },
    });
    return { s, get stored() { return stored; } };
  };

  // Already signed -> tryCancel finishes the link instead of reporting cancelled!
  const signed = make({ pending: false, linked: true });
  assert.equal((await signed.s.tryCancel()).state, 'done');
  assert.equal(signed.stored, null);

  // Resolved in Xaman (waiting for hex/ledger) -> tryCancel keeps waiting and does NOT wipe pending!
  const resolved = make({ pending: true, payloadResolved: true });
  assert.equal((await resolved.s.tryCancel()).state, 'pending');
  assert.equal(resolved.stored?.requestId, UUID_A);

  // Unresolved -> tryCancel clears and returns cancelled
  const unresolved = make({ pending: true, payloadResolved: false });
  assert.equal((await unresolved.s.tryCancel()).state, 'cancelled');
  assert.equal(unresolved.stored, null);

  // Network error -> tryCancel does NOT wipe a potentially signed request
  const offline = make(new TypeError('offline'));
  assert.equal((await offline.s.tryCancel()).state, 'error');
  assert.equal(offline.stored?.requestId, UUID_A);
});

test('Item 6: finishDonorGift & finish never treat declined/expired/waiting_for_ledger as done, and only pass boolean payloadResolved', async () => {
  let body: unknown = {};
  const fetchImpl: FetchLike = async () => ({ status: 202, text: async () => JSON.stringify(body) });
  const api = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'donor' });

  body = { network: 'testnet', state: 'declined' };
  await assert.rejects(() => api.finishDonorGift(UUID_A, SECRET), (e: unknown) => e instanceof ApiError && e.code === 'signature_declined');

  body = { network: 'testnet', state: 'expired' };
  await assert.rejects(() => api.finishDonorGift(UUID_A, SECRET), (e: unknown) => e instanceof ApiError && e.code === 'signature_expired');

  body = { network: 'testnet', state: 'waiting_for_ledger' };
  assert.deepEqual(await api.finishDonorGift(UUID_A, SECRET), { pending: true, payloadResolved: true });

  body = { network: 'testnet', state: 'waiting_for_signature' };
  const p = await api.finishDonorGift(UUID_A, SECRET);
  assert.deepEqual(p, { pending: true });
  assert.equal('payloadResolved' in p, false, 'omits payloadResolved when server did not return a boolean');

  body = { network: 'testnet', state: 'waiting_for_signature', payloadResolved: 'yes' };
  const p2 = await api.finishDonorGift(UUID_A, SECRET);
  assert.equal('payloadResolved' in p2, false, 'only real booleans pass through');

  body = { network: 'testnet', state: 'linked', gift: { id: UUID_A } };
  assert.equal((await api.finishDonorGift(UUID_A, SECRET)).pending, false);
});

test('Item 3, 8, 9 structural checks: timer cleanup, bounded backoff, SecureStore fallback, passkey error handling', () => {
  assert.ok(POLL_WINDOW_MS >= 300_000);
  assert.ok(POLL_BACKOFF_MS.length >= 5 && POLL_BACKOFF_MS[POLL_BACKOFF_MS.length - 1]! <= 10_000);

  const sheet = readFileSync(join(import.meta.dirname, '..', 'src', 'sheets', 'XamanSheet.tsx'), 'utf8');
  assert.match(sheet, /clearNotOpenedTimer/);
  assert.match(sheet, /if \(!didOpen\)/);

  const signer = readFileSync(join(import.meta.dirname, '..', 'src', 'flows', 'signer.tsx'), 'utf8');
  assert.match(signer, /pendingRef.current/);
  assert.match(signer, /session.tryCancel()/);

  const settings = readFileSync(join(import.meta.dirname, '..', 'src', 'screens', 'SettingsScreen.tsx'), 'utf8');
  assert.match(settings, /label="Add a passkey"[^>]*busy={busy}/);
  assert.match(settings, /runBusy.current/);

  const passkeys = readFileSync(join(import.meta.dirname, '..', 'src', 'auth', 'passkeys.ts'), 'utf8');
  assert.match(passkeys, /isCancelledErr/);
  assert.ok(passkeys.includes('vault ? { ...baseCreateReq, extensions:'));

  const veripro = readFileSync(join(import.meta.dirname, '..', 'src', 'veripro', 'VeriProApp.tsx'), 'utf8');
  assert.match(veripro, /createXamanSession/);
  assert.match(veripro, /useXamanReturn/);
  assert.match(veripro, /<XamanSheet/);
});
