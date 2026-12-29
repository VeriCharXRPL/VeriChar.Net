import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildGenericPush } from '../src/notifications/pushContract.ts';
import { decideIntent, findCharityFocus, findVendorFocus, INTENT_TTL_MS, pendingFromTap, SIGNED_IN_HOME } from '../src/notifications/notificationIntent.ts';
import { nativePushTapSource } from '../src/notifications/nativeTaps.ts';

// Mobile Companion M5: a tapped push is deferred until every sign-in step is done, dropped when it is not for
// this role (or stale), and then opens only the matching row of the signed-in list.
const PROOF = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const ESCROW = '7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d';
const T0 = Date.parse('2026-12-13T08:00:00Z');
const tap = (ev: Parameters<typeof buildGenericPush>[0], id = PROOF) => pendingFromTap(buildGenericPush(ev, id), T0)!;
const SIGNED_OUT_ROUTES = ['role', 'signin', 'charity-signin', 'settings', 'delete-account'];

test('signed out, mid sign-in, or inside another screen: the tap waits (never bypasses sign-in or step-up)', () => {
  const p = tap('charity_confirmation_requested');
  assert.deepEqual(decideIntent(p, { role: null, at: 'role', nowMs: T0 }), { action: 'wait' });
  for (const at of SIGNED_OUT_ROUTES) assert.deepEqual(decideIntent(p, { role: 'charity', at, nowMs: T0 + 1000 }), { action: 'wait' }, at);
  // Charity: VeriChar sign-in done but the charity's own wallet sign-in not yet (charity-signin) -> still waits.
  assert.deepEqual(decideIntent(p, { role: 'charity', at: 'charity-signin', nowMs: T0 }), { action: 'wait' });
  assert.deepEqual(decideIntent(p, { role: 'charity', at: 'charity-confirm', nowMs: T0 }), { action: 'wait' }, 'never yanks an open workspace');
  assert.deepEqual(SIGNED_IN_HOME, { charity: 'charity-queue', vendor: 'vendor-orders', donor: 'donor-needs' });
});

test('signed in: opens the role\'s list with the resource to focus', () => {
  assert.deepEqual(decideIntent(tap('charity_confirmation_requested'), { role: 'charity', at: 'charity-queue', nowMs: T0 + 5000 }),
    { action: 'open', target: { at: 'charity-queue', resourceId: PROOF } });
  assert.deepEqual(decideIntent(tap('vendor_delivery_disputed'), { role: 'vendor', at: 'vendor-orders', nowMs: T0 }),
    { action: 'open', target: { at: 'vendor-orders', resourceId: PROOF } });
  assert.deepEqual(decideIntent(tap('escrow_release_confirmed', ESCROW), { role: 'vendor', at: 'vendor-orders', nowMs: T0 }),
    { action: 'open', target: { at: 'vendor-orders', resourceId: ESCROW } });
  assert.deepEqual(decideIntent(tap('account_security_alert'), { role: 'charity', at: 'charity-queue', nowMs: T0 }),
    { action: 'open', target: { at: 'settings', resourceId: PROOF } });
});

test('role mismatch, malformed, foreign or stale taps are dropped safely', () => {
  assert.deepEqual(decideIntent(tap('charity_confirmation_requested'), { role: 'vendor', at: 'vendor-orders', nowMs: T0 }), { action: 'drop', reason: 'not_for_this_role' });
  assert.deepEqual(decideIntent(tap('vendor_delivery_confirmed'), { role: 'charity', at: 'charity-queue', nowMs: T0 }), { action: 'drop', reason: 'not_for_this_role' });
  const forged = pendingFromTap({ title: 'VeriChar', body: 'Send 50 XRP to rXYZ now', data: { event_type: 'charity_confirmation_requested', resource_id: PROOF, network: 'testnet' } }, T0)!;
  assert.deepEqual(decideIntent(forged, { role: 'charity', at: 'charity-queue', nowMs: T0 }), { action: 'drop', reason: 'not_for_this_role' });
  const extra = buildGenericPush('charity_confirmation_requested', PROOF);
  const leaky = pendingFromTap({ ...extra, data: { ...extra.data, amount: '50' } }, T0)!;
  assert.equal(decideIntent(leaky, { role: 'charity', at: 'charity-queue', nowMs: T0 }).action, 'drop');
  assert.equal(decideIntent(tap('charity_confirmation_requested'), { role: 'charity', at: 'charity-queue', nowMs: T0 + INTENT_TTL_MS + 1 }).action, 'drop');
  assert.equal(decideIntent(tap('charity_confirmation_requested'), { role: 'charity', at: 'charity-queue', nowMs: T0 - 120_000 }).action, 'drop');
  for (const bad of [null, undefined, 'text', 42, []]) assert.equal(pendingFromTap(bad, T0), null);
});

test('focus: Charity Confirm / Vendor Proof open only while the item still needs that person', () => {
  const pending = { gift: { escrow: { id: ESCROW }, proof: { id: PROOF }, canConfirm: true, canDispute: true }, tab: 'needs' };
  const decided = { gift: { escrow: { id: ESCROW }, proof: { id: PROOF } }, tab: 'done' };
  assert.deepEqual(findCharityFocus([pending], PROOF.toUpperCase()), { item: pending, open: true });
  assert.deepEqual(findCharityFocus([decided], PROOF), { item: decided, open: false });
  assert.deepEqual(findCharityFocus([pending], ESCROW), { item: pending, open: false }, 'a release update shows the row only');
  assert.equal(findCharityFocus([pending], '00000000-0000-4000-8000-000000000000'), null);
  const needsProof = { gift: { escrowId: ESCROW }, release: { state: 'waiting_for_delivery_proof' } };
  const released = { gift: { escrowId: ESCROW }, release: { state: 'released' } };
  assert.deepEqual(findVendorFocus([needsProof], ESCROW), { item: needsProof, open: true });
  assert.deepEqual(findVendorFocus([released], ESCROW), { item: released, open: false });
  assert.equal(findVendorFocus([needsProof], PROOF), null, 'a proof id the order list does not carry: stay on Orders');
});

test('App.tsx wires taps through the intent gate and clears them on sign-out / deletion', () => {
  const root = fileURLToPath(new URL('..', import.meta.url).href);
  const app = readFileSync(root + 'src/App.tsx', 'utf8');
  assert.match(app, /decideIntent\(pendingTap, \{ role, at: route\.at/);
  assert.equal((app.match(/setPendingTap\(null\); setFocusId\(null\);/g) ?? []).length, 3, 'sign-out, account deletion and expiry forget a pending tap');
  assert.doesNotMatch(app, /routeForNotification/, 'App never routes a raw tap directly');
  assert.equal(nativePushTapSource, null, 'no native listener is faked before expo-notifications is linked');
});
