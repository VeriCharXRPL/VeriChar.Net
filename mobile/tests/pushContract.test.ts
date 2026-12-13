import test from 'node:test';
import assert from 'node:assert/strict';
import { buildGenericPush, parsePushPayload, PUSH_EVENTS, PushContractError, type PushEventType } from '../src/notifications/pushContract.ts';

const RID = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const code = (fn: () => unknown) => { try { fn(); } catch (e) { return (e as PushContractError).code; } return 'no_throw'; };

test('push: every generic payload round-trips to its screen for an allowed role', () => {
  for (const [ev, def] of Object.entries(PUSH_EVENTS)) {
    for (const role of def.roles) {
      const r = parsePushPayload(buildGenericPush(ev as PushEventType, RID), role);
      assert.deepEqual([r.eventType, r.screen, r.resourceId, r.role], [ev, def.screen, RID, role]);
    }
  }
});
test('push: wrong role for the event is refused', () => {
  assert.equal(code(() => parsePushPayload(buildGenericPush('charity_confirmation_requested', RID), 'vendor')), 'event_not_for_role');
  assert.equal(code(() => parsePushPayload(buildGenericPush('vendor_fulfillment_assigned', RID), 'charity')), 'event_not_for_role');
});
test('push: PII, names, amounts, addresses and locations in text are rejected', () => {
  const base = buildGenericPush('charity_confirmation_requested', RID);
  for (const body of ['Maple Shelter: confirm delivery of Jane Doe', 'Confirm the $1,200 delivery', 'Release of 500 XRP is ready', '123 Main Street needs confirmation', 'Delivered to 41.8781, -87.6298', 'Call 312-555-0147', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', 'jane@example.org']) {
    assert.equal(code(() => parsePushPayload({ ...base, body }, 'charity')), 'text_not_generic', body);
  }
  assert.equal(code(() => parsePushPayload({ ...base, title: 'Maple Shelter' }, 'charity')), 'text_not_generic');
});
test('push: extra keys in payload or data are rejected (no smuggled fields)', () => {
  const base = buildGenericPush('escrow_release_confirmed', RID);
  assert.equal(code(() => parsePushPayload({ ...base, subtitle: 'x' }, 'vendor')), 'unknown_key');
  assert.equal(code(() => parsePushPayload({ ...base, data: { ...base.data, amount: '5' } }, 'vendor')), 'unknown_key');
  assert.equal(code(() => parsePushPayload({ ...base, data: { event_type: base.data.event_type, network: 'testnet' } }, 'vendor')), 'unknown_key');
});
test('push: non-testnet network, unknown event, non-opaque resource id are rejected', () => {
  const base = buildGenericPush('escrow_release_confirmed', RID);
  assert.equal(code(() => parsePushPayload({ ...base, data: { ...base.data, network: 'mainnet' } }, 'vendor')), 'network_not_testnet');
  assert.equal(code(() => parsePushPayload({ ...base, data: { ...base.data, event_type: 'donor_receipt' } }, 'vendor')), 'event_type_unknown');
  assert.equal(code(() => parsePushPayload({ ...base, data: { ...base.data, event_type: '__proto__' } }, 'vendor')), 'event_type_unknown');
  for (const id of ['need-123', 'Maple Shelter', '1200', '3f1c2a9e-8b7d-1c6a-9e51-2d4f6a8b0c1d', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh']) {
    assert.equal(code(() => parsePushPayload({ ...base, data: { ...base.data, resource_id: id } }, 'vendor')), 'resource_id_invalid', id);
  }
  for (const bad of [null, 'x', [], { title: 'VeriChar' }]) assert.ok(code(() => parsePushPayload(bad, 'vendor')) !== 'no_throw');
});
test('push: no template can itself contain a leak (static check of the closed list)', () => {
  for (const def of Object.values(PUSH_EVENTS)) assert.doesNotMatch(def.body, /[$\d@]|xrp|usd|street|\br[1-9A-HJ-NP-Za-km-z]{24,}/i);
});
