import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { LEAKS, PUSH_EVENTS, PUSH_TITLE, buildGenericPush } from '../src/notifications/pushContract.ts';
import { COMPANION_APP_VERSION, createDevicePush, routeForNotification } from '../src/notifications/devicePush.ts';
import type { DeviceView } from '../src/api/client.ts';

// Drift: the backend contract (backend/src/mobilePushContract.js) is the server half of this exact table.
const root = fileURLToPath(new URL('../..', import.meta.url).href);
const server = createRequire(import.meta.url)(root + 'backend/src/mobilePushContract.js') as {
  PUSH_TITLE: string; PUSH_EVENTS: Record<string, { roles: string[]; body: string; screen: string }>; LEAKS: RegExp[];
  assertGenericPushPayload(p: unknown, role: string): unknown;
};
const RID = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const plain = (o: unknown) => JSON.parse(JSON.stringify(o));

test('drift: event table, title, leak patterns and wire shape are identical to the backend contract', () => {
  assert.equal(PUSH_TITLE, server.PUSH_TITLE);
  assert.deepEqual(Object.keys(PUSH_EVENTS), Object.keys(server.PUSH_EVENTS), 'same events, same order');
  assert.deepEqual(plain(PUSH_EVENTS), plain(server.PUSH_EVENTS));
  assert.deepEqual(LEAKS.map((r) => [r.source, r.flags]), server.LEAKS.map((r) => [r.source, r.flags]));
  for (const [ev, def] of Object.entries(PUSH_EVENTS)) {
    for (const role of def.roles) server.assertGenericPushPayload(buildGenericPush(ev as keyof typeof PUSH_EVENTS, RID), role);
  }
});

test('app version: the registered version is the shipped one', () => {
  const pkg = JSON.parse(readFileSync(root + 'mobile/package.json', 'utf8')) as { version: string };
  assert.equal(COMPANION_APP_VERSION, pkg.version);
  assert.ok(readFileSync(root + 'mobile/app.config.ts', 'utf8').includes("version: '" + COMPANION_APP_VERSION + "'"));
});

test('routing: each generic push opens its list screen for its role; anything else is dropped', () => {
  const p = (ev: keyof typeof PUSH_EVENTS) => buildGenericPush(ev, RID);
  assert.deepEqual(routeForNotification(p('charity_confirmation_requested'), 'charity'), { at: 'charity-queue', resourceId: RID });
  assert.deepEqual(routeForNotification(p('vendor_delivery_confirmed'), 'vendor'), { at: 'vendor-orders', resourceId: RID });
  assert.deepEqual(routeForNotification(p('vendor_fulfillment_assigned'), 'vendor'), { at: 'vendor-orders', resourceId: RID });
  assert.deepEqual(routeForNotification(p('escrow_release_confirmed'), 'charity'), { at: 'charity-queue', resourceId: RID });
  assert.deepEqual(routeForNotification(p('refund_window_approaching'), 'vendor'), { at: 'vendor-orders', resourceId: RID });
  assert.deepEqual(routeForNotification(p('account_security_alert'), 'charity'), { at: 'settings', resourceId: RID });
  // OS envelope keys are ignored; our own extra keys are not.
  const base = p('account_security_alert');
  assert.deepEqual(routeForNotification({ ...base, data: { ...base.data, aps: { alert: 'x' }, 'google.message_id': '1', from: '123', collapse_key: 'k' } }, 'vendor'), { at: 'settings', resourceId: RID });
  assert.equal(routeForNotification({ ...base, data: { ...base.data, amount: '5' } }, 'vendor'), null);
  assert.equal(routeForNotification(p('charity_confirmation_requested'), 'vendor'), null, 'wrong role');
  assert.equal(routeForNotification({ ...base, body: 'Jane Doe sent 500 XRP' }, 'vendor'), null);
  assert.equal(routeForNotification({ ...base, data: { ...base.data, network: 'mainnet' } }, 'vendor'), null);
  assert.equal(routeForNotification(base, null), null);
  assert.equal(routeForNotification({ title: 'VeriChar', body: 'x' }, 'vendor'), null);
});

const view = (id: string, install: string): DeviceView => ({ deviceId: id, deviceInstallId: install, platform: 'ios', provider: 'apns', role: 'vendor', tokenStatus: 'active', tokenHint: 'abcd', appVersion: '0.1.0', lastSeenAt: '', createdAt: '', expiresAt: '' });

function fakeApi(full: boolean) {
  const calls: { m: string; arg?: unknown }[] = [];
  const api = {
    getSecurity: async () => ({ session: { passcodeOk: full, secondFactorOk: full, expiresAt: '', steppedUpAt: null, stepUpFresh: false } }) as never,
    registerDevice: async (d: unknown) => { calls.push({ m: 'register', arg: d }); return { network: 'testnet' as const, device: view('9b2e4d1c-0a3f-4e5b-8c7d-6e5f4a3b2c1d', (d as { deviceInstallId: string }).deviceInstallId) }; },
    listDevices: async () => { calls.push({ m: 'list' }); return { network: 'testnet' as const, maxDevices: 5, devices: [view('1b2e4d1c-0a3f-4e5b-8c7d-6e5f4a3b2c1d', 'a1b2c3d4-0a3f-4e5b-8c7d-6e5f4a3b2c1d')] }; },
    revokeDevice: async (id: string) => { calls.push({ m: 'revoke', arg: id }); return null; },
  };
  return { api, calls };
}
const memIds = (initial: string | null = null) => { let v = initial; return { load: async () => v, save: async (id: string) => { v = id; }, get: () => v }; };

test('register: only with a full session and a native token; install id is random and kept', async () => {
  const ids = memIds();
  const src = { platform: 'ios' as const, getDeviceToken: async () => 'ab'.repeat(32) };
  const half = fakeApi(false);
  assert.deepEqual(await createDevicePush({ api: half.api, source: src, installIds: ids, appVersion: '0.1.0', newUuid: () => RID }).registerAfterSignIn(), { skipped: 'session_not_full' });
  assert.equal(half.calls.length, 0);
  const none = fakeApi(true);
  assert.deepEqual(await createDevicePush({ api: none.api, source: null, installIds: ids, appVersion: '0.1.0', newUuid: () => RID }).registerAfterSignIn(), { skipped: 'push_unavailable' });
  assert.deepEqual(await createDevicePush({ api: none.api, source: { platform: 'android', getDeviceToken: async () => null }, installIds: ids, appVersion: '0.1.0', newUuid: () => RID }).registerAfterSignIn(), { skipped: 'push_unavailable' });
  const ok = fakeApi(true);
  const dp = createDevicePush({ api: ok.api, source: src, installIds: ids, appVersion: '0.1.0', newUuid: () => RID });
  const r = await dp.registerAfterSignIn();
  assert.ok('registered' in r);
  assert.deepEqual(ok.calls[0], { m: 'register', arg: { deviceInstallId: RID, platform: 'ios', provider: 'apns', pushToken: 'ab'.repeat(32), appVersion: '0.1.0' } });
  assert.equal(ids.get(), RID);
  assert.equal(await dp.revokeOnSignOut(), true);
  assert.deepEqual(ok.calls[1], { m: 'revoke', arg: '9b2e4d1c-0a3f-4e5b-8c7d-6e5f4a3b2c1d' });
  const android = fakeApi(true);
  await createDevicePush({ api: android.api, source: { platform: 'android', getDeviceToken: async () => 'A'.repeat(140) }, installIds: memIds(), appVersion: '0.1.0', newUuid: () => RID }).registerAfterSignIn();
  assert.equal((android.calls[0]!.arg as { provider: string }).provider, 'fcm');
  const broken = { ...fakeApi(true).api, registerDevice: async () => { throw new Error('503'); } };
  assert.deepEqual(await createDevicePush({ api: broken, source: src, installIds: memIds(), appVersion: '0.1.0', newUuid: () => RID }).registerAfterSignIn(), { skipped: 'registration_failed' });
  assert.deepEqual(await createDevicePush({ api: ok.api, source: src, installIds: memIds(), appVersion: '0.1.0', newUuid: () => 'not-a-uuid' }).registerAfterSignIn(), { skipped: 'registration_failed' });
});

test('sign-out: finds this phone by its install id after a restart; never throws', async () => {
  const f = fakeApi(true);
  const dp = createDevicePush({ api: f.api, source: null, installIds: memIds('a1b2c3d4-0a3f-4e5b-8c7d-6e5f4a3b2c1d'), appVersion: '0.1.0', newUuid: () => RID });
  assert.equal(await dp.revokeOnSignOut(), true);
  assert.deepEqual(f.calls.map((c) => c.m), ['list', 'revoke']);
  assert.equal(await createDevicePush({ api: f.api, source: null, installIds: memIds(null), appVersion: '0.1.0', newUuid: () => RID }).revokeOnSignOut(), false);
  const broken = { ...f.api, listDevices: async () => { throw new Error('401'); } };
  assert.equal(await createDevicePush({ api: broken, source: null, installIds: memIds(RID), appVersion: '0.1.0', newUuid: () => RID }).revokeOnSignOut(), false);
});
