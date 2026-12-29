'use strict';

// Mobile Companion M3: generic-text-only push contract, device routes, revocation hooks, the outbox
// notifier and the direct APNs / FCM worker. In-memory stores over HTTP; the worker runs against injected
// fake transports, so no test ever opens a network connection to Apple or Google.

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { generateKeyPairSync, randomBytes, randomUUID, verify } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const C = require('../src/mobilePushContract');
const S = require('../src/mobilePushStore');
const A = require('../src/mobilePushApi');
const W = require('../src/mobilePushWorker');
const { jsonCall, walletSession, fullSession } = require('./helpers/accountSession');
const sec = require('../src/accountSecurity');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const PREV_KEY = Buffer.alloc(32, 4).toString('hex');
const RID = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const APNS_TOKEN = (n = 1) => n.toString(16).padStart(2, '0').repeat(32);
const FCM_TOKEN = (n = 1) => 'fcm' + String(n).padStart(3, '0') + ':' + 'A'.repeat(120);
const code = (fn) => { try { fn(); } catch (e) { return e.code; } return 'no_throw'; };
const ROOT = path.join(__dirname, '..', '..');

describe('mobile push contract (generic text only)', () => {
  it('every event builds and passes the outbound guard for exactly its roles', () => {
    for (const ev of C.PUSH_EVENT_TYPES) {
      for (const role of ['charity', 'vendor']) {
        const p = C.buildGenericPush(ev, RID);
        const allowed = C.PUSH_EVENTS[ev].roles.includes(role);
        assert.equal(code(() => C.assertGenericPushPayload(p, role)), allowed ? 'no_throw' : 'event_not_for_role', ev + ' ' + role);
      }
    }
  });
  it('fixed texts carry no digits, currency, contact, or crypto jargon', () => {
    for (const s of [C.PUSH_TITLE, ...Object.values(C.PUSH_EVENTS).map((e) => e.body)]) {
      assert.doesNotMatch(s, /\d|\$|@/);
      assert.doesNotMatch(s, /\b(wallet|custody|pool|seed|crypto|ledger|escrow|xrpl|token|drops)\b/i);
    }
  });
  it('refuses PII, names, amounts, addresses, hashes and any text that is not the template', () => {
    const base = C.buildGenericPush('charity_confirmation_requested', RID);
    for (const body of ['Maple Shelter: confirm delivery of Jane Doe', 'Confirm the $1,200 delivery', 'Release of 500 XRP is ready', '123 Main Street needs confirmation',
      'Delivered to 41.8781, -87.6298', 'Call 312-555-0147', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', 'jane@example.org', 'a'.repeat(64)]) {
      assert.equal(code(() => C.assertGenericPushPayload({ ...base, body }, 'charity')), 'text_not_generic', body);
    }
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, title: 'Maple Shelter' }, 'charity')), 'text_not_generic');
  });
  it('refuses extra / missing keys, non-string data, wrong network, unknown events, non-opaque ids and other roles', () => {
    const base = C.buildGenericPush('escrow_release_confirmed', RID);
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, subtitle: 'x' }, 'vendor')), 'unknown_key');
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, data: { ...base.data, amount: '5' } }, 'vendor')), 'unknown_key');
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, data: { event_type: base.data.event_type, network: 'testnet' } }, 'vendor')), 'unknown_key');
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, data: { ...base.data, resource_id: 5 } }, 'vendor')), 'data_invalid');
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, data: { ...base.data, network: 'mainnet' } }, 'vendor')), 'network_not_testnet');
    assert.equal(code(() => C.assertGenericPushPayload(base, 'vendor', { network: 'mainnet' })), 'network_not_testnet');
    assert.equal(code(() => C.assertGenericPushPayload({ ...base, data: { ...base.data, event_type: '__proto__' } }, 'vendor')), 'event_type_unknown');
    for (const id of ['need-123', '1200', '3f1c2a9e-8b7d-1c6a-9e51-2d4f6a8b0c1d', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh']) {
      assert.equal(code(() => C.assertGenericPushPayload({ ...base, data: { ...base.data, resource_id: id } }, 'vendor')), 'resource_id_invalid', id);
      assert.equal(code(() => C.buildGenericPush('escrow_release_confirmed', id)), 'resource_id_invalid', id);
    }
    for (const role of ['donor', 'clinician', 'enterprise']) assert.equal(code(() => C.assertGenericPushPayload(base, role)), 'role_not_supported');
    assert.equal(code(() => C.assertGenericPushPayload(Object.assign(Object.create({ x: 1 }), base), 'vendor')), 'payload_invalid');
  });
  it('APNs and FCM wire shapes carry only the alert text and the three data keys', () => {
    const p = C.buildGenericPush('account_security_alert', RID);
    assert.deepEqual(C.apnsBody(p), { aps: { alert: { title: 'VeriChar', body: 'Please review your account security.' } }, event_type: 'account_security_alert', resource_id: RID, network: 'testnet' });
    const m = C.fcmMessage(p, 'tok').message;
    assert.deepEqual(Object.keys(m).sort(), ['android', 'data', 'notification', 'token']);
    assert.deepEqual(m.data, p.data);
    assert.ok(Object.values(m.data).every((v) => typeof v === 'string'));
    assert.deepEqual(m.android, { priority: 'HIGH', ttl: '86400s', notification: { channel_id: 'verichar_updates' } });
  });
  it('drift: migration 020 event list and event/role trigger match the contract', () => {
    const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '020_mobile_push_devices.sql'), 'utf8');
    const list = /event_type\s+TEXT NOT NULL CHECK \(event_type IN \(([^)]*)\)\)/.exec(sql)[1].match(/'([a-z_]+)'/g).map((s) => s.slice(1, -1));
    assert.deepEqual([...list].sort(), [...C.PUSH_EVENT_TYPES].sort());
    const matrix = {};
    const re = /NEW\.event_type (?:IN \(([^)]*)\)|= '([a-z_]+)') AND dev_role (?:= '([a-z]+)'|IN \(([^)]*)\))/g;
    for (const m of sql.matchAll(re)) {
      const evs = m[1] ? m[1].match(/'([a-z_]+)'/g).map((s) => s.slice(1, -1)) : [m[2]];
      const roles = m[3] ? [m[3]] : m[4].match(/'([a-z]+)'/g).map((s) => s.slice(1, -1));
      for (const e of evs) matrix[e] = roles;
    }
    for (const ev of C.PUSH_EVENT_TYPES) assert.deepEqual(matrix[ev], [...C.PUSH_EVENTS[ev].roles], ev);
    assert.doesNotMatch(sql, /'expo'/, 'no third-party relay provider');
  });
  it('drift: mobile/src/notifications/pushContract.ts mirrors the event table byte-for-byte', () => {
    const ts = fs.readFileSync(path.join(ROOT, 'mobile', 'src', 'notifications', 'pushContract.ts'), 'utf8');
    assert.match(ts, /export const PUSH_TITLE = 'VeriChar' as const;/);
    const rows = [...ts.matchAll(/^\s+([a-z_]+): \{ roles: \[([^\]]*)\], body: '([^']*)', screen: '([A-Za-z]+)' \},$/gm)];
    const mobile = Object.fromEntries(rows.map((m) => [m[1], { roles: m[2].match(/'([a-z]+)'/g).map((s) => s.slice(1, -1)), body: m[3], screen: m[4] }]));
    assert.deepEqual(Object.keys(mobile), [...C.PUSH_EVENT_TYPES], 'same events, same order');
    for (const ev of C.PUSH_EVENT_TYPES) assert.deepEqual(mobile[ev], { roles: [...C.PUSH_EVENTS[ev].roles], body: C.PUSH_EVENTS[ev].body, screen: C.PUSH_EVENTS[ev].screen }, ev);
  });
});

describe('mobile push token sealing (HKDF subkeys of APPLICATION_DATA_KEY)', () => {
  it('seals with an AAD bound to device + provider + platform; the previous key still opens and indexes', () => {
    const keys = S.deriveMobilePushKeys(DATA_KEY, '');
    const b = { deviceId: randomUUID(), provider: 'apns', platform: 'ios' };
    const sealed = S.sealPushToken(keys, b, APNS_TOKEN());
    assert.equal(S.openPushToken(keys, b, sealed), APNS_TOKEN());
    assert.throws(() => S.openPushToken(keys, { ...b, deviceId: randomUUID() }, sealed), /push_token_unreadable/);
    assert.ok(!sealed.ciphertext.toString('latin1').includes(APNS_TOKEN()));
    const rotated = S.deriveMobilePushKeys(PREV_KEY, DATA_KEY); // rotated: new current key, old key read-only
    assert.equal(S.openPushToken(rotated, b, sealed), APNS_TOKEN());
    const idx = S.pushTokenBlindIndexes(rotated, 'apns', APNS_TOKEN());
    assert.equal(idx.length, 2);
    assert.equal(idx[1], S.pushTokenBlindIndexes(keys, 'apns', APNS_TOKEN())[0]);
    assert.match(idx[0], /^[0-9a-f]{64}$/);
    assert.throws(() => S.deriveMobilePushKeys('nothex', ''), /APPLICATION_DATA_KEY/);
  });
});

describe('mobile push gates and validation', () => {
  it('Testnet only and off unless MOBILE_PUSH_ENABLED=true', () => {
    assert.equal(A.mobilePushGate({ env: { MOBILE_PUSH_ENABLED: 'true' }, network: 'mainnet' }), 'mobile_push_testnet_only');
    assert.equal(A.mobilePushGate({ env: {}, network: 'testnet' }), 'mobile_push_disabled');
    assert.equal(A.mobilePushGate({ env: { MOBILE_PUSH_ENABLED: 'yes' }, network: 'testnet' }), 'mobile_push_disabled');
    assert.equal(A.mobilePushGate({ env: { MOBILE_PUSH_ENABLED: 'true' }, network: 'testnet' }), null);
  });
  it('validates platform / provider pairs, token shapes and versions; no relay provider exists', () => {
    const ok = { deviceInstallId: RID, platform: 'ios', provider: 'apns', pushToken: APNS_TOKEN(), appVersion: '0.1.0' };
    assert.ok(A.validateRegistration(ok).value);
    assert.equal(A.validateRegistration({ ...ok, provider: 'expo', pushToken: 'ExponentPushToken[abc]' }).error, 'invalid_provider');
    assert.equal(A.validateRegistration({ ...ok, platform: 'android' }).error, 'provider_platform_mismatch');
    assert.equal(A.validateRegistration({ ...ok, pushToken: 'zz' }).error, 'invalid_push_token');
    assert.equal(A.validateRegistration({ ...ok, platform: 'android', provider: 'fcm', pushToken: 'short' }).error, 'invalid_push_token');
    assert.ok(A.validateRegistration({ ...ok, platform: 'android', provider: 'fcm', pushToken: FCM_TOKEN() }).value);
    assert.equal(A.validateRegistration({ ...ok, appVersion: '1.0' }).error, 'invalid_app_version');
    assert.equal(A.validateRegistration({ ...ok, deviceInstallId: 'abc' }).error, 'invalid_device_install_id');
    assert.equal(A.validateRegistration({ ...ok, name: 'Jane' }).error, 'unknown_field');
    assert.equal(A.versionBelow('0.0.9', '0.1.0'), true);
    assert.equal(A.versionBelow('0.10.0', '0.9.9'), false);
  });
});

describe('mobile device routes over HTTP (memory stores)', () => {
  let server; let base; let clock = Date.parse('2026-12-13T06:00:00Z');
  let accountStore; let pushStore;
  const env = { MOBILE_PUSH_ENABLED: 'true', MIN_MOBILE_APP_VERSION: '0.1.0' };
  const call = (method, p, opts) => jsonCall(base, method, p, opts);
  const reg = (token, over = {}) => call('POST', '/v1/mobile/devices', { token, body: { deviceInstallId: randomUUID(), platform: 'ios', provider: 'apns', pushToken: APNS_TOKEN(), appVersion: '0.1.0', ...over } });
  const vendor = () => fullSession(base, 'vendor', xrpl.Wallet.generate(), () => clock);

  before(async () => {
    accountStore = createMemoryAccountSecurityStore({ now: () => clock });
    pushStore = S.createMemoryMobilePushStore({ getSession: (h) => accountStore.getSession(h), now: () => clock });
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: accountStore, mobilePushStore: pushStore, mobilePushEnv: env, now: () => clock,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => new Promise((r) => server.close(r)));
  beforeEach(() => { clock += 61_000; }); // fresh rate-limit windows per test

  it('needs a FULL account session; a donor is refused; nothing answers to a web origin', async () => {
    assert.equal((await reg(null)).status, 401);
    const w = await walletSession(base, 'vendor', xrpl.Wallet.generate());
    const r = await reg(w.token);
    assert.deepEqual([r.status, r.body.error], [403, 'passcode_verification_required']);
    const donor = await fullSession(base, 'donor', xrpl.Wallet.generate(), () => clock);
    assert.deepEqual([(await reg(donor.token)).status, (await reg(donor.token)).body.error], [403, 'role_not_supported']);
    const res = await fetch(base + '/v1/mobile/devices', { headers: { origin: 'https://verichar.net' } });
    assert.equal(res.headers.get('access-control-allow-origin'), null);
    const acct = await fetch(base + '/v1/account/security', { headers: { origin: 'https://verichar.net' } });
    assert.equal(acct.headers.get('access-control-allow-origin'), 'https://verichar.net');
    assert.equal((await call('PUT', '/v1/mobile/devices')).status, 405);
  });

  it('registers (201), refreshes idempotently (200), and never returns the token', async () => {
    const v = await vendor();
    const install = randomUUID();
    const a = await reg(v.token, { deviceInstallId: install });
    assert.equal(a.status, 201, JSON.stringify(a.body));
    assert.equal(a.body.network, 'testnet');
    assert.deepEqual(Object.keys(a.body.device).sort(), ['appVersion', 'createdAt', 'deviceId', 'deviceInstallId', 'expiresAt', 'lastSeenAt', 'platform', 'provider', 'role', 'tokenHint', 'tokenStatus']);
    assert.equal(a.body.device.tokenHint, APNS_TOKEN().slice(-4));
    const b = await reg(v.token, { deviceInstallId: install, pushToken: APNS_TOKEN(2), appVersion: '0.2.0' });
    assert.equal(b.status, 200);
    assert.equal(b.body.device.deviceId, a.body.device.deviceId);
    const list = await call('GET', '/v1/mobile/devices', { token: v.token });
    assert.equal(list.status, 200);
    assert.equal(list.body.maxDevices, 5);
    assert.equal(list.body.devices.length, 1);
    const raw = JSON.stringify([a.body, b.body, list.body]);
    for (const leak of [APNS_TOKEN(), APNS_TOKEN(2), 'cipher', 'blind', 'session', 'nonce']) assert.ok(!raw.toLowerCase().includes(leak), leak);
    const row = await pushStore._rawDevice(a.body.device.deviceId);
    assert.ok(!row.tokenCiphertext.toString('latin1').includes(APNS_TOKEN(2)));
    assert.equal((await reg(v.token, { deviceInstallId: install, platform: 'android', provider: 'fcm', pushToken: FCM_TOKEN() })).body.error, 'device_identity_mismatch');
  });

  it('validates the body: unknown / forbidden fields, shapes, and the minimum app version', async () => {
    const v = await vendor();
    assert.equal((await reg(v.token, { nickname: 'x' })).body.error, 'unknown_field');
    assert.equal((await reg(v.token, { seed: 'sEd...' })).body.error, 'forbidden_field');
    assert.equal((await reg(v.token, { platform: 'android' })).body.error, 'provider_platform_mismatch');
    assert.equal((await reg(v.token, { pushToken: 'not-a-token' })).body.error, 'invalid_push_token');
    const old = await reg(v.token, { appVersion: '0.0.9' });
    assert.deepEqual([old.status, old.body.error], [426, 'upgrade_required']);
  });

  it('caps at 5 active phones; a physical token moves between accounts instead of duplicating', async () => {
    const v = await vendor();
    for (let i = 1; i <= 5; i += 1) assert.equal((await reg(v.token, { pushToken: APNS_TOKEN(10 + i) })).status, 201);
    const sixth = await reg(v.token, { pushToken: APNS_TOKEN(30) });
    assert.deepEqual([sixth.status, sixth.body.error, sixth.body.maxDevices], [409, 'device_cap_reached', 5]);
    clock += 61_000;
    const other = await vendor();
    assert.equal((await reg(other.token, { pushToken: APNS_TOKEN(11) })).status, 201);
    const mine = await call('GET', '/v1/mobile/devices', { token: v.token });
    assert.equal(mine.body.devices.length, 4, 'the moved token is revoked (token_replaced) on the old account');
  });

  it('DELETE revokes only the caller\'s own phone and answers 204 either way (no oracle)', async () => {
    const v = await vendor(); const other = await vendor();
    const mine = (await reg(v.token, { pushToken: APNS_TOKEN(40) })).body.device.deviceId;
    const theirs = (await reg(other.token, { pushToken: APNS_TOKEN(41) })).body.device.deviceId;
    assert.equal((await call('DELETE', '/v1/mobile/devices/not-a-uuid', { token: v.token })).status, 400);
    assert.equal((await call('DELETE', '/v1/mobile/devices/' + theirs, { token: v.token })).status, 204);
    assert.equal((await call('GET', '/v1/mobile/devices', { token: other.token })).body.devices.length, 1);
    assert.equal((await call('DELETE', '/v1/mobile/devices/' + mine, { token: v.token })).status, 204);
    assert.equal((await call('GET', '/v1/mobile/devices', { token: v.token })).body.devices.length, 0);
    assert.equal((await pushStore._rawDevice(mine)).statusReason, 'user_revoked');
    assert.equal((await call('DELETE', '/v1/mobile/devices/' + randomUUID())).status, 401);
  });

  it('rate limits per account (10 / min) with Retry-After', async () => {
    const v = await vendor();
    let last;
    for (let i = 0; i < 11; i += 1) last = await call('GET', '/v1/mobile/devices', { token: v.token });
    assert.equal(last.status, 429);
    assert.equal(last.body.error, 'rate_limited');
  });

  it('a new phone queues a generic security alert for the account\'s other phones only', async () => {
    const v = await vendor();
    const first = (await reg(v.token, { pushToken: APNS_TOKEN(50) })).body.device.deviceId;
    const second = (await reg(v.token, { pushToken: APNS_TOKEN(51) })).body.device.deviceId;
    const q = (await pushStore._deliveries()).filter((d) => d.eventType === 'account_security_alert' && (d.deviceId === first || d.deviceId === second));
    assert.equal(q.length, 1);
    assert.deepEqual([q[0].deviceId, q[0].resourceId], [first, second]);
  });

  it('logout, passcode change, account reset and passcode lockout stop pushes', async () => {
    const v = await vendor();
    const d1 = (await reg(v.token, { pushToken: APNS_TOKEN(60) })).body.device.deviceId;
    assert.equal((await call('POST', '/v1/account/session/logout', { token: v.token, body: {} })).status, 200);
    assert.equal((await pushStore._rawDevice(d1)).statusReason, 'logout');

    const w = xrpl.Wallet.generate();
    const s = await fullSession(base, 'charity', w, () => clock);
    const d2 = (await reg(s.token, { pushToken: APNS_TOKEN(61) })).body.device.deviceId;
    const Vault = require('../src/keyVault');
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('another passcode 7', kdf);
    const ch = await call('POST', '/v1/account/passcode', { token: s.token, body: { authVerifier, kdf, currentAuthVerifier: s.authVerifier } });
    assert.equal(ch.status, 200, JSON.stringify(ch.body));
    if (ch.body.sessionToken) s.token = ch.body.sessionToken;
    assert.equal((await pushStore._rawDevice(d2)).statusReason, 'passcode_rotated');

    clock += 61_000;
    const d3 = (await reg(s.token, { pushToken: APNS_TOKEN(62) })).body.device.deviceId;
    for (let i = 0; i < sec.PASSCODE_MAX_FAILURES; i += 1) {
      await call('POST', '/v1/account/passcode/verify', { token: s.token, body: { authVerifier: randomBytes(32).toString('base64url') } });
    }
    assert.equal((await pushStore._rawDevice(d3)).statusReason, 'account_locked');

    clock += 61_000;
    const acct = await accountStore.getAccount('charity', w.classicAddress);
    assert.ok(acct);
    const d4 = await pushStore.upsertDevice({ accountId: acct.id, role: 'charity', deviceInstallId: randomUUID(), platform: 'ios', provider: 'apns',
      blindIndexes: ['f'.repeat(64)], tokenHint: 'abcd', appVersion: '0.1.0', sessionTokenHash: 'e'.repeat(64), maxDevices: 5, ttlMs: 86_400_000,
      newDeviceId: randomUUID(), seal: (id) => S.sealPushToken(S.deriveMobilePushKeys(DATA_KEY, ''), { deviceId: id, provider: 'apns', platform: 'ios' }, APNS_TOKEN(63)) }, clock);
    const rc = await call('POST', '/v1/account/reset/challenge', { body: { role: 'charity', address: w.classicAddress } });
    assert.equal(rc.status, 201, JSON.stringify(rc.body));
    const partyKeys = require('../src/partyKeys');
    const fin = await call('POST', '/v1/account/reset/finish', { body: { challengeId: rc.body.challengeId, confirm: 'ERASE', ...partyKeys.signStatement(rc.body.statement, w) } });
    assert.equal(fin.status, 200, JSON.stringify(fin.body));
    assert.equal((await pushStore._rawDevice(d4.device.deviceId)).statusReason, 'account_reset');
  });

  it('answers 503 mobile_push_disabled when the flag is off', async () => {
    const off = createApiServer({ tokenRecords: [], corsOrigins: [], rateLimiter: null, applicationDataKey: DATA_KEY, accountSecurityStore: accountStore, mobilePushStore: pushStore, mobilePushEnv: {}, now: () => clock });
    await new Promise((r) => off.listen(0, '127.0.0.1', r));
    const r = await jsonCall('http://127.0.0.1:' + off.address().port, 'GET', '/v1/mobile/devices');
    await new Promise((r2) => off.close(r2));
    assert.deepEqual([r.status, r.body.error], [503, 'mobile_push_disabled']);
  });

  it('answers 503 push_privacy_unavailable without a valid APPLICATION_DATA_KEY', async () => {
    const v = await vendor();
    const nokey = createApiServer({ tokenRecords: [], corsOrigins: [], rateLimiter: null, applicationDataKey: 'bad', accountSecurityStore: accountStore, mobilePushStore: pushStore, mobilePushEnv: env, now: () => clock });
    await new Promise((r) => nokey.listen(0, '127.0.0.1', r));
    const r = await jsonCall('http://127.0.0.1:' + nokey.address().port, 'POST', '/v1/mobile/devices', { token: v.token, body: {} });
    await new Promise((r2) => nokey.close(r2));
    assert.deepEqual([r.status, r.body.error], [503, 'push_privacy_unavailable']);
  });
});

// ---------------------------------------------------------------- notifier + worker

async function fixture({ clock, role = 'vendor', platform = 'ios', token = APNS_TOKEN(), env = { MOBILE_PUSH_ENABLED: 'true' } } = {}) {
  const accountStore = createMemoryAccountSecurityStore({ now: () => clock.t });
  const store = S.createMemoryMobilePushStore({ getSession: (h) => accountStore.getSession(h), now: () => clock.t });
  const keys = S.deriveMobilePushKeys(DATA_KEY, '');
  const address = xrpl.Wallet.generate().classicAddress;
  const account = await accountStore.createAccount({ id: randomUUID(), role, address }, clock.t);
  const tokenHash = randomBytes(32).toString('hex');
  await accountStore.createSession({ tokenHash, accountId: account.id, expiresAt: clock.t + 30 * 60_000 });
  const provider = platform === 'ios' ? 'apns' : 'fcm';
  const { device } = await store.upsertDevice({ accountId: account.id, role, deviceInstallId: randomUUID(), platform, provider,
    blindIndexes: S.pushTokenBlindIndexes(keys, provider, token), tokenHint: token.slice(-4), appVersion: '0.1.0', sessionTokenHash: tokenHash,
    maxDevices: 5, ttlMs: 90 * 86_400_000, newDeviceId: randomUUID(), seal: (id) => S.sealPushToken(keys, { deviceId: id, provider, platform }, token) }, clock.t);
  const notifier = A.createMobilePushNotifier({ store, accountStore, env, network: 'testnet', now: () => clock.t, log: () => {} });
  return { accountStore, store, keys, account, address, tokenHash, device, notifier };
}
const apnsEnv = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { publicKey, env: { APNS_KEY_ID: 'ABC123DEFG', APNS_TEAM_ID: 'TEAM123456', APNS_TOPIC: 'net.verichar.companion', APNS_ENV: 'sandbox',
    APNS_PRIVATE_KEY: privateKey.export({ type: 'pkcs8', format: 'pem' }).replace(/\n/g, '\\n') } };
};
const fcmEnv = () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { publicKey, env: { FCM_SERVICE_ACCOUNT_JSON: JSON.stringify({ type: 'service_account', project_id: 'verichar-companion-test', client_email: 'push@verichar-companion-test.iam.gserviceaccount.com',
    private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }), token_uri: 'https://oauth2.googleapis.com/token' }) } };
};
const decodeJwt = (jwt) => { const [h, p, s] = jwt.split('.'); return { header: JSON.parse(Buffer.from(h, 'base64url')), claims: JSON.parse(Buffer.from(p, 'base64url')), input: h + '.' + p, sig: Buffer.from(s, 'base64url') }; };

describe('mobile push notifier (outbox enqueue)', () => {
  it('enqueues only allowed events to live phones, dedupes, and never throws', async () => {
    const clock = { t: Date.parse('2026-12-13T06:00:00Z') };
    const f = await fixture({ clock, role: 'charity' });
    assert.equal(await f.notifier.notify({ eventType: 'charity_confirmation_requested', resourceId: RID, role: 'charity', address: f.address }), 1);
    assert.equal(await f.notifier.notify({ eventType: 'charity_confirmation_requested', resourceId: RID, role: 'charity', address: f.address }), 0, 'deduped');
    assert.equal(await f.notifier.notify({ eventType: 'vendor_delivery_confirmed', resourceId: RID, role: 'charity', address: f.address }), 0, 'wrong role');
    assert.equal(await f.notifier.notify({ eventType: 'charity_confirmation_requested', resourceId: 'need-1', role: 'charity', address: f.address }), 0, 'non-opaque id');
    assert.equal(await f.notifier.notify({ eventType: 'free_text', resourceId: RID, role: 'charity', address: f.address }), 0);
    assert.equal(await f.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, role: 'charity', address: 'rUnknown' }), 0);
    await f.accountStore.revokeSession(f.tokenHash, clock.t);
    assert.equal(await f.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id }), 0, 'revoked session gets nothing');
    const off = A.createMobilePushNotifier({ store: f.store, accountStore: f.accountStore, env: {}, network: 'testnet' });
    assert.equal(await off.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id }), 0);
    const main = A.createMobilePushNotifier({ store: f.store, accountStore: f.accountStore, env: { MOBILE_PUSH_ENABLED: 'true' }, network: 'mainnet' });
    assert.equal(await main.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id }), 0);
    const broken = A.createMobilePushNotifier({ store: { enqueue: async () => { throw new Error('db down'); } }, accountStore: f.accountStore, env: { MOBILE_PUSH_ENABLED: 'true' }, network: 'testnet', log: () => {} });
    assert.equal(await broken.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id }), 0);
  });
  it('delivery state transitions call the notifier (deliveryApi hooks)', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'deliveryApi.js'), 'utf8');
    for (const ev of ['charity_confirmation_requested', 'vendor_delivery_confirmed', 'vendor_delivery_disputed', 'escrow_release_confirmed']) assert.match(src, new RegExp("'" + ev + "'"));
  });
});

describe('direct APNs / FCM worker (fake transports, no network)', () => {
  it('refuses to start without the flag, Testnet, Postgres, a data key and one complete provider', () => {
    const good = { NETWORK: 'testnet', MOBILE_PUSH_ENABLED: 'true', DATABASE_URL: 'postgres://x', APPLICATION_DATA_KEY: DATA_KEY, ...apnsEnv().env };
    assert.ok(W.assertPushWorkerStartAllowed(good).creds.apns);
    const problems = (env) => { try { W.assertPushWorkerStartAllowed(env); return []; } catch (e) { assert.ok(e instanceof W.PushConfigError); return e.problems; } };
    assert.ok(problems({ ...good, MOBILE_PUSH_ENABLED: 'false' }).some((p) => /MOBILE_PUSH_ENABLED/.test(p)));
    assert.ok(problems({ ...good, NETWORK: 'mainnet' }).some((p) => /testnet/.test(p)));
    assert.ok(problems({ ...good, DATABASE_URL: '' }).some((p) => /DATABASE_URL/.test(p)));
    assert.ok(problems({ ...good, APPLICATION_DATA_KEY: 'x' }).some((p) => /APPLICATION_DATA_KEY/.test(p)));
    assert.ok(problems({ ...good, APNS_ENV: '' }).some((p) => /incomplete.*APNS_ENV/.test(p)));
    assert.ok(problems({ ...good, APNS_TOPIC: 'com.example.app' }).some((p) => /APNS_TOPIC/.test(p)));
    assert.ok(problems({ ...good, APNS_PRIVATE_KEY: 'nope' }).some((p) => /APNS_PRIVATE_KEY/.test(p)));
    assert.ok(problems({ ...good, FCM_SERVICE_ACCOUNT_JSON: '{"type":"x"}' }).some((p) => /FCM_SERVICE_ACCOUNT_JSON/.test(p)));
    const none = { NETWORK: 'testnet', MOBILE_PUSH_ENABLED: 'true', DATABASE_URL: 'postgres://x', APPLICATION_DATA_KEY: DATA_KEY };
    assert.ok(problems(none).some((p) => /no push provider/.test(p)));
    const msg = (() => { try { W.assertPushWorkerStartAllowed({ ...good, APNS_TOPIC: 'bad' }); } catch (e) { return e.message; } return ''; })();
    assert.ok(!msg.includes('PRIVATE KEY') && !msg.includes(DATA_KEY));
  });

  it('APNs: ES256 provider JWT, alert-only body, 200 sent; 410 / BadDeviceToken revoke the phone', async () => {
    const clock = { t: Date.parse('2026-12-13T06:00:00Z') };
    const { env, publicKey } = apnsEnv();
    const creds = W.readPushCredentials(env);
    const f = await fixture({ clock });
    const sent = []; let reply = { status: 200, body: '' };
    const http2Transport = { request: async (r) => { sent.push(r); return reply; } };
    const d = W.createPushDispatcher({ store: f.store, keys: f.keys, creds, transports: { http2Transport, fetchTransport: { post: async () => { throw new Error('no fetch'); } } }, now: () => clock.t, log: () => {} });
    await f.notifier.notify({ eventType: 'vendor_delivery_confirmed', resourceId: RID, accountId: f.account.id });
    assert.deepEqual(await d.processPendingPushBatch(), { claimed: 1, sent: 1, retried: 0, failed: 0, unregistered: 0, suppressed: 0 });
    const r = sent[0];
    assert.equal(r.host, 'api.sandbox.push.apple.com');
    assert.equal(r.path, '/3/device/' + APNS_TOKEN());
    assert.equal(r.headers['apns-topic'], 'net.verichar.companion');
    assert.equal(r.headers['apns-push-type'], 'alert');
    assert.equal(r.headers['apns-priority'], '10');
    const jwt = decodeJwt(r.headers.authorization.replace(/^bearer /, ''));
    assert.deepEqual(jwt.header, { alg: 'ES256', kid: 'ABC123DEFG' });
    assert.deepEqual(jwt.claims, { iss: 'TEAM123456', iat: Math.floor(clock.t / 1000) });
    assert.ok(verify('sha256', Buffer.from(jwt.input), { key: publicKey, dsaEncoding: 'ieee-p1363' }, jwt.sig));
    assert.deepEqual(JSON.parse(r.body), { aps: { alert: { title: 'VeriChar', body: 'A delivery update is waiting.' } }, event_type: 'vendor_delivery_confirmed', resource_id: RID, network: 'testnet' });
    assert.equal((await f.store._deliveries())[0].status, 'sent');

    reply = { status: 410, body: JSON.stringify({ reason: 'Unregistered', timestamp: clock.t }) };
    await f.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id });
    assert.equal((await d.processPendingPushBatch()).unregistered, 1);
    const dev = await f.store._rawDevice(f.device.deviceId);
    assert.deepEqual([dev.tokenStatus, dev.statusReason], ['invalid', 'apns_unregistered']);
    assert.equal(await f.notifier.notify({ eventType: 'refund_window_approaching', resourceId: RID, accountId: f.account.id }), 0, 'no more sends to that token');

    const g = await fixture({ clock });
    const d2 = W.createPushDispatcher({ store: g.store, keys: g.keys, creds, transports: { http2Transport: { request: async () => ({ status: 400, body: '{"reason":"BadDeviceToken"}' }) } }, now: () => clock.t, log: () => {} });
    await g.notifier.notify({ eventType: 'account_security_alert', resourceId: RID, accountId: g.account.id });
    assert.equal((await d2.processPendingPushBatch()).unregistered, 1);
    assert.equal((await g.store._rawDevice(g.device.deviceId)).statusReason, 'bad_token');
  });

  it('retries with exponential backoff, refreshes an expired provider JWT, and gives up after 8 attempts', async () => {
    const clock = { t: Date.parse('2026-12-13T06:00:00Z') };
    const creds = W.readPushCredentials(apnsEnv().env);
    const f = await fixture({ clock });
    const auths = [];
    const http2Transport = { request: async (r) => { auths.push(r.headers.authorization); return auths.length === 1 ? { status: 403, body: '{"reason":"ExpiredProviderToken"}' } : { status: 503, body: '{"reason":"ServiceUnavailable"}' }; } };
    const d = W.createPushDispatcher({ store: f.store, keys: f.keys, creds, transports: { http2Transport }, now: () => clock.t, log: () => {} });
    await f.notifier.notify({ eventType: 'vendor_fulfillment_assigned', resourceId: RID, accountId: f.account.id });
    assert.equal((await d.processPendingPushBatch()).retried, 1);
    let x = (await f.store._deliveries())[0];
    assert.deepEqual([x.status, x.attempts, x.notBefore - clock.t, x.providerError], ['queued', 1, 30_000, 'ExpiredProviderToken']);
    assert.equal((await d.processPendingPushBatch()).claimed, 0, 'not before the backoff');
    const waits = [];
    for (let i = 2; i <= 8; i += 1) { clock.t = x.notBefore; await d.processPendingPushBatch(); const nx = (await f.store._deliveries())[0]; if (nx.status === 'queued') waits.push(nx.notBefore - clock.t); x = nx; }
    assert.deepEqual(waits, [60_000, 120_000, 240_000, 480_000, 960_000, 1_920_000]);
    assert.deepEqual([x.status, x.attempts, x.providerHttpStatus], ['failed', 8, 503]);
    assert.notEqual(auths[0], auths[1], 'a fresh provider JWT after ExpiredProviderToken');
  });

  it('FCM: RS256 service-account JWT -> OAuth2 token (cached), v1 message, UNREGISTERED revokes', async () => {
    const clock = { t: Date.parse('2026-12-13T06:00:00Z') };
    const { env, publicKey } = fcmEnv();
    const creds = W.readPushCredentials(env);
    assert.ok(creds.fcm && !creds.apns);
    const f = await fixture({ clock, role: 'charity', platform: 'android', token: FCM_TOKEN() });
    const posts = []; let sendStatus = 200;
    const fetchTransport = { post: async (url, req) => {
      posts.push({ url, req });
      if (url === 'https://oauth2.googleapis.com/token') return { status: 200, body: JSON.stringify({ access_token: 'ya29.test', expires_in: 3599, token_type: 'Bearer' }) };
      return sendStatus === 200 ? { status: 200, body: '{"name":"projects/x/messages/1"}' }
        : { status: 404, body: JSON.stringify({ error: { code: 404, status: 'NOT_FOUND', details: [{ '@type': 'type.googleapis.com/google.firebase.fcm.v1.FcmError', errorCode: 'UNREGISTERED' }] } }) };
    } };
    const d = W.createPushDispatcher({ store: f.store, keys: f.keys, creds, transports: { fetchTransport }, now: () => clock.t, log: () => {} });
    await f.notifier.notify({ eventType: 'charity_confirmation_requested', resourceId: RID, accountId: f.account.id });
    assert.equal((await d.processPendingPushBatch()).sent, 1);
    const oauth = posts[0];
    const form = new URLSearchParams(oauth.req.body);
    assert.equal(form.get('grant_type'), 'urn:ietf:params:oauth:grant-type:jwt-bearer');
    const jwt = decodeJwt(form.get('assertion'));
    assert.deepEqual(jwt.header, { alg: 'RS256', typ: 'JWT' });
    assert.equal(jwt.claims.scope, 'https://www.googleapis.com/auth/firebase.messaging');
    assert.equal(jwt.claims.aud, 'https://oauth2.googleapis.com/token');
    assert.equal(jwt.claims.exp - jwt.claims.iat, 3600);
    assert.ok(verify('sha256', Buffer.from(jwt.input), publicKey, jwt.sig));
    const send = posts[1];
    assert.equal(send.url, 'https://fcm.googleapis.com/v1/projects/verichar-companion-test/messages:send');
    assert.equal(send.req.headers.authorization, 'Bearer ya29.test');
    const msg = JSON.parse(send.req.body).message;
    assert.equal(msg.token, FCM_TOKEN());
    assert.deepEqual(msg.notification, { title: 'VeriChar', body: 'You have a pending delivery confirmation.' });
    assert.deepEqual(msg.data, { event_type: 'charity_confirmation_requested', resource_id: RID, network: 'testnet' });

    sendStatus = 404;
    await f.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id });
    assert.equal((await d.processPendingPushBatch()).unregistered, 1);
    assert.equal(posts.filter((p) => p.url.includes('oauth2')).length, 1, 'OAuth2 token cached');
    assert.equal((await f.store._rawDevice(f.device.deviceId)).statusReason, 'fcm_unregistered');
  });

  it('suppresses revoked sessions and contract refusals, and fails (never fakes) an unconfigured provider', async () => {
    const clock = { t: Date.parse('2026-12-13T06:00:00Z') };
    const creds = W.readPushCredentials(apnsEnv().env);
    let calls = 0;
    const http2Transport = { request: async () => { calls += 1; return { status: 200, body: '' }; } };
    const f = await fixture({ clock });
    const logs = [];
    const d = W.createPushDispatcher({ store: f.store, keys: f.keys, creds, transports: { http2Transport }, now: () => clock.t, log: (m) => logs.push(m) });
    await f.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: f.account.id });
    await f.accountStore.revokeSession(f.tokenHash, clock.t);
    assert.equal((await d.processPendingPushBatch()).suppressed, 1);
    assert.equal((await f.store._deliveries())[0].providerError, 'session_revoked');

    const g = await fixture({ clock, role: 'charity' });
    const tampered = { ...g.store, claimDue: async (...a) => (await g.store.claimDue(...a)).map((j) => ({ ...j, eventType: 'vendor_fulfillment_assigned' })) };
    const d2 = W.createPushDispatcher({ store: tampered, keys: g.keys, creds, transports: { http2Transport }, now: () => clock.t, log: (m) => logs.push(m) });
    await g.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: g.account.id });
    assert.equal((await d2.processPendingPushBatch()).suppressed, 1);
    assert.equal((await g.store._deliveries())[0].providerError, 'contract_refused');
    assert.ok(logs.some((m) => /^ALERT mobile push/.test(m)));

    const h = await fixture({ clock, platform: 'android', token: FCM_TOKEN(2) });
    const d3 = W.createPushDispatcher({ store: h.store, keys: h.keys, creds, transports: { http2Transport }, now: () => clock.t, log: () => {} });
    await h.notifier.notify({ eventType: 'escrow_release_confirmed', resourceId: RID, accountId: h.account.id });
    assert.equal((await d3.processPendingPushBatch()).failed, 1);
    assert.equal((await h.store._deliveries())[0].providerError, 'provider_not_configured');
    assert.equal(calls, 0);
    assert.ok(logs.every((m) => !m.includes(APNS_TOKEN()) && !m.includes(RID)));
  });

  it('sweeps expired phones, phones of revoked sessions, and old audit rows', async () => {
    const clock = { t: Date.parse('2026-12-13T06:00:00Z') };
    const f = await fixture({ clock });
    const g = await fixture({ clock });
    await g.accountStore.revokeSession(g.tokenHash, clock.t);
    assert.equal((await g.store.sweep({}, clock.t)).sessionEnded, 1);
    clock.t += 91 * 86_400_000;
    assert.equal((await f.store.sweep({}, clock.t)).expired, 1);
    clock.t += 31 * 86_400_000;
    assert.equal((await f.store.sweep({}, clock.t)).purgedDevices, 1);
  });
});
