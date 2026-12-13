'use strict';

/**
 * Migration 020 + the Postgres mobile push store: idempotent re-run, encrypted token rows, the
 * charity / vendor-only role trigger, identity immutability, provider / platform pairing, the
 * event / role matrix trigger, the 5-phone cap, token moves, revocation, the outbox claim / retry /
 * finish cycle, and the sweeper. Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, in a
 * fresh schema dropped after.
 */

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const S = require('../src/mobilePushStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const DATA_KEY = Buffer.alloc(32, 11).toString('hex');
const tok = (n) => n.toString(16).padStart(2, '0').repeat(32);

describe('mobile push store on Postgres (migration 020)', { skip }, () => {
  let admin; let pool; let schema; let accounts; let store; let keys;
  const t0 = Date.parse('2026-12-13T06:00:00Z');
  before(async () => {
    schema = 'vc_push_test_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 3, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} }); // idempotent: every boot re-runs every file
    accounts = createPgAccountSecurityStore({ pool });
    store = S.createPgMobilePushStore({ pool });
    keys = S.deriveMobilePushKeys(DATA_KEY, '');
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });

  async function account(role) {
    const a = await accounts.createAccount({ id: randomUUID(), role, address: xrpl.Wallet.generate().classicAddress }, t0);
    const tokenHash = randomBytes(32).toString('hex');
    await accounts.createSession({ tokenHash, accountId: a.id, expiresAt: t0 + 30 * 60_000 });
    return { id: a.id, role, tokenHash };
  }
  const reg = (a, token, over = {}) => store.upsertDevice({
    accountId: a.id, role: a.role, deviceInstallId: over.install || randomUUID(), platform: 'ios', provider: 'apns',
    blindIndexes: S.pushTokenBlindIndexes(keys, 'apns', token), tokenHint: token.slice(-4), appVersion: '0.1.0', sessionTokenHash: a.tokenHash,
    maxDevices: 5, ttlMs: 90 * 86_400_000, newDeviceId: randomUUID(), seal: (id) => S.sealPushToken(keys, { deviceId: id, provider: 'apns', platform: 'ios' }, token), ...over,
  }, over.at || t0);

  it('stores only sealed tokens; refresh keeps the id; identity mismatch is refused', async () => {
    const a = await account('vendor');
    const install = randomUUID();
    const first = await reg(a, tok(1), { install });
    assert.equal(first.created, true);
    const again = await reg(a, tok(2), { install, at: t0 + 1000 });
    assert.deepEqual([again.created, again.device.deviceId], [false, first.device.deviceId]);
    const { rows } = await pool.query('SELECT * FROM mobile_push_devices WHERE device_id = $1', [first.device.deviceId]);
    assert.ok(!rows[0].token_ciphertext.toString('latin1').includes(tok(2)));
    assert.equal(S.openPushToken(keys, { deviceId: first.device.deviceId, provider: 'apns', platform: 'ios' },
      { ciphertext: rows[0].token_ciphertext, nonce: rows[0].token_nonce, authTag: rows[0].token_auth_tag }), tok(2));
    const mismatch = await reg(a, 'A'.repeat(120), { install, platform: 'android', provider: 'fcm' });
    assert.equal(mismatch.conflict, 'device_identity_mismatch');
  });

  it('database guards: charity / vendor only, immutable identity, apns = ios, status shape, event / role matrix', async () => {
    const donor = await account('donor');
    await assert.rejects(reg(donor, tok(3)), /mobile_push_role_forbidden/);
    const v = await account('vendor');
    await assert.rejects(reg(v, tok(4), { role: 'charity' }), /mobile_push_role_forbidden/);
    const { device } = await reg(v, tok(5));
    await assert.rejects(pool.query('UPDATE mobile_push_devices SET device_install_id = $2 WHERE device_id = $1', [device.deviceId, randomUUID()]), /mobile_push_identity_immutable/);
    await assert.rejects(pool.query("UPDATE mobile_push_devices SET platform = 'android' WHERE device_id = $1", [device.deviceId]), /provider_platform|immutable/);
    await assert.rejects(pool.query("UPDATE mobile_push_devices SET token_status = 'revoked' WHERE device_id = $1", [device.deviceId]), /status_shape/);
    await assert.rejects(pool.query("INSERT INTO mobile_push_deliveries (delivery_id, device_id, event_type, resource_id, dedupe_key) VALUES ($1, $2, 'charity_confirmation_requested', $3, $4)",
      [randomUUID(), device.deviceId, randomUUID(), 'a'.repeat(64)]), /mobile_push_event_role_mismatch/);
    await assert.rejects(pool.query("INSERT INTO mobile_push_deliveries (delivery_id, device_id, event_type, resource_id, dedupe_key) VALUES ($1, $2, 'donor_receipt', $3, $4)",
      [randomUUID(), device.deviceId, randomUUID(), 'a'.repeat(64)]), /mobile_push_event_role_mismatch|check/i);
  });

  it('5-phone cap, token moves between accounts, list and revocations', async () => {
    const a = await account('charity');
    for (let i = 10; i < 15; i += 1) assert.ok((await reg(a, tok(i))).device);
    assert.equal((await reg(a, tok(20))).conflict, 'device_cap_reached');
    assert.equal((await reg(a, tok(10))).device.tokenStatus, 'active', 'the same physical token on a new install replaces, not adds');
    const b = await account('charity');
    await reg(b, tok(11));
    assert.equal((await store.listActiveDevices(a.id, t0)).length, 4);
    const { rows } = await pool.query("SELECT count(*)::int AS n FROM mobile_push_devices WHERE status_reason = 'token_replaced' AND account_id = $1", [a.id]);
    assert.equal(rows[0].n, 2);
    const one = (await store.listActiveDevices(a.id, t0))[0].deviceId;
    assert.equal(await store.revokeDevice(b.id, one, 'user_revoked', t0), 0, 'never another account\'s phone');
    assert.equal(await store.revokeDevice(a.id, one, 'user_revoked', t0), 1);
    assert.equal(await store.revokeSessionDevices(a.tokenHash, 'logout', t0), 3);
    assert.equal(await store.revokeAccountDevices(b.id, 'passcode_rotated', t0), 1);
    await assert.rejects(store.revokeAccountDevices(b.id, 'because', t0), /unknown push device status reason/);
  });

  it('outbox: enqueue (role matrix, live sessions, dedupe), claim, retry, invalidate, finish, sweep', async () => {
    const v = await account('vendor');
    const { device } = await reg(v, tok(30));
    const rid = randomUUID();
    const dk = (s) => require('node:crypto').createHash('sha256').update(s).digest('hex');
    assert.equal(await store.enqueue({ accountId: v.id, eventType: 'charity_confirmation_requested', resourceId: rid, dedupeKey: dk('x1') }, t0), 0);
    assert.equal(await store.enqueue({ accountId: v.id, eventType: 'vendor_delivery_confirmed', resourceId: rid, dedupeKey: dk('x2') }, t0), 1);
    assert.equal(await store.enqueue({ accountId: v.id, eventType: 'vendor_delivery_confirmed', resourceId: rid, dedupeKey: dk('x2') }, t0), 0);
    const jobs = await store.claimDue({ limit: 10 }, t0);
    assert.equal(jobs.length, 1);
    assert.deepEqual([jobs[0].deviceActive, jobs[0].sessionLive, jobs[0].attempts, jobs[0].role], [true, true, 1, 'vendor']);
    assert.equal(S.openPushToken(keys, { deviceId: device.deviceId, provider: 'apns', platform: 'ios' }, jobs[0].sealed), tok(30));
    assert.equal((await store.claimDue({ limit: 10 }, t0)).length, 0, 'leased');
    await store.finishDelivery(jobs[0].deliveryId, { status: 'retry', httpStatus: 503, error: 'ServiceUnavailable', retryAtMs: t0 + 30_000 }, t0);
    const again = await store.claimDue({ limit: 10 }, t0 + 30_000);
    assert.equal(again[0].attempts, 2);
    await store.finishDelivery(again[0].deliveryId, { status: 'sent', httpStatus: 200 }, t0 + 30_000);
    const sent = await pool.query('SELECT status, sent_at, provider_http_status FROM mobile_push_deliveries WHERE delivery_id = $1', [again[0].deliveryId]);
    assert.deepEqual([sent.rows[0].status, sent.rows[0].provider_http_status], ['sent', 200]);
    await store.markDeviceInvalid(device.deviceId, 'apns_unregistered', t0);
    assert.equal(await store.enqueue({ accountId: v.id, eventType: 'escrow_release_confirmed', resourceId: rid, dedupeKey: dk('x3') }, t0), 0);
    const w = await account('vendor');
    await reg(w, tok(31));
    await accounts.revokeSession(w.tokenHash, t0);
    assert.equal(await store.enqueue({ accountId: w.id, eventType: 'escrow_release_confirmed', resourceId: rid, dedupeKey: dk('x4') }, t0), 0, 'revoked session');
    const sw = await store.sweep({}, t0);
    assert.ok(sw.sessionEnded >= 1);
    const late = await store.sweep({}, t0 + 200 * 86_400_000);
    assert.ok(late.purgedDevices >= 1 && late.purgedDeliveries >= 1);
  });
});
