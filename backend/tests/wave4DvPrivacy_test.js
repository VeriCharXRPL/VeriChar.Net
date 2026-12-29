'use strict';

/**
 * Wave 4 - DV shelter privacy & security polish (offline):
 *   1. tracking numbers encrypted at rest (shippingTracking.js crypto + memory vendorStore.js):
 *      AES-256-GCM bound to gift + carrier, keyed HMAC-SHA-256 blind index, last-4 masking;
 *   2. PUT / PATCH (and DELETE) share the stricter mutation rate-limit bucket with POST
 *      (securityHeaders.js createRateLimiter), unit + HTTP (createApiServer) level;
 *   3. migration 018 text guarantees (idempotent by construction).
 * Postgres coverage: tests/wave4DvPrivacy_pg_test.js.
 */

const fs = require('node:fs');
const path = require('node:path');
const { createHmac, hkdfSync } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const shipping = require('../src/shippingTracking');
const { createMemoryVendorStore, createDefaultVendorStore } = require('../src/vendorStore');
const { createRateLimiter, isMutationMethod, MUTATION_METHODS } = require('../src/securityHeaders');
const { createApiServer } = require('../src/api');

const KEY_A = Buffer.alloc(32, 7).toString('hex');
const KEY_B = Buffer.alloc(32, 8).toString('hex');
const UPS = '1Z999AA10123456784';
const USPS = '9400100000000000000000';
const NOW = Date.parse('2026-12-12T15:00:00.000Z');

describe('tracking-number encryption helpers (shippingTracking.js)', () => {
  const keys = shipping.deriveTrackingKeys(KEY_A);

  it('derives two separate purpose keys with the repo HKDF-label convention; fails closed without a key', () => {
    const master = Buffer.from(KEY_A, 'hex');
    assert.deepEqual(keys.encKey, Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), 'verichar shipping tracking encryption v1', 32)));
    assert.deepEqual(keys.indexKey, Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), 'verichar shipping tracking blind index v1', 32)));
    assert.notDeepEqual(keys.encKey, keys.indexKey);
    assert.notDeepEqual(keys.encKey, master);
    for (const bad of [undefined, '', 'abc', 'zz'.repeat(32), Buffer.alloc(16)]) {
      assert.throws(() => shipping.deriveTrackingKeys(bad), /APPLICATION_DATA_KEY/);
    }
  });

  it('blind index: deterministic, normalized, carrier-scoped, keyed (64 hex HMAC-SHA-256)', () => {
    const a = shipping.trackingBlindIndex(keys, 'ups', UPS);
    assert.match(a, /^[0-9a-f]{64}$/);
    assert.equal(a, createHmac('sha256', keys.indexKey).update('tracking:ups:' + UPS).digest('hex'));
    assert.equal(shipping.trackingBlindIndex(keys, ' UPS ', '1z 999 aa1-01 2345 6784'), a, 'same normalization as the API');
    assert.notEqual(shipping.trackingBlindIndex(keys, 'usps', UPS.replace('1Z', '11')), a);
    assert.notEqual(shipping.trackingBlindIndex(shipping.deriveTrackingKeys(KEY_B), 'ups', UPS), a, 'another key, another index');
    assert.ok(!a.includes(UPS.toLowerCase()) && !a.includes('6784'));
    assert.throws(() => shipping.trackingBlindIndex(keys, 'ontrac', UPS), /Carrier/);
    assert.throws(() => shipping.trackingBlindIndex(keys, 'ups', '123'), shipping.ShippingError);
  });

  it('seal / open: AES-256-GCM with a fresh nonce, bound to gift and carrier (AAD), tamper-evident', () => {
    const s1 = shipping.sealTrackingNumber(keys, { escrowId: 'E-1', carrier: 'UPS', trackingNumber: '1z999aa10123456784' });
    const s2 = shipping.sealTrackingNumber(keys, { escrowId: 'E-1', carrier: 'ups', trackingNumber: UPS });
    assert.equal(s1.carrier, 'ups');
    assert.equal(s1.last4, '6784');
    assert.equal(s1.blindIndex, s2.blindIndex);
    assert.equal(s1.nonce.length, 12);
    assert.equal(s1.authTag.length, 16);
    assert.equal(s1.ciphertext.length, UPS.length + 12, "plaintext plus the 12-byte key id header");
    assert.notDeepEqual(s1.nonce, s2.nonce, 'random nonce per seal');
    assert.notDeepEqual(s1.ciphertext, s2.ciphertext);
    assert.ok(!s1.ciphertext.toString('latin1').includes(UPS));
    const open = (over) => shipping.openTrackingNumber(keys, { escrowId: 'e-1', carrier: 'ups', ...s1, ...over });
    assert.equal(open({ escrowId: 'e-1' }), UPS, 'escrow id is case-normalized (uuid)');
    assert.throws(() => open({ escrowId: 'e-2' }), /authenticate/, 'moved onto another gift');
    assert.throws(() => open({ carrier: 'fedex' }), /authenticate/, 'relabelled carrier');
    const flipped = Buffer.from(s1.ciphertext); flipped[0] ^= 1;
    assert.throws(() => open({ ciphertext: flipped }), /authenticate/);
    assert.throws(() => shipping.openTrackingNumber(shipping.deriveTrackingKeys(KEY_B), { escrowId: 'e-1', carrier: 'ups', ...s1 }), /authenticate/);
    assert.throws(() => open({ nonce: Buffer.alloc(8) }), /tracking_ciphertext_invalid/);
    assert.throws(() => shipping.sealTrackingNumber(keys, { carrier: 'ups', trackingNumber: UPS }), /escrowId/);
  });

  it('charity / funder summary shows only the stored last four', () => {
    const summary = shipping.presentShipmentSummary({ carrier: 'ups', trackingLast4: '6784', status: 'pending', carrierDeliveredAt: null, attachedAt: null });
    assert.equal(summary.trackingNumberLast4, '••••6784');
    assert.ok(!JSON.stringify(summary).includes(UPS));
    assert.equal(shipping.presentShipmentSummary({ carrier: 'ups', trackingNumber: UPS, status: 'pending' }).trackingNumberLast4, '••••6784', 'legacy shape still masked');
  });
});

describe('memory vendor store: sealed tracking, same contract as Postgres', () => {
  it('stores only ciphertext + blind index; vendor view decrypts; uniqueness and webhook lookups by blind index', async () => {
    const store = createMemoryVendorStore({ now: () => NOW, applicationDataKey: KEY_A });
    const a = await store.attachShipment({ escrowId: 'e1', needId: 'n1', vendorAddress: 'rA', carrier: 'UPS', trackingNumber: '1z 999 aa1 01 2345 6784' });
    assert.deepEqual([a.shipment.carrier, a.shipment.trackingNumber, a.shipment.trackingLast4], ['ups', UPS, '6784']);
    assert.deepEqual(await store.attachShipment({ escrowId: 'e2', needId: 'n2', vendorAddress: 'rB', carrier: 'ups', trackingNumber: UPS }), { conflict: 'tracking_number_in_use' });
    assert.deepEqual((await store.findShipmentsByTracking('UPS', UPS.toLowerCase())).map((s) => s.escrowId), ['e1']);
    assert.deepEqual(await store.findShipmentsByTracking('ontrac', UPS), [], 'unknown carrier never matches');
    assert.deepEqual(await store.findShipmentsByTracking('ups', 'nope'), [], 'malformed number never matches');
    assert.equal((await store.getShipment('e1')).trackingNumber, UPS);
    assert.equal((await store.listShipmentsForEscrows(['e1']))[0].trackingLast4, '6784');
    const upd = await store.recordCarrierUpdate('e1', { status: 'delivered', deliveredAt: '2026-12-12T14:00:00.000Z', events: [], source: 'carrier_webhook' });
    assert.deepEqual([upd.shipment.trackingNumber, upd.queuedNow], [UPS, true]);
    // Replacing a parcel frees the old number for another gift.
    assert.ok((await store.attachShipment({ escrowId: 'e2', needId: 'n2', vendorAddress: 'rB', carrier: 'usps', trackingNumber: USPS })).shipment);
    assert.ok((await store.attachShipment({ escrowId: 'e2', needId: 'n2', vendorAddress: 'rB', carrier: 'usps', trackingNumber: USPS.replace(/0$/, '1') })).shipment);
    assert.ok((await store.attachShipment({ escrowId: 'e3', needId: 'n3', vendorAddress: 'rC', carrier: 'usps', trackingNumber: USPS })).shipment);
    assert.deepEqual(await store.encryptLegacyTrackingNumbers(), { sealed: 0 });
  });

  it('keys: explicit key, env key, or a random per-store key; a malformed explicit key fails closed', async () => {
    assert.throws(() => createMemoryVendorStore({ applicationDataKey: 'short' }), /APPLICATION_DATA_KEY/);
    const prev = process.env.APPLICATION_DATA_KEY;
    try {
      delete process.env.APPLICATION_DATA_KEY;
      const s = createMemoryVendorStore();
      assert.equal((await s.attachShipment({ escrowId: 'e', needId: 'n', vendorAddress: 'r', carrier: 'fedex', trackingNumber: '123456789012' })).shipment.trackingNumber, '123456789012');
      const d = createDefaultVendorStore({});
      assert.equal(d.kind, 'memory', 'no DATABASE_URL: memory, constructor signature unchanged');
    } finally {
      if (prev === undefined) delete process.env.APPLICATION_DATA_KEY; else process.env.APPLICATION_DATA_KEY = prev;
    }
  });

  it('Postgres default store reads APPLICATION_DATA_KEY lazily and fails closed on first tracking use without it', async () => {
    const pg = createDefaultVendorStore({ DATABASE_URL: 'postgres://unused.invalid/db' });
    assert.equal(pg.kind, 'postgres', 'boot is unchanged (no key read, no connection)');
    const prev = process.env.APPLICATION_DATA_KEY;
    try {
      delete process.env.APPLICATION_DATA_KEY;
      await assert.rejects(pg.findShipmentsByTracking('ups', UPS), /APPLICATION_DATA_KEY/);
      await assert.rejects(pg.attachShipment({ escrowId: 'e', needId: 'n', vendorAddress: 'r', carrier: 'ups', trackingNumber: UPS }), /APPLICATION_DATA_KEY/);
    } finally {
      if (prev === undefined) delete process.env.APPLICATION_DATA_KEY; else process.env.APPLICATION_DATA_KEY = prev;
    }
  });
});

describe('rate limiting: PUT / PATCH / DELETE count against the mutation bucket like POST', () => {
  const req = (method, ip = '203.0.113.7') => ({ method, headers: { 'cf-connecting-ip': ip }, socket: { remoteAddress: '10.0.0.1' } });

  it('classifies mutation methods', () => {
    assert.deepEqual([...MUTATION_METHODS], ['POST', 'PUT', 'PATCH', 'DELETE']);
    for (const m of ['POST', 'PUT', 'PATCH', 'DELETE', 'put', 'Patch']) assert.equal(isMutationMethod(m), true, m);
    for (const m of ['GET', 'HEAD', 'OPTIONS', '', undefined, null]) assert.equal(isMutationMethod(m), false, String(m));
  });

  for (const method of ['PUT', 'PATCH', 'DELETE']) {
    it(method + ' is refused at the mutation limit, not the general limit', () => {
      const l = createRateLimiter({ env: {}, now: () => NOW, windowMs: 60_000, generalLimit: 50, postLimit: 3 });
      for (let i = 0; i < 3; i += 1) {
        const r = l.check(req(method), '/v1/vendor/profile');
        assert.deepEqual([r.allowed, r.bucket, r.limit, r.remaining], [true, 'mutation', 3, 2 - i]);
      }
      const refused = l.check(req(method), '/v1/vendor/profile');
      assert.deepEqual([refused.allowed, refused.bucket, refused.limit, refused.remaining], [false, 'mutation', 3, 0]);
      assert.equal(l.check(req('GET'), '/v1/vendor/profile').allowed, true, 'reads still have the general budget');
      assert.equal(l.check(req(method, '203.0.113.8'), '/v1/vendor/profile').allowed, true, 'per client IP');
    });
  }

  it('POST, PUT, PATCH, and DELETE share ONE budget (switching methods does not multiply it); window resets', () => {
    let t = NOW;
    const l = createRateLimiter({ env: {}, now: () => t, windowMs: 60_000, generalLimit: 50, postLimit: 4 });
    for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) assert.equal(l.check(req(m), '/x').allowed, true, m);
    for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) assert.equal(l.check(req(m), '/x').allowed, false, m);
    t += 60_001;
    assert.equal(l.check(req('PATCH'), '/x').allowed, true, 'fresh window');
  });

  it('general budget still applies first to mutations; /healthz stays exempt; GET / OPTIONS never touch the mutation bucket', () => {
    const l = createRateLimiter({ env: {}, now: () => NOW, windowMs: 60_000, generalLimit: 2, postLimit: 10 });
    assert.equal(l.check(req('PUT'), '/x').allowed, true);
    assert.equal(l.check(req('GET'), '/x').bucket, 'general');
    const r = l.check(req('PATCH'), '/x');
    assert.deepEqual([r.allowed, r.bucket], [false, 'general']);
    assert.equal(l.check(req('PUT'), '/healthz').exempt, true);
    const m = createRateLimiter({ env: {}, now: () => NOW, windowMs: 60_000, generalLimit: 100, postLimit: 1 });
    for (let i = 0; i < 5; i += 1) assert.equal(m.check(req(i % 2 ? 'GET' : 'OPTIONS'), '/x').bucket, 'general');
    assert.equal(m.check(req('PUT'), '/x').allowed, true, 'mutation budget untouched by reads and preflights');
  });

  it('HTTP (createApiServer): PUT and PATCH /v1/vendor/profile get 429 rate_limited at the mutation limit', async () => {
    const rateLimiter = createRateLimiter({ env: {}, now: () => NOW, windowMs: 60_000, generalLimit: 100, postLimit: 2 });
    const server = createApiServer({
      tokenRecords: [],
      openTestnetClient: async () => { throw new Error('no ledger in unit tests'); },
      applicationStore: { listPublicCharities: async () => [], ping: async () => true },
      xrplProbe: async () => ({ status: 'ok', validated_ledger: 1, server_state: 'full' }),
      monitoringEnv: {},
      railsEnv: {},
      vendorStore: createMemoryVendorStore({ applicationDataKey: KEY_A }),
      rateLimiter,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    const send = (method, ip) => fetch(base + '/v1/vendor/profile', {
      method, headers: { 'cf-connecting-ip': ip, 'content-type': 'application/json' }, body: method === 'GET' ? undefined : '{}',
    });
    try {
      for (const [method, ip] of [['PUT', '198.51.100.21'], ['PATCH', '198.51.100.22']]) {
        const first = await send(method, ip);
        assert.notEqual(first.status, 429);
        assert.equal(first.headers.get('x-ratelimit-limit'), '2', method + ' is metered by the mutation bucket');
        assert.equal(first.headers.get('x-ratelimit-remaining'), '1');
        assert.notEqual((await send(method, ip)).status, 429);
        const limited = await send(method, ip);
        assert.equal(limited.status, 429, method);
        assert.deepEqual(await limited.json(), { error: 'rate_limited' });
        assert.equal(limited.headers.get('retry-after'), '60');
        assert.equal(limited.headers.get('x-ratelimit-remaining'), '0');
        const read = await send('GET', ip);
        assert.notEqual(read.status, 429, 'reads keep the general budget');
        assert.equal(read.headers.get('x-ratelimit-limit'), '100');
      }
      // Mixed methods from one client share the budget: PUT + PATCH exhaust it, POST is refused too.
      const ip = '198.51.100.23';
      assert.notEqual((await send('PUT', ip)).status, 429);
      assert.notEqual((await send('PATCH', ip)).status, 429);
      const post = await fetch(base + '/v1/wallet-proof/challenge', { method: 'POST', headers: { 'cf-connecting-ip': ip }, body: '{}' });
      assert.equal(post.status, 429);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe('migration 018 text', () => {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '018_dv_tracking_encryption.sql'), 'utf8');
  it('is numbered 018 and idempotent by construction', () => {
    assert.ok(fs.existsSync(path.join(__dirname, '..', 'migrations', '018_dv_tracking_encryption.sql')));
    for (const col of ['tracking_ciphertext BYTEA', 'tracking_nonce BYTEA', 'tracking_auth_tag BYTEA', 'tracking_blind_index TEXT', 'tracking_last4 TEXT']) {
      assert.match(sql, new RegExp('ADD COLUMN IF NOT EXISTS ' + col));
    }
    assert.match(sql, /CREATE UNIQUE INDEX IF NOT EXISTS delivery_shipping_tracking_carrier_blind_uidx\s+ON delivery_shipping_tracking \(lower\(carrier\), tracking_blind_index\)/);
    assert.match(sql, /CHECK \(tracking_number IS NULL\) NOT VALID/);
    assert.equal((sql.match(/ADD CONSTRAINT/g) || []).length, (sql.match(/IF NOT EXISTS \(\s*SELECT 1 FROM pg_constraint/g) || []).length, 'every constraint is guarded');
    assert.doesNotMatch(sql, /DROP TABLE|DROP COLUMN|TRUNCATE|DELETE FROM/i, 'nothing destructive');
  });
});
