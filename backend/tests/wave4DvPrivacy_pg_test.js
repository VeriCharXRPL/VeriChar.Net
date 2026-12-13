'use strict';

/**
 * Wave 4 DV shelter privacy on Postgres 17: migration 018 (tracking numbers encrypted at rest).
 *   - an EXISTING database (migrations 001-016 with legacy plaintext rows) takes 018 twice without
 *     errors, refuses new plaintext immediately, and the Postgres vendor store seals legacy rows on
 *     first use (concurrency-safe); the next 018 run validates the zero-plaintext constraint;
 *   - a FRESH database takes 001-018 repeatedly with an unchanged catalog;
 *   - uniqueness (409 tracking_number_in_use) and carrier lookups run on the keyed blind index with
 *     zero plaintext; ciphertexts are bound to their gift; a wrong key fails closed.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside fresh schemas dropped afterwards.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');
const { createPgDeliveryStore } = require('../src/deliveryStore');
const { createPgVendorStore } = require('../src/vendorStore');
const shipping = require('../src/shippingTracking');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const KEY = Buffer.alloc(32, 5).toString('hex');
const OTHER_KEY = Buffer.alloc(32, 6).toString('hex');
const UPS = '1Z999AA10123456784';
const USPS = '9400100000000000000000';
const FEDEX = '123456789012';
const NOW = Date.parse('2026-12-12T15:00:00.000Z');

async function makeSchema(prefix) {
  const schema = prefix + randomBytes(6).toString('hex');
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query('CREATE SCHEMA ' + schema);
  const pool = new Pool({ connectionString: URL_ENV, max: 6, options: '-c search_path=' + schema });
  return {
    pool,
    schema,
    async close() {
      await pool.end();
      await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
      await admin.end();
    },
  };
}

/** A migrations directory holding only 001-016 (the database as it was before Wave 4). */
function pre018Directory() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-pre018-'));
  for (const f of fs.readdirSync(MIGRATIONS_DIRECTORY)) {
    if (f.endsWith('.sql') && f < '017') fs.copyFileSync(path.join(MIGRATIONS_DIRECTORY, f), path.join(dir, f));
  }
  return dir;
}

async function catalog(db) {
  const { rows } = await db.pool.query(
    `SELECT x FROM (
       SELECT c.conname || ':' || c.convalidated::text || ':' || pg_get_constraintdef(c.oid) AS x
         FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace s ON s.oid = t.relnamespace
        WHERE s.nspname = $1 AND t.relname = 'delivery_shipping_tracking'
       UNION ALL SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND tablename = 'delivery_shipping_tracking'
       UNION ALL SELECT column_name || ':' || is_nullable || ':' || data_type FROM information_schema.columns
        WHERE table_schema = $1 AND table_name = 'delivery_shipping_tracking') q ORDER BY x`, [db.schema]
  );
  return rows.map((r) => r.x);
}

async function constraintValidated(db, name) {
  const { rows } = await db.pool.query(
    `SELECT c.convalidated FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace s ON s.oid = t.relnamespace
      WHERE s.nspname = $1 AND t.relname = 'delivery_shipping_tracking' AND c.conname = $2`, [db.schema, name]
  );
  return rows.map((r) => r.convalidated);
}

/** One verified charity, four needs and funded escrows (gifts) to the same vendor. */
async function seedGifts(db, vendor) {
  const donor = xrpl.Wallet.generate().classicAddress;
  const app = randomUUID();
  const gifts = [];
  await db.pool.query(
    `INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status)
     VALUES ($1, 'charity', 'Test Shelter', $2, $2, $2, 'verified')`, [app, Buffer.alloc(1)]
  );
  const delivery = createPgDeliveryStore({ pool: db.pool });
  for (let i = 0; i < 4; i += 1) {
    const need = randomUUID();
    const escrow = randomUUID();
    await db.pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
         description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'Blankets', 10, 1000000, 10000000, 'Warm Goods Co', $3, 'Winter blankets.', now() + interval '20 days', 21, $4, 'assigned', now())`,
      [need, app, vendor, 31 + i]
    );
    await delivery.linkEscrow({
      id: escrow, needId: need, owner: donor, sequence: 50 + i, condition: 'A0258020' + 'C'.repeat(64) + '810120', destination: vendor,
      destinationTag: 31 + i, amountDrops: '10000000', cancelAfter: 900000000, finishAfter: null, createTxHash: String(i).repeat(64),
      createLedgerIndex: 5000 + i, createdOnLedgerAt: '2026-12-10T10:00:00.000Z',
    }, NOW);
    gifts.push({ need, escrow });
  }
  return gifts;
}

async function allRowText(db) {
  const { rows } = await db.pool.query('SELECT row_to_json(d)::text AS t FROM delivery_shipping_tracking d');
  return rows.map((r) => r.t).join('\n');
}

describe('migration 018 on an EXISTING database with legacy plaintext tracking numbers', { skip }, () => {
  let db;
  let gifts;
  const vendor = xrpl.Wallet.generate().classicAddress;
  const otherVendor = xrpl.Wallet.generate().classicAddress;

  before(async () => {
    db = await makeSchema('vc_wave4_legacy_');
    const dir = pre018Directory();
    try {
      await runMigrations({ pool: db.pool, migrationsDirectory: dir, log: () => {} });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    gifts = await seedGifts(db, vendor);
    // Rows exactly as the pre-018 app wrote them (plaintext tracking_number).
    for (const [g, carrier, number, status] of [[gifts[0], 'ups', UPS, 'in_transit'], [gifts[1], 'usps', USPS, 'pending'], [gifts[2], 'fedex', FEDEX, 'pending']]) {
      await db.pool.query(
        'INSERT INTO delivery_shipping_tracking (id, escrow_id, need_id, vendor_address, carrier, tracking_number, status) VALUES ($1, $2, $3, $4, $5, $6, $7)',
        [randomUUID(), g.escrow, g.need, vendor, carrier, number, status]
      );
    }
  });
  after(async () => { if (db) await db.close(); });

  it('018 runs twice on the existing database without errors; legacy rows untouched; new plaintext refused at once', async () => {
    const applied = await runMigrations({ pool: db.pool, log: () => {} });
    assert.ok(applied.includes('018_dv_tracking_encryption.sql'));
    const first = await catalog(db);
    await runMigrations({ pool: db.pool, log: () => {} });
    assert.deepEqual(await catalog(db), first, 'second run changes nothing');
    assert.deepEqual(await constraintValidated(db, 'delivery_shipping_tracking_no_plaintext'), [false], 'NOT VALID while legacy plaintext remains');
    assert.deepEqual(await constraintValidated(db, 'delivery_shipping_tracking_tracking_one_form'), [true]);
    assert.deepEqual(await constraintValidated(db, 'delivery_shipping_tracking_encrypted_shape'), [true]);
    const legacy = await db.pool.query('SELECT count(*)::int AS n FROM delivery_shipping_tracking WHERE tracking_number IS NOT NULL');
    assert.equal(legacy.rows[0].n, 3);
    await assert.rejects(db.pool.query(
      'INSERT INTO delivery_shipping_tracking (id, escrow_id, need_id, vendor_address, carrier, tracking_number) VALUES ($1, $2, $3, $4, $5, $6)',
      [randomUUID(), gifts[3].escrow, gifts[3].need, vendor, 'ups', '1Z999AA10123456785']
    ), (e) => e.code === '23514' && e.constraint === 'delivery_shipping_tracking_no_plaintext');
    await assert.rejects(db.pool.query(
      `INSERT INTO delivery_shipping_tracking (id, escrow_id, need_id, vendor_address, carrier, tracking_blind_index, tracking_last4)
       VALUES ($1, $2, $3, $4, 'ups', $5, '6785')`, [randomUUID(), gifts[3].escrow, gifts[3].need, vendor, 'a'.repeat(64)]
    ), (e) => e.code === '23514', 'a half-encrypted row is refused');
  });

  it('the Postgres store seals legacy rows on first use (two instances racing), then lookups use the blind index', async () => {
    const s1 = createPgVendorStore({ pool: db.pool, applicationDataKey: KEY });
    const s2 = createPgVendorStore({ pool: db.pool, applicationDataKey: KEY });
    const [a, b] = await Promise.all([s1.encryptLegacyTrackingNumbers({ batchSize: 1 }), s2.encryptLegacyTrackingNumbers({ batchSize: 1 })]);
    assert.equal(a.sealed + b.sealed, 3, 'every legacy row sealed exactly once');
    assert.deepEqual(await s1.encryptLegacyTrackingNumbers(), { sealed: 0 }, 'idempotent');
    const store = createPgVendorStore({ pool: db.pool, applicationDataKey: KEY });
    const found = await store.findShipmentsByTracking('UPS', '1z 999 aa1 01 2345 6784');
    assert.deepEqual(found.map((s) => [s.escrowId, s.trackingNumber, s.trackingLast4, s.status]), [[gifts[0].escrow, UPS, '6784', 'in_transit']]);
    assert.equal((await store.getShipment(gifts[1].escrow)).trackingNumber, USPS);
    const keys = shipping.deriveTrackingKeys(KEY);
    const { rows } = await db.pool.query('SELECT escrow_id, carrier, tracking_number, tracking_blind_index, tracking_last4, octet_length(tracking_nonce) AS nl FROM delivery_shipping_tracking ORDER BY carrier');
    for (const r of rows) {
      assert.equal(r.tracking_number, null);
      assert.equal(r.nl, 12);
      const expected = { ups: UPS, usps: USPS, fedex: FEDEX }[r.carrier];
      assert.equal(r.tracking_blind_index, shipping.trackingBlindIndex(keys, r.carrier, expected));
      assert.equal(r.tracking_last4, expected.slice(-4));
    }
    const text = await allRowText(db);
    for (const n of [UPS, USPS, FEDEX]) assert.ok(!text.includes(n), 'no plaintext ' + n + ' anywhere in the row');
  });

  it('the next 018 run validates the zero-plaintext constraint; further runs are no-ops', async () => {
    await runMigrations({ pool: db.pool, log: () => {} });
    assert.deepEqual(await constraintValidated(db, 'delivery_shipping_tracking_no_plaintext'), [true]);
    const validated = await catalog(db);
    await runMigrations({ pool: db.pool, log: () => {} });
    assert.deepEqual(await catalog(db), validated);
  });

  it('409 tracking_number_in_use across vendors on the blind index; carrier update by lookup; ciphertexts bound to their gift; wrong key fails closed', async () => {
    const store = createPgVendorStore({ pool: db.pool, applicationDataKey: KEY });
    assert.deepEqual(await store.attachShipment({ escrowId: gifts[3].escrow, needId: gifts[3].need, vendorAddress: otherVendor, carrier: 'ups', trackingNumber: UPS }, NOW),
      { conflict: 'tracking_number_in_use' }, 'sealed legacy parcel still unique');
    assert.deepEqual(await store.attachShipment({ escrowId: gifts[3].escrow, needId: gifts[3].need, vendorAddress: vendor, carrier: 'usps', trackingNumber: USPS }, NOW),
      { conflict: 'tracking_number_in_use' });
    const raced = await Promise.all([1, 2, 3].map(() => store.attachShipment(
      { escrowId: gifts[3].escrow, needId: gifts[3].need, vendorAddress: vendor, carrier: 'ups', trackingNumber: UPS }, NOW)));
    assert.ok(raced.every((r) => r.conflict === 'tracking_number_in_use'));
    const NEW = '1Z999AA10123456799';
    const ok = await store.attachShipment({ escrowId: gifts[3].escrow, needId: gifts[3].need, vendorAddress: vendor, carrier: 'ups', trackingNumber: NEW }, NOW);
    assert.deepEqual([ok.shipment.trackingNumber, ok.shipment.trackingLast4], [NEW, '6799']);
    assert.ok(!(await allRowText(db)).includes(NEW));
    const [match] = await store.findShipmentsByTracking('ups', NEW);
    const upd = await store.recordCarrierUpdate(match.escrowId, { status: 'delivered', deliveredAt: '2026-12-12T14:00:00.000Z', events: [], source: 'carrier_webhook' }, NOW);
    assert.deepEqual([upd.shipment.status, upd.queuedNow, upd.shipment.trackingNumber], ['delivered', true, NEW]);
    assert.equal(shipping.presentShipmentSummary(upd.shipment).trackingNumberLast4, '••••6799');

    // A sealed number copied onto another gift does not open (AAD = gift + carrier).
    await db.pool.query(
      `UPDATE delivery_shipping_tracking d SET tracking_ciphertext = s.tracking_ciphertext, tracking_nonce = s.tracking_nonce, tracking_auth_tag = s.tracking_auth_tag
       FROM delivery_shipping_tracking s WHERE s.escrow_id = $2 AND d.escrow_id = $1`, [gifts[2].escrow, gifts[0].escrow]
    );
    await assert.rejects(store.getShipment(gifts[2].escrow), /authenticate/);
    // The wrong server key: lookups find nothing and reads fail closed.
    const wrong = createPgVendorStore({ pool: db.pool, applicationDataKey: OTHER_KEY });
    assert.deepEqual(await wrong.findShipmentsByTracking('usps', USPS), []);
    await assert.rejects(wrong.getShipment(gifts[1].escrow), /authenticate/);
  });
});

describe('migration 018 on a FRESH database (001-018, repeated)', { skip }, () => {
  let db;
  before(async () => { db = await makeSchema('vc_wave4_fresh_'); });
  after(async () => { if (db) await db.close(); });

  it('applies cleanly, validates at once, and re-runs change nothing', async () => {
    await runMigrations({ pool: db.pool, log: () => {} });
    const first = await catalog(db);
    await runMigrations({ pool: db.pool, log: () => {} });
    await runMigrations({ pool: db.pool, log: () => {} });
    assert.deepEqual(await catalog(db), first);
    assert.deepEqual(await constraintValidated(db, 'delivery_shipping_tracking_no_plaintext'), [true]);
    assert.ok(first.some((x) => /delivery_shipping_tracking_carrier_blind_uidx ON .* \(lower\(carrier\), tracking_blind_index\)/.test(x)));
    assert.ok(first.includes('tracking_number:YES:text'), 'plaintext column is nullable (and always NULL)');
  });
});
