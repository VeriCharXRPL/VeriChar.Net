'use strict';

/**
 * Wave 5 key rotation on Postgres 17: APPLICATION_DATA_KEY (current, every write) with the optional
 * read-only APPLICATION_DATA_KEY_PREVIOUS, through the Postgres vendor store.
 *   - rows sealed and indexed under key A stay readable and findable after rotating to B (+ A);
 *   - the duplicate-parcel rule (409 tracking_number_in_use) and the carrier-webhook lookup keep
 *     working across the rotation, including the case the unique index cannot see (a parcel held
 *     under A that another gift tries to claim under B);
 *   - new rows use B only; B-only (A rotated out) does not match or open A rows until they are
 *     re-sealed; resealTrackingNumbers() re-seals them so A can be removed;
 *   - zero plaintext tracking numbers in Postgres at every step.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema dropped afterwards.
 */

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createPgDeliveryStore } = require('../src/deliveryStore');
const { createPgVendorStore, createDefaultVendorStore } = require('../src/vendorStore');
const shipping = require('../src/shippingTracking');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const KEY_A = Buffer.alloc(32, 0xa1).toString('hex');
const KEY_B = Buffer.alloc(32, 0xb2).toString('hex');
const KEY_C = Buffer.alloc(32, 0xc3).toString('hex');
const UPS = '1Z999AA10123456784';
const USPS = '9400100000000000000000';
const FEDEX = '123456789012';
const NOW = Date.parse('2026-12-12T15:00:00.000Z');

describe('tracking numbers across an APPLICATION_DATA_KEY rotation (Postgres)', { skip }, () => {
  let admin; let pool; let schema; let gifts;
  const vendor = xrpl.Wallet.generate().classicAddress;
  const otherVendor = xrpl.Wallet.generate().classicAddress;
  const attach = (store, i, carrier, trackingNumber, vendorAddress = vendor) => store.attachShipment(
    { escrowId: gifts[i].escrow, needId: gifts[i].need, vendorAddress, carrier, trackingNumber }, NOW);
  const rowText = async () => (await pool.query('SELECT row_to_json(d)::text AS t FROM delivery_shipping_tracking d')).rows.map((r) => r.t).join('\n');
  const indexOf = async (i) => (await pool.query('SELECT tracking_blind_index FROM delivery_shipping_tracking WHERE escrow_id = $1', [gifts[i].escrow])).rows[0].tracking_blind_index;

  before(async () => {
    schema = 'vc_w5_rot_' + randomBytes(5).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 6, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    const app = randomUUID();
    const donor = xrpl.Wallet.generate().classicAddress;
    await pool.query(
      "INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status) VALUES ($1, 'charity', 'Test Shelter', $2, $2, $2, 'verified')", [app, Buffer.alloc(1)]
    );
    const delivery = createPgDeliveryStore({ pool });
    gifts = [];
    for (let i = 0; i < 6; i += 1) {
      const need = randomUUID();
      const escrow = randomUUID();
      await pool.query(
        "INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at) VALUES ($1, $2, 'Blankets', 10, 1000000, 10000000, 'Warm Goods Co', $3, 'Winter blankets.', now() + interval '20 days', 21, $4, 'assigned', now())",
        [need, app, vendor, 61 + i]
      );
      await delivery.linkEscrow({
        id: escrow, needId: need, owner: donor, sequence: 80 + i, condition: 'A0258020' + 'C'.repeat(64) + '810120', destination: vendor,
        destinationTag: 61 + i, amountDrops: '10000000', cancelAfter: 900000000, finishAfter: null, createTxHash: String(i).repeat(64),
        createLedgerIndex: 7000 + i, createdOnLedgerAt: '2026-12-10T10:00:00.000Z',
      }, NOW);
      gifts.push({ need, escrow });
    }
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });

  const storeA = () => createPgVendorStore({ pool, applicationDataKey: KEY_A, previousApplicationDataKey: null });
  const storeBA = () => createPgVendorStore({ pool, applicationDataKey: KEY_B, previousApplicationDataKey: KEY_A });
  const storeB = () => createPgVendorStore({ pool, applicationDataKey: KEY_B, previousApplicationDataKey: null });

  it('before the rotation: rows are sealed and indexed under key A, with no plaintext', async () => {
    const a = storeA();
    assert.equal((await attach(a, 0, 'ups', UPS)).shipment.trackingNumber, UPS);
    assert.equal((await attach(a, 1, 'usps', USPS)).shipment.trackingNumber, USPS);
    assert.equal((await attach(a, 4, 'ups', '1Z999AA10123456799')).shipment.trackingNumber, '1Z999AA10123456799');
    assert.equal(await indexOf(0), shipping.trackingBlindIndex(shipping.deriveTrackingKeys(KEY_A, null), 'ups', UPS));
    const text = await rowText();
    for (const n of [UPS, USPS]) assert.ok(!text.includes(n));
  });

  it('rotated to B (current) + A (previous): old rows open, are found by webhook lookup, and take carrier updates', async () => {
    const s = storeBA();
    assert.equal((await s.getShipment(gifts[0].escrow)).trackingNumber, UPS, 'decrypted through the previous key');
    assert.deepEqual((await s.listShipmentsForEscrows([gifts[0].escrow, gifts[1].escrow])).map((x) => x.trackingNumber).sort(), [UPS, USPS].sort());
    const [found] = await s.findShipmentsByTracking('UPS', '1z 999 aa1 01 2345 6784');
    assert.deepEqual([found.escrowId, found.trackingNumber, found.trackingLast4], [gifts[0].escrow, UPS, '6784']);
    const upd = await s.recordCarrierUpdate(gifts[0].escrow, { status: 'in_transit', deliveredAt: null, events: [], source: 'carrier_webhook' }, NOW);
    assert.deepEqual([upd.shipment.status, upd.shipment.trackingNumber], ['in_transit', UPS]);
  });

  it('409 tracking_number_in_use holds across the rotation, including a parcel the unique index cannot see (held under A, claimed under B)', async () => {
    const s = storeBA();
    assert.deepEqual(await attach(s, 2, 'ups', UPS, otherVendor), { conflict: 'tracking_number_in_use' }, 'another vendor, same parcel');
    assert.deepEqual(await attach(s, 2, 'usps', USPS.toLowerCase()), { conflict: 'tracking_number_in_use' });
    const raced = await Promise.all([1, 2, 3].map(() => attach(s, 2, 'ups', UPS)));
    assert.ok(raced.every((r) => r.conflict === 'tracking_number_in_use'));
    assert.equal((await pool.query('SELECT count(*)::int AS n FROM delivery_shipping_tracking WHERE escrow_id = $1', [gifts[2].escrow])).rows[0].n, 0, 'the refused attach wrote nothing');
    // The same gift may re-attach its own parcel (idempotent re-attach under the current key).
    const same = await attach(s, 0, 'ups', UPS);
    assert.equal(same.shipment.trackingNumber, UPS);
    assert.equal(await indexOf(0), shipping.trackingBlindIndex(shipping.deriveTrackingKeys(KEY_B, null), 'ups', UPS), 're-attach re-indexes under B');
  });

  it('new rows are written under B only; lookups find rows under either key; B-sealed rows do not open under A alone', async () => {
    const s = storeBA();
    assert.equal((await attach(s, 3, 'fedex', FEDEX)).shipment.trackingNumber, FEDEX);
    assert.equal(await indexOf(3), shipping.trackingBlindIndex(shipping.deriveTrackingKeys(KEY_B, null), 'fedex', FEDEX));
    assert.deepEqual((await s.findShipmentsByTracking('fedex', FEDEX)).map((x) => x.escrowId), [gifts[3].escrow]);
    assert.deepEqual((await s.findShipmentsByTracking('usps', USPS)).map((x) => x.escrowId), [gifts[1].escrow], 'A-indexed row still found');
    assert.deepEqual(await attach(s, 4, 'fedex', FEDEX), { conflict: 'tracking_number_in_use' }, 'B-indexed row: unique index');
    await assert.rejects(storeA().getShipment(gifts[3].escrow), /authenticate/);
    const text = await rowText();
    for (const n of [UPS, USPS, FEDEX]) assert.ok(!text.includes(n));
  });

  it('rotating A out before a re-seal: A rows neither match nor open (so keep the previous key until the sweep reports zero)', async () => {
    const s = storeB();
    assert.deepEqual(await s.findShipmentsByTracking('usps', USPS), []);
    await assert.rejects(s.getShipment(gifts[1].escrow), /authenticate/);
    assert.equal((await s.getShipment(gifts[3].escrow)).trackingNumber, FEDEX, 'B rows are unaffected');
  });

  it('resealTrackingNumbers() moves every A row to B (two racing sweeps, idempotent); then A can be removed', async () => {
    const s1 = storeBA();
    const s2 = storeBA();
    const [r1, r2] = await Promise.all([s1.resealTrackingNumbers({ batchSize: 1 }), s2.resealTrackingNumbers({ batchSize: 1 })]);
    // Gifts 1 and 4 are still sealed under A (gift 0 was re-attached under B, gift 3 was written under B).
    assert.equal(r1.resealed + r2.resealed, 2, 'each A-sealed row is re-sealed exactly once');
    assert.deepEqual(await storeBA().resealTrackingNumbers(), { resealed: 0, scanned: 4 });
    const b = storeB();
    assert.equal((await b.getShipment(gifts[1].escrow)).trackingNumber, USPS);
    assert.deepEqual((await b.findShipmentsByTracking('usps', USPS)).map((x) => x.escrowId), [gifts[1].escrow]);
    assert.deepEqual(await attach(b, 5, 'usps', USPS, otherVendor), { conflict: 'tracking_number_in_use' }, 'still unique under B alone');
    assert.deepEqual(await storeB().resealTrackingNumbers(), { resealed: 0, scanned: 0 }, 'no previous key: nothing to do');
    assert.equal((await b.getShipment(gifts[4].escrow)).trackingNumber, '1Z999AA10123456799');
    assert.equal(await indexOf(1), shipping.trackingBlindIndex(shipping.deriveTrackingKeys(KEY_B, null), 'usps', USPS));
    const text = await rowText();
    for (const n of [UPS, USPS, FEDEX]) assert.ok(!text.includes(n));
  });

  it('a sweep never changes a row it cannot open (third key): it throws and the row is untouched', async () => {
    const before = (await pool.query('SELECT tracking_ciphertext, tracking_blind_index FROM delivery_shipping_tracking WHERE escrow_id = $1', [gifts[1].escrow])).rows[0];
    const c = createPgVendorStore({ pool, applicationDataKey: KEY_C, previousApplicationDataKey: KEY_A });
    await assert.rejects(c.resealTrackingNumbers(), /authenticate/);
    const after = (await pool.query('SELECT tracking_ciphertext, tracking_blind_index FROM delivery_shipping_tracking WHERE escrow_id = $1', [gifts[1].escrow])).rows[0];
    assert.deepEqual(after, before);
  });

  it('a malformed or equal previous key fails closed on first use; createDefaultVendorStore reads APPLICATION_DATA_KEY_PREVIOUS', async () => {
    await assert.rejects(createPgVendorStore({ pool, applicationDataKey: KEY_B, previousApplicationDataKey: 'nope' }).findShipmentsByTracking('ups', UPS), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
    await assert.rejects(createPgVendorStore({ pool, applicationDataKey: KEY_B, previousApplicationDataKey: KEY_B.toUpperCase() }).getShipment(gifts[0].escrow), /must differ/);
    const fromEnv = createDefaultVendorStore({ DATABASE_URL: 'postgres://unused', APPLICATION_DATA_KEY: KEY_B, APPLICATION_DATA_KEY_PREVIOUS: 'zz' });
    assert.equal(fromEnv.kind, 'postgres');
    await assert.rejects(fromEnv.resealTrackingNumbers(), /APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes/);
  });
});
