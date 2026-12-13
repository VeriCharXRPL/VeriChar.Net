'use strict';

/**
 * Vendor Portal v2 + enterprise audit trail on Postgres 17: migration 015 (idempotent re-run,
 * table and column guarantees), the Postgres vendor store (profiles, shipments, the
 * one-per-gift charity notification queue), escrow ledger indexes, and the full API contract
 * (tests/helpers/vendorCorpApiSuite.js) on the Postgres stores.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema dropped afterwards.
 */

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createPgDeliveryStore } = require('../src/deliveryStore');
const { createPgVendorStore } = require('../src/vendorStore');
const { vendorCorpApiSuite } = require('./helpers/vendorCorpApiSuite');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
// Tracking numbers are sealed with keys derived from APPLICATION_DATA_KEY (migration 018).
const TRACKING_DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

async function freshSchema() {
  const schema = `vc_vendor_v2_test_${randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({ connectionString: URL_ENV, max: 4, options: `-c search_path=${schema}` });
  await runMigrations({ pool, log: () => {} });
  await runMigrations({ pool, log: () => {} }); // idempotent on re-run (migrate.js runs every file on boot)
  return {
    pool,
    schema,
    async close() {
      await pool.end();
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    },
  };
}

vendorCorpApiSuite('Postgres', async () => {
  const db = await freshSchema();
  const applicationStore = createApplicationStore({ pool: db.pool });
  return {
    applicationStore,
    charityPortalStore: createPgCharityPortalStore({ pool: db.pool }),
    deliveryStore: createPgDeliveryStore({ pool: db.pool }),
    vendorStore: createPgVendorStore({ pool: db.pool, applicationDataKey: TRACKING_DATA_KEY }),
    walletProofNonces: createPgNonceStore({ pool: db.pool }),
    verify: async (id, account) => {
      await applicationStore.review(id, 'in_review', 'reviewer-test');
      await applicationStore.review(id, 'verified', 'reviewer-test', { name: 'Lakeside Community Health', summary: 'Mobile clinic.', account });
    },
    close: () => db.close(),
  };
}, { skip });

describe('migration 015 and the Postgres vendor store', { skip }, () => {
  let db;
  let store;
  let delivery;
  const vendor = xrpl.Wallet.generate().classicAddress;
  const donor = xrpl.Wallet.generate().classicAddress;
  const ids = { app: randomUUID(), need: randomUUID(), need2: randomUUID(), escrow: randomUUID(), escrow2: randomUUID() };
  const hash = (c) => c.repeat(64);
  const NOW = Date.parse('2026-12-12T07:00:00.000Z');

  before(async () => {
    db = await freshSchema();
    await runMigrations({ pool: db.pool, log: () => {} }); // third run: still idempotent
    store = createPgVendorStore({ pool: db.pool, applicationDataKey: TRACKING_DATA_KEY });
    delivery = createPgDeliveryStore({ pool: db.pool });
    await db.pool.query(
      `INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status)
       VALUES ($1, 'charity', 'Test Charity', $2, $2, $2, 'verified')`, [ids.app, Buffer.alloc(1)]
    );
    for (const [need, tag] of [[ids.need, 11], [ids.need2, 12]]) {
      await db.pool.query(
        `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
           description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
         VALUES ($1, $2, 'Blankets', 10, 1000000, 10000000, 'Warm Goods Co', $3, 'Winter blankets.', now() + interval '20 days', 21, $4, 'assigned', now())`,
        [need, ids.app, vendor, tag]
      );
    }
    for (const [escrow, need, seq, tag, c] of [[ids.escrow, ids.need, 5, 11, 'A'], [ids.escrow2, ids.need2, 6, 12, 'B']]) {
      const linked = await delivery.linkEscrow({
        id: escrow, needId: need, owner: donor, sequence: seq, condition: `A0258020${'C'.repeat(64)}810120`, destination: vendor, destinationTag: tag,
        amountDrops: '10000000', cancelAfter: 900000000, finishAfter: null, createTxHash: hash(c), createLedgerIndex: 4000 + seq,
        createdOnLedgerAt: '2026-12-10T10:00:00.000Z',
      }, NOW);
      assert.equal(linked.createLedgerIndex, 4000 + seq);
    }
  });
  after(async () => { if (db) await db.close(); });

  it('creates the 015 tables and escrow ledger columns, and re-runs cleanly', async () => {
    const { rows } = await db.pool.query(
      `SELECT table_name, column_name FROM information_schema.columns
       WHERE table_schema = $1 AND ((table_name IN ('vendor_profiles', 'delivery_shipping_tracking', 'charity_delivery_notifications'))
         OR (table_name = 'charity_need_escrows' AND column_name IN ('create_ledger_index', 'close_ledger_index', 'created_on_ledger_at')))`,
      [db.schema]
    );
    const cols = new Set(rows.map((r) => `${r.table_name}.${r.column_name}`));
    for (const c of ['vendor_profiles.catalog', 'vendor_profiles.service_radius_miles', 'vendor_profiles.website_url', 'vendor_profiles.preferred_payout_method',
      'delivery_shipping_tracking.carrier', 'delivery_shipping_tracking.tracking_number', 'delivery_shipping_tracking.status',
      'delivery_shipping_tracking.carrier_delivered_at', 'delivery_shipping_tracking.carrier_events', 'charity_delivery_notifications.state',
      'charity_need_escrows.create_ledger_index', 'charity_need_escrows.close_ledger_index', 'charity_need_escrows.created_on_ledger_at']) {
      assert.ok(cols.has(c), c);
    }
    const checks = await db.pool.query(
      `SELECT count(*)::int AS n FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace s ON s.oid = t.relnamespace
       WHERE s.nspname = $1 AND t.relname = 'charity_need_escrows' AND c.contype = 'c' AND pg_get_constraintdef(c.oid) LIKE '%ledger_index%'`,
      [db.schema]
    );
    assert.equal(checks.rows[0].n, 2, 'ledger-index checks added once, not per re-run');
  });

  it('vendor profiles: defaults, round trip, database checks', async () => {
    assert.equal(await store.getProfile(vendor), null);
    const saved = await store.saveProfile(vendor, { catalog: [{ name: 'Blankets', kind: 'goods', description: null, unit: 'each' }], serviceRadiusMiles: 40, websiteUrl: 'https://warm.example/', preferredPayoutMethod: 'paypal' }, NOW);
    assert.deepEqual([saved.serviceRadiusMiles, saved.preferredPayoutMethod, saved.catalog[0].name], [40, 'paypal', 'Blankets']);
    const again = await store.saveProfile(vendor, { catalog: [], serviceRadiusMiles: null, websiteUrl: null, preferredPayoutMethod: 'bank_offramp' }, NOW + 1000);
    assert.equal(again.createdAt, saved.createdAt, 'upsert keeps created_at');
    const def = await db.pool.query(`INSERT INTO vendor_profiles (vendor_address) VALUES ($1) RETURNING preferred_payout_method`, [donor]);
    assert.equal(def.rows[0].preferred_payout_method, 'bank_offramp', 'no-crypto default');
    for (const [sql, args] of [
      ['UPDATE vendor_profiles SET preferred_payout_method = $2 WHERE vendor_address = $1', [vendor, 'venmo']],
      ['UPDATE vendor_profiles SET service_radius_miles = $2 WHERE vendor_address = $1', [vendor, 5001]],
      ['UPDATE vendor_profiles SET website_url = $2 WHERE vendor_address = $1', [vendor, 'javascript:alert(1)']],
      ['INSERT INTO vendor_profiles (vendor_address) VALUES ($1)', ['not-an-address']],
    ]) {
      await assert.rejects(db.pool.query(sql, args), /violates check constraint/, sql);
    }
  });

  it('shipments + notification queue: one notification per gift, delivered is final, checks hold', async () => {
    const att = await store.attachShipment({ escrowId: ids.escrow, needId: ids.need, vendorAddress: vendor, carrier: 'fedex', trackingNumber: '123456789012' }, NOW);
    assert.equal(att.shipment.status, 'pending');
    const re = await store.attachShipment({ escrowId: ids.escrow, needId: ids.need, vendorAddress: vendor, carrier: 'ups', trackingNumber: '1Z999AA10123456784' }, NOW + 1);
    assert.deepEqual([re.shipment.id, re.shipment.carrier], [att.shipment.id, 'ups'], 'replaced in place while not delivered');
    const transit = await store.recordCarrierUpdate(ids.escrow, { status: 'in_transit', deliveredAt: null, events: [{ status: 'in_transit', at: '2026-12-12T05:00:00.000Z' }], source: 'carrier_verifier' }, NOW);
    assert.deepEqual([transit.shipment.status, transit.notification, transit.queuedNow], ['in_transit', null, false]);
    const at = '2026-12-12T06:30:00.000Z';
    const [d1, d2] = await Promise.all([
      store.recordCarrierUpdate(ids.escrow, { status: 'delivered', deliveredAt: at, events: [], source: 'carrier_webhook' }, NOW),
      store.recordCarrierUpdate(ids.escrow, { status: 'delivered', deliveredAt: at, events: [], source: 'carrier_verifier' }, NOW),
    ]);
    assert.equal([d1.queuedNow, d2.queuedNow].filter(Boolean).length, 1, 'concurrent deliveries queue exactly one notification');
    assert.equal(d1.shipment.carrierDeliveredAt, at);
    assert.equal((await store.recordCarrierUpdate(ids.escrow, { status: 'exception', deliveredAt: null, events: [], source: 'carrier_webhook' }, NOW)).conflict, 'shipment_already_delivered');
    assert.equal((await store.attachShipment({ escrowId: ids.escrow, needId: ids.need, vendorAddress: vendor, carrier: 'usps', trackingNumber: '9400100000000000000000' }, NOW)).conflict, 'shipment_already_delivered');
    assert.deepEqual((await store.findShipmentsByTracking('ups', '1Z999AA10123456784')).map((s) => s.escrowId), [ids.escrow]);
    const notes = await store.listNotificationsForNeeds([ids.need, ids.need2]);
    assert.equal(notes.length, 1);
    assert.equal(await store.markNotificationSeen(notes[0].id, [ids.need2], NOW), null, 'scoped to the charity\'s needs');
    const seen = await store.markNotificationSeen(notes[0].id, [ids.need], NOW + 5000);
    assert.equal(seen.state, 'seen');
    assert.equal((await store.markNotificationSeen(notes[0].id, [ids.need], NOW + 9000)).seenAt, seen.seenAt, 'first seen time kept');
    // Database-level guarantees.
    await assert.rejects(db.pool.query(
      `INSERT INTO charity_delivery_notifications (id, escrow_id, need_id, shipment_id, carrier, carrier_delivered_at) VALUES ($1, $2, $3, $4, 'ups', now())`,
      [randomUUID(), ids.escrow, ids.need, att.shipment.id]
    ), /duplicate key/);
    await assert.rejects(db.pool.query(`UPDATE delivery_shipping_tracking SET status = 'delivered', carrier_delivered_at = NULL WHERE escrow_id = $1`, [ids.escrow]), /check constraint/);
    for (const [carrier, number] of [['dhl', '123456789012'], ['ups', '1z999aa10123456784']]) {
      await assert.rejects(db.pool.query(
        `INSERT INTO delivery_shipping_tracking (id, escrow_id, need_id, vendor_address, carrier, tracking_number) VALUES ($1, $2, $3, $4, $5, $6)`,
        [randomUUID(), ids.escrow2, ids.need2, vendor, carrier, number]
      ), /check constraint/);
    }
    // Escrow, proof, and release state were never touched by the carrier.
    const escrow = await delivery.getEscrow(ids.escrow);
    assert.deepEqual([escrow.status, escrow.closeTxHash], ['funded', null]);
  });

  it('migration 016: one tracking number per gift, replay table, https-only website; re-runs change nothing', async () => {
    const UPS = '1Z999AA10123456784';
    const catalog = async () => {
      const idx = await db.pool.query(
        `SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND indexname = 'delivery_shipping_tracking_carrier_tracking_uidx'`, [db.schema]
      );
      const con = await db.pool.query(
        `SELECT convalidated FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace s ON s.oid = t.relnamespace
         WHERE s.nspname = $1 AND t.relname = 'vendor_profiles' AND c.conname = 'vendor_profiles_website_https_only'`, [db.schema]
      );
      const tbl = await db.pool.query(
        `SELECT count(*)::int AS n FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'carrier_webhook_replays'`, [db.schema]
      );
      return { idx: idx.rows.map((r) => r.indexdef), con: con.rows.map((r) => r.convalidated), cols: tbl.rows[0].n };
    };
    const before016 = await catalog();
    assert.equal(before016.idx.length, 1);
    assert.match(before016.idx[0], /CREATE UNIQUE INDEX .* \(lower\(carrier\), upper\(tracking_number\)\)/);
    assert.deepEqual(before016.con, [false], 'added once, NOT VALID (older rows untouched)');
    assert.equal(before016.cols, 3);
    await runMigrations({ pool: db.pool, log: () => {} });
    await runMigrations({ pool: db.pool, log: () => {} });
    assert.deepEqual(await catalog(), before016, 'two more runs: nothing added, nothing changed');

    // Store level: another gift cannot take a parcel the first gift holds (any vendor); nothing is stored or changed.
    const other = xrpl.Wallet.generate().classicAddress;
    assert.deepEqual(await store.attachShipment({ escrowId: ids.escrow2, needId: ids.need2, vendorAddress: vendor, carrier: 'ups', trackingNumber: UPS }, NOW), { conflict: 'tracking_number_in_use' });
    assert.deepEqual(await store.attachShipment({ escrowId: ids.escrow2, needId: ids.need2, vendorAddress: other, carrier: 'ups', trackingNumber: UPS }, NOW), { conflict: 'tracking_number_in_use' });
    assert.equal(await store.getShipment(ids.escrow2), null);
    const ok = await store.attachShipment({ escrowId: ids.escrow2, needId: ids.need2, vendorAddress: vendor, carrier: 'fedex', trackingNumber: '123456789012' }, NOW);
    assert.equal(ok.shipment.trackingNumber, '123456789012');
    // A refused re-attach rolls back and leaves the gift's current shipment as it was.
    assert.deepEqual(await store.attachShipment({ escrowId: ids.escrow2, needId: ids.need2, vendorAddress: vendor, carrier: 'ups', trackingNumber: UPS }, NOW + 1), { conflict: 'tracking_number_in_use' });
    const kept = await store.getShipment(ids.escrow2);
    assert.deepEqual([kept.carrier, kept.trackingNumber, kept.id], ['fedex', '123456789012', ok.shipment.id]);
    assert.equal((await store.attachShipment({ escrowId: ids.escrow2, needId: ids.need2, vendorAddress: vendor, carrier: 'fedex', trackingNumber: '123456789012' }, NOW + 2)).shipment.id, ok.shipment.id, 'same gift re-attaches');
    // Concurrent claims for one parcel: exactly one gift wins. (escrow2 holds fedex; race it against the delivered UPS gift's number.)
    const raced = await Promise.all([1, 2, 3].map(() => store.attachShipment({ escrowId: ids.escrow2, needId: ids.need2, vendorAddress: vendor, carrier: 'ups', trackingNumber: UPS }, NOW + 3)));
    assert.ok(raced.every((r) => r.conflict === 'tracking_number_in_use'));
    // Database level, even for a write that skips the app. Since 018 a plaintext number is refused
    // outright (zero plaintext at rest), and copying another gift's sealed parcel trips the
    // (carrier, blind index) unique index (23505).
    await assert.rejects(db.pool.query(`UPDATE delivery_shipping_tracking SET carrier = 'ups', tracking_number = $2 WHERE escrow_id = $1`, [ids.escrow2, UPS]),
      (e) => e.code === '23514');
    await assert.rejects(db.pool.query(
      `UPDATE delivery_shipping_tracking d SET carrier = s.carrier, tracking_blind_index = s.tracking_blind_index
       FROM delivery_shipping_tracking s WHERE s.escrow_id = $2 AND d.escrow_id = $1`, [ids.escrow2, ids.escrow]),
      (e) => e.code === '23505' && e.constraint === 'delivery_shipping_tracking_carrier_blind_uidx');
    assert.equal((await store.findShipmentsByTracking('UPS', UPS.toLowerCase())).length, 1, 'lookup is normalized like the index');

    // Website is https-only for new writes; the replay table accepts only 64-hex keys.
    await assert.rejects(db.pool.query('UPDATE vendor_profiles SET website_url = $2 WHERE vendor_address = $1', [vendor, 'http://warm.example/']), /vendor_profiles_website_https_only/);
    await db.pool.query('UPDATE vendor_profiles SET website_url = $2 WHERE vendor_address = $1', [vendor, 'https://warm.example/']);
    await assert.rejects(store.claimWebhookReplay('not-hex', { nowMs: NOW, ttlMs: 1000 }), /check constraint/);

    // Replay guard on Postgres: once per key, safe under concurrency, forgotten only after the window.
    const key = 'b'.repeat(64);
    const claims = await Promise.all([1, 2, 3, 4, 5].map(() => store.claimWebhookReplay(key, { nowMs: NOW, ttlMs: 660_000 })));
    assert.deepEqual(claims.slice().sort(), ['claimed', 'replay', 'replay', 'replay', 'replay']);
    assert.equal(await store.claimWebhookReplay(key, { nowMs: NOW + 659_999, ttlMs: 660_000 }), 'replay');
    assert.equal(await store.claimWebhookReplay(key, { nowMs: NOW + 660_000, ttlMs: 660_000 }), 'claimed', 'expired row was pruned');
    const left = await db.pool.query('SELECT count(*)::int AS n FROM carrier_webhook_replays');
    assert.equal(left.rows[0].n, 1, 'only the live key remains');
  });

  it('escrow ledger indexes persist through link and close; vendor-scoped listing', async () => {
    const closed = await delivery.closeEscrow(ids.escrow2, { status: 'released', closeTxHash: hash('D'), closedAt: NOW, closedBy: vendor, releasedWithConfirmedProof: true, closeLedgerIndex: 4321 }, NOW);
    assert.deepEqual([closed.createLedgerIndex, closed.closeLedgerIndex, closed.createdOnLedgerAt], [4006, 4321, '2026-12-10T10:00:00.000Z']);
    assert.deepEqual((await delivery.listEscrowsByDestination(vendor, { limit: 10 })).map((e) => e.sequence).sort(), [5, 6]);
    assert.deepEqual(await delivery.listEscrowsByDestination(donor), []);
    assert.equal((await delivery.listEscrowsByOwner(donor, { limit: 1 })).length, 1);
  });
});
