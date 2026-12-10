'use strict';

/**
 * Donor side on Postgres: the full donor API contract on the Postgres stores, and the
 * database guarantees (a condition is used once, ever; one live reservation per need, even
 * under concurrent starts; the donor device's release kit is stored as sent and never
 * changed; the release condition pool is retired), plus migration 009 on a database that
 * already has stage 5 pool gifts (they keep working).
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema that is
 * dropped afterwards.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createPgDeliveryStore } = require('../src/deliveryStore');
const { createPgDonorStore } = require('../src/donorStore');
const { generateConditionPair } = require('../src/condition');
const kitLib = require('../src/releaseKit');
const { donorApiSuite } = require('./helpers/donorApiSuite');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

async function freshSchema({ migrationsDirectory } = {}) {
  const schema = `vc_donor_test_${randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({ connectionString: URL_ENV, max: 6, options: `-c search_path=${schema}` });
  await runMigrations({ pool, migrationsDirectory, log: () => {} });
  if (!migrationsDirectory) await runMigrations({ pool, log: () => {} }); // idempotent on re-run
  return {
    pool,
    async close() {
      await pool.end();
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    },
  };
}

donorApiSuite('Postgres', async () => {
  const db = await freshSchema();
  const applicationStore = createApplicationStore({ pool: db.pool });
  return {
    applicationStore,
    charityPortalStore: createPgCharityPortalStore({ pool: db.pool }),
    deliveryStore: createPgDeliveryStore({ pool: db.pool }),
    donorStore: createPgDonorStore({ pool: db.pool }),
    walletProofNonces: createPgNonceStore({ pool: db.pool }),
    verify: async (id, account) => {
      await applicationStore.review(id, 'in_review', 'reviewer-test');
      await applicationStore.review(id, 'verified', 'reviewer-test', { name: 'Harbor Family Shelter', summary: 'Family shelter.', account });
    },
    close: () => db.close(),
  };
}, { skip });

const VENDOR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';

async function seedNeeds(pool, count) {
  // Minimal rows to reference (FKs only; the API suite covers publishing).
  const app = randomUUID();
  await pool.query(`INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status)
    VALUES ($1, 'charity', 'Sample Charity', '\\x00', '\\x00', '\\x00', 'verified')`, [app]);
  const ids = [];
  for (let i = 0; i < count; i += 1) {
    const id = randomUUID();
    ids.push(id);
    await pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
         description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'Blankets', 1, 1000000, 1000000, 'Sample Vendor', $3, 'd', now() + interval '10 days', 21, $4, 'assigned', now())`,
      [id, app, VENDOR, 1000 + i]
    );
  }
  return ids;
}

/** A release kit made the way the donor's device makes it, for a sample need. */
let oracles;
async function kitFor(needId, tag) {
  if (!oracles) {
    const a = await kitLib.generateOracleKeyPair();
    const b = await kitLib.generateOracleKeyPair();
    oracles = [{ id: 'oracle-a', publicKeyJwk: a.publicKeyJwk }, { id: 'oracle-b', publicKeyJwk: b.publicKeyJwk }];
  }
  return kitLib.createReleaseKit({ need: { id: needId, vendorAddress: VENDOR, destinationTag: tag, totalDrops: '1000000' }, oracles });
}

const record = (needId, kit, o = {}) => ({
  id: randomUUID(), needId, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
  destination: VENDOR, destinationTag: 1000, amountDrops: '1000000',
  cancelAfter: 900000000, method: 'manual', donorAccount: null, lastLedgerSequence: 5000,
  expiresAt: Date.now() + 15 * 60 * 1000, ...o,
});

describe('donor tables enforce the rules in the database', { skip }, () => {
  let db;
  let store;
  let needIds;
  before(async () => {
    db = await freshSchema();
    store = createPgDonorStore({ pool: db.pool });
    needIds = await seedNeeds(db.pool, 4);
  });
  after(async () => { if (db) await db.close(); });

  it('lets only one of many concurrent starts reserve a need', async () => {
    const kits = await Promise.all(Array.from({ length: 5 }, () => kitFor(needIds[0], 1000)));
    const results = await Promise.all(kits.map((k) => store.startRequest(record(needIds[0], k))));
    assert.equal(results.filter((r) => r.condition).length, 1);
    assert.equal(results.filter((r) => r.conflict === 'need_reserved').length, 4);
  });

  it('stores the donor device kit as sent, and uses a condition once, ever', async () => {
    const kit = await kitFor(needIds[1], 1001);
    const started = await store.startRequest(record(needIds[1], kit, { destinationTag: 1001 }));
    assert.equal(started.condition, kit.condition);
    assert.equal(started.conditionSource, 'donor_device');
    assert.equal(started.sealedEnvelope, undefined, 'the request view carries no kit');
    const stored = await store.getReleaseKit(kit.condition);
    assert.deepEqual([stored.sealedEnvelope, stored.oracleShares], [kit.sealedEnvelope, kit.oracleShares]);
    // Same condition on another need (after this reservation): refused by UNIQUE.
    const again = await store.startRequest(record(needIds[2], kit));
    assert.equal(again.conflict, 'condition_already_used');
    // A condition an already linked escrow carries: refused by the trigger.
    const linkedKit = await kitFor(needIds[3], 1003);
    await db.pool.query(
      `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, destination_tag,
         amount_drops, cancel_after, create_tx_hash) VALUES ($1, $2, 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx', 9, $3, $4, 1003, 1000000, 900000000, $5)`,
      [randomUUID(), needIds[3], linkedKit.condition, VENDOR, 'A'.repeat(64)]
    );
    assert.equal((await store.startRequest(record(needIds[2], linkedKit))).conflict, 'condition_already_used');
  });

  it('refuses to change a stored kit, or to store a donor request without one', async () => {
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET sealed_envelope = '{}'::jsonb WHERE need_id = $1`, [needIds[1]]), /cannot be changed/);
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET oracle_shares = '[]'::jsonb WHERE need_id = $1`, [needIds[1]]), /cannot be changed/);
    const kit = await kitFor(needIds[2], 1002);
    await assert.rejects(db.pool.query(
      `INSERT INTO donor_gift_requests (id, need_id, condition, condition_source, destination, destination_tag, amount_drops, cancel_after,
         method, status, expires_at) VALUES ($1, $2, $3, 'donor_device', $4, 1002, 1000000, 900000000, 'manual', 'started', now() + interval '1 hour')`,
      [randomUUID(), needIds[2], kit.condition, VENDOR]
    ), /check/i);
    // A kit whose envelope names another condition than the row is refused too.
    const other = await kitFor(needIds[2], 1002);
    await assert.rejects(store.startRequest(record(needIds[2], kit, { sealedEnvelope: other.sealedEnvelope, destinationTag: 1002 })), /check/i);
  });

  it('keeps the release condition pool retired', async () => {
    await assert.rejects(db.pool.query(`INSERT INTO release_conditions (condition, batch_id, uploaded_by) VALUES ($1, 'b', 'x')`, [generateConditionPair().condition]), /pool is retired/);
    assert.deepEqual(await store.conditionPoolStatus(), { retired: true, total: 0, assigned: 0, available: 0 });
  });

  it('keeps a linked request consistent and stores no readable secrets', async () => {
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET status = 'linked' WHERE need_id = $1`, [needIds[1]]), /check/i);
    const bad = await db.pool.query(
      `SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
        AND table_name IN ('donor_gift_requests', 'release_conditions') AND column_name ~ '(fulfillment|preimage|seed|secret|private)'`
    );
    assert.equal(bad.rows.length, 0);
    const { rows } = await db.pool.query('SELECT sealed_envelope::text || oracle_shares::text AS kit FROM donor_gift_requests WHERE sealed_envelope IS NOT NULL');
    for (const r of rows) assert.doesNotMatch(r.kit, /A0228020|"d":|"threshold"/, 'no fulfillment, private key, or readable share');
  });
});

describe('migration 009 on a database with stage 5 pool gifts', { skip }, () => {
  let db;
  let store;
  let needIds;
  const pool = [generateConditionPair().condition, generateConditionPair().condition];
  const poolRequest = randomUUID();
  before(async () => {
    const before009 = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-mig9-'));
    for (const f of fs.readdirSync(MIGRATIONS_DIRECTORY)) {
      if (f.endsWith('.sql') && f < '009') fs.copyFileSync(path.join(MIGRATIONS_DIRECTORY, f), path.join(before009, f));
    }
    db = await freshSchema({ migrationsDirectory: before009 });
    needIds = await seedNeeds(db.pool, 2);
    // Stage 5 history: two pool conditions, one handed to a started gift request.
    await db.pool.query(`INSERT INTO release_conditions (condition, batch_id, uploaded_by) SELECT c, 'stage5', 'release-keys' FROM unnest($1::text[]) c`, [pool]);
    await db.pool.query(`UPDATE release_conditions SET assigned_gift_id = $2, assigned_at = now() WHERE condition = $1`, [pool[0], poolRequest]);
    await db.pool.query(
      `INSERT INTO donor_gift_requests (id, need_id, condition, destination, destination_tag, amount_drops, cancel_after, method, status, expires_at)
       VALUES ($1, $2, $3, $4, 1000, 1000000, 900000000, 'manual', 'started', now() + interval '1 hour')`,
      [poolRequest, needIds[0], pool[0], VENDOR]
    );
    await runMigrations({ pool: db.pool, log: () => {} });
    await runMigrations({ pool: db.pool, log: () => {} }); // idempotent on re-run
    store = createPgDonorStore({ pool: db.pool });
  });
  after(async () => { if (db) await db.close(); });

  it('keeps the pool gift working: readable, linkable, and still bound to its pool condition', async () => {
    const r = await store.getRequest(poolRequest);
    assert.deepEqual([r.condition, r.conditionSource, r.status], [pool[0], 'release_pool', 'started']);
    assert.equal(await store.getReleaseKit(pool[0]), null, 'pool gifts have no donor device kit');
    const escrowId = randomUUID();
    await db.pool.query(
      `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, destination_tag,
         amount_drops, cancel_after, create_tx_hash) VALUES ($1, $2, 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx', 7, $3, $4, 1000, 1000000, 900000000, $5)`,
      [escrowId, needIds[0], pool[0], VENDOR, 'B'.repeat(64)]
    );
    const linked = await store.markLinked(poolRequest, { escrowId, createTxHash: 'B'.repeat(64), donorAccount: 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx' });
    assert.equal(linked.status, 'linked');
    await assert.rejects(db.pool.query('DELETE FROM release_conditions WHERE condition = $1', [pool[0]]), /already assigned/);
  });

  it('retires the unused pool condition and refuses it for a new donor gift', async () => {
    const { rows } = await db.pool.query('SELECT condition, retired_at IS NOT NULL AS retired FROM release_conditions ORDER BY condition');
    const byCond = Object.fromEntries(rows.map((x) => [x.condition, x.retired]));
    assert.deepEqual([byCond[pool[0]], byCond[pool[1]]], [false, true]);
    assert.deepEqual(await store.conditionPoolStatus(), { retired: true, total: 2, assigned: 1, available: 0 });
    // Someone replaying a retired pool condition as their "own" lock is refused.
    const kit = await kitFor(needIds[1], 1001);
    const forged = record(needIds[1], kit, { destinationTag: 1001, condition: pool[1], sealedEnvelope: { ...kit.sealedEnvelope, condition: pool[1] } });
    assert.equal((await store.startRequest(forged)).conflict, 'condition_already_used');
  });
});
