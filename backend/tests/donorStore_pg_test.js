'use strict';

/**
 * Donor side on Postgres: the full donor API contract on the Postgres stores, and the
 * database guarantees (a release condition is assigned once, ever; one live reservation
 * per need, even under concurrent starts).
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema that is
 * dropped afterwards.
 */

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createPgDeliveryStore } = require('../src/deliveryStore');
const { createPgDonorStore } = require('../src/donorStore');
const { generateConditionPair } = require('../src/condition');
const { donorApiSuite } = require('./helpers/donorApiSuite');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

async function freshSchema() {
  const schema = `vc_donor_test_${randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({ connectionString: URL_ENV, max: 6, options: `-c search_path=${schema}` });
  await runMigrations({ pool, log: () => {} });
  await runMigrations({ pool, log: () => {} }); // idempotent on re-run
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

describe('donor tables enforce the rules in the database', { skip }, () => {
  let db;
  let store;
  const needIds = [];
  const VENDOR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
  before(async () => {
    db = await freshSchema();
    store = createPgDonorStore({ pool: db.pool });
    // Minimal rows to reference (FKs only; the API suite covers publishing).
    const app = randomUUID();
    await db.pool.query(`INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status)
      VALUES ($1, 'charity', 'Sample Charity', '\\x00', '\\x00', '\\x00', 'verified')`, [app]);
    for (let i = 0; i < 3; i += 1) {
      const id = randomUUID();
      needIds.push(id);
      await db.pool.query(
        `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
           description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
         VALUES ($1, $2, 'Blankets', 1, 1000000, 1000000, 'Sample Vendor', $3, 'd', now() + interval '10 days', 21, $4, 'assigned', now())`,
        [id, app, VENDOR, 1000 + i]
      );
    }
  });
  after(async () => { if (db) await db.close(); });

  const record = (needId, o = {}) => ({
    id: randomUUID(), needId, destination: VENDOR, destinationTag: 1000, amountDrops: '1000000',
    cancelAfter: 900000000, method: 'manual', donorAccount: null, lastLedgerSequence: 5000,
    expiresAt: Date.now() + 15 * 60 * 1000, ...o,
  });

  it('lets only one of many concurrent starts reserve a need', async () => {
    await store.addConditions('b1', Array.from({ length: 8 }, () => generateConditionPair().condition), 'release-keys');
    const results = await Promise.all(Array.from({ length: 5 }, () => store.startRequest(record(needIds[0]))));
    assert.equal(results.filter((r) => r.condition).length, 1);
    assert.equal(results.filter((r) => r.conflict === 'need_reserved').length, 4);
  });

  it('hands each condition to one request only, even under concurrency', async () => {
    const started = await Promise.all([store.startRequest(record(needIds[1])), store.startRequest(record(needIds[2]))]);
    assert.ok(started.every((r) => r.condition));
    assert.notEqual(started[0].condition, started[1].condition);
    const { rows } = await db.pool.query('SELECT condition, count(*)::int AS n FROM donor_gift_requests GROUP BY condition HAVING count(*) > 1');
    assert.equal(rows.length, 0);
  });

  it('refuses to unassign, reassign, or delete an assigned condition', async () => {
    const { rows } = await db.pool.query('SELECT condition FROM release_conditions WHERE assigned_gift_id IS NOT NULL LIMIT 1');
    const c = rows[0].condition;
    await assert.rejects(db.pool.query('UPDATE release_conditions SET assigned_gift_id = NULL, assigned_at = NULL WHERE condition = $1', [c]), /already assigned/);
    await assert.rejects(db.pool.query('UPDATE release_conditions SET assigned_gift_id = $2 WHERE condition = $1', [c, randomUUID()]), /already assigned/);
    await assert.rejects(db.pool.query('DELETE FROM release_conditions WHERE condition = $1', [c]), /already assigned/);
    await assert.rejects(db.pool.query(`INSERT INTO release_conditions (condition, batch_id, uploaded_by) VALUES ('A0', 'b', 'x')`), /check/i);
  });

  it('keeps a linked request consistent and stores no secrets', async () => {
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET status = 'linked' WHERE need_id = $1`, [needIds[1]]), /check/i);
    const bad = await db.pool.query(
      `SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
        AND table_name IN ('donor_gift_requests', 'release_conditions') AND column_name ~ '(fulfillment|preimage|seed|secret|private)'`
    );
    assert.equal(bad.rows.length, 0);
  });
});
