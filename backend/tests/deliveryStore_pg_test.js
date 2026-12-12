'use strict';

/**
 * Delivery confirmation on Postgres: migration 007, the Postgres delivery store through the
 * full API contract, and the database-level guarantees (one live gift per need, one live
 * proof per gift, append-only audit events with ledger actors).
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
const { deliveryApiSuite } = require('./helpers/deliveryApiSuite');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

async function freshSchema() {
  const schema = `vc_delivery_test_${randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({ connectionString: URL_ENV, max: 4, options: `-c search_path=${schema}` });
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

deliveryApiSuite('Postgres', async () => {
  const db = await freshSchema();
  const applicationStore = createApplicationStore({ pool: db.pool });
  return {
    applicationStore,
    charityPortalStore: createPgCharityPortalStore({ pool: db.pool }),
    deliveryStore: createPgDeliveryStore({ pool: db.pool }),
    walletProofNonces: createPgNonceStore({ pool: db.pool }),
    verify: async (id, account) => {
      await applicationStore.review(id, 'in_review', 'reviewer-test');
      await applicationStore.review(id, 'verified', 'reviewer-test', { name: 'Lakeside Community Health', summary: 'Mobile clinic.', account });
    },
    close: () => db.close(),
  };
}, { skip });

describe('delivery tables enforce the rules in the database', { skip }, () => {
  let db;
  before(async () => { db = await freshSchema(); });
  after(async () => { if (db) await db.close(); });

  it('has the expected constraints', async () => {
    const { rows } = await db.pool.query(
      `SELECT indexname FROM pg_indexes WHERE tablename IN ('charity_need_escrows', 'charity_delivery_proofs', 'charity_signature_requests') ORDER BY indexname`
    );
    const names = rows.map((r) => r.indexname).join(' ');
    assert.match(names, /charity_need_escrows_one_live_idx/);
    assert.match(names, /charity_delivery_proofs_one_live_idx/);
    const bad = await db.pool.query(`SELECT 1 FROM information_schema.columns WHERE table_name = 'charity_delivery_proofs' AND column_name ~ '(fulfillment|preimage|seed|secret_key|private)'`);
    assert.equal(bad.rowCount, 0, 'no column can hold a release secret or key');
    const id = randomUUID();
    // Migrations stay correct when another schema in the same database already has them.
    const second = await freshSchema();
    try {
      const def = await second.pool.query(`SELECT pg_get_constraintdef(oid) AS d FROM pg_constraint WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'`);
      assert.match(def.rows[0].d, /delivery_confirmed/);
    } finally {
      await second.close();
    }
    await assert.rejects(db.pool.query(
      `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, amount_drops, cancel_after, create_tx_hash)
       VALUES ($1, $2, 'rNotAnAddress', 1, 'AA', 'rNotAnAddress', 1, 1, 'BB')`, [id, randomUUID()]));
  });

  it('t56u: location evidence has no plaintext columns and refuses unsealed or unconsented rows (migration 014)', async () => {
    const cols = await db.pool.query(`SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'delivery_location_evidence' ORDER BY column_name`);
    const names = cols.rows.map((r) => r.column_name);
    assert.ok(names.includes('sealed_data') && names.includes('consent_version'));
    assert.equal(names.filter((n) => /lat|lon|accuracy|photo|gps|coord/.test(n)).length, 0, 'coordinates and the photo hash exist only inside sealed_data');
    const insert = (o) => db.pool.query(
      `INSERT INTO delivery_location_evidence (id, proof_id, role, consent_version, consent_accepted_at, sealed_data, sealed_nonce, sealed_auth_tag)
       VALUES ($1, $2, $3, $4, now(), $5, $6, $7)`,
      [randomUUID(), randomUUID(), o.role || 'vendor', o.version || 'verichar/location-photo-consent/v1', Buffer.from('x'), o.nonce || Buffer.alloc(12), o.tag || Buffer.alloc(16)]);
    for (const [o, label] of [[{ version: 'v0' }, 'consent version'], [{ role: 'donor' }, 'role'], [{ nonce: Buffer.alloc(4) }, 'nonce'], [{ tag: Buffer.alloc(0) }, 'auth tag']]) {
      await assert.rejects(insert(o), (e) => e.code === '23514', label);
    }
    await assert.rejects(insert({}), (e) => e.code === '23503', 'and it must belong to a real proof');
    const stepped = await db.pool.query(`SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'account_sessions' AND column_name = 'stepped_up_at'`);
    assert.equal(stepped.rowCount, 1);
  });
});
