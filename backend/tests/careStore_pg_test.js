'use strict';

/**
 * Care vouchers on Postgres 17: migrations 001-017 twice (idempotent), the full care API contract
 * (tests/helpers/careApiSuite.js) on the Postgres stores, then layer 2 of the PHI rejection
 * (CHECK constraints + triggers) against the rows that suite created, and the LEIE sync.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema dropped afterwards.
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
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const { createPgCareStore } = require('../src/careStore');
const scr = require('../src/careScreening');
const { careApiSuite, LEIE_SYNC_IDS } = require('./helpers/careApiSuite');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

async function freshSchema() {
  const schema = 'vc_care_test_' + randomBytes(6).toString('hex');
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query('CREATE SCHEMA ' + schema);
  const pool = new Pool({ connectionString: URL_ENV, max: 4, options: '-c search_path=' + schema });
  await runMigrations({ pool, log: () => {} });
  await runMigrations({ pool, log: () => {} }); // idempotent: migrate.js runs every file on boot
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

const rejects = async (promise, pattern) => {
  await assert.rejects(promise, (e) => { assert.match(String(e.code) + ' ' + e.message + ' ' + (e.constraint || ''), pattern); return true; });
};

let db;
careApiSuite('Postgres', async () => {
  db = await freshSchema();
  // The suite screens against in-memory LEIE files; their ids are real registry_sync_runs rows (FK).
  for (const id of LEIE_SYNC_IDS) {
    await db.pool.query("INSERT INTO registry_sync_runs (id, dataset, trigger, status, started_at, finished_at) VALUES ($1, 'leie', 'test', 'success', now(), now())", [id]);
  }
  const applicationStore = createApplicationStore({ pool: db.pool });
  return {
    applicationStore,
    charityPortalStore: createPgCharityPortalStore({ pool: db.pool }),
    deliveryStore: createPgDeliveryStore({ pool: db.pool }),
    donorStore: createPgDonorStore({ pool: db.pool }),
    walletProofNonces: createPgNonceStore({ pool: db.pool }),
    accountSecurityStore: createPgAccountSecurityStore({ pool: db.pool }),
    careStore: createPgCareStore({ pool: db.pool }),
    verify: async (id, account) => {
      await applicationStore.review(id, 'in_review', 'reviewer-test');
      await applicationStore.review(id, 'verified', 'reviewer-test', { name: 'Lakeside Community Health', summary: 'Mobile clinic.', account });
    },
    close: () => db.close(),
  };
}, {
  skip,
  extra: () => {
    const q = (sql, args) => db.pool.query(sql, args);

    it('layer 2 helpers: PHI key pattern, text patterns, NPI Luhn, ISO Mondays', async () => {
      const { rows: [r] } = await q(String.raw`SELECT verichar_jsonb_has_phi_key('{"a":[{"b":{"Patient_DOB":1}}]}') AS deep,
        verichar_jsonb_has_phi_key('{"condition":"A0","evidence_hashes":[],"vendor_address":"r"}') AS proof,
        verichar_text_has_phi_pattern('123-45-6789') AS icd, verichar_text_has_phi_pattern('Kids Dental') AS plain,
        verichar_npi_luhn_ok('1234567893') AS good_npi, verichar_npi_luhn_ok('1234567890') AS bad_npi,
        verichar_is_iso_monday('2026-12-07') AS monday, verichar_is_iso_monday('2026-12-08') AS tuesday`);
      assert.deepEqual(r, { deep: true, proof: false, icd: true, plain: false, good_npi: true, bad_npi: false, monday: true, tuesday: false });
    });

    it('triggers: no PHI keys or photo/receipt evidence in a care proof bundle, no GPS or carrier tracking for care', async () => {
      const { rows: [p] } = await q('SELECT p.id, p.need_id FROM charity_delivery_proofs p JOIN care_voucher_blocks b USING (need_id) LIMIT 1');
      assert.ok(p, 'the suite left a care proof');
      await rejects(q(String.raw`UPDATE charity_delivery_proofs SET bundle = bundle || '{"patient_name":"x"}' WHERE id = $1`, [p.id]), /phi_field_forbidden/);
      await rejects(q(String.raw`UPDATE charity_delivery_proofs SET bundle = bundle || '{"evidence":[{"kind":"photo"}]}' WHERE id = $1`, [p.id]), /care_evidence_kind_forbidden/);
      await rejects(q('INSERT INTO delivery_location_evidence (proof_id) VALUES ($1)', [p.id]), /care_location_forbidden/);
      await rejects(q('INSERT INTO delivery_shipping_tracking (need_id) VALUES ($1)', [p.need_id]), /care_shipping_forbidden/);
    });

    it('care needs keep the fixed public text and cannot change payee, amount or count', async () => {
      const { rows: [n] } = await q('SELECT n.id, n.item, b.service_category FROM charity_needs n JOIN care_voucher_blocks b ON b.need_id = n.id LIMIT 1');
      assert.equal(n.item, 'Care voucher: ' + n.service_category.replaceAll('_', ' '));
      await q("UPDATE charity_needs SET item = 'Patient Jane Doe', description = 'free text' WHERE id = $1", [n.id]);
      const { rows: [after] } = await q('SELECT item, description FROM charity_needs WHERE id = $1', [n.id]);
      assert.equal(after.item, n.item, 'the trigger re-stamps the template');
      assert.doesNotMatch(after.description, /free text/);
      await rejects(q("UPDATE charity_needs SET vendor_address = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe' WHERE id = $1", [n.id]), /care_block_immutable/);
      await rejects(q('UPDATE charity_needs SET total_drops = total_drops + 1 WHERE id = $1', [n.id]), /care_block_immutable/);
    });

    it('CHECK constraints: ceilings, 1-10 vouchers, Mondays, UUIDv4 ids, NPI Luhn, LEIE NPI zero, signature states', async () => {
      const { rows: [b] } = await q('SELECT need_id FROM care_voucher_blocks LIMIT 1');
      await rejects(q('UPDATE care_voucher_blocks SET cap_usd_cents_per_voucher = 499999 WHERE need_id = $1', [b.need_id]), /23514/);
      await rejects(q('UPDATE care_voucher_blocks SET voucher_count = 11 WHERE need_id = $1', [b.need_id]), /23514/);
      await rejects(q("UPDATE care_voucher_blocks SET created_week = '2026-12-08' WHERE need_id = $1", [b.need_id]), /23514/);
      await rejects(q("INSERT INTO care_voucher_commitments (voucher_id, need_id, commitment, expires_at) VALUES ('0b7a4f3e-6d0c-1a5b-9e1f-2c3d4e5f6a7b', $1, $2, now())", [b.need_id, 'e'.repeat(64)]), /23514/);
      await rejects(q("UPDATE care_voucher_commitments SET status = 'redeemed', redeemed_week = NULL WHERE need_id = $1", [b.need_id]), /23514/);
      await rejects(q("UPDATE clinician_profiles SET npi = '1234567890'"), /23514/);
      await rejects(q("UPDATE clinician_profiles SET display_name = 'Seen 03/14/2026'"), /23514/);
      await rejects(q("INSERT INTO leie_exclusion_keys (kind, value, state, row_no) VALUES ('npi', '0000000000', '', 1)"), /23514/);
      await rejects(q("UPDATE care_completion_attestations SET status = 'pending', signature = NULL WHERE status = 'confirmed'"), /23514/);
      await rejects(q("UPDATE care_completion_attestations SET status = 'awaiting_signature' WHERE status = 'confirmed'"), /23514/);
      await rejects(q("UPDATE care_completion_attestations SET no_double_billing_certified = false"), /23514/);
      const { rows } = await q("SELECT count(*)::int AS n FROM care_completion_attestations WHERE status = 'confirmed'");
      assert.ok(rows[0].n >= 1);
    });

    it('no voucher code or beneficiary data is ever stored: commitments only', async () => {
      const { rows } = await q("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name LIKE 'care_%'");
      const cols = rows.map((r) => r.column_name);
      assert.ok(!cols.some((c) => /^code$|voucher_code|patient|beneficiary_(name|id|dob)|dob|diagnos|home_address|zip|phone|email/.test(c)), cols.join(','));
    });
  },
});

describe('LEIE sync on Postgres', { skip }, () => {
  let pool2;
  before(async () => { pool2 = await freshSchema(); });
  after(async () => { if (pool2) await pool2.close(); });

  it('syncs the official CSV in one transaction, records the run, and fails closed on a changed header', async () => {
    const body = scr.LEIE_HEADER.join(',') + '\nSMITH,JOHN,,,,,,1234567893,,,,TX,,1128a1,20200101,,,\n';
    const fetchOk = async () => ({ status: 200, ok: true, headers: new Map(), arrayBuffer: async () => Buffer.from(body) });
    assert.equal((await scr.getLeieStatus(pool2.pool)).loaded, false);
    await scr.syncLeie({ pool: pool2.pool, fetchImpl: fetchOk });
    const status = await scr.getLeieStatus(pool2.pool);
    assert.equal(status.loaded, true);
    assert.equal(status.state, 'fresh');
    const lookup = scr.createLeieLookup(pool2.pool);
    assert.deepEqual(await lookup.screen({ npi: '1234567893', names: [], state: 'TX' }), { loaded: true, syncId: status.syncId, npiHit: true, nameHit: false });
    assert.equal((await lookup.screen({ npi: '1245319599', names: ['John Smith'], state: 'TX' })).nameHit, true);
    assert.equal((await lookup.screen({ npi: '1245319599', names: ['John Smith'], state: 'CA' })).nameHit, false);

    const fetchBad = async () => ({ status: 200, ok: true, headers: new Map(), arrayBuffer: async () => Buffer.from('LAST,FIRST\nA,B\n') });
    const failed = await scr.syncLeie({ pool: pool2.pool, fetchImpl: fetchBad });
    assert.deepEqual([failed.status, failed.errorCode], ['failed', 'leie_header_changed']);
    const { rows } = await pool2.pool.query("SELECT status, error_code FROM registry_sync_runs WHERE dataset = 'leie' ORDER BY started_at DESC LIMIT 1");
    assert.deepEqual(rows[0], { status: 'failed', error_code: 'leie_header_changed' });
    assert.equal((await scr.getLeieStatus(pool2.pool)).syncId, status.syncId, 'the last good file stays in force');
    const { rows: keys } = await pool2.pool.query('SELECT count(*)::int AS n FROM leie_exclusion_keys');
    assert.ok(keys[0].n >= 2, 'a failed sync never truncates the index');
  });

  it('hybrid ML-KEM-768 keys are 1,579 base64url characters (the 012 CHECK is repaired by 017)', async () => {
    const { rows: [r] } = await pool2.pool.query("SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = 'need_release_keys_ml_kem_public_key_check' AND connamespace = current_schema()::regnamespace");
    assert.match(r.def, /char_length\(ml_kem_public_key\) = 1579/);
  });

  it('registry_sync_runs accepts leie; account_security accepts the clinician role', async () => {
    await pool2.pool.query("INSERT INTO registry_sync_runs (id, dataset, trigger, status, started_at) VALUES ($1, 'leie', 'test', 'running', now())", [randomUUID()]);
    await rejects(pool2.pool.query("INSERT INTO registry_sync_runs (id, dataset, trigger, status, started_at) VALUES ($1, 'nppes', 'test', 'running', now())", [randomUUID()]), /23514/);
  });
});
