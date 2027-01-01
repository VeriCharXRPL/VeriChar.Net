'use strict';

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { MIGRATIONS_DIRECTORY, runMigrations } = require('../src/migrate');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const violation = (constraint) => (error) => error.code === '23514' && error.constraint === constraint;
const migration = (file) => fs.readFile(path.join(MIGRATIONS_DIRECTORY, file), 'utf8');

describe('migration reruns preserve constraints relaxed by later migrations on Postgres', { skip }, () => {
  let admin; let temp;

  before(async () => {
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    temp = await fs.mkdtemp(path.join(os.tmpdir(), 'vc-migration-rerun-'));
  });
  after(async () => {
    if (admin) await admin.end();
    if (temp) await fs.rm(temp, { recursive: true, force: true });
  });

  async function withDatabase(through, fn) {
    const schema = 'vc_rerun_' + randomBytes(6).toString('hex');
    await admin.query('CREATE SCHEMA ' + schema);
    const pool = new Pool({ connectionString: URL_ENV, max: 2, options: '-c search_path=' + schema });
    try {
      let directory = MIGRATIONS_DIRECTORY;
      if (through) {
        directory = await fs.mkdtemp(path.join(temp, 'prefix-'));
        for (const file of await fs.readdir(MIGRATIONS_DIRECTORY)) {
          if (file.endsWith('.sql') && file.slice(0, 3) <= through) {
            await fs.copyFile(path.join(MIGRATIONS_DIRECTORY, file), path.join(directory, file));
          }
        }
      }
      await runMigrations({ pool, migrationsDirectory: directory, log: () => {} });
      await fn(pool);
    } finally {
      await pool.end();
      await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
    }
  }

  const constraint = async (pool, table, name) => (await pool.query(
    'SELECT pg_get_constraintdef(oid) AS def, convalidated FROM pg_constraint WHERE conrelid = $1::regclass AND conname = $2',
    [table, name])).rows;

  async function rerun(pool, first, table, name) {
    const savedSql = 'SELECT to_jsonb(t) AS row FROM ' + table + ' t ORDER BY 1::text';
    const saved = (await pool.query(savedSql)).rows.map((r) => JSON.stringify(r.row)).sort();
    assert.ok(saved.length > 0);
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} });
    const afterRerun = (await pool.query(savedSql)).rows.map((r) => JSON.stringify(r.row)).sort();
    assert.deepEqual(afterRerun, saved);
    const upgraded = await constraint(pool, table, name);
    assert.equal(upgraded.length, 1);
    assert.equal(upgraded[0].convalidated, true);
    await pool.query(await migration(first));
    assert.deepEqual(await constraint(pool, table, name), upgraded);
    await pool.query('ALTER TABLE ' + table + ' DROP CONSTRAINT ' + name);
    await pool.query(await migration(first));
    assert.deepEqual(await constraint(pool, table, name), upgraded);
    await runMigrations({ pool, log: () => {} });
  }

  async function application(pool, kind) {
    const id = randomUUID();
    await pool.query(
      "INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag) VALUES ($1, $2, 'Test organization', $3, $3, $3)",
      [id, kind, Buffer.from('00', 'hex')]);
    return id;
  }

  let tag = 0;
  async function releaseKey(pool, role, signature = 'AB'.repeat(8)) {
    const app = await application(pool, 'charity');
    const need = randomUUID();
    const address = xrpl.Wallet.generate().classicAddress;
    tag += 1;
    await pool.query(
      "INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, " +
      "vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at) " +
      "VALUES ($1, $2, 'Water', 1, 1, 1, 'Vendor', $3, 'Drinking water', now() + interval '1 day', 7, $4, 'assigned', now())",
      [need, app, address, tag]);
    await pool.query(
      "INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, signer_public_key, signature, attestation, signed_blob) " +
      "VALUES ($1, $2, $3, '{}', $4, $5, $6, 'xaman_signin_memo', $7)",
      [need, role, randomBytes(32).toString('hex'), address, '02' + 'A'.repeat(64), signature, 'CD'.repeat(40)]);
  }

  const sync = (pool, dataset) => pool.query(
    "INSERT INTO registry_sync_runs (id, dataset, trigger, status, started_at) VALUES ($1, $2, 'test', 'success', now())",
    [randomUUID(), dataset]);

  it('011 allows charity release keys attested through Xaman after 012', async () => {
    await withDatabase('011', async (pool) => {
      await releaseKey(pool, 'vendor');
      await assert.rejects(releaseKey(pool, 'charity'), violation('need_release_keys_attestation_shape'));
      await runMigrations({ pool, log: () => {} });
      const latest = await constraint(pool, 'need_release_keys', 'need_release_keys_attestation_shape');
      await releaseKey(pool, 'charity');
      await rerun(pool, '011_vendor_key_xaman_attestation.sql', 'need_release_keys', 'need_release_keys_attestation_shape');
      assert.deepEqual(await constraint(pool, 'need_release_keys', 'need_release_keys_attestation_shape'), latest);
      await assert.rejects(releaseKey(pool, 'charity', null), violation('need_release_keys_attestation_shape'));
    });
  });

  it('013 allows LEIE sync records after 017', async () => {
    await withDatabase('013', async (pool) => {
      await sync(pool, 'sam_exclusions');
      await assert.rejects(sync(pool, 'leie'), violation('registry_sync_runs_dataset_check'));
      await runMigrations({ pool, log: () => {} });
      const latest = await constraint(pool, 'registry_sync_runs', 'registry_sync_runs_dataset_check');
      await sync(pool, 'leie');
      await rerun(pool, '013_sam_exclusions.sql', 'registry_sync_runs', 'registry_sync_runs_dataset_check');
      assert.deepEqual(await constraint(pool, 'registry_sync_runs', 'registry_sync_runs_dataset_check'), latest);
      await assert.rejects(sync(pool, 'unknown_dataset'), violation('registry_sync_runs_dataset_check'));
    });
  });

  it('002 allows clinician applications when upgrading databases from 017 through 031', async () => {
    for (const through of ['017', '029', '030', '031']) {
      await withDatabase(through, async (pool) => {
        await application(pool, 'clinician');
        await application(pool, 'charity');
        if (through >= '030') await application(pool, 'verinow_relief');
        if (through >= '031') await application(pool, 'veripro_member');
        const previous = await constraint(pool, 'applications', 'applications_kind_check');
        await pool.query(await migration('002_waitlist_applicant_kinds.sql'));
        assert.deepEqual(await constraint(pool, 'applications', 'applications_kind_check'), previous);
        await rerun(pool, '002_waitlist_applicant_kinds.sql', 'applications', 'applications_kind_check');
        await assert.rejects(application(pool, 'unknown_kind'), violation('applications_kind_check'));
      });
    }
  });
});
