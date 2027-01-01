'use strict';

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { Client, Pool } = require('pg');
const { runMigrations } = require('../src/migrate');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

describe('migration reruns avoid unnecessary column locks on Postgres', { skip }, () => {
  const schema = 'vc_column_locks_' + randomBytes(6).toString('hex');
  let admin; let holder; let pool;
  const options = '-c search_path=' + schema;

  before(async () => {
    admin = new Client({ connectionString: URL_ENV });
    await admin.connect();
    await admin.query('CREATE SCHEMA ' + schema);
    holder = new Client({ connectionString: URL_ENV, options });
    await holder.connect();
    pool = new Pool({ connectionString: URL_ENV, max: 1, options: options + ' -c lock_timeout=500ms' });
    await runMigrations({ pool, log: () => {} });
  });

  after(async () => {
    if (holder) await holder.end();
    if (pool) await pool.end();
    if (admin) {
      await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
      await admin.end();
    }
  });

  it('reruns all migrations while another session holds ACCESS SHARE on charity_needs', async () => {
    await holder.query('BEGIN');
    try {
      await holder.query('LOCK TABLE charity_needs IN ACCESS SHARE MODE');
      const locks = await holder.query(
        "SELECT mode FROM pg_locks WHERE pid = pg_backend_pid() AND relation = 'charity_needs'::regclass AND granted");
      assert.deepEqual(locks.rows, [{ mode: 'AccessShareLock' }]);
      await runMigrations({ pool, log: () => {} });
    } finally {
      await holder.query('ROLLBACK');
    }
  });

  it('still adds missing columns and makes nullable columns NOT NULL', async () => {
    await pool.query(
      'ALTER TABLE charity_needs DROP COLUMN published_at, DROP COLUMN amount_usd_cents;' +
      'ALTER TABLE charity_needs ALTER COLUMN destination_tag_source DROP NOT NULL;' +
      'ALTER TABLE donor_gift_requests DROP COLUMN superseded_at;');
    await runMigrations({ pool, log: () => {} });
    const { rows } = await pool.query(
      "SELECT c.relname || '.' || a.attname AS name, a.attnotnull FROM pg_attribute a " +
      "JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace " +
      "WHERE n.nspname = $1 AND NOT a.attisdropped AND (" +
      "(c.relname = 'charity_needs' AND a.attname IN ('published_at', 'amount_usd_cents', 'destination_tag_source')) OR " +
      "(c.relname = 'donor_gift_requests' AND a.attname = 'superseded_at')) ORDER BY 1", [schema]);
    assert.deepEqual(rows, [
      { name: 'charity_needs.amount_usd_cents', attnotnull: false },
      { name: 'charity_needs.destination_tag_source', attnotnull: true },
      { name: 'charity_needs.published_at', attnotnull: false },
      { name: 'donor_gift_requests.superseded_at', attnotnull: false },
    ]);
  });
});
