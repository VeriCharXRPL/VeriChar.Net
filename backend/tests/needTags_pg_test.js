'use strict';

/**
 * Migration 008 on Postgres: needs created before tags existed get a unique, stable
 * DestinationTag (a need's old vendor tag is kept when no other need holds it), the
 * migration is idempotent, and the database refuses duplicate or out-of-range tags.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, in a fresh schema dropped after.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const VENDOR = 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee';

describe('migration 008: one destination tag per need', { skip }, () => {
  let admin;
  let pool;
  let schema;
  let before008;
  const ids = { a: randomUUID(), b: randomUUID(), c: randomUUID(), d: randomUUID() };

  before(async () => {
    schema = `vc_tags_test_${randomBytes(6).toString('hex')}`;
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query(`CREATE SCHEMA ${schema}`);
    pool = new Pool({ connectionString: URL_ENV, max: 2, options: `-c search_path=${schema}` });
    before008 = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-mig-'));
    for (const f of fs.readdirSync(MIGRATIONS_DIRECTORY)) {
      if (f.endsWith('.sql') && f < '008') fs.copyFileSync(path.join(MIGRATIONS_DIRECTORY, f), path.join(before008, f));
    }
    await runMigrations({ pool, migrationsDirectory: before008, log: () => {} });
    const app = randomUUID();
    await pool.query(`INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status)
      VALUES ($1, 'charity', 'Sample Charity', '\\x00', '\\x00', '\\x00', 'verified')`, [app]);
    const need = (id, tag, minutesAgo) => pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
         vendor_destination_tag, description, listing_expires_at, cancel_after_days, created_at)
       VALUES ($1, $2, 'Cots', 1, 1000000, 1000000, 'Sample Vendor', $3, $4, 'd', now() + interval '5 days', 7,
         now() - make_interval(mins => $5))`, [id, app, VENDOR, tag, minutesAgo]);
    await need(ids.a, 77, 40);   // oldest with vendor tag 77: keeps it
    await need(ids.b, 77, 30);   // same vendor tag: gets a fresh random tag
    await need(ids.c, null, 20); // untagged: gets a fresh random tag
    await need(ids.d, 0, 10);    // tag 0 is out of range for a need tag: fresh random tag
    await runMigrations({ pool, log: () => {} });
  });

  after(async () => {
    if (pool) await pool.end();
    if (admin) {
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    }
    if (before008) fs.rmSync(before008, { recursive: true, force: true });
  });

  const tags = async () => {
    const { rows } = await pool.query('SELECT id, destination_tag::bigint AS tag, destination_tag_source AS source, vendor_destination_tag FROM charity_needs');
    return Object.fromEntries(rows.map((r) => [r.id, { tag: Number(r.tag), source: r.source, old: r.vendor_destination_tag }]));
  };

  it('backfills every old need with a unique tag and keeps an unshared vendor tag', async () => {
    const t = await tags();
    assert.deepEqual([t[ids.a].tag, t[ids.a].source], [77, 'legacy_vendor_tag']);
    for (const id of [ids.b, ids.c, ids.d]) {
      assert.equal(t[id].source, 'backfilled');
      assert.ok(t[id].tag >= 1 && t[id].tag <= 4294967295);
    }
    assert.equal(new Set(Object.values(t).map((x) => x.tag)).size, 4, 'tags are unique');
    assert.equal(Number(t[ids.b].old), 77, 'the old vendor tag stays on record for the legacy fallback');
  });

  it('is idempotent: re-running keeps every tag', async () => {
    const first = await tags();
    await runMigrations({ pool, log: () => {} });
    assert.deepEqual(await tags(), first);
  });

  it('refuses duplicate, missing, and out-of-range tags in the database', async () => {
    const app = (await pool.query('SELECT id FROM applications LIMIT 1')).rows[0].id;
    const insert = (tag) => pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
         description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'x', 1, 1, 1, 'v', $3, 'd', now() + interval '1 day', 7, $4, 'assigned', now())`, [randomUUID(), app, VENDOR, tag]);
    await assert.rejects(insert(77), /duplicate key/);
    await assert.rejects(insert(null), /check constraint "charity_needs_destination_tag_required"/);
    await assert.rejects(insert(0), /check constraint/);
    await assert.rejects(insert(4294967296), /check constraint/);
    await insert(4294967295);
  });
});
