'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');

const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

it('upgrades destination tags from the main schema and reruns without altering the table', { skip: !url }, async () => {
  const { Client } = require('pg');
  const admin = new Client({ connectionString: url });
  await admin.connect();
  const schema = 'tag_upgrade_' + randomUUID().replace(/-/g, '');
  const mainDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-main-migrations-'));
  let db;
  let reader;
  try {
    await admin.query('CREATE SCHEMA ' + schema);
    const options = '-c search_path=' + schema;
    db = new Client({ connectionString: url, options });
    reader = new Client({ connectionString: url, options });
    await db.connect();
    await reader.connect();

    for (const file of fs.readdirSync(MIGRATIONS_DIRECTORY)) {
      if (file.endsWith('.sql') && file < '042') {
        fs.copyFileSync(path.join(MIGRATIONS_DIRECTORY, file), path.join(mainDir, file));
      }
    }
    await runMigrations({ pool: db, migrationsDirectory: mainDir, log() {} });

    const app = randomUUID();
    await db.query(
      "INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status) "
      + "VALUES ($1,'charity','Sample Charity',decode('00','hex'),decode('00','hex'),decode('00','hex'),'verified')", [app]);
    const cleared = randomUUID();
    const active = randomUUID();
    for (const [i, id] of [cleared, active].entries()) {
      await db.query(
        "INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address, "
        + "description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at) "
        + "VALUES ($1,$2,'Cots',1,1,1,'Vendor','rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee',$3,now() + interval '5 days',7,$4,'assigned',now())",
        [id, app, 'Deliver cots', 100 + i]);
    }

    const state = async () => (await db.query(
      "SELECT a.attnotnull, c.oid::text AS oid, c.xmin::text AS xmin, pg_get_constraintdef(c.oid) AS definition, c.convalidated "
      + "FROM pg_attribute a LEFT JOIN pg_constraint c ON c.conrelid = a.attrelid "
      + "AND c.conname = 'charity_needs_destination_tag_required' "
      + "WHERE a.attrelid = 'charity_needs'::regclass AND a.attname = 'destination_tag'")).rows[0];

    const before = await state();
    assert.equal(before.attnotnull, true);
    assert.equal(before.oid, null);

    await runMigrations({ pool: db, log() {} });
    const upgraded = await state();
    assert.equal(upgraded.attnotnull, false);
    assert.ok(upgraded.oid);
    assert.equal(upgraded.convalidated, true);
    assert.equal(upgraded.definition,
      "CHECK (((destination_tag IS NOT NULL) OR ((status = 'withdrawn'::text) AND (item = 'Deleted'::text) AND (description = 'Deleted'::text))))");

    await db.query(
      "UPDATE charity_needs SET status='withdrawn', item='Deleted', description='Deleted', destination_tag=NULL WHERE id=$1", [cleared]);
    for (const [status, item, description] of [
      ['open', 'Cots', 'Deliver cots'],
      ['open', 'Deleted', 'Deleted'],
      ['withdrawn', 'Cots', 'Deliver cots'],
      ['withdrawn', 'Deleted', 'Deliver cots'],
      ['withdrawn', 'Cots', 'Deleted'],
    ]) {
      await assert.rejects(
        db.query('UPDATE charity_needs SET status=$2, item=$3, description=$4, destination_tag=NULL WHERE id=$1',
          [active, status, item, description]),
        (error) => error.code === '23514' && error.constraint === 'charity_needs_destination_tag_required');
    }

    // An open read transaction blocks ALTER TABLE, so a rerun that alters the table times out.
    const migration = fs.readFileSync(path.join(MIGRATIONS_DIRECTORY, '046_need_destination_tag_check.sql'), 'utf8');
    await reader.query('BEGIN');
    await reader.query('LOCK TABLE charity_needs IN ACCESS SHARE MODE');
    await db.query("SET lock_timeout = '1s'");
    await db.query(migration);
    await db.query("RESET lock_timeout");
    await reader.query('COMMIT');

    await runMigrations({ pool: db, log() {} });
    await runMigrations({ pool: db, log() {} });
    assert.deepEqual(await state(), upgraded);
    const rows = (await db.query('SELECT id, destination_tag FROM charity_needs')).rows;
    assert.equal(rows.find((r) => r.id === cleared).destination_tag, null);
    assert.equal(Number(rows.find((r) => r.id === active).destination_tag), 101);

    await db.query('ALTER TABLE charity_needs DROP CONSTRAINT charity_needs_destination_tag_required');
    await db.query('ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_destination_tag_required CHECK (destination_tag IS NULL OR destination_tag > 0)');
    await db.query(migration);
    const repaired = await state();
    assert.equal(repaired.definition, upgraded.definition);
    assert.equal(repaired.attnotnull, false);
    assert.notEqual(repaired.oid, upgraded.oid);
  } finally {
    if (reader) await reader.end();
    if (db) await db.end();
    await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
    await admin.end();
    fs.rmSync(mainDir, { recursive: true, force: true });
  }
});
