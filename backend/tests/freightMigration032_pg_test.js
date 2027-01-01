'use strict';

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Client } = require('pg');
const { MIGRATIONS_DIRECTORY } = require('../src/migrate');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const migration = fs.readFileSync(path.join(MIGRATIONS_DIRECTORY, '032_freight_retail_onboarding.sql'), 'utf8');

describe('migration 032 with a concurrent constraint drop on Postgres', { skip }, () => {
  const suffix = randomBytes(6).toString('hex');
  const schema = 'vc_032_' + suffix;
  const other = 'vc_032_other_' + suffix;
  let admin; let first; let second;

  before(async () => {
    admin = new Client({ connectionString: URL_ENV });
    await admin.connect();
    await admin.query('CREATE SCHEMA ' + schema);
    first = new Client({ connectionString: URL_ENV, options: '-c search_path=' + schema });
    second = new Client({ connectionString: URL_ENV, options: '-c search_path=' + schema });
    await first.connect();
    await second.connect();
    await first.query(
      "CREATE TABLE vendor_profiles (id integer);" +
      "CREATE TABLE delivery_shipping_tracking (" +
      "carrier text CHECK (carrier IN ('ups', 'usps', 'fedex')), " +
      "tracking_number text CHECK (tracking_number ~ '^[0-9A-Z]{12,34}$'), " +
      "tracking_blind_index text, tracking_ciphertext bytea, tracking_nonce bytea, tracking_auth_tag bytea, tracking_last4 text);" +
      "CREATE TABLE charity_delivery_notifications (carrier text CHECK (carrier IN ('ups', 'usps', 'fedex')));"
    );
  });

  after(async () => {
    if (first) await first.end();
    if (second) await second.end();
    if (admin) {
      await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
      await admin.query('DROP SCHEMA IF EXISTS ' + other + ' CASCADE');
      await admin.end();
    }
  });

  async function definitions() {
    const { rows } = await first.query(
      "SELECT c.relname, k.conname, pg_get_constraintdef(k.oid) AS def FROM pg_constraint k " +
      "JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace " +
      "WHERE n.nspname = $1 AND k.conname IN (" +
      "'delivery_shipping_tracking_carrier_check', 'charity_delivery_notifications_carrier_check', " +
      "'delivery_shipping_tracking_tracking_number_check', 'delivery_shipping_tracking_encrypted_shape') " +
      "ORDER BY c.relname, k.conname", [schema]);
    return rows;
  }

  for (const initial of [true, false]) {
    it(initial ? 'upgrades old constraints while another session drops a schema'
      : 'reruns while another session drops a schema', async () => {
      await second.query(
        'CREATE SCHEMA ' + other + '; CREATE TABLE ' + other + '.x (' +
        "carrier text CONSTRAINT delivery_shipping_tracking_carrier_check CHECK (carrier IN ('ups')));");
      // A repeatable-read snapshot keeps the other schema's constraint visible to the first session.
      // Disable index scans so the catalog scan also visits that unrelated constraint.
      await first.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      try {
        await first.query('SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off; SET LOCAL enable_bitmapscan = off;');
        await first.query('SELECT count(*) FROM pg_constraint');
        await second.query('DROP SCHEMA ' + other + ' CASCADE');
        await first.query(migration);
        await first.query('COMMIT');
      } catch (error) {
        await first.query('ROLLBACK');
        await second.query('DROP SCHEMA IF EXISTS ' + other + ' CASCADE');
        throw error;
      }
      const defs = await definitions();
      assert.equal(defs.length, 4);
      for (const d of defs) {
        if (d.conname.endsWith('_carrier_check')) assert.match(d.def, /ltl_freight/);
        if (d.conname === 'delivery_shipping_tracking_tracking_number_check') assert.match(d.def, /\{6,34\}/);
        if (d.conname === 'delivery_shipping_tracking_encrypted_shape') assert.match(d.def, /octet_length\(tracking_ciphertext\) >= 6/);
      }
      await first.query("INSERT INTO delivery_shipping_tracking (carrier, tracking_number) VALUES ('ltl_freight', 'ABC123')");
      await assert.rejects(first.query("INSERT INTO charity_delivery_notifications (carrier) VALUES ('unknown')"),
        (e) => e.code === '23514' && e.constraint === 'charity_delivery_notifications_carrier_check');
    });
  }

  it('keeps the wider encrypted-shape constraint from 036', async () => {
    await first.query(
      "ALTER TABLE delivery_shipping_tracking DROP CONSTRAINT delivery_shipping_tracking_encrypted_shape;" +
      await fs.promises.readFile(path.join(MIGRATIONS_DIRECTORY, '036_sealed_record_key_id.sql'), 'utf8'));
    const saved = await definitions();
    await first.query(migration);
    assert.deepEqual(await definitions(), saved);
  });
});
