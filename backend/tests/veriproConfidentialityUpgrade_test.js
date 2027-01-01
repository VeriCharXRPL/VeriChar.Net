'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { seedPgMembers } = require('./helpers/seedVeriproMembers');

const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const migrations = path.join(__dirname, '..', 'migrations');

it('upgrades the previous 043 migration with an existing scrubbed confidentiality record', { skip: !url }, async () => {
  const { Client } = require('pg');
  const admin = new Client({ connectionString: url });
  await admin.connect();
  const schema = 'upgrade_' + randomUUID().replace(/-/g, '');
  let db;
  try {
    await admin.query('CREATE SCHEMA ' + schema);
    db = new Client({ connectionString: url, options: '-c search_path=' + schema + ',public' });
    await db.connect();
    const files = fs.readdirSync(migrations).filter((f) => f.endsWith('.sql')).sort();
    const target = '043_pro_confidentiality_acceptances.sql';
    for (const file of files.filter((f) => f < target)) {
      await db.query(fs.readFileSync(path.join(migrations, file), 'utf8'));
    }
    await db.query(fs.readFileSync(path.join(__dirname, 'fixtures', '043_pro_confidentiality_before_retention.sql'), 'utf8'));

    const id = randomUUID();
    const wallet = xrpl.Wallet.generate().classicAddress;
    await seedPgMembers(db, [{ id, address: wallet }]);
    await db.query(
      "INSERT INTO pro_confidentiality_acceptances (member_id, account, version, text_sha256, accepted_text, accepted_at, platform) "
      + "VALUES ($1,$2,'1',$3,'Agreement',NOW(),'web')", [id, wallet, 'a'.repeat(64)]);
    await db.query('BEGIN');
    await db.query(
      "UPDATE pro_confidentiality_acceptances SET member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, "
      + "account_fingerprint=$2, account_fingerprint_key_id=$3 WHERE member_id=$1",
      [id, 'b'.repeat(128), 'c'.repeat(16)]);
    await db.query('DELETE FROM veripro_members WHERE id=$1', [id]);
    await db.query('COMMIT');
    const before = (await db.query('SELECT * FROM pro_confidentiality_acceptances')).rows;
    assert.equal(before.length, 1);
    assert.equal(Object.hasOwn(before[0], 'scrubbed_at'), false);

    await db.query(fs.readFileSync(path.join(migrations, target), 'utf8'));
    const after = (await db.query('SELECT * FROM pro_confidentiality_acceptances')).rows;
    assert.equal(after.length, 1);
    assert.equal(after[0].account_fingerprint, before[0].account_fingerprint);
    assert.ok(after[0].scrubbed_at);
    const trigger = await db.query(
      "SELECT tgenabled FROM pg_trigger WHERE tgrelid='pro_confidentiality_acceptances'::regclass "
      + "AND tgname='pro_confidentiality_acceptances_write_once'");
    assert.equal(trigger.rows[0].tgenabled, 'O');
    await assert.rejects(db.query('DELETE FROM pro_confidentiality_acceptances'), /cannot be changed or removed/);

    for (const file of files) await db.query(fs.readFileSync(path.join(migrations, file), 'utf8'));
    const repeated = (await db.query('SELECT scrubbed_at FROM pro_confidentiality_acceptances')).rows[0];
    assert.equal(repeated.scrubbed_at.getTime(), after[0].scrubbed_at.getTime());
  } finally {
    if (db) await db.end();
    await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
    await admin.end();
  }
});
