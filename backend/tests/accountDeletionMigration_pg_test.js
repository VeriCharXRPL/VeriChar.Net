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
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const SEALED = { v: 1, iv: '00'.repeat(12), ct: 'ab', tag: '00'.repeat(16) };

describe('migration reruns after account deletion on Postgres', { skip }, () => {
  let admin; let pool; let schema; let temp; let store; let migration019;
  const rootViolation = (error) => error.code === '23514' && error.constraint === 'account_security_root_check';
  const accounts = async () => (await pool.query('SELECT * FROM account_security ORDER BY account_id')).rows;
  const contact = (c) => store.createContactAccount({
    id: randomUUID(), role: 'donor', contactMethod: 'email', contactHash: c.repeat(64), contactEnc: SEALED,
  }, Date.now());
  const wallet = () => store.createAccount({
    id: randomUUID(), role: 'donor', address: xrpl.Wallet.generate().classicAddress,
  }, Date.now());

  async function assertLiveAccountsNeedRoot(ids) {
    await assert.rejects(pool.query(
      "INSERT INTO account_security (account_id, role) VALUES ($1, 'donor')", [randomUUID()]), rootViolation);
    await assert.rejects(pool.query(
      'UPDATE account_security SET address = NULL WHERE account_id = $1', [ids.wallet]), rootViolation);
    const { rows } = await pool.query(
      "SELECT convalidated FROM pg_constraint WHERE conrelid = 'account_security'::regclass AND conname = 'account_security_root_check'");
    assert.deepEqual(rows, [{ convalidated: true }]);
  }

  async function prefix(last) {
    const dir = await fs.mkdtemp(path.join(temp, 'migrations-'));
    for (const file of await fs.readdir(MIGRATIONS_DIRECTORY)) {
      if (file.endsWith('.sql') && file <= last) {
        await fs.copyFile(path.join(MIGRATIONS_DIRECTORY, file), path.join(dir, file));
      }
    }
    return dir;
  }

  before(async () => {
    schema = 'vc_delete_migration_' + randomBytes(6).toString('hex');
    temp = await fs.mkdtemp(path.join(os.tmpdir(), 'vc-delete-migration-'));
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 3, options: '-c search_path=' + schema });
    store = createPgAccountSecurityStore({ pool });
    migration019 = await fs.readFile(path.join(MIGRATIONS_DIRECTORY, '019_contact_first_accounts.sql'), 'utf8');
  });

  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
    if (temp) await fs.rm(temp, { recursive: true, force: true });
  });

  it('allows deleted accounts when migrations rerun and still requires a root for live accounts', async () => {
    await runMigrations({ pool, migrationsDirectory: await prefix('019_contact_first_accounts.sql'), log: () => {} });
    const initialWallet = xrpl.Wallet.generate().classicAddress;
    const initialId = randomUUID();
    await pool.query("INSERT INTO account_security (account_id, role, address) VALUES ($1, 'donor', $2)", [initialId, initialWallet]);
    await pool.query(migration019);
    await assertLiveAccountsNeedRoot({ wallet: initialId });
    await pool.query('DELETE FROM account_security WHERE account_id = $1', [initialId]);

    await runMigrations({ pool, log: () => {} });
    const deletedWallet = await wallet();
    const deletedContact = await contact('1');
    const liveWallet = await wallet();
    const liveContact = await contact('2');
    for (const account of [deletedWallet, deletedContact]) {
      assert.ok(await store.deleteAccount(account.id, { reason: 'user_request' }, Date.now()));
      const row = (await pool.query('SELECT address, contact_hash, deleted_at FROM account_security WHERE account_id = $1', [account.id])).rows[0];
      assert.equal(row.address, null);
      assert.equal(row.contact_hash, null);
      assert.ok(row.deleted_at);
    }
    const saved = await accounts();

    for (let i = 0; i < 2; i++) await runMigrations({ pool, log: () => {} });
    await pool.query(migration019);
    await assertLiveAccountsNeedRoot({ wallet: liveWallet.id });
    assert.deepEqual(await accounts(), saved);
    await assertLiveAccountsNeedRoot({ wallet: liveWallet.id });
    await assert.rejects(pool.query(
      'UPDATE account_security SET contact_method = NULL, contact_hash = NULL, contact_enc = NULL, contact_verified_at = NULL WHERE account_id = $1',
      [liveContact.id]), rootViolation);
    await assert.rejects(pool.query(
      "UPDATE account_security SET deleted_at = NULL, deletion_reason = NULL WHERE account_id = $1",
      [deletedWallet.id]), rootViolation);

    // A missing root constraint is restored without losing the deleted accounts.
    await pool.query('ALTER TABLE account_security DROP CONSTRAINT account_security_root_check');
    await pool.query(migration019);
    await assertLiveAccountsNeedRoot({ wallet: liveWallet.id });
    await runMigrations({ pool, log: () => {} });
    assert.deepEqual(await accounts(), saved);
  });
});
