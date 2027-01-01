'use strict';

// Migration 027 (vault hardening CHECK constraints): the live "Set passcode" 503 fix.
// Checks the migration file, the runner, and that the real outputs of accountSecurity.hashVerifier
// and the KDF objects accountSecurity.validateKdf accepts satisfy the widened constraints.
// When a Postgres URL is available (MIG027_TEST_DATABASE_URL or CHARITY_PORTAL_TEST_DATABASE_URL),
// the constraints are also exercised on a real database; otherwise those cases are skipped.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');

const MIG_DIR = path.join(__dirname, '..', 'migrations');
const FILE_027 = '027_vault_hardening_constraints.sql';
const sql027 = fs.readFileSync(path.join(MIG_DIR, FILE_027), 'utf8');
const sql012 = fs.readFileSync(path.join(MIG_DIR, '012_pq_zk_vault_2fa.sql'), 'utf8');
const ACCOUNT = '1b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a99';
const ADDRESS = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const PEPPER = 'ab'.repeat(32);
const AUTH = Buffer.alloc(32, 7).toString('base64url');
const SALT = Buffer.alloc(16, 3).toString('base64url');

const pbkdf2 = (iterations = 600000) => ({ alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations, salt: SALT });
const argon = (m, t, p = 1) => ({ alg: 'Argon2id', v: 19, m, t, p, hkdf: 'HKDF-SHA-256', salt: SALT });

// Postgres ARE and JavaScript regex share the syntax used here (\$, [..], {n}, ^, $).
function sqlRegexes(sql, column) {
  const out = [];
  const re = new RegExp(column + " ~ '([^']+)'", 'g');
  for (const m of sql.matchAll(re)) if (m[1].startsWith('^')) out.push(new RegExp(m[1].replace(/''/g, "'")));
  return out;
}

describe('migration 027 file and runner', () => {
  it('027 exists and 025 stays reserved for shelved ML-DSA-65', () => {
    const files = fs.readdirSync(MIG_DIR).filter((f) => f.endsWith('.sql')).sort();
    assert.ok(files.includes(FILE_027));
    assert.equal(files.some((f) => f.startsWith('025')), false);
    assert.equal(MIGRATIONS_DIRECTORY, MIG_DIR);
  });

  it('the migration runner discovers and applies 027 after 026', async () => {
    const queries = [];
    const recorded = [];
    const pool = { query: async (sql, params) => { if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') return { rows: [] }; if (sql.startsWith('INSERT INTO schema_migrations')) { recorded.push(params[0]); return { rows: [] }; } if (sql.startsWith('DO $$') && sql.includes('CREATE TABLE IF NOT EXISTS schema_migrations')) return { rows: [] }; if (!/^SELECT pg_advisory_(un)?lock\(\$1\)$/.test(sql)) queries.push(sql); return { rows: sql.includes('pg_try_advisory_lock') ? [{ locked: true }] : [] }; }, end: async () => {} };
    const applied = await runMigrations({ pool, log: () => {} });
    assert.ok(applied.includes(FILE_027));
    assert.ok(applied.indexOf(FILE_027) > applied.indexOf('026_registry_sync_record_counts.sql'));
    assert.equal(applied[applied.length - 1], '047_xaman_release_key_and_refund_requests.sql');
    const cleanup = applied.indexOf('043_pro_confidentiality_acceptances.sql') + 1;
    assert.deepEqual(recorded, applied);
    assert.equal(queries.length, applied.length + 4);
    assert.match(queries[cleanup + 2], /^DELETE FROM pro_confidentiality_acceptances[\s\S]*account_fingerprint IS NOT NULL AND scrubbed_at[\s\S]*LIMIT \$1/);
    assert.match(queries[cleanup], /^SELECT 1 FROM pro_confidentiality_acceptances WHERE account_fingerprint IS NULL/);
  });

  it('drops constraints through pg_constraint lookups and re-adds stable names (idempotent)', () => {
    assert.match(sql027, /FROM pg_constraint/);
    assert.match(sql027, /contype = 'c'/);
    assert.match(sql027, /pg_get_constraintdef\(oid\)/);
    for (const name of ['account_security_passcode_verifier_check', 'account_security_passcode_kdf_check', 'account_key_vaults_record_check']) {
      assert.match(sql027, new RegExp('ADD CONSTRAINT ' + name + '\\b'));
    }
    // Never drops the tombstone constraint, which only mentions these columns with IS NULL.
    assert.doesNotMatch(sql027, /DROP CONSTRAINT IF EXISTS account_security_tombstone_check/);
  });
});

describe('migration 027 constraint compatibility with accountSecurity', () => {
  it('accepts real hashVerifier outputs, peppered and unpeppered', async () => {
    const patterns = sqlRegexes(sql027, 'passcode_verifier');
    assert.equal(patterns.length, 2);
    const plain = await sec.hashVerifier(AUTH, { pepper: null });
    const peppered = await sec.hashVerifier(AUTH, { pepper: PEPPER });
    assert.match(plain, /^scrypt\$/);
    assert.match(peppered, /^scrypt-peppered\$v1\$/);
    assert.ok(patterns.some((p) => p.test(plain)), plain);
    assert.ok(patterns.some((p) => p.test(peppered)), peppered);
    // The old 012 constraint rejected the peppered form (the live bug).
    const old = sqlRegexes(sql012, 'passcode_verifier');
    assert.equal(old.length, 1);
    assert.ok(old[0].test(plain));
    assert.equal(old[0].test(peppered), false);
    for (const bad of ['scrypt-peppered$v2$' + peppered.split('$').slice(2).join('$'), 'plaintext', peppered.toUpperCase()]) {
      assert.equal(patterns.some((p) => p.test(bad)), false, bad);
    }
  });

  it('accepts PBKDF2 and Argon2id KDFs that validateKdf accepts, and guards numeric casts', () => {
    for (const kdf of [pbkdf2(), argon(19456, 2), argon(47104, 1), argon(65536, 3, 4)]) {
      assert.doesNotThrow(() => sec.validateKdf(kdf));
    }
    for (const kdf of [argon(19456, 1), argon(19455, 2), { ...argon(19456, 2), v: 16 }, pbkdf2(599999)]) {
      assert.throws(() => sec.validateKdf(kdf));
    }
    assert.match(sql027, /'Argon2id'/);
    assert.match(sql027, /passcode_kdf IS NULL/);
    assert.match(sql027, /'PBKDF2'/);
    assert.match(sql027, />= 600000/);
    assert.match(sql027, /passcode_kdf->>'v' = '19'/);
    assert.match(sql027, /'HKDF-SHA-256'/);
    assert.match(sql027, /BETWEEN 19456 AND 262144/);
    assert.match(sql027, />= 47104/);
    // Casts only run inside CASE after a digit check.
    const casts = [...sql027.matchAll(/::int/g)].length;
    assert.ok(casts >= 4);
    assert.match(sql027, /CASE WHEN \(passcode_kdf->>'iterations'\) ~ '\^\[0-9\]\{1,9\}\$'/);
    assert.doesNotMatch(sql012, /Argon2id/);
  });

  it('widens the vault record blocklist to the PR #76 recovery names and keeps every 012 name', () => {
    const listOf = (sql) => {
      const m = sql.match(/record \?\| ARRAY\[([^\]]+)\]/);
      assert.ok(m);
      return [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]);
    };
    const before = listOf(sql012);
    const after = listOf(sql027);
    for (const name of before) assert.ok(after.includes(name), name);
    for (const name of ['recoveryKey', 'recovery_key', 'recoverySecret', 'recovery_secret', 'recovery-key', 'recoveryKit', 'recovery_kit', 'recoveryPhrase', 'recovery_phrase']) {
      assert.ok(after.includes(name), name);
      assert.ok(sec.FORBIDDEN_FIELD.test(name), name);
    }
    assert.ok(after.includes('recoverySalt') === false);
  });

  it('a vault record with a recovery slot and Argon2id KDF validates and uses no forbidden names', async () => {
    const created = await Vault.createVault({ passcode: 'correct horse battery 42', accountId: ACCOUNT });
    const withRecovery = await Vault.addRecoverySlot(created.record, { dek: created.dek, payload: created.payload, accountId: ACCOUNT });
    const record = withRecovery.record;
    assert.throws(() => sec.validateVaultRecord(record), /passcode_slot_not_allowed/, 'legacy passcode slot');
    const { compliantRecord } = require('./helpers/compliantVault');
    sec.validateVaultRecord(await compliantRecord(created, ACCOUNT));
    assert.ok(record.slots.some((s) => s.kind === 'recovery'));
    assert.equal(record.kdf.alg, 'Argon2id');
    assert.deepEqual(sec.findForbiddenFields(record), []);
  });
});

const PG_URL = process.env.MIG027_TEST_DATABASE_URL || process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const pgSkip = !PG_URL && 'set MIG027_TEST_DATABASE_URL or CHARITY_PORTAL_TEST_DATABASE_URL';

describe('migration 027 on Postgres', { skip: pgSkip }, () => {
  const { Client } = require('pg');
  let admin;
  let db;
  const dbName = 'vc_mig027_' + process.pid + '_' + Date.now();
  // Works for URL and Unix-socket (?host=/path) connection strings alike.
  const urlFor = (name) => PG_URL.replace(/^(postgres(?:ql)?:\/\/[^/?]*)\/[^?]*/, '$1/' + name);
  const ssl = process.env.DATABASE_SSL === 'false' ? false : undefined;
  const connect = async (name) => { const c = new Client({ connectionString: urlFor(name), ...(ssl === false ? { ssl: false } : {}) }); await c.connect(); return c; };
  const migrationFiles = () => fs.readdirSync(MIG_DIR).filter((f) => f.endsWith('.sql')).sort();
  const applyAll = async (c) => { for (const f of migrationFiles()) await c.query(fs.readFileSync(path.join(MIG_DIR, f), 'utf8')); };
  const rejects = async (sql, params) => {
    try { await db.query(sql, params); return null; } catch (e) { return e.code; }
  };
  const setVerifier = (v) => rejects('UPDATE account_security SET passcode_verifier = $2 WHERE account_id = $1', [ACCOUNT, v]);
  const setKdf = (k) => rejects('UPDATE account_security SET passcode_kdf = $2::jsonb WHERE account_id = $1', [ACCOUNT, k === null ? null : JSON.stringify(k)]);
  const putVault = (r) => rejects(
    'INSERT INTO account_key_vaults (account_id, vault_version, key_version, record) VALUES ($1, $2, $3, $4::jsonb) '
    + 'ON CONFLICT (account_id) DO UPDATE SET record = EXCLUDED.record',
    [ACCOUNT, r.vaultVersion, r.keyVersion, JSON.stringify(r)]);

  before(async () => {
    admin = new Client({ connectionString: PG_URL, ...(ssl === false ? { ssl: false } : {}) }); await admin.connect();
    await admin.query('CREATE DATABASE ' + dbName);
    db = await connect(dbName);
  });

  after(async () => {
    if (db) await db.end();
    if (admin) { await admin.query('DROP DATABASE IF EXISTS ' + dbName); await admin.end(); }
  });

  it('reproduces the bug before 027 and fixes it after 027, idempotently', async () => {
    for (const f of migrationFiles().filter((f) => f < FILE_027)) await db.query(fs.readFileSync(path.join(MIG_DIR, f), 'utf8'));
    await db.query('INSERT INTO account_security (account_id, role, address) VALUES ($1, $2, $3)', [ACCOUNT, 'vendor', ADDRESS]);
    const peppered = await sec.hashVerifier(AUTH, { pepper: PEPPER });
    assert.equal(await setVerifier(peppered), '23514');
    assert.equal(await setKdf(argon(19456, 2)), '23514');

    await applyAll(db);
    await applyAll(db); // second boot

    assert.equal(await setVerifier(peppered), null);
    assert.equal(await setVerifier(await sec.hashVerifier(AUTH, { pepper: null })), null);
    assert.equal(await setVerifier(null), null);
    assert.equal(await setVerifier('scrypt-peppered$v2$16384$8$1$' + 'a'.repeat(32) + '$' + 'b'.repeat(64)), '23514');

    for (const k of [null, pbkdf2(), argon(19456, 2), argon(47104, 1)]) assert.equal(await setKdf(k), null, JSON.stringify(k));
    for (const k of [argon(19456, 1), argon(19455, 2), { ...argon(19456, 2), v: 16 }, { ...argon(19456, 2), p: 0 },
      { ...argon(19456, 2), m: 'abc' }, { ...argon(19456, 2), m: '99999999999999999999' }, { alg: 'PBKDF2', iterations: 'x' },
      pbkdf2(599999), [1], 'Argon2id']) {
      assert.equal(await setKdf(k), '23514', JSON.stringify(k));
    }

    const created = await Vault.createVault({ passcode: 'correct horse battery 42', accountId: ACCOUNT });
    const withRecovery = await Vault.addRecoverySlot(created.record, { dek: created.dek, payload: created.payload, accountId: ACCOUNT });
    assert.equal(await putVault(withRecovery.record), null);
    assert.equal(await putVault(created.record), null);
    for (const f of ['recoveryKey', 'recovery_key', 'recoverySecret', 'recovery_secret', 'recovery-key', 'recoveryKit', 'recovery_kit', 'recoveryPhrase', 'recovery_phrase', 'seed']) {
      assert.equal(await putVault({ ...withRecovery.record, [f]: 'x' }), '23514', f);
    }

    const { rows } = await db.query(
      "SELECT conname FROM pg_constraint WHERE conrelid IN ('account_security'::regclass, 'account_key_vaults'::regclass) AND contype = 'c' ORDER BY conname");
    const names = rows.map((r) => r.conname);
    for (const n of ['account_security_tombstone_check', 'account_security_role_check', 'account_security_root_check',
      'account_security_passcode_verifier_check', 'account_security_passcode_kdf_check', 'account_key_vaults_record_check']) {
      assert.equal(names.filter((x) => x === n).length, 1, n);
    }
    assert.equal(names.filter((n) => /passcode_(verifier|kdf)/.test(n)).length, 2);
  });
});
