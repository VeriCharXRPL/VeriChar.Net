'use strict';

/**
 * Migration 012 + the Postgres account-security store: accounts, sessions, OTPs and the
 * zero-knowledge vault with optimistic versions; the database itself refuses secret fields.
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
const { createPgDonorStore } = require('../src/donorStore');
const kitLib = require('../src/releaseKit');
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const Vault = require('../src/keyVault');
const sec = require('../src/accountSecurity');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const ADDRESS = 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee';

describe('account security store on Postgres (migrations 012, 013, 014, 024)', { skip }, () => {
  let admin; let pool; let schema; let store;
  before(async () => {
    schema = 'vc_acct_test_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 2, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    store = createPgAccountSecurityStore({ pool });
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });

  let account; let made;
  it('creates one account per role and wallet, and stores only hashes and public KDF parameters', async () => {
    const now = Date.now();
    account = await store.createAccount({ id: randomUUID(), role: 'charity', address: ADDRESS }, now);
    const again = await store.createAccount({ id: randomUUID(), role: 'charity', address: ADDRESS }, now);
    assert.equal(again.id, account.id);
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    await store.updateAccount(account.id, { passcodeVerifier: await sec.hashVerifier(authVerifier), passcodeKdf: kdf, passcodeSetAt: now }, now);
    const got = await store.getAccountById(account.id);
    assert.equal(await sec.verifierMatches(authVerifier, got.passcodeVerifier), true);
    await assert.rejects(pool.query("UPDATE account_security SET passcode_kdf = '{\"alg\":\"PBKDF2\",\"iterations\":1000}' WHERE account_id = $1", [account.id]), /check constraint/);
    await assert.rejects(pool.query("UPDATE account_security SET passcode_verifier = 'plain' WHERE account_id = $1", [account.id]), /check constraint/);
    made = await Vault.createVault({ passcode: 'correct horse 42', accountId: account.id, kdf });
  });

  it('keeps the vault with optimistic versions and refuses secret fields in the database too', async () => {
    const first = await store.putVault(account.id, made.record, { expectedVersion: null }, Date.now());
    assert.equal(first.vault.vaultVersion, 1);
    const stale = await store.putVault(account.id, { ...made.record, vaultVersion: 2 }, { expectedVersion: 5 }, Date.now());
    assert.equal(stale.conflict, 'vault_version_conflict');
    const ok = await store.putVault(account.id, { ...made.record, vaultVersion: 2 }, { expectedVersion: 1 }, Date.now());
    assert.equal(ok.vault.vaultVersion, 2);
    const back = await store.getVault(account.id);
    assert.deepEqual(back.record.publicKeys, made.record.publicKeys);
    const evil = JSON.parse(JSON.stringify(made.record)); evil.publicKeys.p256.d = 'AAAA';
    await assert.rejects(pool.query('UPDATE account_key_vaults SET record = $2 WHERE account_id = $1', [account.id, evil]), /check constraint/);
    await assert.rejects(pool.query('UPDATE account_key_vaults SET record = $2 WHERE account_id = $1', [account.id, { ...made.record, privateKeyJwk: {} }]), /check constraint/);
  });

  it('sessions and one-time codes are stored as hashes', async () => {
    const now = Date.now();
    const tokenHash = 'a'.repeat(64);
    await store.createSession({ tokenHash, accountId: account.id, passcodeOk: false, secondFactorOk: false, expiresAt: now + 60_000 });
    await store.updateSession(tokenHash, { passcodeOk: true });
    assert.equal((await store.getSession(tokenHash)).passcodeOk, true);
    // Step-up time (migration 014): starts empty, set by a passcode / second-factor re-check,
    // and an unrelated update never clears it.
    assert.equal((await store.getSession(tokenHash)).steppedUpAt, null);
    await store.updateSession(tokenHash, { secondFactorOk: true, steppedUpAt: now });
    assert.equal((await store.getSession(tokenHash)).steppedUpAt, new Date(now).toISOString());
    await store.updateSession(tokenHash, { passcodeOk: true });
    assert.equal((await store.getSession(tokenHash)).steppedUpAt, new Date(now).toISOString());
    // Single-use step-up (vendor delivery proofs): compare-and-clear, only the first caller wins.
    assert.equal(await store.consumeStepUp(tokenHash, now - 1000), false, 'an older check is not this one');
    const spent = await Promise.all([1, 2, 3].map(() => store.consumeStepUp(tokenHash, new Date(now).toISOString())));
    assert.equal(spent.filter(Boolean).length, 1, 'parallel spends: exactly one wins');
    assert.equal((await store.getSession(tokenHash)).steppedUpAt, null);
    assert.equal(await store.consumeStepUp(tokenHash, now), false, 'replay');
    await store.updateSession(tokenHash, { steppedUpAt: now + 1 });
    await store.revokeSession(tokenHash, now);
    assert.equal(await store.consumeStepUp(tokenHash, now + 1), false, 'a revoked session never spends');
    assert.ok((await store.getSession(tokenHash)).revokedAt);
    const id = randomUUID();
    await store.createOtp({ id, accountId: account.id, method: 'email', purpose: 'enroll', codeHash: 'b'.repeat(64), createdAt: now, expiresAt: now + sec.OTP_TTL_MS, destinationEnc: null, destinationHash: 'c'.repeat(64) });
    assert.equal(await store.countOtpsSince(account.id, 'email', now - 1000), 1);
    await assert.rejects(pool.query("UPDATE account_otp_challenges SET code_hash = '123456' WHERE id = $1", [id]), /check constraint/);
  });

  it('passkeys (migration 024): public keys only, single-use bound challenges, counter compare-and-set, cap, revoke, reset wipes', async () => {
    const tokenHash = 'e'.repeat(64);
    try {
      const now = Date.now();
      const account = await store.createAccount({ id: randomUUID(), role: 'vendor', address: ADDRESS }, now);
      await store.createSession({ tokenHash, accountId: account.id, passcodeOk: true, secondFactorOk: true, expiresAt: now + 60_000 });
      const ch = { id: randomUUID(), accountId: account.id, tokenHash, purpose: 'step_up', challengeHash: 'f'.repeat(64), createdAt: now, expiresAt: now + 120_000 };
      await store.createWebauthnChallenge(ch);
      assert.equal(await store.consumeWebauthnChallenge(ch.id, { accountId: account.id, tokenHash, purpose: 'register' }, now), null, 'wrong purpose');
      assert.equal(await store.consumeWebauthnChallenge(ch.id, { accountId: account.id, tokenHash: 'd'.repeat(64), purpose: 'step_up' }, now), null, 'wrong session');
      const got = await Promise.all([1, 2, 3].map(() => store.consumeWebauthnChallenge(ch.id, { accountId: account.id, tokenHash, purpose: 'step_up' }, now)));
      assert.equal(got.filter(Boolean).length, 1, 'only the first caller wins');
      const old = { ...ch, id: randomUUID() };
      await store.createWebauthnChallenge(old);
      assert.equal(await store.consumeWebauthnChallenge(old.id, { accountId: account.id, tokenHash, purpose: 'step_up' }, now + 121_000), null, 'expired');
      assert.equal((await pool.query('SELECT count(*)::int AS n FROM account_webauthn_challenges WHERE id = $1', [old.id])).rows[0].n, 0, 'an expired attempt deletes it too');
      await assert.rejects(store.createWebauthnChallenge({ ...ch, id: randomUUID(), expiresAt: now + 10 * 60_000 }), /check constraint/);
      const spki = Buffer.alloc(91, 1).toString('base64url');
      const cred = { credentialId: Buffer.alloc(32, 2).toString('base64url'), accountId: account.id, publicKeySpki: spki, algorithm: -7, signCount: 0, aaguid: '0'.repeat(32), transports: ['internal'], backupEligible: true, backedUp: true, label: 'Phone' };
      assert.ok((await store.addWebauthnCredential(cred, { maxPerAccount: 2 }, now)).credential);
      assert.equal((await store.addWebauthnCredential(cred, { maxPerAccount: 2 }, now)).conflict, 'credential_exists');
      assert.ok((await store.addWebauthnCredential({ ...cred, credentialId: Buffer.alloc(32, 3).toString('base64url') }, { maxPerAccount: 2 }, now)).credential);
      assert.equal((await store.addWebauthnCredential({ ...cred, credentialId: Buffer.alloc(32, 4).toString('base64url') }, { maxPerAccount: 2 }, now)).conflict, 'too_many_passkeys');
      const cas = await Promise.all([1, 2].map(() => store.updateWebauthnCounter(cred.credentialId, { accountId: account.id, expected: 0, next: 1, backedUp: true }, now)));
      assert.deepEqual(cas.filter(Boolean).length, 1, 'counter compare-and-set');
      assert.equal((await store.getWebauthnCredential(cred.credentialId)).signCount, 1);
      assert.equal(await store.revokeWebauthnCredential(account.id, cred.credentialId, now), true);
      assert.equal(await store.updateWebauthnCounter(cred.credentialId, { accountId: account.id, expected: 1, next: 2 }, now), false, 'revoked');
      assert.equal((await store.listWebauthnCredentials(account.id)).length, 1);
      await assert.rejects(pool.query("UPDATE account_webauthn_credentials SET algorithm = -8 WHERE credential_id = $1", [cred.credentialId]), /check constraint/);
      const row = (await pool.query('SELECT * FROM account_webauthn_credentials WHERE credential_id = $1', [cred.credentialId])).rows[0];
      assert.deepEqual(Object.keys(row).sort(), ['aaguid', 'account_id', 'algorithm', 'backed_up', 'backup_eligible', 'created_at', 'credential_id', 'label', 'last_used_at', 'public_key_spki', 'revoked_at', 'sign_count', 'transports']);
      await store.resetAccount(account.id, now);
      assert.equal((await pool.query('SELECT count(*)::int AS n FROM account_webauthn_credentials WHERE account_id = $1', [account.id])).rows[0].n, 0, 'reset wipes passkeys');
    } finally {
      // resetAccount only revokes sessions, and a failure above skips it entirely, so the 'e' session row would
      // stay and the next test's insert of the same token hash would fail with a duplicate key. Remove it here.
      await pool.query('DELETE FROM account_sessions WHERE token_hash = $1', [tokenHash]);
    }
  });

  it('rotates the passcode and the re-wrapped vault in one transaction: all or nothing, never split-brain', async () => {
    const now = Date.now();
    const OLD = 'correct horse 42'; const NEW = 'a brand new passcode 7';
    const acct = await store.createAccount({ id: randomUUID(), role: 'vendor', address: ADDRESS }, now);
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(OLD, kdf);
    const oldVerifier = await sec.hashVerifier(authVerifier);
    await store.updateAccount(acct.id, { passcodeVerifier: oldVerifier, passcodeKdf: kdf, passcodeSetAt: now }, now);
    const v1 = await Vault.createVault({ passcode: OLD, accountId: acct.id, kdf });
    assert.equal((await store.putVault(acct.id, v1.record, { expectedVersion: null }, now)).vault.vaultVersion, 1);
    const keep = 'd'.repeat(64); const other = 'e'.repeat(64);
    for (const tokenHash of [keep, other]) await store.createSession({ tokenHash, accountId: acct.id, passcodeOk: true, secondFactorOk: true, expiresAt: now + 60_000 });
    const ch = await Vault.changePasscode(v1.record, { oldPasscode: OLD, newPasscode: NEW, accountId: acct.id });
    const newVerifier = await sec.hashVerifier(ch.authVerifier);
    const args = { expectedPasscodeVerifier: oldVerifier, passcodeVerifier: newVerifier, passcodeKdf: ch.kdf, record: ch.record, expectedVersion: 1, keepSessionTokenHash: keep };
    const untouched = async (label) => {
      const a = await store.getAccountById(acct.id);
      assert.equal(a.passcodeVerifier, oldVerifier, label);
      assert.deepEqual(a.passcodeKdf, kdf, label);
      const v = await store.getVault(acct.id);
      assert.equal(v.vaultVersion, 1, label);
      assert.deepEqual(v.record.kdf, kdf, label);
      assert.equal((await store.getSession(other)).revokedAt, null, label);
    };

    assert.equal((await store.rotatePasscodeAndVault(acct.id, { ...args, expectedPasscodeVerifier: await sec.hashVerifier(authVerifier) }, now)).conflict, 'passcode_changed_elsewhere');
    assert.deepEqual(await store.rotatePasscodeAndVault(acct.id, { ...args, expectedVersion: 7 }, now), { conflict: 'vault_version_conflict', currentVersion: 1 });
    assert.equal((await store.rotatePasscodeAndVault(acct.id, { ...args, record: { ...ch.record, vaultVersion: 3 } }, now)).conflict, 'vault_version_must_increase');
    assert.equal((await store.rotatePasscodeAndVault(acct.id, { ...args, record: { ...ch.record, keyVersion: 2 } }, now)).conflict, 'passcode_rotation_keeps_key');
    assert.equal((await store.rotatePasscodeAndVault(randomUUID(), args, now)).conflict, 'account_not_found');
    await untouched('conflicts write nothing');
    // The database refuses the vault write AFTER the passcode update ran in the same
    // transaction: the whole step rolls back.
    await assert.rejects(store.rotatePasscodeAndVault(acct.id, { ...args, record: { ...ch.record, seed: 'x' } }, now), /check constraint/);
    await untouched('a failed vault write rolls the passcode back too');
    await assert.rejects(store.rotatePasscodeAndVault(acct.id, { ...args, passcodeKdf: { alg: 'PBKDF2', iterations: 1000 } }, now), /check constraint/);
    await untouched('a refused passcode write leaves the vault as it was');

    // Concurrent rotations from two devices: exactly one wins.
    const results = await Promise.all([store.rotatePasscodeAndVault(acct.id, args, now), store.rotatePasscodeAndVault(acct.id, args, now)]);
    assert.equal(results.filter((r) => r.vault).length, 1);
    assert.equal(results.filter((r) => r.conflict === 'passcode_changed_elsewhere').length, 1);
    const won = results.find((r) => r.vault);
    assert.equal(won.vault.vaultVersion, 2);
    assert.equal(won.revokedSessions, 1);
    const a = await store.getAccountById(acct.id);
    assert.equal(await sec.verifierMatches(ch.authVerifier, a.passcodeVerifier), true);
    assert.equal(await sec.verifierMatches(authVerifier, a.passcodeVerifier), false);
    assert.deepEqual(a.passcodeKdf, ch.kdf);
    assert.ok((await store.getSession(other)).revokedAt, 'the other session is signed out');
    assert.equal((await store.getSession(keep)).revokedAt, null, 'the rotating session stays');
    const stored = await store.getVault(acct.id);
    const opened = await Vault.unlockWithPasscode(stored.record, NEW, { accountId: acct.id });
    assert.equal(Vault.currentKey(opened.payload).keyId, v1.record.publicKeys.keyId, 'same release key, re-wrapped');
    await assert.rejects(Vault.unlockWithPasscode(stored.record, OLD, { accountId: acct.id }));
  });

  it('release keys may now be hybrid (ML-KEM-768) and kept in the zero-knowledge vault', async () => {
    // Scope to this test's schema: concurrent PG test files drop their own throwaway schemas, and an
    // unscoped pg_constraint scan can hit a dropped relation (could not open relation with OID ...).
    const { rows } = await pool.query(
      `SELECT pg_get_constraintdef(c.oid) AS def FROM pg_constraint c
       JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace
       WHERE n.nspname = $1 AND t.relname = 'need_release_keys' AND c.conname LIKE 'need_release_keys%'`,
      [schema]
    );
    const defs = rows.map((r) => r.def).join('\n');
    assert.match(defs, /zk_vault/);
    assert.match(defs, /1579/);
  });
  it('atomic under concurrency: one TOTP step, one recovery code use, OTP and passcode caps hold, reset wipes everything', async () => {
    const wide = new Pool({ connectionString: URL_ENV, max: 8, options: '-c search_path=' + schema });
    const s8 = createPgAccountSecurityStore({ pool: wide });
    try {
      const now = Date.now();
      const a = await s8.createAccount({ id: randomUUID(), role: 'vendor', address: 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY' }, now);
      const steps = await Promise.all(Array.from({ length: 8 }, () => s8.advanceTotpStep(a.id, 1000, now)));
      assert.equal(steps.filter(Boolean).length, 1, 'exactly one request claims a TOTP step');
      assert.equal(await s8.advanceTotpStep(a.id, 999, now), false, 'an older step is refused');
      assert.equal(await s8.advanceTotpStep(a.id, 1001, now), true);

      const hashes = Array.from({ length: 10 }, (_, k) => String(k).repeat(64).slice(0, 64));
      await s8.updateAccount(a.id, { recoveryCodeHashes: hashes }, now);
      const uses = await Promise.all(Array.from({ length: 8 }, () => s8.consumeRecoveryCode(a.id, hashes[3], now)));
      assert.equal(uses.filter(Boolean).length, 1, 'a recovery code works once');
      assert.equal((await s8.getAccountById(a.id)).recoveryCodeHashes.length, 9);

      const otpId = randomUUID();
      await s8.createOtp({ id: otpId, accountId: a.id, method: 'email', purpose: 'signin', codeHash: 'd'.repeat(64), createdAt: now, expiresAt: now + sec.OTP_TTL_MS, destinationEnc: null, destinationHash: 'e'.repeat(64) });
      const tries = await Promise.all(Array.from({ length: 12 }, () => s8.reserveOtpAttempt(otpId, { accountId: a.id, purpose: 'signin', maxAttempts: 5 }, now)));
      assert.equal(tries.filter(Boolean).length, 5, 'never more than 5 OTP attempts');
      assert.equal((await s8.getOtp(otpId)).attempts, 5);
      const otp2 = randomUUID();
      await s8.createOtp({ id: otp2, accountId: a.id, method: 'email', purpose: 'signin', codeHash: 'd'.repeat(64), createdAt: now, expiresAt: now + sec.OTP_TTL_MS, destinationEnc: null, destinationHash: 'e'.repeat(64) });
      const consumed = await Promise.all(Array.from({ length: 6 }, () => s8.consumeOtp(otp2, now)));
      assert.equal(consumed.filter(Boolean).length, 1, 'a code is consumed once');

      const slots = await Promise.all(Array.from({ length: 10 }, () => s8.reservePasscodeAttempt(a.id, { maxFailures: 5, lockMs: 60_000 }, now)));
      assert.equal(slots.filter((x) => x.allowed).length, 5, 'never more than 5 passcode guesses before the lock');
      const locked = await s8.getAccountById(a.id);
      assert.equal(locked.failedPasscodeAttempts, 5);
      assert.ok(Date.parse(locked.lockedUntil) > now);
      const policy = { maxFailures: 5, lockMs: 60_000 };
      const stillLocked = await s8.reservePasscodeAttempt(a.id, policy, now + 59_000);
      assert.deepEqual([stillLocked.allowed, stillLocked.attempt], [false, 5], 'the delay still holds before it expires');
      const later = await s8.reservePasscodeAttempt(a.id, { maxFailures: 5, lockMs: 60_000 }, now + 61_000);
      // Waiting out a delay permits one more attempt; only clearing the failures restarts the count.
      assert.deepEqual([later.allowed, later.attempt], [true, 6], 'an expired delay keeps the cumulative count');
      assert.equal(Date.parse(later.lockedUntil), now + 61_000 + 5 * 60_000);

      const actualPolicy = sec.PASSCODE_LOCKOUT_POLICY;
      let t = Date.parse(later.lockedUntil);
      for (let n = 7; n <= 10; n++) {
        const early = await s8.reservePasscodeAttempt(a.id, actualPolicy, t - 1);
        assert.deepEqual([early.allowed, early.attempt], [false, n - 1], 'no attempt before the delay ends');
        const parallel = await Promise.all(Array.from({ length: 3 }, () => s8.reservePasscodeAttempt(a.id, actualPolicy, t)));
        const allowed = parallel.filter((x) => x.allowed);
        assert.equal(allowed.length, 1, 'only one concurrent attempt gets through');
        assert.equal(allowed[0].attempt, n);
        if (n < 10) {
          assert.equal(Date.parse(allowed[0].lockedUntil), t + 15 * 60_000);
          assert.equal(allowed[0].requiresStepUp, false);
          t = Date.parse(allowed[0].lockedUntil);
        } else {
          assert.equal(allowed[0].requiresStepUp, true);
        }
      }
      const hardLocked = await s8.reservePasscodeAttempt(a.id, actualPolicy, t + 365 * 24 * 60 * 60_000);
      assert.deepEqual([hardLocked.allowed, hardLocked.attempt, hardLocked.requiresStepUp], [false, 10, true], 'ten failures stay locked until step-up');
      await s8.clearPasscodeFailures(a.id, t);
      const cleared = await s8.getAccountById(a.id);
      assert.deepEqual([cleared.failedPasscodeAttempts, cleared.lockedUntil], [0, null]);
      const fresh = await s8.reservePasscodeAttempt(a.id, actualPolicy, t);
      assert.deepEqual([fresh.allowed, fresh.attempt], [true, 1], 'clearing failures restarts the count');

      for (const t of ['1', '2', '3']) await s8.createSession({ tokenHash: t.repeat(64), accountId: a.id, passcodeOk: true, secondFactorOk: true, expiresAt: now + 60_000 });
      assert.equal(await s8.revokeAccountSessions(a.id, { exceptTokenHash: '1'.repeat(64) }, now), 2);
      assert.equal((await s8.getSession('1'.repeat(64))).revokedAt, null);
      const reset = await s8.resetAccount(a.id, now);
      assert.deepEqual([reset.passcodeVerifier, reset.totpSecretEnc, reset.recoveryCodeHashes.length, reset.failedPasscodeAttempts], [null, null, 0, 0]);
      assert.ok((await s8.getSession('1'.repeat(64))).revokedAt, 'reset signs out every session');
      assert.equal(await s8.getVault(a.id), null);
    } finally {
      await wide.end();
    }
  });
});

// ---------------------------------------------------------------------------------------------
// ML-KEM-768 release-key column (need_release_keys.ml_kem_public_key).
//
// Migration 012 used CHECK (ml_kem_public_key ~ '^[A-Za-z0-9_-]{1579}$'). Postgres regular
// expressions allow at most 255 repetitions: that form passes CREATE TABLE but fails on every
// non-NULL value (SQLSTATE 2201B). 012 now uses char_length(...) = 1579 AND a plain base64url
// class (same name and expression as 017, which re-applies it to databases that already ran the
// old 012). These tests insert real hybrid keys into real Postgres, on a database migrated only
// through 012, on 001-016 + 018 without 017, on the full set, and on an upgraded legacy database.
// ---------------------------------------------------------------------------------------------

const NEED_ADDRESS = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const KEM_CHARS = 1579; // 1,184 bytes of base64url

function migrationsDirectory(keep, transform = (_name, sql) => sql) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-mlkem-'));
  for (const f of fs.readdirSync(MIGRATIONS_DIRECTORY)) {
    if (!f.endsWith('.sql') || !keep(f)) continue;
    fs.writeFileSync(path.join(dir, f), transform(f, fs.readFileSync(path.join(MIGRATIONS_DIRECTORY, f), 'utf8')));
  }
  return dir;
}

/** 012 exactly as it shipped before the fix ({1579} repetition), to model a database that already ran it. */
function legacy012(name, sql) {
  if (!name.startsWith('012_')) return sql;
  const fixed = /ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS ml_kem_public_key TEXT[\s\S]*?\)\);\n/;
  assert.match(sql, fixed, 'the 012 ml_kem_public_key statement is where the test expects it');
  const legacy = "ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS ml_kem_public_key TEXT\n  CHECK (ml_kem_public_key ~ '^[A-Za-z0-9_-]{1579}$');\n";
  return sql.replace(fixed, () => legacy); // a function: the text contains "$'", which String.replace would expand
}

let nextSeedTag = 4000;
async function seedNeed(pool) {
  const app = randomUUID();
  const need = randomUUID();
  await pool.query(
    "INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status) VALUES ($1, 'charity', 'Sample Charity', '\\x00', '\\x00', '\\x00', 'verified')", [app]
  );
  await pool.query(
    "INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at) VALUES ($1, $2, 'Blankets', 1, 1000000, 1000000, 'Sample Vendor', $3, 'd', now() + interval '10 days', 21, $4, 'assigned', now())",
    [need, app, NEED_ADDRESS, nextSeedTag++]
  );
  return need;
}

function insertKey(pool, needId, role, mlKem, keyId = randomBytes(32).toString('hex')) {
  return pool.query(
    "INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, signer_public_key, signature, attestation, key_protection, ml_kem_public_key) VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, 'wallet_signature', 'software', $8) RETURNING ml_kem_public_key",
    [needId, role, keyId, JSON.stringify({ kty: 'EC', crv: 'P-256', x: 'AAAA', y: 'BBBB' }), NEED_ADDRESS, '02' + 'A'.repeat(64), 'AB'.repeat(36), mlKem]
  );
}

const b64u = (n) => randomBytes(Math.ceil((n * 3) / 4)).toString('base64url').slice(0, n);
const withChar = (s, i, ch) => s.slice(0, i) + ch + s.slice(i + 1);

async function memberSchema(prefix) {
  const schema = prefix + randomBytes(5).toString('hex');
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query('CREATE SCHEMA ' + schema);
  const pool = new Pool({ connectionString: URL_ENV, max: 2, options: '-c search_path=' + schema });
  return { schema, pool, close: async () => { await pool.end(); await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); } };
}

const CONSTRAINT_SQL = "SELECT c.conname, pg_get_constraintdef(c.oid) AS def FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace WHERE n.nspname = $1 AND t.relname = 'need_release_keys' AND c.conname = 'need_release_keys_ml_kem_public_key_check'";

function mlKemSuite(label, { keep, twice = true }) {
  describe('ML-KEM-768 public key CHECK on ' + label, { skip }, () => {
    let db; let needId; let hybrid;
    before(async () => {
      db = await memberSchema('vc_mlkem_');
      const dir = migrationsDirectory(keep);
      try {
        await runMigrations({ pool: db.pool, migrationsDirectory: dir, log: () => {} });
        if (twice) await runMigrations({ pool: db.pool, migrationsDirectory: dir, log: () => {} }); // idempotent
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
      needId = await seedNeed(db.pool);
      hybrid = await kitLib.generateHybridPartyKeyPair();
    });
    after(async () => { if (db) await db.close(); });

    it('is a real 1,579-character base64url ML-KEM-768 public key, and Postgres stores and returns it intact', async () => {
      assert.equal(hybrid.mlKemPublicKey.length, KEM_CHARS);
      assert.match(hybrid.mlKemPublicKey, /^[A-Za-z0-9_-]+$/);
      const { rows } = await insertKey(db.pool, needId, 'vendor', hybrid.mlKemPublicKey);
      assert.equal(rows[0].ml_kem_public_key, hybrid.mlKemPublicKey);
      const back = await db.pool.query('SELECT ml_kem_public_key, char_length(ml_kem_public_key) AS n FROM need_release_keys WHERE need_id = $1 AND role = $2', [needId, 'vendor']);
      assert.equal(back.rows[0].ml_kem_public_key, hybrid.mlKemPublicKey);
      assert.equal(back.rows[0].n, KEM_CHARS);
    });

    it('the donor store API registers and reads back a hybrid release key', async () => {
      const donor = createPgDonorStore({ pool: db.pool });
      const need = await seedNeed(db.pool);
      const pair = await kitLib.generateHybridPartyKeyPair();
      const record = {
        needId: need, role: 'charity', keyId: pair.keyId, publicKeyJwk: pair.publicKeyJwk, signerAddress: NEED_ADDRESS,
        signerPublicKey: '02' + 'A'.repeat(64), signature: 'AB'.repeat(36), mlKemPublicKey: pair.mlKemPublicKey,
      };
      const out = await donor.registerReleaseKey(record, Date.now());
      assert.equal(out.existing, false);
      assert.equal(out.key.mlKemPublicKey, pair.mlKemPublicKey);
      assert.equal((await donor.getReleaseKeys(need)).charity.mlKemPublicKey, pair.mlKemPublicKey);
      assert.equal((await donor.registerReleaseKey(record, Date.now())).existing, true, 'write-once and idempotent');
    });

    it('a classic (non-hybrid) key with a NULL ML-KEM column is still accepted', async () => {
      const { rows } = await insertKey(db.pool, await seedNeed(db.pool), 'vendor', null);
      assert.equal(rows[0].ml_kem_public_key, null);
    });

    it('rejects wrong lengths (1,578, 1,580, empty, 3,158) with a CHECK violation (23514), not a regex error (2201B)', async () => {
      for (const n of [KEM_CHARS - 1, KEM_CHARS + 1, 0, 2 * KEM_CHARS, 1]) {
        await assert.rejects(
          insertKey(db.pool, needId, 'charity', b64u(n)),
          (e) => { assert.equal(e.code, '23514', 'length ' + n + ': ' + e.message); assert.equal(e.constraint, 'need_release_keys_ml_kem_public_key_check'); return true; }
        );
      }
    });

    it('rejects 1,579 characters containing +, /, =, space, newline, a non-ASCII letter or a dot (23514)', async () => {
      const base = b64u(KEM_CHARS);
      for (const [pos, ch] of [[0, '+'], [700, '/'], [KEM_CHARS - 1, '='], [10, ' '], [20, '\n'], [30, 'é'], [40, '.']]) {
        const bad = withChar(base, pos, ch);
        assert.equal(bad.length, KEM_CHARS);
        await assert.rejects(insertKey(db.pool, needId, 'charity', bad), (e) => { assert.equal(e.code, '23514', JSON.stringify(ch)); return true; });
      }
      // base64url's own '-' and '_' are allowed.
      const ok = withChar(withChar(base, 0, '-'), 1, '_');
      assert.equal((await insertKey(db.pool, await seedNeed(db.pool), 'vendor', ok)).rows[0].ml_kem_public_key, ok);
    });

    it('UPDATE is held to the same rule', async () => {
      await assert.rejects(db.pool.query('UPDATE need_release_keys SET ml_kem_public_key = $1 WHERE need_id = $2 AND role = $3', [b64u(KEM_CHARS - 1), needId, 'vendor']), (e) => e.code === '23514');
      await assert.rejects(db.pool.query('UPDATE need_release_keys SET ml_kem_public_key = $1 WHERE need_id = $2 AND role = $3', [withChar(b64u(KEM_CHARS), 5, '+'), needId, 'vendor']), (e) => e.code === '23514');
    });

    it('the constraint is the char_length form, never a {1579} repetition', async () => {
      const { rows } = await db.pool.query(CONSTRAINT_SQL, [db.schema]);
      assert.equal(rows.length, 1);
      assert.match(rows[0].def, /char_length\(ml_kem_public_key\) = 1579/);
      assert.doesNotMatch(rows[0].def, /\{1579\}/);
    });
  });
}

mlKemSuite('a database migrated only through 012', { keep: (f) => f < '013' });
mlKemSuite('001-016 + 018 without 017', { keep: (f) => !f.startsWith('017') });
mlKemSuite('the full 001-018 set (run twice)', { keep: () => true });

describe('a database that already ran the OLD 012 ({1579}) is repaired by 017', { skip }, () => {
  let db;
  before(async () => { db = await memberSchema('vc_mlkem_legacy_'); });
  after(async () => { if (db) await db.close(); });

  it('old 012 reproduces the bug (2201B on every non-NULL key); 017 repairs it; re-running changes nothing', async () => {
    const before017 = migrationsDirectory((f) => f < '017', legacy012);
    try { await runMigrations({ pool: db.pool, migrationsDirectory: before017, log: () => {} }); } finally { fs.rmSync(before017, { recursive: true, force: true }); }
    const needId = await seedNeed(db.pool);
    const key = b64u(KEM_CHARS);
    await assert.rejects(insertKey(db.pool, needId, 'vendor', key), (e) => e.code === '2201B', 'the {1579} repetition exceeds the 255 limit at DML time');

    const full = migrationsDirectory(() => true); // the patched 012 is a no-op here; 017 drops and re-adds the constraint
    try {
      await runMigrations({ pool: db.pool, migrationsDirectory: full, log: () => {} });
      await runMigrations({ pool: db.pool, migrationsDirectory: full, log: () => {} });
    } finally { fs.rmSync(full, { recursive: true, force: true }); }
    assert.equal((await insertKey(db.pool, needId, 'vendor', key)).rows[0].ml_kem_public_key, key);
    await assert.rejects(insertKey(db.pool, needId, 'charity', b64u(KEM_CHARS + 1)), (e) => e.code === '23514');
    await assert.rejects(insertKey(db.pool, needId, 'charity', withChar(b64u(KEM_CHARS), 3, '/')), (e) => e.code === '23514');
    const { rows } = await db.pool.query(CONSTRAINT_SQL, [db.schema]);
    assert.match(rows[0].def, /char_length\(ml_kem_public_key\) = 1579/);
  });
});

// ---------------------------------------------------------------------------------------------------
// Passkey credential CHECK constraints (account_webauthn_credentials, migration 024).
//
// 024 first used CHECK (credential_id ~ '^[A-Za-z0-9_-]{22,1364}$') and the same form with {100,1500} for
// public_key_spki. Postgres regular expressions allow bounds only up to 255, so that form passed CREATE TABLE
// but failed every passkey insert (SQLSTATE 2201B). 024 now uses char_length(...) BETWEEN ... plus a plain
// base64url class, and drops + re-adds both constraints (same names) so databases that already ran the old
// 024 are repaired on the next boot.
// ---------------------------------------------------------------------------------------------------

const WEBAUTHN_CONSTRAINTS_SQL = "SELECT c.conname, pg_get_constraintdef(c.oid) AS def FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace WHERE n.nspname = $1 AND t.relname = 'account_webauthn_credentials' AND c.contype = 'c' ORDER BY c.conname";

/** 024 exactly as it first shipped (repetition form), to model a database that already ran it. */
function legacy024(name, sql) {
  if (!name.startsWith('024_')) return sql;
  const a = "CHECK (char_length(credential_id) BETWEEN 22 AND 1364 AND credential_id ~ '^[A-Za-z0-9_-]+$')";
  const b = "CHECK (char_length(public_key_spki) BETWEEN 100 AND 1500 AND public_key_spki ~ '^[A-Za-z0-9_-]+$')";
  assert.ok(sql.includes(a) && sql.includes(b), 'the 024 checks are where the test expects them');
  const repair = sql.indexOf('\n-- Repair for databases');
  assert.ok(repair > 0, 'the 024 repair block is where the test expects it');
  return sql.slice(0, repair)
    .replace(a, () => "CHECK (credential_id ~ '^[A-Za-z0-9_-]{22,1364}$')")
    .replace(b, () => "CHECK (public_key_spki ~ '^[A-Za-z0-9_-]{100,1500}$')") + '\n';
}

describe('passkey CHECK constraints on Postgres (migration 024)', { skip }, () => {
  let db; let accountId;
  const insert = (credentialId, spki) => db.pool.query(
    'INSERT INTO account_webauthn_credentials (credential_id, account_id, public_key_spki, algorithm) VALUES ($1, $2, $3, -7)',
    [credentialId, accountId, spki]);
  before(async () => {
    db = await memberSchema('vc_webauthn_legacy_');
    const old = migrationsDirectory(() => true, legacy024);
    try { await runMigrations({ pool: db.pool, migrationsDirectory: old, log: () => {} }); } finally { fs.rmSync(old, { recursive: true, force: true }); }
    accountId = randomUUID();
    await db.pool.query("INSERT INTO account_security (account_id, role, address) VALUES ($1, 'vendor', $2)", [accountId, ADDRESS]);
  });
  after(async () => { if (db) await db.close(); });

  it('the old 024 reproduces the bug: every passkey insert fails with 2201B', async () => {
    const { rows } = await db.pool.query(WEBAUTHN_CONSTRAINTS_SQL, [db.schema]);
    assert.ok(rows.some((r) => /\{22,1364\}/.test(r.def)) && rows.some((r) => /\{100,1500\}/.test(r.def)));
    await assert.rejects(insert(b64u(43), b64u(122)), (e) => e.code === '2201B');
  });

  it('re-running the current 024 repairs both constraints; a second run changes nothing', async () => {
    await runMigrations({ pool: db.pool, log: () => {} });
    const first = (await db.pool.query(WEBAUTHN_CONSTRAINTS_SQL, [db.schema])).rows;
    await runMigrations({ pool: db.pool, log: () => {} });
    assert.deepEqual((await db.pool.query(WEBAUTHN_CONSTRAINTS_SQL, [db.schema])).rows, first);
    const defs = Object.fromEntries(first.map((r) => [r.conname, r.def]));
    assert.match(defs.account_webauthn_credentials_credential_id_check, /char_length\(credential_id\) >= 22.*char_length\(credential_id\) <= 1364/);
    assert.match(defs.account_webauthn_credentials_public_key_spki_check, /char_length\(public_key_spki\) >= 100.*char_length\(public_key_spki\) <= 1500/);
    for (const def of Object.values(defs)) assert.doesNotMatch(def, /\{\d{3,}|,\s*\d{3,}\}/);
    assert.equal((await insert(b64u(43), b64u(122))).rowCount, 1);
  });

  it('keeps the same lengths: bounds are accepted, one character outside is refused (23514)', async () => {
    for (const [idLen, keyLen] of [[22, 100], [1364, 1500], [22, 1500], [1364, 100]]) {
      assert.equal((await insert(b64u(idLen), b64u(keyLen))).rowCount, 1, idLen + '/' + keyLen);
    }
    for (const [idLen, keyLen] of [[21, 122], [1365, 122], [43, 99], [43, 1501], [0, 122], [43, 0]]) {
      await assert.rejects(insert(idLen ? b64u(idLen) : '', keyLen ? b64u(keyLen) : ''), (e) => e.code === '23514', idLen + '/' + keyLen);
    }
  });

  it('keeps the same characters: +, /, =, space, newline, dot and non-ASCII are refused (23514)', async () => {
    for (const ch of ['+', '/', '=', ' ', '\n', '.', '\u00e9']) {
      await assert.rejects(insert(withChar(b64u(43), 5, ch), b64u(122)), (e) => e.code === '23514', 'id ' + JSON.stringify(ch));
      await assert.rejects(insert(b64u(43), withChar(b64u(122), 5, ch)), (e) => e.code === '23514', 'key ' + JSON.stringify(ch));
    }
    await assert.rejects(db.pool.query("UPDATE account_webauthn_credentials SET public_key_spki = $1 WHERE account_id = $2", [b64u(99), accountId]), (e) => e.code === '23514', 'UPDATE is held to the same rule');
  });
});
