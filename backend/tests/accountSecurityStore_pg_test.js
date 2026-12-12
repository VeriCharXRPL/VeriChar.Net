'use strict';

/**
 * Migration 012 + the Postgres account-security store: accounts, sessions, OTPs and the
 * zero-knowledge vault with optimistic versions; the database itself refuses secret fields.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, in a fresh schema dropped after.
 */

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const Vault = require('../src/keyVault');
const sec = require('../src/accountSecurity');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const ADDRESS = 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee';

describe('account security store on Postgres (migrations 012, 013, 014)', { skip }, () => {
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
    await store.revokeSession(tokenHash, now);
    assert.ok((await store.getSession(tokenHash)).revokedAt);
    const id = randomUUID();
    await store.createOtp({ id, accountId: account.id, method: 'email', purpose: 'enroll', codeHash: 'b'.repeat(64), createdAt: now, expiresAt: now + sec.OTP_TTL_MS, destinationEnc: null, destinationHash: 'c'.repeat(64) });
    assert.equal(await store.countOtpsSince(account.id, 'email', now - 1000), 1);
    await assert.rejects(pool.query("UPDATE account_otp_challenges SET code_hash = '123456' WHERE id = $1", [id]), /check constraint/);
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
      const later = await s8.reservePasscodeAttempt(a.id, { maxFailures: 5, lockMs: 60_000 }, now + 61_000);
      assert.deepEqual([later.allowed, later.attempt], [true, 1], 'an expired lock restarts the count');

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
