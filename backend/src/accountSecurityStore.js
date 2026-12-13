'use strict';

/**
 * Account security store (migrations/012_pq_zk_vault_2fa.sql), two implementations with one
 * interface, like the other stores: createMemoryAccountSecurityStore() for local development
 * and tests, createPgAccountSecurityStore() for Postgres. Holds only what accountSecurity.js
 * allows: a scrypt hash of the client's authVerifier, the PUBLIC passcode KDF parameters,
 * second-factor secrets encrypted at rest, HMACs of one-time and recovery codes, session
 * token hashes, and the key vault record that the client encrypted itself (PBKDF2-SHA-256 +
 * HKDF-SHA-256 + AES-256-GCM in the browser; this is NOT the OPAQUE PAKE protocol). Never a passcode, a
 * plaintext key, a vault key, a PRF output or biometric data.
 *
 * Interface (all async):
 *   getAccount(role, address) / getAccountById(id) -> account | null
 *   createAccount({ id, role, address }, nowMs) -> account (idempotent per role + address)
 *   updateAccount(id, patch, nowMs) -> account         patch: ACCOUNT_FIELDS only
 *   createSession({ tokenHash, accountId, expiresAt }) / getSession(tokenHash)
 *   updateSession(tokenHash, patch) / revokeSession(tokenHash, nowMs)   patch: passcodeOk, secondFactorOk, steppedUpAt
 *   createOtp(rec) / getOtp(id) / updateOtp(id, patch) / countOtpsSince(accountId, method, sinceMs)
 *   getVault(accountId) -> { record, vaultVersion, keyVersion, updatedAt } | null
 *   putVault(accountId, record, { expectedVersion }, nowMs) -> { vault } | { conflict }
 *
 * Atomic single-statement operations (no read-then-write races; QA audit, December 2026):
 *   reservePasscodeAttempt(id, { maxFailures, lockMs }, nowMs) -> { allowed, attempt, lockedUntil }
 *       counts the attempt BEFORE the (slow) scrypt check, so parallel guesses cannot exceed the cap
 *   clearPasscodeFailures(id, nowMs)
 *   reserveOtpAttempt(id, { accountId, purpose, maxAttempts }, nowMs) -> otp | null
 *   consumeOtp(id, nowMs) -> otp | null              only the first caller wins
 *   advanceTotpStep(id, step, nowMs) -> boolean       false if this step (or a later one) was used
 *   consumeRecoveryCode(id, codeHash, nowMs) -> { remaining } | null   single use under concurrency
 *   revokeAccountSessions(id, { exceptTokenHash }, nowMs) -> count
 *   resetAccount(id, nowMs)   wallet-signed recovery: wipe vault, passcode, 2FA, OTPs, sessions
 *                             (the account's identity, role + linked address + sign-in contact, is kept)
 *
 * Email / phone-first accounts (migrations/019_contact_first_accounts.sql, Mobile Companion M2):
 *   getAccountByContact(role, method, contactHash) -> account | null
 *   createContactAccount({ id, role, contactMethod, contactHash, contactEnc }, nowMs) -> account
 *       idempotent per role + method + contact hash; address stays null until linked. Only the
 *       keyed hash (HMAC) and the sealed (AES-256-GCM) contact are stored, never the raw contact.
 *   linkAddress(id, address, nowMs) -> { account } | { conflict: 'already_linked' | 'address_unavailable' | 'account_not_found' }
 *       one conditional write: only while the account has no address and no other account of the
 *       same role holds that address (UNIQUE (role, address) backs this up on Postgres).
 *
 *   rotatePasscodeAndVault(accountId, { expectedPasscodeVerifier, passcodeVerifier, passcodeKdf,
 *     record, expectedVersion, keepSessionTokenHash }, nowMs)
 *     -> { account, vault, revokedSessions } | { conflict, currentVersion? }
 *     ONE atomic step (a single transaction on Postgres): the new passcode verifier + KDF and the
 *     vault re-wrapped under the new passcode are written together or not at all, so the stored
 *     verifier and the vault's passcode slot can never disagree (no split-brain). Refused when
 *     the passcode changed meanwhile (stale verifier), when the vault version is stale, or when
 *     the key itself would change (that is POST /v1/account/vault/rotate). Every other session
 *     of the account is signed out in the same step.
 */

const { Pool } = require('pg');

const ACCOUNT_FIELDS = Object.freeze(['passcodeVerifier', 'passcodeKdf', 'passcodeSetAt', 'failedPasscodeAttempts', 'lockedUntil',
  'totpSecretEnc', 'totpPendingEnc', 'totpLastStep', 'totpEnabledAt', 'emailEnc', 'emailHash', 'emailVerifiedAt',
  'phoneEnc', 'phoneHash', 'phoneVerifiedAt', 'recoveryCodeHashes']);
const COLUMN = {
  passcodeVerifier: 'passcode_verifier', passcodeKdf: 'passcode_kdf', passcodeSetAt: 'passcode_set_at',
  failedPasscodeAttempts: 'failed_passcode_attempts', lockedUntil: 'locked_until', totpSecretEnc: 'totp_secret_enc',
  totpPendingEnc: 'totp_pending_enc', totpLastStep: 'totp_last_step', totpEnabledAt: 'totp_enabled_at', emailEnc: 'email_enc',
  emailHash: 'email_hash', emailVerifiedAt: 'email_verified_at', phoneEnc: 'phone_enc', phoneHash: 'phone_hash',
  phoneVerifiedAt: 'phone_verified_at', recoveryCodeHashes: 'recovery_code_hashes',
};
const JSON_FIELDS = new Set(['passcodeKdf', 'totpSecretEnc', 'totpPendingEnc', 'emailEnc', 'phoneEnc', 'recoveryCodeHashes']);
const TIME_FIELDS = new Set(['passcodeSetAt', 'lockedUntil', 'totpEnabledAt', 'emailVerifiedAt', 'phoneVerifiedAt']);
const IDENTITY_FIELDS = Object.freeze(['contactMethod', 'contactHash', 'contactEnc', 'contactVerifiedAt', 'addressLinkedAt']);
const iso = (v) => (v == null ? null : new Date(v).toISOString());
const clone = (v) => (v == null ? v : JSON.parse(JSON.stringify(v)));

function emptyAccount({ id, role, address = null, contactMethod = null, contactHash = null, contactEnc = null }, nowMs) {
  const a = { id, role, address, createdAt: iso(nowMs), updatedAt: iso(nowMs) };
  for (const f of IDENTITY_FIELDS) a[f] = null;
  if (contactHash) Object.assign(a, { contactMethod, contactHash, contactEnc: clone(contactEnc), contactVerifiedAt: iso(nowMs) });
  for (const f of ACCOUNT_FIELDS) a[f] = null;
  a.failedPasscodeAttempts = 0;
  a.recoveryCodeHashes = [];
  return a;
}
function checkPatch(patch) {
  for (const k of Object.keys(patch)) if (!ACCOUNT_FIELDS.includes(k)) throw new Error('unknown account field ' + k);
}

function createMemoryAccountSecurityStore({ now = Date.now } = {}) {
  const accounts = new Map();
  const byRoleAddress = new Map();
  const byContact = new Map();
  const sessions = new Map();
  const otps = new Map();
  const vaults = new Map();
  return {
    kind: 'memory',
    async getAccount(role, address) { const id = byRoleAddress.get(role + ':' + address); return id ? clone(accounts.get(id)) : null; },
    async getAccountById(id) { return clone(accounts.get(id) || null); },
    async createAccount(rec, nowMs = now()) {
      const key = rec.role + ':' + rec.address;
      if (byRoleAddress.has(key)) return clone(accounts.get(byRoleAddress.get(key)));
      const a = emptyAccount(rec, nowMs);
      accounts.set(a.id, a);
      byRoleAddress.set(key, a.id);
      return clone(a);
    },
    async getAccountByContact(role, method, contactHash) {
      const id = byContact.get(role + ':' + method + ':' + contactHash);
      return id ? clone(accounts.get(id)) : null;
    },
    async createContactAccount(rec, nowMs = now()) {
      if (!rec.contactHash || !['email', 'sms'].includes(rec.contactMethod)) throw new Error('contact account needs a method and a hash');
      const key = rec.role + ':' + rec.contactMethod + ':' + rec.contactHash;
      if (byContact.has(key)) return clone(accounts.get(byContact.get(key)));
      const a = emptyAccount({ ...rec, address: null }, nowMs);
      accounts.set(a.id, a);
      byContact.set(key, a.id);
      return clone(a);
    },
    async linkAddress(id, address, nowMs = now()) {
      // Synchronous body: the checks and the write run in one event-loop turn.
      const a = accounts.get(id);
      if (!a) return { conflict: 'account_not_found' };
      if (a.address) return { conflict: 'already_linked' };
      const key = a.role + ':' + address;
      if (byRoleAddress.has(key)) return { conflict: 'address_unavailable' };
      a.address = address; a.addressLinkedAt = iso(nowMs); a.updatedAt = iso(nowMs);
      byRoleAddress.set(key, a.id);
      return { account: clone(a) };
    },
    async updateAccount(id, patch, nowMs = now()) {
      checkPatch(patch);
      const a = accounts.get(id);
      if (!a) return null;
      for (const [k, v] of Object.entries(patch)) a[k] = TIME_FIELDS.has(k) ? iso(v) : clone(v);
      a.updatedAt = iso(nowMs);
      return clone(a);
    },
    async createSession(rec) { sessions.set(rec.tokenHash, { passcodeOk: false, secondFactorOk: false, steppedUpAt: null, revokedAt: null, ...clone(rec), expiresAt: iso(rec.expiresAt) }); },
    async getSession(tokenHash) { return clone(sessions.get(tokenHash) || null); },
    async updateSession(tokenHash, patch) {
      const s = sessions.get(tokenHash);
      if (s) Object.assign(s, clone({ ...patch, ...(patch.steppedUpAt !== undefined ? { steppedUpAt: iso(patch.steppedUpAt) } : {}) }));
      return clone(s || null);
    },
    async revokeSession(tokenHash, nowMs = now()) { const s = sessions.get(tokenHash); if (s) s.revokedAt = iso(nowMs); },
    async createOtp(rec) { otps.set(rec.id, { attempts: 0, consumedAt: null, ...clone(rec), expiresAt: iso(rec.expiresAt), createdAt: iso(rec.createdAt) }); },
    async getOtp(id) { return clone(otps.get(id) || null); },
    async updateOtp(id, patch) { const o = otps.get(id); if (o) Object.assign(o, clone(patch)); return clone(o || null); },
    async countOtpsSince(accountId, method, sinceMs) {
      let n = 0;
      for (const o of otps.values()) if (o.accountId === accountId && o.method === method && Date.parse(o.createdAt) >= sinceMs) n += 1;
      return n;
    },
    // ---- atomic operations: each body is synchronous (no await), so it runs to completion ----
    async reservePasscodeAttempt(id, { maxFailures, lockMs }, nowMs = now()) {
      const a = accounts.get(id);
      if (!a) return { allowed: false, attempt: 0, lockedUntil: null };
      const lockExpired = a.lockedUntil && Date.parse(a.lockedUntil) <= nowMs;
      if (a.lockedUntil && !lockExpired) return { allowed: false, attempt: a.failedPasscodeAttempts, lockedUntil: a.lockedUntil };
      if (!a.lockedUntil && a.failedPasscodeAttempts >= maxFailures) return { allowed: false, attempt: a.failedPasscodeAttempts, lockedUntil: a.lockedUntil };
      const attempt = lockExpired ? 1 : a.failedPasscodeAttempts + 1;
      a.failedPasscodeAttempts = attempt;
      a.lockedUntil = attempt >= maxFailures ? iso(nowMs + lockMs) : null;
      a.updatedAt = iso(nowMs);
      return { allowed: true, attempt, lockedUntil: a.lockedUntil };
    },
    async clearPasscodeFailures(id, nowMs = now()) { const a = accounts.get(id); if (a) { a.failedPasscodeAttempts = 0; a.lockedUntil = null; a.updatedAt = iso(nowMs); } },
    async reserveOtpAttempt(id, { accountId, purpose, maxAttempts }, nowMs = now()) {
      const o = otps.get(id);
      if (!o || o.accountId !== accountId || o.purpose !== purpose || o.consumedAt || o.attempts >= maxAttempts || Date.parse(o.expiresAt) <= nowMs) return null;
      o.attempts += 1;
      return clone(o);
    },
    async consumeOtp(id, nowMs = now()) { const o = otps.get(id); if (!o || o.consumedAt) return null; o.consumedAt = iso(nowMs); return clone(o); },
    async advanceTotpStep(id, step, nowMs = now()) {
      const a = accounts.get(id);
      if (!a || (a.totpLastStep !== null && a.totpLastStep !== undefined && Number(a.totpLastStep) >= step)) return false;
      a.totpLastStep = step; a.updatedAt = iso(nowMs);
      return true;
    },
    async consumeRecoveryCode(id, codeHash, nowMs = now()) {
      const a = accounts.get(id);
      const i = a ? (a.recoveryCodeHashes || []).indexOf(codeHash) : -1;
      if (i < 0) return null;
      a.recoveryCodeHashes.splice(i, 1); a.updatedAt = iso(nowMs);
      return { remaining: a.recoveryCodeHashes.length };
    },
    async revokeAccountSessions(accountId, { exceptTokenHash = null } = {}, nowMs = now()) {
      let n = 0;
      for (const s of sessions.values()) if (s.accountId === accountId && !s.revokedAt && s.tokenHash !== exceptTokenHash) { s.revokedAt = iso(nowMs); n += 1; }
      return n;
    },
    async resetAccount(accountId, nowMs = now()) {
      const a = accounts.get(accountId);
      if (!a) return null;
      vaults.delete(accountId);
      for (const f of ACCOUNT_FIELDS) a[f] = null;
      a.failedPasscodeAttempts = 0; a.recoveryCodeHashes = []; a.updatedAt = iso(nowMs);
      for (const o of otps.values()) if (o.accountId === accountId && !o.consumedAt) o.consumedAt = iso(nowMs);
      for (const s of sessions.values()) if (s.accountId === accountId && !s.revokedAt) s.revokedAt = iso(nowMs);
      return clone(a);
    },
    async getVault(accountId) { return clone(vaults.get(accountId) || null); },
    async putVault(accountId, record, { expectedVersion = null } = {}, nowMs = now()) {
      const cur = vaults.get(accountId) || null;
      const curVersion = cur ? cur.vaultVersion : null;
      if ((expectedVersion ?? null) !== curVersion) return { conflict: 'vault_version_conflict', currentVersion: curVersion };
      if (cur && record.vaultVersion !== cur.vaultVersion + 1) return { conflict: 'vault_version_must_increase', currentVersion: curVersion };
      if (cur && record.keyVersion < cur.keyVersion) return { conflict: 'key_version_must_not_decrease', currentVersion: curVersion };
      const v = { record: clone(record), vaultVersion: record.vaultVersion, keyVersion: record.keyVersion, createdAt: cur ? cur.createdAt : iso(nowMs), updatedAt: iso(nowMs) };
      vaults.set(accountId, v);
      return { vault: clone(v) };
    },
    async rotatePasscodeAndVault(accountId, {
      expectedPasscodeVerifier, passcodeVerifier, passcodeKdf, record, expectedVersion, keepSessionTokenHash = null,
    } = {}, nowMs = now()) {
      // No await between the checks and the writes: atomic in one event-loop turn.
      const a = accounts.get(accountId);
      if (!a) return { conflict: 'account_not_found' };
      const cur = vaults.get(accountId) || null;
      const check = rotationConflict(a.passcodeVerifier, expectedPasscodeVerifier, cur, record, expectedVersion);
      if (check) return check;
      Object.assign(a, { passcodeVerifier, passcodeKdf: clone(passcodeKdf), passcodeSetAt: iso(nowMs), failedPasscodeAttempts: 0, lockedUntil: null, updatedAt: iso(nowMs) });
      const v = { record: clone(record), vaultVersion: record.vaultVersion, keyVersion: record.keyVersion, createdAt: cur.createdAt, updatedAt: iso(nowMs) };
      vaults.set(accountId, v);
      let revokedSessions = 0;
      for (const [hash, s] of sessions) {
        if (s.accountId === accountId && hash !== keepSessionTokenHash && !s.revokedAt) { s.revokedAt = iso(nowMs); revokedSessions += 1; }
      }
      return { account: clone(a), vault: clone(v), revokedSessions };
    },
  };
}

/** Why an atomic passcode + vault rotation must be refused (same rules in both stores), or null. */
function rotationConflict(storedVerifier, expectedVerifier, cur, record, expectedVersion) {
  if (!storedVerifier || storedVerifier !== expectedVerifier) return { conflict: 'passcode_changed_elsewhere' };
  if (!cur) return { conflict: 'vault_not_found' };
  if (expectedVersion !== cur.vaultVersion) return { conflict: 'vault_version_conflict', currentVersion: cur.vaultVersion };
  if (record.vaultVersion !== cur.vaultVersion + 1) return { conflict: 'vault_version_must_increase', currentVersion: cur.vaultVersion };
  if (record.keyVersion !== cur.keyVersion || record.publicKeys.keyId !== cur.record.publicKeys.keyId) {
    return { conflict: 'passcode_rotation_keeps_key', currentVersion: cur.vaultVersion };
  }
  return null;
}

function accountFromRow(r) {
  const a = { id: r.account_id, role: r.role, address: r.address ?? null, createdAt: iso(r.created_at), updatedAt: iso(r.updated_at),
    contactMethod: r.contact_method ?? null, contactHash: r.contact_hash ?? null, contactEnc: r.contact_enc ?? null,
    contactVerifiedAt: iso(r.contact_verified_at), addressLinkedAt: iso(r.address_linked_at) };
  for (const f of ACCOUNT_FIELDS) {
    const v = r[COLUMN[f]];
    a[f] = TIME_FIELDS.has(f) ? iso(v) : (f === 'totpLastStep' && v != null ? Number(v) : v ?? null);
  }
  a.failedPasscodeAttempts = Number(r.failed_passcode_attempts || 0);
  a.recoveryCodeHashes = r.recovery_code_hashes || [];
  return a;
}
const sessionFromRow = (r) => (r ? { tokenHash: r.token_hash, accountId: r.account_id, passcodeOk: r.passcode_ok, secondFactorOk: r.second_factor_ok, steppedUpAt: iso(r.stepped_up_at), expiresAt: iso(r.expires_at), revokedAt: iso(r.revoked_at) } : null);
const otpFromRow = (r) => (r ? { id: r.id, accountId: r.account_id, method: r.method, purpose: r.purpose, codeHash: r.code_hash, destinationEnc: r.destination_enc, destinationHash: r.destination_hash, attempts: Number(r.attempts), expiresAt: iso(r.expires_at), consumedAt: iso(r.consumed_at), createdAt: iso(r.created_at) } : null);
const vaultFromRow = (r) => (r ? { record: r.record, vaultVersion: Number(r.vault_version), keyVersion: Number(r.key_version), createdAt: iso(r.created_at), updatedAt: iso(r.updated_at) } : null);

function createPgAccountSecurityStore({ pool } = {}) {
  let connection = pool || null;
  const getPool = () => {
    if (!connection) connection = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true } });
    return connection;
  };
  const q = (sql, params) => getPool().query(sql, params);
  return {
    kind: 'pg',
    async getAccount(role, address) { const { rows } = await q('SELECT * FROM account_security WHERE role = $1 AND address = $2', [role, address]); return rows[0] ? accountFromRow(rows[0]) : null; },
    async getAccountById(id) { const { rows } = await q('SELECT * FROM account_security WHERE account_id = $1', [id]); return rows[0] ? accountFromRow(rows[0]) : null; },
    async createAccount(rec, nowMs = Date.now()) {
      await q('INSERT INTO account_security (account_id, role, address, created_at, updated_at) VALUES ($1, $2, $3, $4, $4) ON CONFLICT (role, address) DO NOTHING', [rec.id, rec.role, rec.address, iso(nowMs)]);
      return this.getAccount(rec.role, rec.address);
    },
    async getAccountByContact(role, method, contactHash) {
      const { rows } = await q('SELECT * FROM account_security WHERE role = $1 AND contact_method = $2 AND contact_hash = $3', [role, method, contactHash]);
      return rows[0] ? accountFromRow(rows[0]) : null;
    },
    async createContactAccount(rec, nowMs = Date.now()) {
      if (!rec.contactHash || !['email', 'sms'].includes(rec.contactMethod)) throw new Error('contact account needs a method and a hash');
      await q('INSERT INTO account_security (account_id, role, address, contact_method, contact_hash, contact_enc, contact_verified_at, created_at, updated_at) '
        + 'VALUES ($1, $2, NULL, $3, $4, $5::jsonb, $6, $6, $6) ON CONFLICT (role, contact_method, contact_hash) WHERE contact_hash IS NOT NULL DO NOTHING',
        [rec.id, rec.role, rec.contactMethod, rec.contactHash, rec.contactEnc ? JSON.stringify(rec.contactEnc) : null, iso(nowMs)]);
      return this.getAccountByContact(rec.role, rec.contactMethod, rec.contactHash);
    },
    async linkAddress(id, address, nowMs = Date.now()) {
      const cur = await this.getAccountById(id);
      if (!cur) return { conflict: 'account_not_found' };
      if (cur.address) return { conflict: 'already_linked' };
      try {
        const { rows } = await q('UPDATE account_security SET address = $2, address_linked_at = $3, updated_at = $3 WHERE account_id = $1 AND address IS NULL RETURNING *', [id, address, iso(nowMs)]);
        return rows[0] ? { account: accountFromRow(rows[0]) } : { conflict: 'already_linked' };
      } catch (e) {
        if (e && e.code === '23505') return { conflict: 'address_unavailable' }; // UNIQUE (role, address)
        throw e;
      }
    },
    async updateAccount(id, patch, nowMs = Date.now()) {
      checkPatch(patch);
      const sets = []; const params = [id];
      for (const [k, v] of Object.entries(patch)) {
        params.push(JSON_FIELDS.has(k) ? (v == null ? null : JSON.stringify(v)) : TIME_FIELDS.has(k) ? iso(v) : v);
        sets.push(COLUMN[k] + ' = $' + params.length + (JSON_FIELDS.has(k) ? '::jsonb' : ''));
      }
      params.push(iso(nowMs));
      sets.push('updated_at = $' + params.length);
      const { rows } = await q('UPDATE account_security SET ' + sets.join(', ') + ' WHERE account_id = $1 RETURNING *', params);
      return rows[0] ? accountFromRow(rows[0]) : null;
    },
    async createSession(rec) {
      await q('INSERT INTO account_sessions (token_hash, account_id, passcode_ok, second_factor_ok, expires_at) VALUES ($1, $2, $3, $4, $5)',
        [rec.tokenHash, rec.accountId, Boolean(rec.passcodeOk), Boolean(rec.secondFactorOk), iso(rec.expiresAt)]);
    },
    async getSession(tokenHash) { const { rows } = await q('SELECT * FROM account_sessions WHERE token_hash = $1', [tokenHash]); return sessionFromRow(rows[0]); },
    async updateSession(tokenHash, patch) {
      const { rows } = await q('UPDATE account_sessions SET passcode_ok = COALESCE($2, passcode_ok), second_factor_ok = COALESCE($3, second_factor_ok), stepped_up_at = COALESCE($4, stepped_up_at) WHERE token_hash = $1 RETURNING *',
        [tokenHash, patch.passcodeOk ?? null, patch.secondFactorOk ?? null, patch.steppedUpAt != null ? iso(patch.steppedUpAt) : null]);
      return sessionFromRow(rows[0]);
    },
    async revokeSession(tokenHash, nowMs = Date.now()) { await q('UPDATE account_sessions SET revoked_at = $2 WHERE token_hash = $1', [tokenHash, iso(nowMs)]); },
    async createOtp(rec) {
      await q('INSERT INTO account_otp_challenges (id, account_id, method, purpose, code_hash, destination_enc, destination_hash, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)',
        [rec.id, rec.accountId, rec.method, rec.purpose, rec.codeHash, rec.destinationEnc ? JSON.stringify(rec.destinationEnc) : null, rec.destinationHash || null, iso(rec.expiresAt), iso(rec.createdAt)]);
    },
    async getOtp(id) { const { rows } = await q('SELECT * FROM account_otp_challenges WHERE id = $1', [id]); return otpFromRow(rows[0]); },
    async updateOtp(id, patch) {
      const { rows } = await q('UPDATE account_otp_challenges SET attempts = COALESCE($2, attempts), consumed_at = COALESCE($3, consumed_at) WHERE id = $1 RETURNING *',
        [id, patch.attempts ?? null, patch.consumedAt ? iso(patch.consumedAt) : null]);
      return otpFromRow(rows[0]);
    },
    async countOtpsSince(accountId, method, sinceMs) {
      const { rows } = await q('SELECT count(*)::int AS n FROM account_otp_challenges WHERE account_id = $1 AND method = $2 AND created_at >= $3', [accountId, method, iso(sinceMs)]);
      return rows[0].n;
    },
    // ---- atomic operations: one conditional UPDATE ... RETURNING each (row lock, no read-then-write) ----
    async reservePasscodeAttempt(id, { maxFailures, lockMs }, nowMs = Date.now()) {
      const n = 'CASE WHEN locked_until IS NOT NULL AND locked_until <= $4 THEN 1 ELSE failed_passcode_attempts + 1 END';
      const { rows } = await q(
        'UPDATE account_security SET failed_passcode_attempts = ' + n + ', locked_until = CASE WHEN (' + n + ') >= $2 THEN $3::timestamptz ELSE NULL END, updated_at = $4 '
        + 'WHERE account_id = $1 AND ((locked_until IS NULL AND failed_passcode_attempts < $2) OR locked_until <= $4) RETURNING failed_passcode_attempts, locked_until',
        [id, maxFailures, iso(nowMs + lockMs), iso(nowMs)]);
      if (rows[0]) return { allowed: true, attempt: Number(rows[0].failed_passcode_attempts), lockedUntil: iso(rows[0].locked_until) };
      const cur = await this.getAccountById(id);
      return { allowed: false, attempt: cur ? cur.failedPasscodeAttempts : 0, lockedUntil: cur ? cur.lockedUntil : null };
    },
    async clearPasscodeFailures(id, nowMs = Date.now()) { await q('UPDATE account_security SET failed_passcode_attempts = 0, locked_until = NULL, updated_at = $2 WHERE account_id = $1', [id, iso(nowMs)]); },
    async reserveOtpAttempt(id, { accountId, purpose, maxAttempts }, nowMs = Date.now()) {
      const { rows } = await q('UPDATE account_otp_challenges SET attempts = attempts + 1 WHERE id = $1 AND account_id = $2 AND purpose = $3 AND consumed_at IS NULL AND attempts < $4 AND expires_at > $5 RETURNING *',
        [id, accountId, purpose, maxAttempts, iso(nowMs)]);
      return otpFromRow(rows[0]);
    },
    async consumeOtp(id, nowMs = Date.now()) {
      const { rows } = await q('UPDATE account_otp_challenges SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL RETURNING *', [id, iso(nowMs)]);
      return otpFromRow(rows[0]);
    },
    async advanceTotpStep(id, step, nowMs = Date.now()) {
      const { rowCount } = await q('UPDATE account_security SET totp_last_step = $2, updated_at = $3 WHERE account_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)', [id, step, iso(nowMs)]);
      return rowCount === 1;
    },
    async consumeRecoveryCode(id, codeHash, nowMs = Date.now()) {
      const { rows } = await q("UPDATE account_security SET recovery_code_hashes = recovery_code_hashes - $2::text, updated_at = $3 WHERE account_id = $1 AND recovery_code_hashes ? $2::text RETURNING jsonb_array_length(recovery_code_hashes) AS remaining",
        [id, codeHash, iso(nowMs)]);
      return rows[0] ? { remaining: Number(rows[0].remaining) } : null;
    },
    async revokeAccountSessions(accountId, { exceptTokenHash = null } = {}, nowMs = Date.now()) {
      const { rowCount } = await q('UPDATE account_sessions SET revoked_at = $3 WHERE account_id = $1 AND revoked_at IS NULL AND ($2::text IS NULL OR token_hash <> $2::text)', [accountId, exceptTokenHash, iso(nowMs)]);
      return rowCount;
    },
    async resetAccount(accountId, nowMs = Date.now()) {
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        const t = iso(nowMs);
        const nulls = ACCOUNT_FIELDS.filter((f) => !['failedPasscodeAttempts', 'recoveryCodeHashes'].includes(f)).map((f) => COLUMN[f] + ' = NULL');
        const { rows } = await client.query('UPDATE account_security SET ' + nulls.join(', ') + ", failed_passcode_attempts = 0, recovery_code_hashes = '[]'::jsonb, updated_at = $2 WHERE account_id = $1 RETURNING *", [accountId, t]);
        if (!rows[0]) { await client.query('ROLLBACK'); return null; }
        await client.query('DELETE FROM account_key_vaults WHERE account_id = $1', [accountId]);
        await client.query('UPDATE account_otp_challenges SET consumed_at = $2 WHERE account_id = $1 AND consumed_at IS NULL', [accountId, t]);
        await client.query('UPDATE account_sessions SET revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL', [accountId, t]);
        await client.query('COMMIT');
        return accountFromRow(rows[0]);
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
    async getVault(accountId) { const { rows } = await q('SELECT * FROM account_key_vaults WHERE account_id = $1', [accountId]); return vaultFromRow(rows[0]); },
    async putVault(accountId, record, { expectedVersion = null } = {}, nowMs = Date.now()) {
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        const { rows } = await client.query('SELECT * FROM account_key_vaults WHERE account_id = $1 FOR UPDATE', [accountId]);
        const cur = vaultFromRow(rows[0]);
        const curVersion = cur ? cur.vaultVersion : null;
        let conflict = null;
        if ((expectedVersion ?? null) !== curVersion) conflict = 'vault_version_conflict';
        else if (cur && record.vaultVersion !== cur.vaultVersion + 1) conflict = 'vault_version_must_increase';
        else if (cur && record.keyVersion < cur.keyVersion) conflict = 'key_version_must_not_decrease';
        if (conflict) { await client.query('ROLLBACK'); return { conflict, currentVersion: curVersion }; }
        const out = await client.query(
          'INSERT INTO account_key_vaults (account_id, vault_version, key_version, record, created_at, updated_at) VALUES ($1, $2, $3, $4::jsonb, $5, $5) '
          + 'ON CONFLICT (account_id) DO UPDATE SET vault_version = EXCLUDED.vault_version, key_version = EXCLUDED.key_version, record = EXCLUDED.record, updated_at = EXCLUDED.updated_at RETURNING *',
          [accountId, record.vaultVersion, record.keyVersion, JSON.stringify(record), iso(nowMs)]);
        await client.query('COMMIT');
        return { vault: vaultFromRow(out.rows[0]) };
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
    async rotatePasscodeAndVault(accountId, {
      expectedPasscodeVerifier, passcodeVerifier, passcodeKdf, record, expectedVersion, keepSessionTokenHash = null,
    } = {}, nowMs = Date.now()) {
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        const acc = await client.query('SELECT * FROM account_security WHERE account_id = $1 FOR UPDATE', [accountId]);
        if (!acc.rows[0]) { await client.query('ROLLBACK'); return { conflict: 'account_not_found' }; }
        const vlt = await client.query('SELECT * FROM account_key_vaults WHERE account_id = $1 FOR UPDATE', [accountId]);
        const cur = vaultFromRow(vlt.rows[0]);
        const check = rotationConflict(acc.rows[0].passcode_verifier, expectedPasscodeVerifier, cur, record, expectedVersion);
        if (check) { await client.query('ROLLBACK'); return check; }
        const at = iso(nowMs);
        const a = await client.query(
          'UPDATE account_security SET passcode_verifier = $2, passcode_kdf = $3::jsonb, passcode_set_at = $4, failed_passcode_attempts = 0, locked_until = NULL, updated_at = $4 '
          + 'WHERE account_id = $1 RETURNING *',
          [accountId, passcodeVerifier, JSON.stringify(passcodeKdf), at]);
        const v = await client.query(
          'UPDATE account_key_vaults SET vault_version = $2, key_version = $3, record = $4::jsonb, updated_at = $5 WHERE account_id = $1 AND vault_version = $6 RETURNING *',
          [accountId, record.vaultVersion, record.keyVersion, JSON.stringify(record), at, expectedVersion]);
        if (!v.rows[0]) throw new Error('vault_update_lost');
        const s = await client.query(
          'UPDATE account_sessions SET revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL AND ($3::text IS NULL OR token_hash <> $3::text)',
          [accountId, at, keepSessionTokenHash]);
        await client.query('COMMIT');
        return { account: accountFromRow(a.rows[0]), vault: vaultFromRow(v.rows[0]), revokedSessions: s.rowCount };
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
  };
}

function createDefaultAccountSecurityStore(env = process.env) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgAccountSecurityStore() : createMemoryAccountSecurityStore();
}

module.exports = { ACCOUNT_FIELDS, IDENTITY_FIELDS, createMemoryAccountSecurityStore, createPgAccountSecurityStore, createDefaultAccountSecurityStore };
