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
 *   WebAuthn passkeys (migration 024; public keys only, never biometric data or a PRF output):
 *   createWebauthnChallenge({ id, accountId, tokenHash, purpose, challengeHash, createdAt, expiresAt })
 *   consumeWebauthnChallenge(id, { accountId, tokenHash, purpose }, nowMs) -> rec | null   single use: deleted by the first caller
 *   pruneWebauthnChallenges(beforeMs) -> count
 *   addWebauthnCredential(rec, { maxPerAccount }, nowMs) -> { credential } | { conflict: 'credential_exists' | 'too_many_passkeys' }
 *   getWebauthnCredential(credentialId) / listWebauthnCredentials(accountId)   (list: not revoked)
 *   updateWebauthnCounter(credentialId, { accountId, expected, next, backedUp }, nowMs) -> boolean   compare-and-set on sign_count
 *   revokeWebauthnCredential(accountId, credentialId, nowMs) -> boolean
 *   consumeStepUp(tokenHash, steppedUpAt) -> boolean  spends one fresh step-up (single use): only the
 *       first caller holding that exact steppedUpAt wins; it is cleared, so the next action needs a new check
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
 * One-time contact codes and account deletion (migrations/021_account_deletion_and_auth_codes.sql, M4):
 *   createContactCode({ id, purpose: 'signin' | 'attach', role, method, accountId?, newAccountId?, contactHashes,
 *     contactEnc, codeHash, createdAt, expiresAt })   only HMACs and the sealed contact, never the code or contact
 *   getContactCode(id) -> code | null
 *   reserveContactCodeAttempt(id, { purpose, accountId?, maxAttempts }, nowMs) -> code | null
 *       counts the try atomically while unconsumed, unexpired and under the cap (parallel guesses share it)
 *   consumeContactCode(id, nowMs) -> code | null     only the first caller wins
 *   countContactCodesSince(contactHash, sinceMs) -> n   send cap per contact, shared by every instance
 *   pruneContactCodes(beforeMs) -> n                   deletes codes that expired before beforeMs
 *   attachContact(id, { contactMethod, contactHash, contactEnc }, nowMs)
 *       -> { account } | { conflict: 'account_not_found' | 'contact_already_attached' | 'contact_unavailable' }
 *       adds an email / phone sign-in to a live account that has none (one per role + contact hash)
 *   deleteAccount(id, { reason }, nowMs) -> { account, revokedSessions, revokedDevices } | null
 *       ONE step (a single transaction on Postgres): erase every personal value (address, sign-in contact,
 *       2-step email / phone, passcode verifier, authenticator secret, recovery codes), delete the vault and
 *       every pending code, revoke every session and push device ('account_deleted'), set deleted_at.
 *       A deleted account is never returned by getAccount / getAccountByContact and cannot sign in again.
 *
 * Wallet-signed challenges (migrations/022_wallet_challenges.sql, M5): sign-in, recovery reset and address link
 * statements live in the store, not in process memory, so a restart or a second instance never loses one.
 *   createWalletChallenge({ id, purpose: 'signin' | 'reset' | 'link', accountId?, statement, message, payloadUuid?,
 *     secretHash?, createdAt, expiresAt })   secretHash is the SHA-256 hex of the Xaman request secret, never the secret
 *   getWalletChallenge(id) -> challenge | null
 *   consumeWalletChallenge(id, { purpose, accountId? }, nowMs) -> challenge | null
 *       deletes the row while unexpired and bound to that purpose / account: single use, only the first caller wins
 *   pruneWalletChallenges(beforeMs) -> n             deletes challenges that expired at or before beforeMs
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

const { randomUUID } = require('crypto');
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
  a.deletedAt = null;
  a.deletionReason = null;
  return a;
}
const DELETION_REASONS = Object.freeze(['user_request']);
function checkContactCode(rec) {
  if (!['signin', 'attach'].includes(rec.purpose) || !['email', 'sms'].includes(rec.method)) throw new Error('invalid contact code');
  if (!Array.isArray(rec.contactHashes) || rec.contactHashes.length < 1 || rec.contactHashes.length > 2) throw new Error('invalid contact code hashes');
  if (rec.purpose === 'attach' ? !rec.accountId || rec.newAccountId : rec.accountId || !rec.newAccountId) throw new Error('invalid contact code target');
}
const WALLET_PURPOSES = Object.freeze(['signin', 'reset', 'link']);
function checkWalletChallenge(rec) {
  if (!WALLET_PURPOSES.includes(rec.purpose)) throw new Error('invalid wallet challenge purpose');
  if ((rec.purpose === 'link') !== Boolean(rec.accountId)) throw new Error('invalid wallet challenge target');
  if (!rec.statement || typeof rec.statement !== 'object' || typeof rec.message !== 'string') throw new Error('invalid wallet challenge statement');
  if (rec.secretHash != null && !/^[0-9a-f]{64}$/.test(rec.secretHash)) throw new Error('invalid wallet challenge secret hash');
}
const MEMORY_WALLET_CHALLENGE_CAP = 2000;
const WEBAUTHN_PURPOSES = Object.freeze(['register', 'step_up', 'sign_in']);
function checkWebauthnChallenge(rec) {
  if (!WEBAUTHN_PURPOSES.includes(rec.purpose)) throw new Error('invalid webauthn challenge purpose');
  if (!/^[0-9a-f]{64}$/.test(rec.challengeHash || '')) throw new Error('invalid webauthn challenge');
  if (rec.purpose === 'sign_in') {
    if (rec.accountId != null || rec.tokenHash != null) throw new Error('invalid webauthn challenge');
    return;
  }
  if (!rec.accountId || !/^[0-9a-f]{64}$/.test(rec.tokenHash || '')) throw new Error('invalid webauthn challenge');
}
function checkWebauthnCredential(rec) {
  if (!rec.accountId || !/^[A-Za-z0-9_-]{22,1364}$/.test(rec.credentialId || '') || !/^[A-Za-z0-9_-]{100,1500}$/.test(rec.publicKeySpki || '')) throw new Error('invalid webauthn credential');
  if (![-7, -257].includes(rec.algorithm) || !Number.isInteger(rec.signCount) || rec.signCount < 0 || rec.signCount > 4294967295) throw new Error('invalid webauthn credential');
  if (rec.label != null && (typeof rec.label !== 'string' || rec.label.length > 64)) throw new Error('invalid webauthn credential label');
}
const MEMORY_WEBAUTHN_CHALLENGE_CAP = 2000;
const MEMORY_DPOP_NONCE_CAP = 10_000;
// At most this many unexpired proof nonces per device key (a nonce lives DPOP_NONCE_TTL_MS, 150 s),
// so one key cannot fill the nonce table. Well above any honest phone's request rate.
const DPOP_NONCE_PER_JKT_CAP = 600;
function checkPatch(patch) {
  for (const k of Object.keys(patch)) if (!ACCOUNT_FIELDS.includes(k)) throw new Error('unknown account field ' + k);
}

// A challenge issued to one token can be finished by that token, or, after unlock refreshes rotated it,
// by a token that replaced it. Only rotation writes replacedByHash, so the replacements form a chain:
// issued -> issued.replacedByHash -> that token's replacedByHash -> ... A different token counts only when
// it is on that chain. Another token of the same sign-in that the chain does not reach is refused.
// The walk is bounded and stops (refusing) on a missing link, a link that leaves the sign-in, or a cycle.
const WEBAUTHN_ROTATION_CHAIN_MAX = 64;
function onReplacementChain(issued, tokenHash, accountId, lookup) {
  if (!issued || !issued.replacedByHash) return false;
  const seen = new Set([issued.tokenHash]);
  let next = issued.replacedByHash;
  for (let hops = 0; hops < WEBAUTHN_ROTATION_CHAIN_MAX; hops += 1) {
    if (!next || seen.has(next)) return false;
    if (next === tokenHash) return true;
    seen.add(next);
    const link = lookup(next);
    if (!link || link.accountId !== accountId || link.familyId !== issued.familyId) return false;
    next = link.replacedByHash;
  }
  return false;
}

// Both stores apply the same rule. lookup(tokenHash) returns a session of the same store (or null).
function webauthnChallengeSessions(c, tokenHash, accountId, issued, current, nowMs, lookup) {
  const same = c.tokenHash === tokenHash;
  const related = same || Boolean(issued && current && issued.familyId && issued.familyId === current.familyId
    && issued.accountId === accountId && current.accountId === accountId);
  if (!related) return { related: false, valid: false };
  const unexpired = (s) => Boolean(s) && s.accountId === accountId && Date.parse(s.expiresAt) > nowMs
    && (!s.absoluteExpiresAt || Date.parse(s.absoluteExpiresAt) > nowMs);
  const currentValid = unexpired(current) && !current.revokedAt;
  const rotated = !same && onReplacementChain(issued, tokenHash, accountId, lookup);
  const issuedValid = unexpired(issued) && (same ? !issued.revokedAt : rotated);
  return { related: true, valid: Boolean(currentValid && issuedValid) };
}

// Shared handoff transitions. Each store runs one transition atomically.
function handoffOperations(run) {
  const revoke = async (db, s, at, replacement = null) => {
    if (!s) return;
    if (!s.revokedAt) s.revokedAt = iso(at);
    s.stepUpGrant = null;
    if (replacement) s.replacedByHash = replacement;
    await db.saveSession(s);
  };
  return {
    async beginSessionHandoff({ previousHash, nextHash, expiresAt, proof, allowExpired = false }, at) {
      return run([previousHash, nextHash], async (db) => {
        const p = await db.session(previousHash);
        const n = await db.session(nextHash);
        if (!p || !n || p.revokedAt || n.revokedAt || p.accountId !== n.accountId) return false;
        if (!allowExpired && (Date.parse(p.expiresAt) <= at || (p.absoluteExpiresAt && Date.parse(p.absoluteExpiresAt) <= at))) return false;
        const current = await db.handoff(previousHash);
        if (current) {
          // A new verification supersedes only a replacement that has never been used.
          if (Date.parse(current.expiresAt) <= at) return false;
          await revoke(db, await db.session(current.nextHash), at, nextHash);
          await db.deleteHandoff(previousHash);
        } else if (p.replacedByHash) return false;
        p.replacedByHash = nextHash;
        await db.saveSession(p);
        // Repeating verification never extends the two-minute window from the first handoff.
        const deadline = Math.min(new Date(expiresAt).getTime(), current ? Date.parse(current.expiresAt) : at + 2 * 60_000);
        await db.saveHandoff({
          previousHash, nextHash, expiresAt: iso(deadline), proof,
          attempts: current ? current.attempts : 0,
        });
        return true;
      });
    },
    async confirmSessionHandoff(nextHash, at) {
      return run([nextHash], async (db) => {
        const h = await db.handoffForNext(nextHash);
        const n = await db.session(nextHash);
        if (!n || n.revokedAt) return false;
        if (!h) return true;
        const p = await db.session(h.previousHash);
        await db.deleteHandoff(h.previousHash);
        if (!p || p.revokedAt) {
          // The previous session was explicitly revoked before this replacement was used.
          await revoke(db, n, at);
          return false;
        }
        await revoke(db, p, at);
        return true;
      });
    },
    async retrySessionHandoff({ previousHash, expectedHash, nextHash, maxAttempts = 3 }, at) {
      return run([previousHash, expectedHash, nextHash], async (db) => {
        const h = await db.handoff(previousHash);
        const p = await db.session(previousHash);
        const old = await db.session(expectedHash);
        const n = await db.session(nextHash);
        if (!h || !p || !old || !n || p.revokedAt || old.revokedAt || n.revokedAt
            || h.nextHash !== expectedHash || p.replacedByHash !== expectedHash
            || Date.parse(h.expiresAt) <= at || h.attempts >= maxAttempts) return false;
        await revoke(db, old, at, nextHash);
        p.replacedByHash = nextHash;
        await db.saveSession(p);
        await db.saveHandoff({ ...h, nextHash, attempts: h.attempts + 1 });
        return true;
      });
    },
    async rotateSessionWithoutHandoff({ previousHash, nextHash }, at) {
      return run([previousHash, nextHash], async (db) => {
        const p = await db.session(previousHash);
        const n = await db.session(nextHash);
        if (!p || !n || p.revokedAt || p.replacedByHash || n.revokedAt || p.accountId !== n.accountId) return false;
        // The previous side of a handoff can only retry its verification, never refresh.
        if (await db.handoff(previousHash)) return false;
        await revoke(db, p, at, nextHash);
        return true;
      });
    },
    async endSessionHandoff(tokenHash, at) {
      return run([tokenHash], async (db) => {
        const h = (await db.handoff(tokenHash)) || (await db.handoffForNext(tokenHash));
        await revoke(db, await db.session(tokenHash), at);
        if (h) {
          await revoke(db, await db.session(h.previousHash), at);
          await revoke(db, await db.session(h.nextHash), at);
          await db.deleteHandoff(h.previousHash);
        }
      });
    },
    async expireSessionHandoff(previousHash, at) {
      return run([previousHash], async (db) => {
        const h = await db.handoff(previousHash);
        if (!h || Date.parse(h.expiresAt) > at) return false;
        await revoke(db, await db.session(previousHash), at);
        await db.deleteHandoff(previousHash);
        return true;
      });
    },
  };
}

function createMemoryAccountSecurityStore({ now = Date.now } = {}) {
  let veriproStore = null;
  const accounts = new Map();
  const byRoleAddress = new Map();
  const byContact = new Map();
  const sessions = new Map();
  const otps = new Map();
  const vaults = new Map();
  const contactCodes = new Map();
  const walletChallenges = new Map();
  const webauthnChallenges = new Map();
  const webauthnCredentials = new Map();
  const dpopNonces = new Map();
  const sessionHandoffs = new Map();
  let memoryHandoffTail = Promise.resolve();
  return {
    kind: 'memory',
    async createWebauthnChallenge(rec) {
      checkWebauthnChallenge(rec);
      webauthnChallenges.set(rec.id, { ...clone(rec), createdAt: iso(rec.createdAt), expiresAt: iso(rec.expiresAt) });
      while (webauthnChallenges.size > MEMORY_WEBAUTHN_CHALLENGE_CAP) webauthnChallenges.delete(webauthnChallenges.keys().next().value);
    },
    async consumeWebauthnChallenge(id, { accountId = null, tokenHash = null, purpose }, nowMs = now()) {
      const c = webauthnChallenges.get(id);
      if (!c || c.purpose !== purpose) return null;
      if (purpose === 'sign_in') {
        if (c.accountId != null || c.tokenHash != null) return null;
        webauthnChallenges.delete(id);
        return Date.parse(c.expiresAt) > nowMs ? clone(c) : null;
      }
      if (c.accountId !== accountId) return null;
      const state = webauthnChallengeSessions(c, tokenHash, accountId, sessions.get(c.tokenHash), sessions.get(tokenHash), nowMs, (h) => sessions.get(h));
      if (!state.related) return null;
      webauthnChallenges.delete(id);
      return state.valid && Date.parse(c.expiresAt) > nowMs ? clone(c) : null;
    },
    async pruneWebauthnChallenges(beforeMs) {
      let n = 0;
      for (const [id, c] of webauthnChallenges) if (Date.parse(c.expiresAt) <= beforeMs) { webauthnChallenges.delete(id); n += 1; }
      return n;
    },
    async addWebauthnCredential(rec, { maxPerAccount = 10 } = {}, nowMs = now()) {
      checkWebauthnCredential(rec);
      if (webauthnCredentials.has(rec.credentialId)) return { conflict: 'credential_exists' };
      const live = [...webauthnCredentials.values()].filter((c) => c.accountId === rec.accountId && !c.revokedAt).length;
      if (live >= maxPerAccount) return { conflict: 'too_many_passkeys' };
      const row = { aaguid: null, transports: [], backupEligible: false, backedUp: false, label: null, ...clone(rec), createdAt: iso(nowMs), lastUsedAt: null, revokedAt: null };
      webauthnCredentials.set(rec.credentialId, row);
      return { credential: clone(row) };
    },
    async getWebauthnCredential(credentialId) { return clone(webauthnCredentials.get(credentialId) || null); },
    async listWebauthnCredentials(accountId) {
      return [...webauthnCredentials.values()].filter((c) => c.accountId === accountId && !c.revokedAt).map(clone);
    },
    async updateWebauthnCounter(credentialId, { accountId, expected, next, backedUp }, nowMs = now()) {
      const c = webauthnCredentials.get(credentialId);
      if (!c || c.accountId !== accountId || c.revokedAt || c.signCount !== expected) return false;
      c.signCount = next; c.lastUsedAt = iso(nowMs);
      if (typeof backedUp === 'boolean') c.backedUp = backedUp;
      return true;
    },
    async revokeWebauthnCredential(accountId, credentialId, nowMs = now()) {
      const c = webauthnCredentials.get(credentialId);
      if (!c || c.accountId !== accountId || c.revokedAt) return false;
      c.revokedAt = iso(nowMs);
      return true;
    },
    async createWalletChallenge(rec) {
      checkWalletChallenge(rec);
      walletChallenges.set(rec.id, { accountId: null, payloadUuid: null, secretHash: null, ...clone(rec), createdAt: iso(rec.createdAt), expiresAt: iso(rec.expiresAt) });
      while (walletChallenges.size > MEMORY_WALLET_CHALLENGE_CAP) walletChallenges.delete(walletChallenges.keys().next().value);
    },
    async getWalletChallenge(id) { return clone(walletChallenges.get(id) || null); },
    async consumeWalletChallenge(id, { purpose, accountId = null }, nowMs = now()) {
      const c = walletChallenges.get(id);
      if (!c || c.purpose !== purpose || (c.accountId || null) !== (accountId || null) || Date.parse(c.expiresAt) <= nowMs) return null;
      walletChallenges.delete(id);
      return clone(c);
    },
    async pruneWalletChallenges(beforeMs) {
      let n = 0;
      for (const [id, c] of walletChallenges) if (Date.parse(c.expiresAt) <= beforeMs) { walletChallenges.delete(id); n += 1; }
      return n;
    },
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
    async attachContact(id, { contactMethod, contactHash, contactEnc }, nowMs = now()) {
      // Synchronous body: the checks and the write run in one event-loop turn.
      if (!contactHash || !['email', 'sms'].includes(contactMethod)) throw new Error('attach needs a method and a hash');
      const a = accounts.get(id);
      if (!a || a.deletedAt) return { conflict: 'account_not_found' };
      if (a.contactHash) return { conflict: 'contact_already_attached' };
      const key = a.role + ':' + contactMethod + ':' + contactHash;
      if (byContact.has(key)) return { conflict: 'contact_unavailable' };
      Object.assign(a, { contactMethod, contactHash, contactEnc: clone(contactEnc), contactVerifiedAt: iso(nowMs), updatedAt: iso(nowMs) });
      byContact.set(key, a.id);
      return { account: clone(a) };
    },
    async createContactCode(rec) {
      checkContactCode(rec);
      contactCodes.set(rec.id, { accountId: null, newAccountId: null, attempts: 0, consumedAt: null, ...clone(rec), contactHash: rec.contactHashes[0], createdAt: iso(rec.createdAt), expiresAt: iso(rec.expiresAt) });
    },
    async getContactCode(id) { return clone(contactCodes.get(id) || null); },
    async reserveContactCodeAttempt(id, { purpose, accountId = null, maxAttempts }, nowMs = now()) {
      const c = contactCodes.get(id);
      if (!c || c.purpose !== purpose || (c.accountId || null) !== (accountId || null) || c.consumedAt || c.attempts >= maxAttempts || Date.parse(c.expiresAt) <= nowMs) return null;
      c.attempts += 1;
      return clone(c);
    },
    async consumeContactCode(id, nowMs = now()) { const c = contactCodes.get(id); if (!c || c.consumedAt) return null; c.consumedAt = iso(nowMs); return clone(c); },
    async countContactCodesSince(contactHash, sinceMs) {
      let n = 0;
      for (const c of contactCodes.values()) if (c.contactHashes.includes(contactHash) && Date.parse(c.createdAt) >= sinceMs) n += 1;
      return n;
    },
    async pruneContactCodes(beforeMs) {
      let n = 0;
      for (const [id, c] of contactCodes) if (Date.parse(c.expiresAt) < beforeMs) { contactCodes.delete(id); n += 1; }
      return n;
    },
    bindVeriProStore(store) { veriproStore = store; },
    async deleteAccount(accountId, { reason = 'user_request' } = {}, nowMs = now()) {
      if (!DELETION_REASONS.includes(reason)) throw new Error('unknown deletion reason');
      // Synchronous body: atomic in one event-loop turn. Push devices live in the push store (the API revokes them).
      const a = accounts.get(accountId);
      if (!a || a.deletedAt) return null;
      if (a.address && veriproStore) veriproStore.deleteMemberForWallet(a.address);
      const t = iso(nowMs);
      if (a.address) byRoleAddress.delete(a.role + ':' + a.address);
      if (a.contactHash) byContact.delete(a.role + ':' + a.contactMethod + ':' + a.contactHash);
      for (const [id, c] of contactCodes) {
        if (c.accountId === accountId || (a.contactHash && c.role === a.role && c.method === a.contactMethod && c.contactHashes.includes(a.contactHash))) contactCodes.delete(id);
      }
      for (const [id, o] of otps) if (o.accountId === accountId) otps.delete(id);
      for (const [id, c] of walletChallenges) if (c.accountId === accountId) walletChallenges.delete(id);
      for (const [id, c] of webauthnChallenges) if (c.accountId === accountId) webauthnChallenges.delete(id);
      for (const [id, c] of webauthnCredentials) if (c.accountId === accountId) webauthnCredentials.delete(id);
      vaults.delete(accountId);
      a.address = null;
      for (const f of IDENTITY_FIELDS) a[f] = null;
      for (const f of ACCOUNT_FIELDS) a[f] = null;
      Object.assign(a, { failedPasscodeAttempts: 0, recoveryCodeHashes: [], deletedAt: t, deletionReason: reason, updatedAt: t });
      let revokedSessions = 0;
      for (const s of sessions.values()) if (s.accountId === accountId && !s.revokedAt) { s.revokedAt = t; s.stepUpGrant = null; revokedSessions += 1; }
      return { account: clone(a), revokedSessions, revokedDevices: 0 };
    },
    async updateAccount(id, patch, nowMs = now()) {
      checkPatch(patch);
      const a = accounts.get(id);
      if (!a) return null;
      for (const [k, v] of Object.entries(patch)) a[k] = TIME_FIELDS.has(k) ? iso(v) : clone(v);
      a.updatedAt = iso(nowMs);
      return clone(a);
    },
    async createSession(rec) {
      const createdAt = iso(rec.createdAt ?? now());
      sessions.set(rec.tokenHash, {
        familyId: rec.familyId || randomUUID(),
        passcodeOk: false,
        secondFactorOk: false,
        steppedUpAt: null,
        passkeySteppedUpAt: null,
        stepUpGrant: null,
        settingsPasscodeAt: null,
        settingsSecondAt: null,
        deviceJkt: null,
        devicePublicJwk: null,
        remembered: false,
        webOrigin: false,
        createdAt,
        signedInAt: createdAt,
        refreshRotated: false,
        lastSeenAt: rec.lastSeenAt != null ? iso(rec.lastSeenAt) : createdAt,
        absoluteExpiresAt: null,
        replacedByHash: null,
        revokedAt: null,
        ...clone(rec),
        createdAt,
        signedInAt: iso(rec.signedInAt ?? rec.createdAt ?? now()),
        refreshRotated: Boolean(rec.refreshRotated),
        lastSeenAt: rec.lastSeenAt != null ? iso(rec.lastSeenAt) : createdAt,
        absoluteExpiresAt: rec.absoluteExpiresAt != null ? iso(rec.absoluteExpiresAt) : null,
        expiresAt: iso(rec.expiresAt),
      });
    },
    ...handoffOperations(async (_hashes, fn) => {
      const db = {
        session: async (h) => sessions.get(h) || null,
        saveSession: async (s) => { sessions.set(s.tokenHash, s); },
        handoff: async (h) => clone(sessionHandoffs.get(h) || null),
        handoffForNext: async (h) => {
          for (const v of sessionHandoffs.values()) if (v.nextHash === h) return clone(v);
          return null;
        },
        saveHandoff: async (h) => { sessionHandoffs.set(h.previousHash, clone(h)); },
        deleteHandoff: async (h) => { sessionHandoffs.delete(h); },
      };
      const previousRun = memoryHandoffTail;
      let release;
      memoryHandoffTail = new Promise((resolve) => { release = resolve; });
      await previousRun;
      try { return await fn(db); } finally { release(); }
    }),
    async getExpiredSessionHandoffs(at) {
      return [...sessionHandoffs.values()].filter((h) => Date.parse(h.expiresAt) <= at).map((h) => h.previousHash);
    },
    async getSession(tokenHash) {
      const s = clone(sessions.get(tokenHash) || null);
      if (!s) return null;
      const outgoing = sessionHandoffs.get(tokenHash);
      if (outgoing) s.handoff = clone(outgoing);
      for (const h of sessionHandoffs.values()) if (h.nextHash === tokenHash) { s.handoffFrom = h.previousHash; break; }
      return s;
    },
    async updateSession(tokenHash, patch, { onlyLiveAt = null } = {}) {
      const s = sessions.get(tokenHash);
      if (s && onlyLiveAt != null && (s.revokedAt || s.replacedByHash || Date.parse(s.expiresAt) <= onlyLiveAt
          || (s.absoluteExpiresAt && Date.parse(s.absoluteExpiresAt) <= onlyLiveAt))) return null;
      if (s) Object.assign(s, clone({
        ...patch,
        ...(patch.stepUpGrant !== undefined ? { stepUpGrant: patch.stepUpGrant || null } : patch.steppedUpAt != null ? { stepUpGrant: null } : {}),
        ...(patch.steppedUpAt !== undefined ? { steppedUpAt: iso(patch.steppedUpAt) } : {}),
        ...(patch.passkeySteppedUpAt !== undefined ? { passkeySteppedUpAt: iso(patch.passkeySteppedUpAt) } : {}),
        ...(patch.settingsPasscodeAt !== undefined ? { settingsPasscodeAt: iso(patch.settingsPasscodeAt) } : {}),
        ...(patch.settingsSecondAt !== undefined ? { settingsSecondAt: iso(patch.settingsSecondAt) } : {}),
        ...(patch.lastSeenAt !== undefined ? { lastSeenAt: iso(patch.lastSeenAt) } : {}),
        ...(patch.expiresAt !== undefined ? { expiresAt: iso(patch.expiresAt) } : {}),
        ...(patch.absoluteExpiresAt !== undefined ? { absoluteExpiresAt: iso(patch.absoluteExpiresAt) } : {}),
      }));
      return clone(s || null);
    },
    async touchSession(tokenHash, { lastSeenAt, expiresAt = null, webOrigin = null } = {}, nowMs = now()) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt || Date.parse(s.expiresAt) <= nowMs) return null;
      if (s.absoluteExpiresAt && Date.parse(s.absoluteExpiresAt) <= nowMs) return null;
      if (lastSeenAt !== undefined) s.lastSeenAt = iso(lastSeenAt);
      if (expiresAt !== null) s.expiresAt = iso(expiresAt);
      if (webOrigin === true) s.webOrigin = true;
      return clone(s);
    },
    async revokeSession(tokenHash, nowMs = now(), { replacedByHash = null } = {}) {
      const s = sessions.get(tokenHash);
      if (s) {
        if (!s.revokedAt) s.revokedAt = iso(nowMs);
        s.stepUpGrant = null;
        if (replacedByHash && !s.replacedByHash) s.replacedByHash = replacedByHash;
      }
    },
    async isAccountSessionFamilyLive(accountId, familyId, nowMs = now()) {
      const a = accounts.get(accountId);
      if (!a || a.deletedAt || !familyId) return false;
      for (const s of sessions.values()) {
        if (s.accountId === accountId && s.familyId === familyId && !s.revokedAt
            && Date.parse(s.expiresAt) > nowMs
            && (!s.absoluteExpiresAt || Date.parse(s.absoluteExpiresAt) > nowMs)) return true;
      }
      return false;
    },
    async revokeSessionFamily(familyId, nowMs = now()) {
      if (!familyId) return 0;
      let n = 0; const t = iso(nowMs);
      for (const s of sessions.values()) if (s.familyId === familyId && !s.revokedAt) { s.revokedAt = t; s.stepUpGrant = null; n += 1; }
      return n;
    },
    async revokeRememberedSessions(accountId, { exceptTokenHash = null } = {}, nowMs = now()) {
      let n = 0; const t = iso(nowMs);
      for (const s of sessions.values()) {
        if (s.accountId === accountId && s.remembered && !s.revokedAt && s.tokenHash !== exceptTokenHash) {
          s.revokedAt = t; s.stepUpGrant = null; n += 1;
        }
      }
      return n;
    },
    async listAccountSessions(accountId, nowMs = now()) {
      return [...sessions.values()]
        .filter((s) => s.accountId === accountId && !s.revokedAt && Date.parse(s.expiresAt) > nowMs
          && (!s.absoluteExpiresAt || Date.parse(s.absoluteExpiresAt) > nowMs))
        .sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0))
        .map(clone);
    },
    async consumeDeviceProofNonce(jkt, jti, expiresAtMs, nowMs = now()) {
      for (const [k, exp] of dpopNonces) if (exp <= nowMs) dpopNonces.delete(k);
      const key = jkt + ':' + jti;
      if (dpopNonces.has(key)) return false;
      let forKey = 0;
      for (const k of dpopNonces.keys()) if (k.startsWith(jkt + ':')) forKey += 1;
      if (forKey >= DPOP_NONCE_PER_JKT_CAP) return false;
      // Expired entries were pruned above. Never evict an unexpired nonce, which would allow its replay.
      if (dpopNonces.size >= MEMORY_DPOP_NONCE_CAP) return false;
      dpopNonces.set(key, expiresAtMs);
      return true;
    },
    async createOtp(rec) { otps.set(rec.id, { attempts: 0, consumedAt: null, ...clone(rec), expiresAt: iso(rec.expiresAt), createdAt: iso(rec.createdAt) }); },
    async getOtp(id) { return clone(otps.get(id) || null); },
    async updateOtp(id, patch) { const o = otps.get(id); if (o) Object.assign(o, clone(patch)); return clone(o || null); },
    async countOtpsSince(accountId, method, sinceMs) {
      let n = 0;
      for (const o of otps.values()) if (o.accountId === accountId && o.method === method && Date.parse(o.createdAt) >= sinceMs) n += 1;
      return n;
    },
    // ---- atomic operations: each body is synchronous (no await), so it runs to completion ----
    async reservePasscodeAttempt(id, opts = {}, nowMs = now()) {
      const a = accounts.get(id);
      if (!a) return { allowed: false, attempt: 0, lockedUntil: null, requiresStepUp: false };
      const delayStart = Number.isInteger(opts.delayStart) ? opts.delayStart : (Number.isInteger(opts.maxFailures) ? opts.maxFailures : 5);
      const hardLockFailures = Number.isInteger(opts.hardLockFailures) ? opts.hardLockFailures : 10;
      const schedule = Array.isArray(opts.delayScheduleMs) && opts.delayScheduleMs.length > 0
        ? opts.delayScheduleMs
        : [Number.isFinite(opts.lockMs) ? opts.lockMs : 60_000, 5 * 60_000, 15 * 60_000];
      if (a.failedPasscodeAttempts >= hardLockFailures) {
        return { allowed: false, attempt: a.failedPasscodeAttempts, lockedUntil: null, requiresStepUp: true };
      }
      if (a.lockedUntil && Date.parse(a.lockedUntil) > nowMs) {
        return { allowed: false, attempt: a.failedPasscodeAttempts, lockedUntil: a.lockedUntil, requiresStepUp: false };
      }
      const attempt = a.failedPasscodeAttempts + 1;
      a.failedPasscodeAttempts = attempt;
      if (attempt >= hardLockFailures) {
        a.lockedUntil = null;
      } else if (attempt >= delayStart) {
        const idx = Math.min(attempt - delayStart, schedule.length - 1);
        a.lockedUntil = iso(nowMs + schedule[idx]);
      } else {
        a.lockedUntil = null;
      }
      a.updatedAt = iso(nowMs);
      return { allowed: true, attempt, lockedUntil: a.lockedUntil, requiresStepUp: attempt >= hardLockFailures };
    },
    async clearPasscodeFailures(id, nowMs = now()) { const a = accounts.get(id); if (a) { a.failedPasscodeAttempts = 0; a.lockedUntil = null; a.updatedAt = iso(nowMs); } },
    async reserveOtpAttempt(id, { accountId, purpose, maxAttempts }, nowMs = now()) {
      const o = otps.get(id);
      if (!o || o.accountId !== accountId || o.purpose !== purpose || o.consumedAt || o.attempts >= maxAttempts || Date.parse(o.expiresAt) <= nowMs) return null;
      o.attempts += 1;
      return clone(o);
    },
    async consumeOtp(id, nowMs = now()) { const o = otps.get(id); if (!o || o.consumedAt) return null; o.consumedAt = iso(nowMs); return clone(o); },
    async consumeStepUp(tokenHash, steppedUpAt, expectedGrant, nextGrant = null) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt || !s.steppedUpAt || !steppedUpAt || s.steppedUpAt !== iso(steppedUpAt)) return false;
      if (expectedGrant !== undefined && JSON.stringify(s.stepUpGrant || null) !== JSON.stringify(expectedGrant || null)) return false;
      if (nextGrant) { s.stepUpGrant = clone(nextGrant); return true; }
      s.steppedUpAt = null;
      s.stepUpGrant = null;
      return true;
    },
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
      for (const s of sessions.values()) if (s.accountId === accountId && !s.revokedAt && s.tokenHash !== exceptTokenHash) { s.revokedAt = iso(nowMs); s.stepUpGrant = null; n += 1; }
      return n;
    },
    async resetAccount(accountId, nowMs = now()) {
      const a = accounts.get(accountId);
      if (!a) return null;
      vaults.delete(accountId);
      // Passkeys are a step-up factor: a reset (lost passcode AND second factor) erases them too.
      for (const [id, c] of webauthnChallenges) if (c.accountId === accountId) webauthnChallenges.delete(id);
      for (const [id, c] of webauthnCredentials) if (c.accountId === accountId) webauthnCredentials.delete(id);
      for (const f of ACCOUNT_FIELDS) a[f] = null;
      a.failedPasscodeAttempts = 0; a.recoveryCodeHashes = []; a.updatedAt = iso(nowMs);
      for (const o of otps.values()) if (o.accountId === accountId && !o.consumedAt) o.consumedAt = iso(nowMs);
      for (const s of sessions.values()) if (s.accountId === accountId) { if (!s.revokedAt) s.revokedAt = iso(nowMs); s.stepUpGrant = null; }
      return clone(a);
    },
    async getVault(accountId) { return clone(vaults.get(accountId) || null); },
    async putVault(accountId, record, { expectedVersion = null } = {}, nowMs = now()) {
      const cur = vaults.get(accountId) || null;
      const curVersion = cur ? cur.vaultVersion : null;
      const at = iso(nowMs);
      if (expectedVersion == null) {
        if (cur) return { conflict: 'vault_version_conflict', currentVersion: curVersion };
        const v = { record: clone(record), vaultVersion: record.vaultVersion, keyVersion: record.keyVersion, createdAt: at, updatedAt: at };
        vaults.set(accountId, v);
        return { vault: clone(v) };
      }
      if (!cur || cur.vaultVersion !== expectedVersion) return { conflict: 'vault_version_conflict', currentVersion: curVersion };
      if (record.vaultVersion !== cur.vaultVersion + 1) return { conflict: 'vault_version_must_increase', currentVersion: curVersion };
      if (record.keyVersion < cur.keyVersion) return { conflict: 'key_version_must_not_decrease', currentVersion: curVersion };
      const kitConflict = recoveryKitConflict(cur.record, record);
      if (kitConflict) return { conflict: kitConflict, currentVersion: curVersion };
      const v = { record: clone(record), vaultVersion: record.vaultVersion, keyVersion: record.keyVersion, createdAt: cur.createdAt, updatedAt: at };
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
      const kitConflict = recoveryKitConflict(cur && cur.record, record);
      if (kitConflict) return { conflict: kitConflict, currentVersion: cur.vaultVersion };
      Object.assign(a, { passcodeVerifier, passcodeKdf: clone(passcodeKdf), passcodeSetAt: iso(nowMs), failedPasscodeAttempts: 0, lockedUntil: null, updatedAt: iso(nowMs) });
      const v = { record: clone(record), vaultVersion: record.vaultVersion, keyVersion: record.keyVersion, createdAt: cur.createdAt, updatedAt: iso(nowMs) };
      vaults.set(accountId, v);
      let revokedSessions = 0;
      for (const [hash, s] of sessions) {
        if (s.accountId === accountId && hash !== keepSessionTokenHash && !s.revokedAt) { s.revokedAt = iso(nowMs); s.stepUpGrant = null; revokedSessions += 1; }
      }
      return { account: clone(a), vault: clone(v), revokedSessions };
    },
  };
}


/**
 * One shared guard for every vault write (putVault and rotatePasscodeAndVault, both stores).
 * A stored Vault Recovery Kit is never replaced or removed: when the stored record has a recovery
 * slot, the incoming record must carry exactly the same recovery slot(s), every field included
 * (kind, id, recoverySalt, iv, wrappedDek, tag, createdAt). A first kit is accepted only when the
 * stored record has no recovery slot. Returns 'recovery_kit_exists' or null.
 */
function stableJson(value) {
  if (Array.isArray(value)) return '[' + value.map(stableJson).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((k) => JSON.stringify(k) + ':' + stableJson(value[k])).join(',') + '}';
  }
  return JSON.stringify(value === undefined ? null : value);
}
function recoverySlotsOf(record) {
  return ((record && Array.isArray(record.slots)) ? record.slots : []).filter((slot) => slot && slot.kind === 'recovery').map(stableJson).sort();
}
function recoveryKitConflict(currentRecord, incomingRecord) {
  if (!currentRecord) return null;
  const stored = recoverySlotsOf(currentRecord);
  if (!stored.length) return null;
  const incoming = recoverySlotsOf(incomingRecord);
  if (stored.length !== incoming.length || stored.some((slot, i) => slot !== incoming[i])) return 'recovery_kit_exists';
  return null;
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
    contactVerifiedAt: iso(r.contact_verified_at), addressLinkedAt: iso(r.address_linked_at),
    deletedAt: iso(r.deleted_at), deletionReason: r.deletion_reason ?? null };
  for (const f of ACCOUNT_FIELDS) {
    const v = r[COLUMN[f]];
    a[f] = TIME_FIELDS.has(f) ? iso(v) : (f === 'totpLastStep' && v != null ? Number(v) : v ?? null);
  }
  a.failedPasscodeAttempts = Number(r.failed_passcode_attempts || 0);
  a.recoveryCodeHashes = r.recovery_code_hashes || [];
  return a;
}
const sessionFromRow = (r) => (r ? {
  tokenHash: r.token_hash,
  familyId: r.family_id ?? null,
  accountId: r.account_id,
  passcodeOk: r.passcode_ok,
  secondFactorOk: r.second_factor_ok,
  steppedUpAt: iso(r.stepped_up_at),
  passkeySteppedUpAt: iso(r.passkey_stepped_up_at),
  stepUpGrant: r.step_up_grant || null,
  passkeySignIn: Boolean(r.passkey_signin),
  settingsPasscodeAt: iso(r.settings_passcode_at),
  settingsSecondAt: iso(r.settings_second_at),
  deviceJkt: r.device_jkt ?? null,
  devicePublicJwk: r.device_public_jwk ?? null,
  remembered: Boolean(r.remembered),
  webOrigin: Boolean(r.web_origin),
  createdAt: iso(r.created_at),
  signedInAt: iso(r.signed_in_at ?? r.created_at),
  refreshRotated: Boolean(r.refresh_rotated),
  lastSeenAt: iso(r.last_seen_at),
  absoluteExpiresAt: iso(r.absolute_expires_at),
  replacedByHash: r.replaced_by_hash ?? null,
  expiresAt: iso(r.expires_at),
  revokedAt: iso(r.revoked_at),
} : null);
const otpFromRow = (r) => (r ? { id: r.id, accountId: r.account_id, method: r.method, purpose: r.purpose, codeHash: r.code_hash, destinationEnc: r.destination_enc, destinationHash: r.destination_hash, attempts: Number(r.attempts), expiresAt: iso(r.expires_at), consumedAt: iso(r.consumed_at), createdAt: iso(r.created_at) } : null);
const contactCodeFromRow = (r) => (r ? { id: r.id, purpose: r.purpose, role: r.role, method: r.method, accountId: r.account_id ?? null, newAccountId: r.new_account_id ?? null,
  contactHashes: r.contact_hashes, contactHash: r.contact_hash, contactEnc: r.contact_enc, codeHash: r.code_hash, attempts: Number(r.attempts),
  expiresAt: iso(r.expires_at), consumedAt: iso(r.consumed_at), createdAt: iso(r.created_at) } : null);
const walletChallengeFromRow = (r) => (r ? { id: r.id, purpose: r.purpose, accountId: r.account_id ?? null, statement: r.statement, message: r.message,
  ...(r.reverify_account_id ? { reverify: { accountId: r.reverify_account_id, sessionHash: r.reverify_session_hash } } : {}),
  payloadUuid: r.payload_uuid ?? null, secretHash: r.secret_hash ?? null, expiresAt: iso(r.expires_at), createdAt: iso(r.created_at) } : null);
const webauthnChallengeFromRow = (r) => (r ? { id: r.id, accountId: r.account_id, tokenHash: r.session_token_hash, purpose: r.purpose, challengeHash: r.challenge_hash, stepUpGrant: r.step_up_grant || null,
  expiresAt: iso(r.expires_at), createdAt: iso(r.created_at) } : null);
const webauthnCredentialFromRow = (r) => (r ? { credentialId: r.credential_id, accountId: r.account_id, publicKeySpki: r.public_key_spki, algorithm: Number(r.algorithm),
  signCount: Number(r.sign_count), aaguid: r.aaguid ?? null, transports: r.transports || [], backupEligible: r.backup_eligible, backedUp: r.backed_up, label: r.label ?? null,
  createdAt: iso(r.created_at), lastUsedAt: iso(r.last_used_at), revokedAt: iso(r.revoked_at) } : null);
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
    async createWebauthnChallenge(rec) {
      checkWebauthnChallenge(rec);
      await q('INSERT INTO account_webauthn_challenges (id, account_id, session_token_hash, purpose, challenge_hash, expires_at, created_at, step_up_grant) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)',
        [rec.id, rec.accountId ?? null, rec.tokenHash ?? null, rec.purpose, rec.challengeHash, iso(rec.expiresAt), iso(rec.createdAt), rec.stepUpGrant ? JSON.stringify(rec.stepUpGrant) : null]);
    },
    async consumeWebauthnChallenge(id, where, nowMs = Date.now()) {
      for (let attempt = 1; ; attempt += 1) {
        try {
          return await this.consumeWebauthnChallengeOnce(id, where, nowMs);
        } catch (e) {
          // 40P01 deadlock_detected, 40001 serialization_failure: the transaction rolled back and deleted nothing.
          if (attempt >= 3 || !e || !['40P01', '40001'].includes(e.code)) throw e;
        }
      }
    },
    async consumeWebauthnChallengeOnce(id, { accountId = null, tokenHash = null, purpose }, nowMs = Date.now()) {
      if (purpose === 'sign_in') {
        const { rows } = await q(
          "DELETE FROM account_webauthn_challenges WHERE id = $1 AND purpose = 'sign_in' AND account_id IS NULL AND session_token_hash IS NULL RETURNING *",
          [id]);
        const row = rows[0];
        if (!row) return null;
        return Date.parse(iso(row.expires_at)) > nowMs ? webauthnChallengeFromRow(row) : null;
      }
      // The challenge stays bound to the sign-in, not to one token: a remembered device-bound session rotates its
      // token on every unlock refresh, which can happen while the phone's passkey sheet is open.
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        const initial = await client.query(
          'SELECT session_token_hash FROM account_webauthn_challenges WHERE id = $1 AND account_id = $2 AND purpose = $3',
          [id, accountId, purpose]);
        let result = null;
        if (initial.rows[0]) {
          const issuedHash = initial.rows[0].session_token_hash;
          // Lock sessions before the challenge, in the same order as account deletion. Revocation waits until
          // this transaction ends, or this transaction waits for revocation and then sees it.
          const pair = [issuedHash, tokenHash].filter((v) => v != null);
          // Also lock the rest of the sign-in, so the replacement chain is read under the same locks.
          // One statement, ordered by token_hash, takes every lock in that order.
          const families = (await client.query('SELECT DISTINCT family_id FROM account_sessions WHERE token_hash = ANY($1::text[]) AND family_id IS NOT NULL', [pair]))
            .rows.map((row) => row.family_id);
          const locked = await client.query(
            'SELECT * FROM account_sessions WHERE token_hash = ANY($1::text[]) OR (account_id = $2 AND family_id = ANY($3::uuid[])) ORDER BY token_hash FOR SHARE',
            [pair, accountId, families]);
          const byHash = new Map(locked.rows.map((row) => [row.token_hash, sessionFromRow(row)]));
          // Follow the replacement chain from the issuing token, only when another token of the same sign-in
          // presents the challenge. Links come from the locked rows above.
          const chain = new Map();
          const issuedRow = byHash.get(issuedHash);
          const currentRow = byHash.get(tokenHash);
          if (issuedHash !== tokenHash && issuedRow && currentRow && issuedRow.family_id && issuedRow.family_id === currentRow.family_id) {
            const seen = new Set([issuedHash]);
            let next = issuedRow.replaced_by_hash;
            for (let hops = 0; next && next !== tokenHash && !seen.has(next) && hops < WEBAUTHN_ROTATION_CHAIN_MAX; hops += 1) {
              seen.add(next);
              const link = byHash.get(next);
              if (!link) {
                // Not locked with the sign-in: it was added after the lock statement took its snapshot, or the
                // link leaves this sign-in. Lock and read it; a link outside the sign-in is refused below.
                // If this extra lock deadlocks with a concurrent revocation, the transaction is retried.
                const found = await client.query('SELECT * FROM account_sessions WHERE token_hash = $1 FOR SHARE', [next]);
                if (!found.rows[0]) break;
                chain.set(next, sessionFromRow(found.rows[0]));
                next = found.rows[0].replaced_by_hash;
                continue;
              }
              chain.set(next, link);
              next = link.replacedByHash;
            }
          }
          const lookup = (h) => (byHash.has(h) ? byHash.get(h) : chain.get(h) || null);
          const state = webauthnChallengeSessions({ tokenHash: issuedHash }, tokenHash, accountId, issuedRow, currentRow, nowMs, lookup);
          if (state.related) {
            // The first attempt deletes the row (even an expired one), so nothing can retry it.
            const { rows } = await client.query(
              'DELETE FROM account_webauthn_challenges WHERE id = $1 AND account_id = $2 AND purpose = $3 AND session_token_hash = $4 RETURNING *',
              [id, accountId, purpose, issuedHash]);
            const c = webauthnChallengeFromRow(rows[0]);
            if (c && state.valid && Date.parse(c.expiresAt) > nowMs) result = c;
          }
        }
        await client.query('COMMIT');
        return result;
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
    async pruneWebauthnChallenges(beforeMs) { const { rowCount } = await q('DELETE FROM account_webauthn_challenges WHERE expires_at <= $1', [iso(beforeMs)]); return rowCount; },
    async addWebauthnCredential(rec, { maxPerAccount = 10 } = {}, nowMs = Date.now()) {
      checkWebauthnCredential(rec);
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        // Serialize per account (the account row lock) so two parallel registrations cannot pass the cap.
        await client.query('SELECT 1 FROM account_security WHERE account_id = $1 FOR UPDATE', [rec.accountId]);
        const live = await client.query('SELECT count(*)::int AS n FROM account_webauthn_credentials WHERE account_id = $1 AND revoked_at IS NULL', [rec.accountId]);
        if (live.rows[0].n >= maxPerAccount) { await client.query('ROLLBACK'); return { conflict: 'too_many_passkeys' }; }
        const { rows } = await client.query('INSERT INTO account_webauthn_credentials (credential_id, account_id, public_key_spki, algorithm, sign_count, aaguid, transports, backup_eligible, backed_up, label, created_at) '
          + 'VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11) ON CONFLICT (credential_id) DO NOTHING RETURNING *',
          [rec.credentialId, rec.accountId, rec.publicKeySpki, rec.algorithm, rec.signCount, rec.aaguid || null, JSON.stringify(rec.transports || []), Boolean(rec.backupEligible), Boolean(rec.backedUp), rec.label ?? null, iso(nowMs)]);
        if (!rows[0]) { await client.query('ROLLBACK'); return { conflict: 'credential_exists' }; }
        await client.query('COMMIT');
        return { credential: webauthnCredentialFromRow(rows[0]) };
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
    async getWebauthnCredential(credentialId) { const { rows } = await q('SELECT * FROM account_webauthn_credentials WHERE credential_id = $1', [credentialId]); return webauthnCredentialFromRow(rows[0]); },
    async listWebauthnCredentials(accountId) {
      const { rows } = await q('SELECT * FROM account_webauthn_credentials WHERE account_id = $1 AND revoked_at IS NULL ORDER BY created_at', [accountId]);
      return rows.map(webauthnCredentialFromRow);
    },
    async updateWebauthnCounter(credentialId, { accountId, expected, next, backedUp }, nowMs = Date.now()) {
      const { rowCount } = await q('UPDATE account_webauthn_credentials SET sign_count = $4, last_used_at = $5, backed_up = COALESCE($6, backed_up) '
        + 'WHERE credential_id = $1 AND account_id = $2 AND sign_count = $3 AND revoked_at IS NULL', [credentialId, accountId, expected, next, iso(nowMs), typeof backedUp === 'boolean' ? backedUp : null]);
      return rowCount === 1;
    },
    async revokeWebauthnCredential(accountId, credentialId, nowMs = Date.now()) {
      const { rowCount } = await q('UPDATE account_webauthn_credentials SET revoked_at = $3 WHERE credential_id = $1 AND account_id = $2 AND revoked_at IS NULL', [credentialId, accountId, iso(nowMs)]);
      return rowCount === 1;
    },
    async getAccount(role, address) { const { rows } = await q('SELECT * FROM account_security WHERE role = $1 AND address = $2 AND deleted_at IS NULL', [role, address]); return rows[0] ? accountFromRow(rows[0]) : null; },
    async getAccountById(id) { const { rows } = await q('SELECT * FROM account_security WHERE account_id = $1', [id]); return rows[0] ? accountFromRow(rows[0]) : null; },
    async createAccount(rec, nowMs = Date.now()) {
      await q('INSERT INTO account_security (account_id, role, address, created_at, updated_at) VALUES ($1, $2, $3, $4, $4) ON CONFLICT (role, address) DO NOTHING', [rec.id, rec.role, rec.address, iso(nowMs)]);
      return this.getAccount(rec.role, rec.address);
    },
    async getAccountByContact(role, method, contactHash) {
      const { rows } = await q('SELECT * FROM account_security WHERE role = $1 AND contact_method = $2 AND contact_hash = $3 AND deleted_at IS NULL', [role, method, contactHash]);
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
        const { rows } = await q('UPDATE account_security SET address = $2, address_linked_at = $3, updated_at = $3 WHERE account_id = $1 AND address IS NULL AND deleted_at IS NULL RETURNING *', [id, address, iso(nowMs)]);
        return rows[0] ? { account: accountFromRow(rows[0]) } : { conflict: 'already_linked' };
      } catch (e) {
        if (e && e.code === '23505') return { conflict: 'address_unavailable' }; // UNIQUE (role, address)
        throw e;
      }
    },
    async attachContact(id, { contactMethod, contactHash, contactEnc }, nowMs = Date.now()) {
      if (!contactHash || !['email', 'sms'].includes(contactMethod)) throw new Error('attach needs a method and a hash');
      try {
        const { rows } = await q('UPDATE account_security SET contact_method = $2, contact_hash = $3, contact_enc = $4::jsonb, contact_verified_at = $5, updated_at = $5 '
          + 'WHERE account_id = $1 AND contact_hash IS NULL AND deleted_at IS NULL RETURNING *', [id, contactMethod, contactHash, JSON.stringify(contactEnc), iso(nowMs)]);
        if (rows[0]) return { account: accountFromRow(rows[0]) };
      } catch (e) {
        if (e && e.code === '23505') return { conflict: 'contact_unavailable' }; // UNIQUE (role, contact_method, contact_hash)
        throw e;
      }
      const cur = await this.getAccountById(id);
      return { conflict: !cur || cur.deletedAt ? 'account_not_found' : 'contact_already_attached' };
    },
    async createContactCode(rec) {
      checkContactCode(rec);
      await q('INSERT INTO account_contact_codes (id, purpose, role, method, account_id, new_account_id, contact_hashes, contact_hash, contact_enc, code_hash, expires_at, created_at) '
        + 'VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::jsonb, $10, $11, $12)',
        [rec.id, rec.purpose, rec.role, rec.method, rec.accountId || null, rec.newAccountId || null, JSON.stringify(rec.contactHashes), rec.contactHashes[0],
          JSON.stringify(rec.contactEnc), rec.codeHash, iso(rec.expiresAt), iso(rec.createdAt)]);
    },
    async getContactCode(id) { const { rows } = await q('SELECT * FROM account_contact_codes WHERE id = $1', [id]); return contactCodeFromRow(rows[0]); },
    async reserveContactCodeAttempt(id, { purpose, accountId = null, maxAttempts }, nowMs = Date.now()) {
      const { rows } = await q('UPDATE account_contact_codes SET attempts = attempts + 1 WHERE id = $1 AND purpose = $2 AND account_id IS NOT DISTINCT FROM $3::uuid '
        + 'AND consumed_at IS NULL AND attempts < $4 AND expires_at > $5 RETURNING *', [id, purpose, accountId, maxAttempts, iso(nowMs)]);
      return contactCodeFromRow(rows[0]);
    },
    async consumeContactCode(id, nowMs = Date.now()) {
      const { rows } = await q('UPDATE account_contact_codes SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL RETURNING *', [id, iso(nowMs)]);
      return contactCodeFromRow(rows[0]);
    },
    async countContactCodesSince(contactHash, sinceMs) {
      const { rows } = await q('SELECT count(*)::int AS n FROM account_contact_codes WHERE contact_hashes ? $1::text AND created_at >= $2', [contactHash, iso(sinceMs)]);
      return rows[0].n;
    },
    async pruneContactCodes(beforeMs) { const { rowCount } = await q('DELETE FROM account_contact_codes WHERE expires_at < $1', [iso(beforeMs)]); return rowCount; },
    async createWalletChallenge(rec) {
      checkWalletChallenge(rec);
      if (rec.reverify) {
        await q('INSERT INTO account_wallet_challenges (id, purpose, account_id, statement, message, payload_uuid, secret_hash, expires_at, created_at, reverify_account_id, reverify_session_hash) '
          + 'VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11)',
          [rec.id, rec.purpose, rec.accountId || null, JSON.stringify(rec.statement), rec.message, rec.payloadUuid || null, rec.secretHash || null, iso(rec.expiresAt), iso(rec.createdAt),
            rec.reverify.accountId, rec.reverify.sessionHash]);
        return;
      }
      await q('INSERT INTO account_wallet_challenges (id, purpose, account_id, statement, message, payload_uuid, secret_hash, expires_at, created_at) '
        + 'VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9)',
        [rec.id, rec.purpose, rec.accountId || null, JSON.stringify(rec.statement), rec.message, rec.payloadUuid || null, rec.secretHash || null, iso(rec.expiresAt), iso(rec.createdAt)]);
    },
    async getWalletChallenge(id) { const { rows } = await q('SELECT * FROM account_wallet_challenges WHERE id = $1', [id]); return walletChallengeFromRow(rows[0]); },
    async consumeWalletChallenge(id, { purpose, accountId = null }, nowMs = Date.now()) {
      const { rows } = await q('DELETE FROM account_wallet_challenges WHERE id = $1 AND purpose = $2 AND account_id IS NOT DISTINCT FROM $3::uuid AND expires_at > $4 RETURNING *',
        [id, purpose, accountId, iso(nowMs)]);
      return walletChallengeFromRow(rows[0]);
    },
    async pruneWalletChallenges(beforeMs) { const { rowCount } = await q('DELETE FROM account_wallet_challenges WHERE expires_at <= $1', [iso(beforeMs)]); return rowCount; },
    async deleteAccount(accountId, { reason = 'user_request' } = {}, nowMs = Date.now()) {
      if (!DELETION_REASONS.includes(reason)) throw new Error('unknown deletion reason');
      const client = await getPool().connect();
      try {
        await client.query('BEGIN');
        const t = iso(nowMs);
        const cur = await client.query('SELECT * FROM account_security WHERE account_id = $1 AND deleted_at IS NULL FOR UPDATE', [accountId]);
        if (!cur.rows[0]) { await client.query('ROLLBACK'); return null; }
        const before = accountFromRow(cur.rows[0]);
        const s = await client.query('UPDATE account_sessions SET step_up_grant = NULL, revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL', [accountId, t]);
        await client.query("DELETE FROM charity_sessions WHERE account_id = $1 AND auth_method = 'account'", [accountId]);
        const d = await client.query("UPDATE mobile_push_devices SET token_status = 'revoked', status_reason = 'account_deleted', revoked_at = $2 WHERE account_id = $1 AND token_status = 'active'", [accountId, t]);
        await client.query('DELETE FROM account_contact_codes WHERE account_id = $1', [accountId]);
        if (before.contactHash) {
          await client.query('DELETE FROM account_contact_codes WHERE role = $1 AND method = $2 AND contact_hashes ? $3::text', [before.role, before.contactMethod, before.contactHash]);
        }
        await client.query('DELETE FROM account_otp_challenges WHERE account_id = $1', [accountId]);
        await client.query('DELETE FROM account_wallet_challenges WHERE account_id = $1', [accountId]);
        await client.query('DELETE FROM account_webauthn_challenges WHERE account_id = $1', [accountId]);
        await client.query('DELETE FROM account_webauthn_credentials WHERE account_id = $1', [accountId]);
        await client.query('DELETE FROM account_key_vaults WHERE account_id = $1', [accountId]);
        const nulls = ACCOUNT_FIELDS.filter((f) => !['failedPasscodeAttempts', 'recoveryCodeHashes'].includes(f)).map((f) => COLUMN[f] + ' = NULL');
        const { rows } = await client.query('UPDATE account_security SET address = NULL, contact_method = NULL, contact_hash = NULL, contact_enc = NULL, contact_verified_at = NULL, address_linked_at = NULL, '
          + nulls.join(', ') + ", failed_passcode_attempts = 0, recovery_code_hashes = '[]'::jsonb, deleted_at = $2, deletion_reason = $3, updated_at = $2 WHERE account_id = $1 RETURNING *",
          [accountId, t, reason]);
        if (before.address) {
          const deletion = require('./veriproDeletion');
          const members = await deletion.linkedPgMembers(client, before.address);
          for (const id of members) await deletion.deletePgMember(client, id);
        }
        await client.query('COMMIT');
        return { account: accountFromRow(rows[0]), revokedSessions: s.rowCount, revokedDevices: d.rowCount };
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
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
      const createdAt = iso(rec.createdAt ?? Date.now());
      const lastSeenAt = rec.lastSeenAt != null ? iso(rec.lastSeenAt) : createdAt;
      await q(
        'INSERT INTO account_sessions (token_hash, family_id, account_id, passcode_ok, second_factor_ok, device_jkt, device_public_jwk, remembered, web_origin, created_at, last_seen_at, absolute_expires_at, expires_at, signed_in_at, refresh_rotated, passkey_signin) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15, $16)',
        [
          rec.tokenHash,
          rec.familyId || randomUUID(),
          rec.accountId,
          Boolean(rec.passcodeOk),
          Boolean(rec.secondFactorOk),
          rec.deviceJkt || null,
          rec.devicePublicJwk ? JSON.stringify(rec.devicePublicJwk) : null,
          Boolean(rec.remembered),
          Boolean(rec.webOrigin),
          createdAt,
          lastSeenAt,
          rec.absoluteExpiresAt != null ? iso(rec.absoluteExpiresAt) : null,
          iso(rec.expiresAt),
          iso(rec.signedInAt ?? rec.createdAt ?? Date.now()),
          Boolean(rec.refreshRotated),
          Boolean(rec.passkeySignIn),
        ]
      );
    },
    ...(() => {
      const handoffFromRow = (r) => (r ? { previousHash: r.previous_hash, nextHash: r.next_hash, expiresAt: iso(r.expires_at), proof: r.proof, attempts: Number(r.attempts) } : null);
      return handoffOperations(async (initial, fn) => {
        for (let attempt = 0; attempt < 4; attempt++) {
          const client = await getPool().connect();
          try {
            await client.query('BEGIN');
            const related = async () => (await client.query(
              'SELECT * FROM account_session_handoffs WHERE previous_hash = ANY($1::text[]) OR next_hash = ANY($1::text[])', [initial])).rows;
            const before = await related();
            const keys = new Set(initial);
            for (const h of before) { keys.add(h.previous_hash); keys.add(h.next_hash); }
            const ids = [...keys].sort();
            const rows = (await client.query('SELECT * FROM account_sessions WHERE token_hash = ANY($1::text[]) ORDER BY token_hash FOR UPDATE', [ids])).rows;
            const map = new Map(rows.map((r) => [r.token_hash, sessionFromRow(r)]));
            const after = await related();
            const stable = after.every((h) => map.has(h.previous_hash) && map.has(h.next_hash));
            if (!stable) { await client.query('ROLLBACK'); continue; }
            const db = {
              session: async (h) => map.get(h) || null,
              saveSession: async (s) => {
                await client.query('UPDATE account_sessions SET revoked_at = $2, replaced_by_hash = $3, step_up_grant = CASE WHEN $2::timestamptz IS NOT NULL THEN NULL ELSE step_up_grant END WHERE token_hash = $1',
                  [s.tokenHash, s.revokedAt, s.replacedByHash || null]);
              },
              handoff: async (h) => handoffFromRow((await client.query('SELECT * FROM account_session_handoffs WHERE previous_hash = $1', [h])).rows[0]),
              handoffForNext: async (h) => handoffFromRow((await client.query('SELECT * FROM account_session_handoffs WHERE next_hash = $1', [h])).rows[0]),
              saveHandoff: async (h) => {
                await client.query(
                  'INSERT INTO account_session_handoffs (previous_hash, next_hash, expires_at, proof, attempts) VALUES ($1, $2, $3, $4::jsonb, $5) '
                  + 'ON CONFLICT (previous_hash) DO UPDATE SET next_hash = EXCLUDED.next_hash, expires_at = EXCLUDED.expires_at, proof = EXCLUDED.proof, attempts = EXCLUDED.attempts',
                  [h.previousHash, h.nextHash, iso(h.expiresAt), JSON.stringify(h.proof), h.attempts]);
              },
              deleteHandoff: async (h) => { await client.query('DELETE FROM account_session_handoffs WHERE previous_hash = $1', [h]); },
            };
            const result = await fn(db);
            await client.query('COMMIT');
            return result;
          } catch (e) {
            await client.query('ROLLBACK').catch(() => {});
            if (e && (e.code === '40P01' || e.code === '40001') && attempt < 3) continue;
            throw e;
          } finally {
            client.release();
          }
        }
        throw new Error('session_handoff_conflict');
      });
    })(),
    async getExpiredSessionHandoffs(at) {
      const { rows } = await q('SELECT previous_hash FROM account_session_handoffs WHERE expires_at <= $1 LIMIT 1000', [iso(at)]);
      return rows.map((r) => r.previous_hash);
    },
    async getSession(tokenHash) {
      const { rows } = await q(
        'SELECT s.*, ho.expires_at AS handoff_expires_at, ho.proof AS handoff_proof, ho.attempts AS handoff_attempts, ho.next_hash AS handoff_next_hash, hi.previous_hash AS handoff_from '
        + 'FROM account_sessions s LEFT JOIN account_session_handoffs ho ON ho.previous_hash = s.token_hash '
        + 'LEFT JOIN account_session_handoffs hi ON hi.next_hash = s.token_hash WHERE s.token_hash = $1', [tokenHash]);
      const r = rows[0];
      const s = sessionFromRow(r);
      if (s && r.handoff_next_hash) s.handoff = { previousHash: tokenHash, nextHash: r.handoff_next_hash, expiresAt: iso(r.handoff_expires_at), proof: r.handoff_proof, attempts: Number(r.handoff_attempts) };
      if (s && r.handoff_from) s.handoffFrom = r.handoff_from;
      return s;
    },
    async updateSession(tokenHash, patch, { onlyLiveAt = null } = {}) {
      const { rows } = await q(
        'UPDATE account_sessions SET passcode_ok = COALESCE($2, passcode_ok), second_factor_ok = COALESCE($3, second_factor_ok), stepped_up_at = COALESCE($4, stepped_up_at), passkey_stepped_up_at = COALESCE($5, passkey_stepped_up_at), settings_passcode_at = COALESCE($6, settings_passcode_at), settings_second_at = COALESCE($7, settings_second_at), last_seen_at = COALESCE($8, last_seen_at), expires_at = COALESCE($9, expires_at), absolute_expires_at = CASE WHEN $11::boolean IS NOT NULL THEN $10::timestamptz ELSE COALESCE($10, absolute_expires_at) END, remembered = COALESCE($11::boolean, remembered), step_up_grant = CASE WHEN $13::boolean THEN $14::jsonb WHEN $4::timestamptz IS NOT NULL THEN NULL ELSE step_up_grant END WHERE token_hash = $1 AND ($12::timestamptz IS NULL OR (revoked_at IS NULL AND replaced_by_hash IS NULL AND expires_at > $12 AND (absolute_expires_at IS NULL OR absolute_expires_at > $12))) RETURNING *',
        [
          tokenHash,
          patch.passcodeOk ?? null,
          patch.secondFactorOk ?? null,
          patch.steppedUpAt != null ? iso(patch.steppedUpAt) : null,
          patch.passkeySteppedUpAt != null ? iso(patch.passkeySteppedUpAt) : null,
          patch.settingsPasscodeAt != null ? iso(patch.settingsPasscodeAt) : null,
          patch.settingsSecondAt != null ? iso(patch.settingsSecondAt) : null,
          patch.lastSeenAt != null ? iso(patch.lastSeenAt) : null,
          patch.expiresAt != null ? iso(patch.expiresAt) : null,
          patch.absoluteExpiresAt != null ? iso(patch.absoluteExpiresAt) : null,
          patch.remembered != null ? Boolean(patch.remembered) : null,
          onlyLiveAt != null ? iso(onlyLiveAt) : null,
          patch.stepUpGrant !== undefined,
          patch.stepUpGrant ? JSON.stringify(patch.stepUpGrant) : null,
        ]
      );
      return sessionFromRow(rows[0]);
    },
    async touchSession(tokenHash, { lastSeenAt = null, expiresAt = null, webOrigin = null } = {}, nowMs = Date.now()) {
      const t = iso(nowMs);
      const { rows } = await q(
        'UPDATE account_sessions SET last_seen_at = COALESCE($2, last_seen_at), expires_at = COALESCE($3, expires_at), web_origin = CASE WHEN $4 = true THEN true ELSE web_origin END WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $5 AND (absolute_expires_at IS NULL OR absolute_expires_at > $5) RETURNING *',
        [tokenHash, lastSeenAt != null ? iso(lastSeenAt) : null, expiresAt != null ? iso(expiresAt) : null, webOrigin === true, t]
      );
      return sessionFromRow(rows[0]);
    },
    async revokeSession(tokenHash, nowMs = Date.now(), { replacedByHash = null } = {}) {
      await q(
        'UPDATE account_sessions SET step_up_grant = NULL, revoked_at = COALESCE(revoked_at, $2), replaced_by_hash = COALESCE(replaced_by_hash, $3) WHERE token_hash = $1',
        [tokenHash, iso(nowMs), replacedByHash || null]
      );
    },
    async revokeSessionFamily(familyId, nowMs = Date.now()) {
      if (!familyId) return 0;
      const { rowCount } = await q('UPDATE account_sessions SET step_up_grant = NULL, revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL', [familyId, iso(nowMs)]);
      return rowCount;
    },
    async revokeRememberedSessions(accountId, { exceptTokenHash = null } = {}, nowMs = Date.now()) {
      const { rowCount } = await q(
        'UPDATE account_sessions SET step_up_grant = NULL, revoked_at = $3 WHERE account_id = $1 AND remembered = true AND revoked_at IS NULL AND ($2::text IS NULL OR token_hash <> $2::text)',
        [accountId, exceptTokenHash, iso(nowMs)]
      );
      return rowCount;
    },
    async isAccountSessionFamilyLive(accountId, familyId, nowMs = Date.now()) {
      if (!familyId) return false;
      const { rows } = await q(
        'SELECT 1 FROM account_sessions a JOIN account_security s ON s.account_id = a.account_id WHERE a.account_id = $1 AND a.family_id = $2 AND a.revoked_at IS NULL AND s.deleted_at IS NULL AND a.expires_at > $3 AND (a.absolute_expires_at IS NULL OR a.absolute_expires_at > $3) LIMIT 1',
        [accountId, familyId, iso(nowMs)]);
      return rows.length > 0;
    },
    async listAccountSessions(accountId, nowMs = Date.now()) {
      const t = iso(nowMs);
      const { rows } = await q(
        'SELECT * FROM account_sessions WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > $2 AND (absolute_expires_at IS NULL OR absolute_expires_at > $2) ORDER BY created_at DESC',
        [accountId, t]
      );
      return rows.map(sessionFromRow);
    },
    async consumeDeviceProofNonce(jkt, jti, expiresAtMs, nowMs = Date.now()) {
      await q('DELETE FROM account_dpop_nonces WHERE expires_at <= $1', [iso(nowMs)]);
      const { rows } = await q(
        'INSERT INTO account_dpop_nonces (jkt, jti, expires_at) SELECT $1, $2, $3 WHERE (SELECT count(*) FROM account_dpop_nonces WHERE jkt = $1 AND expires_at > $4) < $5 ON CONFLICT (jkt, jti) DO NOTHING RETURNING jti',
        [jkt, jti, iso(expiresAtMs), iso(nowMs), DPOP_NONCE_PER_JKT_CAP]
      );
      return rows.length === 1;
    },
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
    async reservePasscodeAttempt(id, opts = {}, nowMs = Date.now()) {
      const delayStart = Number.isInteger(opts.delayStart) ? opts.delayStart : (Number.isInteger(opts.maxFailures) ? opts.maxFailures : 5);
      const hardLockFailures = Number.isInteger(opts.hardLockFailures) ? opts.hardLockFailures : 10;
      const schedule = Array.isArray(opts.delayScheduleMs) && opts.delayScheduleMs.length > 0
        ? opts.delayScheduleMs
        : [Number.isFinite(opts.lockMs) ? opts.lockMs : 60_000, 5 * 60_000, 15 * 60_000];
      const d0 = schedule[0];
      const d1 = schedule[Math.min(1, schedule.length - 1)];
      const d2 = schedule[Math.min(2, schedule.length - 1)];
      const { rows } = await q(
        'UPDATE account_security SET failed_passcode_attempts = failed_passcode_attempts + 1, '
        + 'locked_until = CASE '
        + 'WHEN failed_passcode_attempts + 1 >= $2 THEN NULL '
        + 'WHEN failed_passcode_attempts + 1 = $3 THEN $4::timestamptz '
        + 'WHEN failed_passcode_attempts + 1 = $3 + 1 THEN $5::timestamptz '
        + 'WHEN failed_passcode_attempts + 1 >= $3 + 2 THEN $6::timestamptz '
        + 'ELSE NULL END, updated_at = $7 '
        + 'WHERE account_id = $1 AND failed_passcode_attempts < $2 AND (locked_until IS NULL OR locked_until <= $7) '
        + 'RETURNING failed_passcode_attempts, locked_until',
        [id, hardLockFailures, delayStart, iso(nowMs + d0), iso(nowMs + d1), iso(nowMs + d2), iso(nowMs)]);
      if (rows[0]) {
        const attempt = Number(rows[0].failed_passcode_attempts);
        return { allowed: true, attempt, lockedUntil: iso(rows[0].locked_until), requiresStepUp: attempt >= hardLockFailures };
      }
      const cur = await this.getAccountById(id);
      const att = cur ? cur.failedPasscodeAttempts : 0;
      return { allowed: false, attempt: att, lockedUntil: att >= hardLockFailures ? null : (cur ? cur.lockedUntil : null), requiresStepUp: att >= hardLockFailures };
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
    async consumeStepUp(tokenHash, steppedUpAt, expectedGrant, nextGrant = null) {
      if (!steppedUpAt) return false;
      // One statement: compare-and-clear, so two parallel requests cannot spend the same check.
      const params = [tokenHash, iso(steppedUpAt)];
      let match = '';
      if (expectedGrant !== undefined) { params.push(expectedGrant ? JSON.stringify(expectedGrant) : null); match = ' AND step_up_grant IS NOT DISTINCT FROM $3::jsonb'; }
      let update = 'stepped_up_at = NULL, step_up_grant = NULL';
      if (nextGrant) { params.push(JSON.stringify(nextGrant)); update = 'step_up_grant = $' + params.length + '::jsonb'; }
      const { rowCount } = await q('UPDATE account_sessions SET ' + update + ' WHERE token_hash = $1 AND revoked_at IS NULL AND stepped_up_at = $2' + match, params);
      return rowCount === 1;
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
      const { rowCount } = await q('UPDATE account_sessions SET step_up_grant = NULL, revoked_at = $3 WHERE account_id = $1 AND revoked_at IS NULL AND ($2::text IS NULL OR token_hash <> $2::text)', [accountId, exceptTokenHash, iso(nowMs)]);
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
        // Revoke sessions before deleting passkey challenges, the same order challenge consumption and
        // account deletion use, so a reset racing a challenge cannot deadlock on the opposite order.
        await client.query('UPDATE account_sessions SET step_up_grant = NULL, revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL', [accountId, t]);
        await client.query('DELETE FROM account_webauthn_challenges WHERE account_id = $1', [accountId]);
        await client.query('DELETE FROM account_webauthn_credentials WHERE account_id = $1', [accountId]);
        await client.query('UPDATE account_otp_challenges SET consumed_at = $2 WHERE account_id = $1 AND consumed_at IS NULL', [accountId, t]);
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
        if (expectedVersion == null) {
          const out = await client.query(
            'INSERT INTO account_key_vaults (account_id, vault_version, key_version, record, created_at, updated_at) VALUES ($1, $2, $3, $4::jsonb, $5, $5) '
            + 'ON CONFLICT (account_id) DO NOTHING RETURNING *',
            [accountId, record.vaultVersion, record.keyVersion, JSON.stringify(record), iso(nowMs)]);
          if (!out.rows[0]) {
            const curRow = await client.query('SELECT vault_version FROM account_key_vaults WHERE account_id = $1', [accountId]);
            await client.query('ROLLBACK');
            return { conflict: 'vault_version_conflict', currentVersion: curRow.rows[0] ? Number(curRow.rows[0].vault_version) : null };
          }
          await client.query('COMMIT');
          return { vault: vaultFromRow(out.rows[0]) };
        }
        const { rows } = await client.query('SELECT * FROM account_key_vaults WHERE account_id = $1 FOR UPDATE', [accountId]);
        const cur = vaultFromRow(rows[0]);
        const curVersion = cur ? cur.vaultVersion : null;
        let conflict = null;
        if (!cur || cur.vaultVersion !== expectedVersion) conflict = 'vault_version_conflict';
        else if (record.vaultVersion !== cur.vaultVersion + 1) conflict = 'vault_version_must_increase';
        else if (record.keyVersion < cur.keyVersion) conflict = 'key_version_must_not_decrease';
        if (!conflict && recoveryKitConflict(cur.record, record)) conflict = 'recovery_kit_exists';
        if (conflict) { await client.query('ROLLBACK'); return { conflict, currentVersion: curVersion }; }
        const out = await client.query(
          'UPDATE account_key_vaults SET vault_version = $2, key_version = $3, record = $4::jsonb, updated_at = $5 WHERE account_id = $1 AND vault_version = $6 RETURNING *',
          [accountId, record.vaultVersion, record.keyVersion, JSON.stringify(record), iso(nowMs), expectedVersion]);
        if (!out.rows[0]) {
          await client.query('ROLLBACK');
          return { conflict: 'vault_version_conflict', currentVersion: curVersion };
        }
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
        const kitConflict = recoveryKitConflict(cur && cur.record, record);
        if (kitConflict) { await client.query('ROLLBACK'); return { conflict: kitConflict, currentVersion: cur.vaultVersion }; }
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
          'UPDATE account_sessions SET step_up_grant = NULL, revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL AND ($3::text IS NULL OR token_hash <> $3::text)',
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
