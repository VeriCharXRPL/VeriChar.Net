'use strict';

/**
 * Single-use, server-issued nonces for the wallet-ownership proof routes.
 *
 * `POST /v1/wallet-proof/challenge` records { nonce, challengeHash, expiresAt } when it
 * issues a challenge. `POST /v1/wallet-proof/verify` accepts a proof only for a nonce this
 * server issued, for that exact challenge, before it expires, and only once: the first
 * valid proof consumes the nonce atomically, and every later attempt is rejected as
 * `nonce_already_used`. A self-built challenge that never came from `/challenge` is
 * rejected as `unknown_nonce`. Each record lives exactly as long as the challenge it
 * belongs to (its `expiresAt`, so the TTL matches the proof validity window) and is
 * pruned after that.
 *
 * Two stores with one interface:
 *   - createMemoryNonceStore(): single-process Map (local dev, tests, one instance).
 *   - createPgNonceStore({ pool }): Postgres table wallet_proof_nonces
 *     (migrations/003_wallet_proof_nonces.sql), safe across several API instances
 *     because consumption is one UPDATE ... WHERE consumed_at IS NULL RETURNING.
 *
 * Interface:
 *   issue({ nonce, challengeHash, expiresAt })        -> Promise<void>
 *   consume({ nonce, challengeHash, nowMs })          -> Promise<{ ok: boolean, reason: string|null }>
 *     reasons: unknown_nonce, challenge_mismatch, nonce_expired, nonce_already_used
 * Only hashes and the random nonce are stored: no EIN, address, key, or signature.
 */

const { Pool } = require('pg');

const NONCE_RE = /^[0-9a-f]{32,128}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const DEFAULT_MAX_ENTRIES = 50_000;

function assertIssueInput({ nonce, challengeHash, expiresAt } = {}) {
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) throw new Error('nonce must be lowercase hex');
  if (typeof challengeHash !== 'string' || !HASH_RE.test(challengeHash)) throw new Error('challengeHash must be SHA-256 hex');
  const expiresAtMs = Date.parse(expiresAt);
  if (!Number.isFinite(expiresAtMs)) throw new Error('expiresAt must be an ISO 8601 timestamp');
  return expiresAtMs;
}

/** In-process store. Expired records are pruned on every call. */
function createMemoryNonceStore({ maxEntries = DEFAULT_MAX_ENTRIES, now = Date.now } = {}) {
  const records = new Map();

  function prune(nowMs) {
    for (const [nonce, record] of records) {
      if (record.expiresAtMs < nowMs) records.delete(nonce);
    }
  }

  return {
    kind: 'memory',
    get size() {
      return records.size;
    },
    async issue(input) {
      const expiresAtMs = assertIssueInput(input);
      prune(now());
      if (records.has(input.nonce)) throw new Error('nonce already issued');
      if (records.size >= maxEntries) throw new Error('nonce store is full');
      records.set(input.nonce, { challengeHash: input.challengeHash, expiresAtMs, consumed: false });
    },
    async consume({ nonce, challengeHash, nowMs = now() } = {}) {
      const record = records.get(nonce);
      if (!record) return { ok: false, reason: 'unknown_nonce' };
      if (record.challengeHash !== challengeHash) return { ok: false, reason: 'challenge_mismatch' };
      if (record.consumed) return { ok: false, reason: 'nonce_already_used' };
      if (nowMs > record.expiresAtMs) {
        records.delete(nonce);
        return { ok: false, reason: 'nonce_expired' };
      }
      record.consumed = true; // synchronous check-and-set: no await between read and write
      prune(nowMs);
      return { ok: true, reason: null };
    },
  };
}

/** Postgres store (same pool settings as applicationStore.js). */
function createPgNonceStore({ pool } = {}) {
  let connectionPool = pool;

  function getPool() {
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not configured.');
    connectionPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
      max: 2,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    return connectionPool;
  }

  return {
    kind: 'postgres',
    async issue(input) {
      const expiresAtMs = assertIssueInput(input);
      const db = getPool();
      await db.query('DELETE FROM wallet_proof_nonces WHERE expires_at < now()');
      await db.query(
        `INSERT INTO wallet_proof_nonces (nonce, challenge_hash, expires_at)
         VALUES ($1, $2, $3)`,
        [input.nonce, input.challengeHash, new Date(expiresAtMs).toISOString()]
      );
    },
    async consume({ nonce, challengeHash, nowMs = Date.now() } = {}) {
      if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) return { ok: false, reason: 'unknown_nonce' };
      const db = getPool();
      const at = new Date(nowMs).toISOString();
      const { rows } = await db.query(
        `UPDATE wallet_proof_nonces SET consumed_at = $3
         WHERE nonce = $1 AND challenge_hash = $2 AND consumed_at IS NULL AND expires_at >= $3
         RETURNING nonce`,
        [nonce, challengeHash, at]
      );
      if (rows.length === 1) return { ok: true, reason: null };
      const existing = await db.query(
        'SELECT challenge_hash, consumed_at, expires_at FROM wallet_proof_nonces WHERE nonce = $1',
        [nonce]
      );
      const record = existing.rows[0];
      if (!record) return { ok: false, reason: 'unknown_nonce' };
      if (record.challenge_hash !== challengeHash) return { ok: false, reason: 'challenge_mismatch' };
      if (record.consumed_at) return { ok: false, reason: 'nonce_already_used' };
      return { ok: false, reason: 'nonce_expired' };
    },
  };
}

/** Postgres when DATABASE_URL is set (production), otherwise in-memory. */
function createDefaultNonceStore(env = process.env) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgNonceStore() : createMemoryNonceStore();
}

module.exports = {
  createMemoryNonceStore,
  createPgNonceStore,
  createDefaultNonceStore,
};
