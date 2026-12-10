'use strict';

/**
 * Storage for the donor side (Testnet): donor gift requests, each with the release lock the
 * donor's own device made (migrations 008 and 009). Memory (tests, local) and Postgres with
 * one interface.
 *
 * Holds public data only: PREIMAGE-SHA-256 conditions, public XRPL addresses, amounts, tags,
 * ledger hashes, and each gift's release kit as the donor's device sent it: a sealed
 * envelope (AES-256-GCM; useless without the sealing key) and two key shares, each
 * encrypted to one independent oracle's public key (readable only with that oracle's
 * private key). Never a preimage, fulfillment, sealing key, or readable share.
 *
 * Rules both stores enforce:
 * - a condition is used by at most one gift request, ever, and never one that the retired
 *   release condition pool issued or that an already linked escrow carries (once a
 *   fulfillment is revealed by an EscrowFinish, any other escrow with that condition
 *   could be finished by anyone);
 * - while a request for a need is started and not expired, no second request for that
 *   need can start (two donors must not lock gifts for the same need at once).
 * The stage 5 release condition pool is retired: nothing is handed out from it any more.
 * Requests already made with a pool condition keep working.
 */

const { Pool } = require('pg');

const iso = (v) => (v == null ? null : new Date(v).toISOString());
const clone = (v) => (v == null ? v : JSON.parse(JSON.stringify(v)));

function requestFromRow(r) {
  return {
    id: r.id,
    needId: r.need_id,
    condition: r.condition,
    destination: r.destination,
    destinationTag: Number(r.destination_tag),
    amountDrops: String(r.amount_drops),
    cancelAfter: Number(r.cancel_after),
    method: r.method,
    donorAccount: r.donor_account || null,
    payloadUuid: r.payload_uuid || null,
    status: r.status,
    createTxHash: r.create_tx_hash || null,
    escrowId: r.escrow_id || null,
    lastLedgerSequence: r.last_ledger_sequence == null ? null : Number(r.last_ledger_sequence),
    createdAt: iso(r.created_at),
    expiresAt: iso(r.expires_at),
    linkedAt: iso(r.linked_at),
    conditionSource: r.condition_source || 'release_pool',
  };
}

function kitFromRow(r) {
  return {
    giftId: r.id,
    needId: r.need_id,
    condition: r.condition,
    conditionSource: r.condition_source,
    destination: r.destination,
    destinationTag: Number(r.destination_tag),
    amountDrops: String(r.amount_drops),
    status: r.status,
    escrowId: r.escrow_id || null,
    createTxHash: r.create_tx_hash || null,
    createdAt: iso(r.created_at),
    sealedEnvelope: r.sealed_envelope || null,
    oracleShares: r.oracle_shares || null,
  };
}

function createMemoryDonorStore({ now = Date.now, poolConditions = [], linkedConditions = async () => [] } = {}) {
  // poolConditions: conditions the retired pool issued (tests use it to stand for history).
  const pool = new Set(poolConditions);
  const requests = new Map();
  const strip = ({ sealedEnvelope, oracleShares, ...out }) => clone(out);
  return {
    async conditionPoolStatus() {
      const assigned = [...requests.values()].filter((r) => r.conditionSource === 'release_pool').length;
      return { retired: true, total: pool.size, assigned, available: 0 };
    },
    async startRequest(record, nowMs = now()) {
      for (const r of requests.values()) {
        if (r.needId === record.needId && r.status === 'started' && Date.parse(r.expiresAt) > nowMs) return { conflict: 'need_reserved' };
      }
      const used = [...requests.values()].some((r) => r.condition === record.condition)
        || pool.has(record.condition) || (await linkedConditions()).includes(record.condition);
      if (used) return { conflict: 'condition_already_used' };
      const stored = {
        ...clone(record), conditionSource: 'donor_device', status: 'started', payloadUuid: null, createTxHash: null, escrowId: null,
        createdAt: iso(nowMs), expiresAt: iso(record.expiresAt), linkedAt: null,
      };
      requests.set(record.id, stored);
      return strip(stored);
    },
    async setPayload(id, payloadUuid) {
      const r = requests.get(id);
      if (r) r.payloadUuid = payloadUuid;
    },
    async getRequest(id) {
      const r = requests.get(id);
      return r ? strip(r) : null;
    },
    async getReleaseKit(condition) {
      const r = [...requests.values()].find((x) => x.condition === condition);
      if (!r || r.conditionSource !== 'donor_device') return null;
      return clone({
        giftId: r.id, needId: r.needId, condition: r.condition, conditionSource: r.conditionSource, destination: r.destination,
        destinationTag: r.destinationTag, amountDrops: String(r.amountDrops), status: r.status, escrowId: r.escrowId,
        createTxHash: r.createTxHash, createdAt: r.createdAt, sealedEnvelope: r.sealedEnvelope, oracleShares: r.oracleShares,
      });
    },
    async markLinked(id, { escrowId, createTxHash, donorAccount }, nowMs = now()) {
      const r = requests.get(id);
      if (!r || r.status !== 'started') return null;
      Object.assign(r, { status: 'linked', escrowId, createTxHash, donorAccount: donorAccount || r.donorAccount, linkedAt: iso(nowMs) });
      return strip(r);
    },
    async listRequestsByAccount(account) {
      return [...requests.values()].filter((r) => r.donorAccount === account)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, 100).map(strip);
    },
  };
}

function createPgDonorStore({ pool } = {}) {
  let connectionPool = pool;
  function getPool() {
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not configured.');
    connectionPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
      max: 3,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    return connectionPool;
  }
  async function inTransaction(fn) {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* the original error matters */ }
      throw error;
    } finally {
      client.release();
    }
  }
  return {
    async conditionPoolStatus() {
      const { rows } = await getPool().query(
        'SELECT count(*)::int AS total, count(assigned_gift_id)::int AS assigned FROM release_conditions'
      );
      return { retired: true, total: rows[0].total, assigned: rows[0].assigned, available: 0 };
    },
    async startRequest(record, nowMs = Date.now()) {
      try {
        return await inTransaction(async (client) => {
          // Serialize starts per need, then check the reservation.
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`donor_gift:${record.needId}`]);
          const held = await client.query(
            `SELECT 1 FROM donor_gift_requests WHERE need_id = $1 AND status = 'started' AND expires_at > $2 LIMIT 1`,
            [record.needId, iso(nowMs)]
          );
          if (held.rows[0]) return { conflict: 'need_reserved' };
          const { rows } = await client.query(
            `INSERT INTO donor_gift_requests (id, need_id, condition, condition_source, sealed_envelope, oracle_shares,
               destination, destination_tag, amount_drops, cancel_after, method, donor_account, status, created_at, expires_at,
               last_ledger_sequence)
             VALUES ($1, $2, $3, 'donor_device', $4::jsonb, $5::jsonb, $6, $7, $8, $9, $10, $11, 'started', $12, $13, $14)
             RETURNING *`,
            [record.id, record.needId, record.condition, JSON.stringify(record.sealedEnvelope), JSON.stringify(record.oracleShares),
              record.destination, record.destinationTag, record.amountDrops, record.cancelAfter,
              record.method, record.donorAccount || null, iso(nowMs), iso(record.expiresAt), record.lastLedgerSequence ?? null]
          );
          return requestFromRow(rows[0]);
        });
      } catch (error) {
        // UNIQUE (condition), or the condition-once trigger (migration 009).
        if (error && error.code === '23505') return { conflict: 'condition_already_used' };
        throw error;
      }
    },
    async getReleaseKit(condition) {
      const { rows } = await getPool().query(
        "SELECT * FROM donor_gift_requests WHERE condition = $1 AND condition_source = 'donor_device'", [condition]
      );
      return rows[0] ? kitFromRow(rows[0]) : null;
    },
    async setPayload(id, payloadUuid) {
      await getPool().query('UPDATE donor_gift_requests SET payload_uuid = $2 WHERE id = $1', [id, payloadUuid]);
    },
    async getRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM donor_gift_requests WHERE id = $1', [id]);
      return rows[0] ? requestFromRow(rows[0]) : null;
    },
    async markLinked(id, { escrowId, createTxHash, donorAccount }, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        `UPDATE donor_gift_requests SET status = 'linked', escrow_id = $2, create_tx_hash = $3,
           donor_account = COALESCE($4, donor_account), linked_at = $5
         WHERE id = $1 AND status = 'started' RETURNING *`,
        [id, escrowId, createTxHash, donorAccount || null, iso(nowMs)]
      );
      return rows[0] ? requestFromRow(rows[0]) : null;
    },
    async listRequestsByAccount(account) {
      const { rows } = await getPool().query(
        'SELECT * FROM donor_gift_requests WHERE donor_account = $1 ORDER BY created_at DESC LIMIT 100', [account]
      );
      return rows.map(requestFromRow);
    },
  };
}

function createDefaultDonorStore(env = process.env) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgDonorStore() : createMemoryDonorStore();
}

module.exports = { createMemoryDonorStore, createPgDonorStore, createDefaultDonorStore };
