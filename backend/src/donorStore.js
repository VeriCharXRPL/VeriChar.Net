'use strict';

/**
 * Storage for the donor side (Testnet): the release condition pool and donor gift
 * requests. Memory (tests, local) and Postgres (migration 008) with one interface.
 *
 * Holds public data only: PREIMAGE-SHA-256 conditions (never fulfillments), public XRPL
 * addresses, amounts, tags, and ledger hashes.
 *
 * Rules both stores enforce:
 * - a release condition is handed to at most one gift request, ever (once a fulfillment
 *   is revealed by an EscrowFinish, any other escrow with that condition could be
 *   finished by anyone), so a condition from an expired request is never reused;
 * - while a request for a need is started and not expired, no second request for that
 *   need can start (two donors must not lock gifts for the same need at once).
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
  };
}

function createMemoryDonorStore({ now = Date.now } = {}) {
  const conditions = new Map(); // condition -> { batchId, uploadedBy, uploadedAt, assignedGiftId, assignedAt }
  const requests = new Map();
  return {
    async addConditions(batchId, list, uploadedBy, nowMs = now()) {
      let added = 0;
      for (const c of list) {
        if (conditions.has(c)) continue;
        conditions.set(c, { batchId, uploadedBy, uploadedAt: iso(nowMs), assignedGiftId: null, assignedAt: null });
        added += 1;
      }
      return { added, duplicates: list.length - added };
    },
    async conditionPoolStatus() {
      const all = [...conditions.values()];
      const assigned = all.filter((c) => c.assignedGiftId).length;
      return { total: all.length, assigned, available: all.length - assigned };
    },
    async startRequest(record, nowMs = now()) {
      for (const r of requests.values()) {
        if (r.needId === record.needId && r.status === 'started' && Date.parse(r.expiresAt) > nowMs) return { conflict: 'need_reserved' };
      }
      const free = [...conditions.entries()].find(([, c]) => !c.assignedGiftId);
      if (!free) return { conflict: 'no_release_conditions' };
      const [condition, entry] = free;
      Object.assign(entry, { assignedGiftId: record.id, assignedAt: iso(nowMs) });
      const stored = {
        ...record, condition, status: 'started', payloadUuid: null, createTxHash: null, escrowId: null,
        createdAt: iso(nowMs), expiresAt: iso(record.expiresAt), linkedAt: null,
      };
      requests.set(record.id, stored);
      return clone(stored);
    },
    async setPayload(id, payloadUuid) {
      const r = requests.get(id);
      if (r) r.payloadUuid = payloadUuid;
    },
    async getRequest(id) {
      return clone(requests.get(id) || null);
    },
    async markLinked(id, { escrowId, createTxHash, donorAccount }, nowMs = now()) {
      const r = requests.get(id);
      if (!r || r.status !== 'started') return null;
      Object.assign(r, { status: 'linked', escrowId, createTxHash, donorAccount: donorAccount || r.donorAccount, linkedAt: iso(nowMs) });
      return clone(r);
    },
    async listRequestsByAccount(account) {
      return [...requests.values()].filter((r) => r.donorAccount === account)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, 100).map(clone);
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
    async addConditions(batchId, list, uploadedBy, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        `INSERT INTO release_conditions (condition, batch_id, uploaded_by, uploaded_at)
         SELECT c, $2, $3, $4 FROM unnest($1::text[]) AS c
         ON CONFLICT (condition) DO NOTHING`,
        [list, batchId, uploadedBy, iso(nowMs)]
      );
      return { added: rowCount, duplicates: list.length - rowCount };
    },
    async conditionPoolStatus() {
      const { rows } = await getPool().query(
        `SELECT count(*)::int AS total, count(assigned_gift_id)::int AS assigned FROM release_conditions`
      );
      return { total: rows[0].total, assigned: rows[0].assigned, available: rows[0].total - rows[0].assigned };
    },
    async startRequest(record, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        // Serialize starts per need, then check the reservation.
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`donor_gift:${record.needId}`]);
        const held = await client.query(
          `SELECT 1 FROM donor_gift_requests WHERE need_id = $1 AND status = 'started' AND expires_at > $2 LIMIT 1`,
          [record.needId, iso(nowMs)]
        );
        if (held.rows[0]) return { conflict: 'need_reserved' };
        const free = await client.query(
          `SELECT condition FROM release_conditions WHERE assigned_gift_id IS NULL
           ORDER BY uploaded_at, condition LIMIT 1 FOR UPDATE SKIP LOCKED`
        );
        if (!free.rows[0]) return { conflict: 'no_release_conditions' };
        const { condition } = free.rows[0];
        await client.query(
          'UPDATE release_conditions SET assigned_gift_id = $2, assigned_at = $3 WHERE condition = $1 AND assigned_gift_id IS NULL',
          [condition, record.id, iso(nowMs)]
        );
        const { rows } = await client.query(
          `INSERT INTO donor_gift_requests (id, need_id, condition, destination, destination_tag, amount_drops, cancel_after,
             method, donor_account, status, created_at, expires_at, last_ledger_sequence)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'started', $10, $11, $12) RETURNING *`,
          [record.id, record.needId, condition, record.destination, record.destinationTag, record.amountDrops, record.cancelAfter,
            record.method, record.donorAccount || null, iso(nowMs), iso(record.expiresAt), record.lastLedgerSequence ?? null]
        );
        return requestFromRow(rows[0]);
      });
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
