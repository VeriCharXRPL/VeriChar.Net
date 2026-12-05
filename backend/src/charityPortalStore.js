'use strict';

/**
 * Persistence for the Charity Portal: sessions and itemized needs.
 *
 * Two stores with one interface, following walletProofNonces.js:
 *   - createMemoryCharityPortalStore(): single-process Maps (local dev, tests).
 *   - createPgCharityPortalStore({ pool }): Postgres tables from
 *     migrations/004_charity_portal.sql, safe across several API instances.
 *
 * Interface (records use camelCase; drops are decimal strings):
 *   createSession({ tokenHash, applicationId, address, expiresAt })   -> Promise<void>
 *   getSession(tokenHash, nowMs)              -> Promise<{ applicationId, address, expiresAt }|null>
 *   revokeSession(tokenHash, nowMs)           -> Promise<boolean>
 *   listNeedsForCharity(applicationId)        -> Promise<NeedRecord[]>
 *   createNeed(record, actor, { maxOpen, nowMs }) -> Promise<NeedRecord|{ limit: true }>
 *   updateNeed(id, applicationId, fields, actor, nowMs) -> Promise<NeedRecord|null|{ conflict, status }>
 *   withdrawNeed(id, applicationId, actor, nowMs)       -> Promise<NeedRecord|null|{ conflict, status }>
 *   listPublicNeeds({ nowMs, charityId })     -> Promise<Array<NeedRecord & { charity }>>
 * A need is public only while it is open and unexpired AND its charity application is
 * verified with an approved public directory listing.
 */

const { Pool } = require('pg');

const NEED_COLUMNS = `id, application_id, status, item, quantity, unit_price_drops::text AS unit_price_drops,
  total_drops::text AS total_drops, currency, vendor_name, vendor_address, vendor_destination_tag,
  description, listing_expires_at, cancel_after_days, created_at, updated_at, withdrawn_at`;

const NEED_COLUMNS_N = NEED_COLUMNS.split(',').map((c) => `n.${c.trim()}`).join(', ');

const iso = (value) => (value == null ? null : new Date(value).toISOString());

function needFromRow(row) {
  return {
    id: row.id,
    applicationId: row.application_id,
    status: row.status,
    item: row.item,
    quantity: Number(row.quantity),
    unitPriceDrops: String(row.unit_price_drops),
    totalDrops: String(row.total_drops),
    currency: row.currency,
    vendorName: row.vendor_name,
    vendorAddress: row.vendor_address,
    vendorDestinationTag: row.vendor_destination_tag == null ? null : Number(row.vendor_destination_tag),
    description: row.description,
    listingExpiresAt: iso(row.listing_expires_at),
    cancelAfterDays: Number(row.cancel_after_days),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
    withdrawnAt: iso(row.withdrawn_at),
  };
}

const EDITABLE = ['item', 'quantity', 'unitPriceDrops', 'totalDrops', 'currency', 'vendorName',
  'vendorAddress', 'vendorDestinationTag', 'description', 'listingExpiresAt', 'cancelAfterDays'];

/**
 * @param {{ resolveCharity?: (id: string) => Promise<{ status: string, public_listing: boolean,
 *   public_name: string, public_summary?: string, xrpl_account?: string }|null>, now?: () => number }} opts
 */
function createMemoryCharityPortalStore({ resolveCharity = async () => null, now = Date.now } = {}) {
  const sessions = new Map();
  const needs = new Map();
  const events = [];
  const clone = (r) => ({ ...r });

  function isOpen(record, nowMs) {
    return record.status === 'open' && Date.parse(record.listingExpiresAt) > nowMs;
  }

  return {
    kind: 'memory',
    async createSession({ tokenHash, applicationId, address, expiresAt }) {
      const nowMs = now();
      for (const [hash, s] of sessions) if (Date.parse(s.expiresAt) < nowMs) sessions.delete(hash);
      if (sessions.has(tokenHash)) throw new Error('session already exists');
      sessions.set(tokenHash, { applicationId, address, expiresAt: iso(expiresAt), revokedAt: null });
    },
    async getSession(tokenHash, nowMs = now()) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt || Date.parse(s.expiresAt) <= nowMs) return null;
      return { applicationId: s.applicationId, address: s.address, expiresAt: s.expiresAt };
    },
    async revokeSession(tokenHash, nowMs = now()) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt) return false;
      s.revokedAt = iso(nowMs);
      return true;
    },
    async listNeedsForCharity(applicationId) {
      return [...needs.values()]
        .filter((n) => n.applicationId === applicationId)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map(clone);
    },
    async createNeed(record, actor, { maxOpen, nowMs = now() } = {}) {
      const open = [...needs.values()].filter((n) => n.applicationId === record.applicationId && isOpen(n, nowMs));
      if (Number.isInteger(maxOpen) && open.length >= maxOpen) return { limit: true };
      const at = iso(nowMs);
      const stored = { ...record, status: 'open', createdAt: at, updatedAt: at, withdrawnAt: null };
      needs.set(record.id, stored);
      events.push({ needId: record.id, action: 'created', actor, at });
      return clone(stored);
    },
    async updateNeed(id, applicationId, fields, actor, nowMs = now()) {
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (!isOpen(n, nowMs)) return { conflict: true, status: n.status === 'open' ? 'expired' : n.status };
      for (const key of EDITABLE) if (Object.hasOwn(fields, key)) n[key] = fields[key];
      n.updatedAt = iso(nowMs);
      events.push({ needId: id, action: 'updated', actor, at: n.updatedAt });
      return clone(n);
    },
    async withdrawNeed(id, applicationId, actor, nowMs = now()) {
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (n.status !== 'open') return { conflict: true, status: n.status };
      n.status = 'withdrawn';
      n.withdrawnAt = iso(nowMs);
      n.updatedAt = n.withdrawnAt;
      events.push({ needId: id, action: 'withdrawn', actor, at: n.withdrawnAt });
      return clone(n);
    },
    async listPublicNeeds({ nowMs = now(), charityId = null } = {}) {
      const out = [];
      for (const n of needs.values()) {
        if (!isOpen(n, nowMs) || (charityId && n.applicationId !== charityId)) continue;
        const charity = await resolveCharity(n.applicationId);
        if (!charity || charity.kind !== 'charity' || charity.status !== 'verified' || charity.public_listing !== true || charity.flagged_at) continue;
        out.push({ ...clone(n), charity: { id: n.applicationId, name: charity.public_name, account: charity.xrpl_account || null } });
      }
      return out.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
    },
    /** Test helper: the append-only event log. */
    events: () => events.map(clone),
  };
}

/** Postgres store (same pool settings as applicationStore.js). */
function createPgCharityPortalStore({ pool } = {}) {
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
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        throw new AggregateError([error, rollbackError], 'Charity portal write and rollback both failed.');
      }
      throw error;
    } finally {
      client.release();
    }
  }

  return {
    kind: 'postgres',
    async createSession({ tokenHash, applicationId, address, expiresAt }) {
      const db = getPool();
      await db.query('DELETE FROM charity_sessions WHERE expires_at < now() - interval \'1 day\'');
      await db.query(
        `INSERT INTO charity_sessions (token_hash, application_id, xrpl_account, expires_at)
         VALUES ($1, $2, $3, $4)`,
        [tokenHash, applicationId, address, iso(expiresAt)]
      );
    },
    async getSession(tokenHash, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        `SELECT application_id, xrpl_account, expires_at FROM charity_sessions
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2`,
        [tokenHash, iso(nowMs)]
      );
      if (!rows[0]) return null;
      return { applicationId: rows[0].application_id, address: rows[0].xrpl_account, expiresAt: iso(rows[0].expires_at) };
    },
    async revokeSession(tokenHash, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL',
        [tokenHash, iso(nowMs)]
      );
      return rowCount === 1;
    },
    async listNeedsForCharity(applicationId) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs WHERE application_id = $1 ORDER BY created_at DESC LIMIT 200`,
        [applicationId]
      );
      return rows.map(needFromRow);
    },
    async createNeed(record, actor, { maxOpen, nowMs = Date.now() } = {}) {
      return inTransaction(async (client) => {
        // Serialize creates per charity so the open-need cap cannot be raced.
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`charity_needs:${record.applicationId}`]);
        if (Number.isInteger(maxOpen)) {
          const { rows } = await client.query(
            `SELECT count(*)::int AS n FROM charity_needs
             WHERE application_id = $1 AND status = 'open' AND listing_expires_at > $2`,
            [record.applicationId, iso(nowMs)]
          );
          if (rows[0].n >= maxOpen) return { limit: true };
        }
        const at = iso(nowMs);
        const { rows } = await client.query(
          `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops,
             currency, vendor_name, vendor_address, vendor_destination_tag, description,
             listing_expires_at, cancel_after_days, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)
           RETURNING ${NEED_COLUMNS}`,
          [record.id, record.applicationId, record.item, record.quantity, record.unitPriceDrops,
            record.totalDrops, record.currency, record.vendorName, record.vendorAddress,
            record.vendorDestinationTag, record.description, record.listingExpiresAt,
            record.cancelAfterDays, at]
        );
        await client.query(
          'INSERT INTO charity_need_events (need_id, action, actor_account, created_at) VALUES ($1, \'created\', $2, $3)',
          [record.id, actor, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async updateNeed(id, applicationId, fields, actor, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const selected = await client.query(
          'SELECT status, listing_expires_at FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        const current = selected.rows[0];
        if (current.status !== 'open') return { conflict: true, status: current.status };
        if (new Date(current.listing_expires_at).getTime() <= nowMs) return { conflict: true, status: 'expired' };
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET item = $3, quantity = $4, unit_price_drops = $5, total_drops = $6,
             currency = $7, vendor_name = $8, vendor_address = $9, vendor_destination_tag = $10,
             description = $11, listing_expires_at = $12, cancel_after_days = $13, updated_at = $14
           WHERE id = $1 AND application_id = $2
           RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, fields.item, fields.quantity, fields.unitPriceDrops, fields.totalDrops,
            fields.currency, fields.vendorName, fields.vendorAddress, fields.vendorDestinationTag,
            fields.description, fields.listingExpiresAt, fields.cancelAfterDays, at]
        );
        await client.query(
          'INSERT INTO charity_need_events (need_id, action, actor_account, created_at) VALUES ($1, \'updated\', $2, $3)',
          [id, actor, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async withdrawNeed(id, applicationId, actor, nowMs = Date.now()) {
      return inTransaction(async (client) => {
        const selected = await client.query(
          'SELECT status FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        if (selected.rows[0].status !== 'open') return { conflict: true, status: selected.rows[0].status };
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET status = 'withdrawn', withdrawn_at = $3, updated_at = $3
           WHERE id = $1 AND application_id = $2 RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, at]
        );
        await client.query(
          'INSERT INTO charity_need_events (need_id, action, actor_account, created_at) VALUES ($1, \'withdrawn\', $2, $3)',
          [id, actor, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async listPublicNeeds({ nowMs = Date.now(), charityId = null } = {}) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS_N}, a.public_name AS charity_name, a.xrpl_account AS charity_account
         FROM charity_needs AS n
         JOIN applications AS a ON a.id = n.application_id
         WHERE n.status = 'open' AND n.listing_expires_at > $1
           AND a.kind = 'charity' AND a.status = 'verified' AND a.public_listing = TRUE
           AND a.flagged_at IS NULL
           AND ($2::uuid IS NULL OR n.application_id = $2::uuid)
         ORDER BY n.created_at DESC
         LIMIT 500`,
        [iso(nowMs), charityId]
      );
      return rows.map((row) => ({
        ...needFromRow(row),
        charity: { id: row.application_id, name: row.charity_name, account: row.charity_account },
      }));
    },
  };
}

/** Postgres when DATABASE_URL is set (production), otherwise in-memory. */
function createDefaultCharityPortalStore(env = process.env, { resolveCharity } = {}) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgCharityPortalStore() : createMemoryCharityPortalStore({ resolveCharity });
}

module.exports = {
  createMemoryCharityPortalStore,
  createPgCharityPortalStore,
  createDefaultCharityPortalStore,
  needFromRow,
};
