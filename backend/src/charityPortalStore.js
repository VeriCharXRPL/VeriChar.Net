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
 *   createSession({ tokenHash, applicationId, address, expiresAt, authMethod })   -> Promise<void>
 *   getSession(tokenHash, nowMs)              -> Promise<{ applicationId, address, expiresAt, authMethod }|null>
 *   revokeSession(tokenHash, nowMs)           -> Promise<boolean>
 *   listNeedsForCharity(applicationId)        -> Promise<NeedRecord[]>
 *   createNeed(record, actor, { maxOpen, maxDrafts, draft, nowMs }) -> Promise<NeedRecord|{ limit: true }>
 *   updateNeed(id, applicationId, fields, actor, nowMs, { statuses }) -> Promise<NeedRecord|null|{ conflict, status }>
 *   withdrawNeed(id, applicationId, actor, nowMs)       -> Promise<NeedRecord|null|{ conflict, status }>
 *   publishNeed(id, applicationId, actor, { maxOpen, nowMs }) -> Promise<NeedRecord|null|{ conflict, status }|{ limit: true }>
 *   listPublicNeeds({ nowMs, charityId })     -> Promise<Array<NeedRecord & { charity }>>
 *   createXamanRequest(record) / getXamanRequest(id) / finishXamanRequest(id, outcome, nowMs) -> boolean
 *   countEmailCodes(emailHash, sinceMs) / createEmailCode(record) / attemptEmailCode(emailHash, nowMs, maxAttempts)
 *   consumeEmailCode(id, nowMs) -> boolean
 * `actor` is the session's XRPL account (string) or { account, method } where method is
 * 'wallet' or 'email'; it is written to the append-only need event log.
 * Drafts are private: never in listPublicNeeds and not counted toward the open-need cap.
 * A need is public only while it is open and unexpired AND its charity application is
 * verified with an approved public directory listing.
 */

const { Pool } = require('pg');
const { allocateDestinationTag, isDestinationTag, toClassicAddress } = require('./charityPortal');

const TAG_ATTEMPTS = 32;

const NEED_COLUMNS = `id, application_id, status, item, quantity, unit_price_drops::text AS unit_price_drops,
  total_drops::text AS total_drops, amount_usd_cents::text AS amount_usd_cents, currency, vendor_name, vendor_address, vendor_destination_tag,
  claimed_by_member_id, claimed_at,
  destination_tag, destination_tag_source, destination_tag_assigned_at, description, listing_expires_at, cancel_after_days, created_at, updated_at, withdrawn_at, published_at,
  shipping_tier, shipping_cutoff_seconds`;

const NEED_COLUMNS_N = NEED_COLUMNS.split(',').map((c) => `n.${c.trim()}`).join(', ');

const iso = (value) => (value == null ? null : new Date(value).toISOString());

/**
 * The charity as a public listing shows it. walletAddress is the verified charity's linked
 * XRPL account in classic form (H2 follow-up): the donor's browser checks that the need's
 * charity release key was signed by exactly this account before it encrypts anything.
 * null when the application has no valid linked account (giving to its needs is paused).
 */
function publicCharity(id, name, account) {
  return { id, name, account: account || null, walletAddress: toClassicAddress(account) };
}

function needFromRow(row) {
  return {
    id: row.id,
    applicationId: row.application_id,
    status: row.status,
    item: row.item,
    quantity: Number(row.quantity),
    unitPriceDrops: String(row.unit_price_drops),
    totalDrops: String(row.total_drops),
    amountUsdCents: row.amount_usd_cents == null ? null : Number(row.amount_usd_cents),
    currency: row.currency,
    vendorName: row.vendor_name || null,
    vendorAddress: row.vendor_address || null,
    vendorDestinationTag: row.vendor_destination_tag == null ? null : Number(row.vendor_destination_tag),
    claimedByMemberId: row.claimed_by_member_id || null,
    claimedAt: iso(row.claimed_at),
    destinationTag: Number(row.destination_tag),
    destinationTagSource: row.destination_tag_source,
    destinationTagAssignedAt: iso(row.destination_tag_assigned_at),
    description: row.description,
    listingExpiresAt: iso(row.listing_expires_at),
    cancelAfterDays: Number(row.cancel_after_days),
    // Shipping tier snapshot (migration 028); null on older needs -> domestic_express in the app.
    shippingTier: row.shipping_tier || null,
    shippingCutoffSeconds: row.shipping_cutoff_seconds == null ? null : Number(row.shipping_cutoff_seconds),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
    withdrawnAt: iso(row.withdrawn_at),
    publishedAt: iso(row.published_at),
  };
}

function actorOf(actor) {
  if (actor && typeof actor === 'object') return { account: actor.account, method: actor.method === 'email' ? 'email' : actor.method === 'account' ? 'account' : 'wallet' };
  return { account: actor, method: 'wallet' };
}

function xamanRequestFromRow(row) {
  return {
    id: row.id,
    secretHash: row.secret_hash,
    payloadUuid: row.payload_uuid,
    nonce: row.nonce,
    messageHash: row.message_hash,
    issuedAt: iso(row.issued_at),
    ein: { data: row.ein_data, nonce: row.ein_nonce, authTag: row.ein_auth_tag },
    expiresAt: iso(row.expires_at),
    consumedAt: iso(row.consumed_at),
    outcome: row.outcome || null,
  };
}

// The destination tag is never editable: it is the need's stable identity on the ledger.
const EDITABLE = ['item', 'quantity', 'unitPriceDrops', 'totalDrops', 'amountUsdCents', 'currency', 'vendorName',
  'vendorAddress', 'description', 'listingExpiresAt', 'cancelAfterDays',
  'shippingTier', 'shippingCutoffSeconds'];

/**
 * @param {{ resolveCharity?: (id: string) => Promise<{ status: string, public_listing: boolean,
 *   public_name: string, public_summary?: string, xrpl_account?: string }|null>, now?: () => number }} opts
 */
function createMemoryCharityPortalStore({ resolveCharity = async () => null, now = Date.now, allocateTag = allocateDestinationTag } = {}) {
  const sessions = new Map();
  const needs = new Map();
  const events = [];
  const xamanRequests = new Map();
  const emailCodes = new Map();
  const clone = (r) => ({ ...r });

  function isOpen(record, nowMs) {
    return record.status === 'open' && Date.parse(record.listingExpiresAt) > nowMs;
  }

  return {
    kind: 'memory',
    async createSession({ tokenHash, applicationId, address, expiresAt, authMethod = 'wallet' }) {
      const nowMs = now();
      for (const [hash, s] of sessions) if (Date.parse(s.expiresAt) < nowMs) sessions.delete(hash);
      if (sessions.has(tokenHash)) throw new Error('session already exists');
      if (!['wallet', 'email'].includes(authMethod)) throw new Error('invalid auth method');
      sessions.set(tokenHash, { applicationId, address, expiresAt: iso(expiresAt), revokedAt: null, authMethod });
    },
    async getSession(tokenHash, nowMs = now()) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt || Date.parse(s.expiresAt) <= nowMs) return null;
      return { applicationId: s.applicationId, address: s.address, expiresAt: s.expiresAt, authMethod: s.authMethod };
    },
    async revokeSession(tokenHash, nowMs = now()) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt) return false;
      s.revokedAt = iso(nowMs);
      return true;
    },
    async getNeed(id) {
      const n = needs.get(id);
      return n ? clone(n) : null;
    },
    /** Non-draft needs (any status) paying this vendor this amount: the legacy-match ambiguity check. */
    async listNeedsByVendorAmount(vendorAddress, totalDrops) {
      return [...needs.values()]
        .filter((n) => n.vendorAddress === vendorAddress && String(n.totalDrops) === String(totalDrops) && n.status !== 'draft')
        .slice(0, 50).map(clone);
    },
    async claimNeed(id, { vendorName, vendorAddress, claimedByMemberId = null }, actor, nowMs = now()) {
      const { account, method } = actorOf(actor);
      const existing = needs.get(id);
      if (!existing) return null;
      if (existing.vendorAddress) {
        return { conflict: 'need_already_claimed', vendorAddress: existing.vendorAddress, claimedByMemberId: existing.claimedByMemberId || null };
      }
      if (existing.status !== 'open') return { conflict: 'need_not_open', status: existing.status };
      if (Date.parse(existing.listingExpiresAt) <= nowMs) return { conflict: 'need_expired', status: 'expired' };
      const at = iso(nowMs);
      existing.vendorName = vendorName;
      existing.vendorAddress = vendorAddress;
      existing.claimedByMemberId = claimedByMemberId || null;
      existing.claimedAt = at;
      existing.updatedAt = at;
      events.push({ needId: id, action: 'claimed', actor: account, method, at });
      return clone(existing);
    },
    async listNeedsForCharity(applicationId) {
      return [...needs.values()]
        .filter((n) => n.applicationId === applicationId)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map(clone);
    },
    async listAllNeedsForCharity(applicationId) {
      return this.listNeedsForCharity(applicationId);
    },
    async createNeed(record, actor, { maxOpen, maxDrafts, draft = false, nowMs = now() } = {}) {
      const { account, method } = actorOf(actor);
      const mine = [...needs.values()].filter((n) => n.applicationId === record.applicationId);
      if (draft) {
        if (Number.isInteger(maxDrafts) && mine.filter((n) => n.status === 'draft').length >= maxDrafts) return { limit: true };
      } else if (Number.isInteger(maxOpen) && mine.filter((n) => isOpen(n, nowMs)).length >= maxOpen) {
        return { limit: true };
      }
      const at = iso(nowMs);
      const used = new Set([...needs.values()].map((n) => n.destinationTag));
      let destinationTag = null;
      for (let i = 0; i < TAG_ATTEMPTS && destinationTag === null; i += 1) {
        const candidate = allocateTag();
        if (isDestinationTag(candidate) && !used.has(candidate)) destinationTag = candidate;
      }
      if (destinationTag === null) throw new Error('could not allocate a destination tag');
      const stored = {
        vendorDestinationTag: null,
        amountUsdCents: null,
        claimedByMemberId: null,
        claimedAt: null,
        ...record,
        vendorName: record.vendorName || null,
        vendorAddress: record.vendorAddress || null,
        destinationTag,
        destinationTagSource: 'assigned',
        destinationTagAssignedAt: at,
        status: draft ? 'draft' : 'open', createdAt: at, updatedAt: at, withdrawnAt: null, publishedAt: draft ? null : at,
      };
      needs.set(record.id, stored);
      events.push({ needId: record.id, action: 'created', actor: account, method, at });
      return clone(stored);
    },
    async updateNeed(id, applicationId, fields, actor, nowMs = now(), { statuses = ['open', 'draft'] } = {}) {
      const { account, method } = actorOf(actor);
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (!statuses.includes(n.status)) return { conflict: true, status: n.status };
      if (n.status === 'open' && !isOpen(n, nowMs)) return { conflict: true, status: 'expired' };
      for (const key of EDITABLE) if (Object.hasOwn(fields, key)) n[key] = fields[key];
      n.updatedAt = iso(nowMs);
      events.push({ needId: id, action: 'updated', actor: account, method, at: n.updatedAt });
      return clone(n);
    },
    async withdrawNeed(id, applicationId, actor, nowMs = now()) {
      const { account, method } = actorOf(actor);
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (n.status !== 'open' && n.status !== 'draft') return { conflict: true, status: n.status };
      n.status = 'withdrawn';
      n.withdrawnAt = iso(nowMs);
      n.updatedAt = n.withdrawnAt;
      events.push({ needId: id, action: 'withdrawn', actor: account, method, at: n.withdrawnAt });
      return clone(n);
    },
    async publishNeed(id, applicationId, actor, { maxOpen, nowMs = now() } = {}) {
      const { account, method } = actorOf(actor);
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (n.status !== 'draft') return { conflict: true, status: n.status };
      if (Date.parse(n.listingExpiresAt) <= nowMs) return { conflict: true, status: 'expired' };
      const open = [...needs.values()].filter((x) => x.applicationId === applicationId && isOpen(x, nowMs));
      if (Number.isInteger(maxOpen) && open.length >= maxOpen) return { limit: true };
      n.status = 'open';
      n.publishedAt = iso(nowMs);
      n.updatedAt = n.publishedAt;
      events.push({ needId: id, action: 'published', actor: account, method, at: n.publishedAt });
      return clone(n);
    },
    async createXamanRequest(record) {
      if (xamanRequests.has(record.id)) throw new Error('request already exists');
      const nowMs = now();
      for (const [key, r] of xamanRequests) if (Date.parse(r.expiresAt) < nowMs - 86_400_000) xamanRequests.delete(key);
      xamanRequests.set(record.id, { ...record, expiresAt: iso(record.expiresAt), issuedAt: iso(record.issuedAt), consumedAt: null, outcome: null });
    },
    async getXamanRequest(id) {
      const r = xamanRequests.get(id);
      return r ? { ...r } : null;
    },
    async finishXamanRequest(id, outcome, nowMs = now()) {
      const r = xamanRequests.get(id);
      if (!r || r.consumedAt) return false;
      r.consumedAt = iso(nowMs);
      r.outcome = outcome;
      return true;
    },
    async countEmailCodes(emailHash, sinceMs) {
      return [...emailCodes.values()].filter((c) => c.emailHash === emailHash && Date.parse(c.createdAt) > sinceMs).length;
    },
    async createEmailCode(record) {
      const nowMs = now();
      for (const c of emailCodes.values()) if (c.emailHash === record.emailHash && !c.consumedAt) c.consumedAt = iso(nowMs);
      for (const [key, c] of emailCodes) if (Date.parse(c.expiresAt) < nowMs - 86_400_000) emailCodes.delete(key);
      emailCodes.set(record.id, { ...record, expiresAt: iso(record.expiresAt), createdAt: iso(record.createdAt ?? nowMs), attempts: 0, consumedAt: null });
    },
    /** Counts one try against the newest live code and returns it, or null. */
    async attemptEmailCode(emailHash, nowMs, maxAttempts) {
      const live = [...emailCodes.values()]
        .filter((c) => c.emailHash === emailHash && !c.consumedAt && Date.parse(c.expiresAt) > nowMs)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
      if (!live || live.attempts >= maxAttempts) return null;
      live.attempts += 1;
      return { id: live.id, applicationId: live.applicationId, codeHash: live.codeHash, attempts: live.attempts };
    },
    async consumeEmailCode(id, nowMs = now()) {
      const c = emailCodes.get(id);
      if (!c || c.consumedAt) return false;
      c.consumedAt = iso(nowMs);
      return true;
    },
    async listPublicNeeds({ nowMs = now(), charityId = null } = {}) {
      const out = [];
      for (const n of needs.values()) {
        if (!isOpen(n, nowMs) || (charityId && n.applicationId !== charityId)) continue;
        const charity = await resolveCharity(n.applicationId);
        if (!charity || charity.kind !== 'charity' || charity.status !== 'verified' || charity.public_listing !== true || charity.flagged_at) continue;
        out.push({ ...clone(n), charity: publicCharity(n.applicationId, charity.public_name, charity.xrpl_account) });
      }
      return out.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
    },
    /** Test helper: the append-only event log. */
    events: () => events.map(clone),
    /** Test helper: model a need created before tags existed (migration 008 backfill). */
    markLegacy(id, { destinationTagSource = 'backfilled', destinationTagAssignedAt, vendorDestinationTag = null } = {}) {
      const n = needs.get(id);
      if (!n) return null;
      Object.assign(n, { destinationTagSource, destinationTagAssignedAt: iso(destinationTagAssignedAt), vendorDestinationTag });
      return clone(n);
    },
  };
}

/** Postgres store (same pool settings as applicationStore.js). */
function createPgCharityPortalStore({ pool, allocateTag = allocateDestinationTag } = {}) {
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
    async createSession({ tokenHash, applicationId, address, expiresAt, authMethod = 'wallet' }) {
      const db = getPool();
      await db.query('DELETE FROM charity_sessions WHERE expires_at < now() - interval \'1 day\'');
      await db.query(
        `INSERT INTO charity_sessions (token_hash, application_id, xrpl_account, expires_at, auth_method)
         VALUES ($1, $2, $3, $4, $5)`,
        [tokenHash, applicationId, address, iso(expiresAt), authMethod]
      );
    },
    async getSession(tokenHash, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        `SELECT application_id, xrpl_account, expires_at, auth_method FROM charity_sessions
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2`,
        [tokenHash, iso(nowMs)]
      );
      if (!rows[0]) return null;
      return {
        applicationId: rows[0].application_id,
        address: rows[0].xrpl_account,
        expiresAt: iso(rows[0].expires_at),
        authMethod: rows[0].auth_method,
      };
    },
    async revokeSession(tokenHash, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL',
        [tokenHash, iso(nowMs)]
      );
      return rowCount === 1;
    },
    async listNeedsByVendorAmount(vendorAddress, totalDrops) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs
         WHERE vendor_address = $1 AND total_drops = $2 AND status <> 'draft' LIMIT 50`,
        [vendorAddress, String(totalDrops)]
      );
      return rows.map(needFromRow);
    },
    async getNeed(id) {
      const { rows } = await getPool().query(`SELECT ${NEED_COLUMNS} FROM charity_needs WHERE id = $1`, [id]);
      return rows[0] ? needFromRow(rows[0]) : null;
    },
    async listNeedsForCharity(applicationId) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs WHERE application_id = $1 ORDER BY created_at DESC LIMIT 200`,
        [applicationId]
      );
      return rows.map(needFromRow);
    },
    /** Every need of this charity, without the 200-row listing cap. */
    async listAllNeedsForCharity(applicationId) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs WHERE application_id = $1 ORDER BY created_at DESC, id`,
        [applicationId]
      );
      return rows.map(needFromRow);
    },
    async createNeed(record, actor, { maxOpen, maxDrafts, draft = false, nowMs = Date.now() } = {}) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        // Serialize creates per charity so the open-need cap cannot be raced.
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`charity_needs:${record.applicationId}`]);
        if (draft && Number.isInteger(maxDrafts)) {
          const { rows } = await client.query(
            'SELECT count(*)::int AS n FROM charity_needs WHERE application_id = $1 AND status = \'draft\'',
            [record.applicationId]
          );
          if (rows[0].n >= maxDrafts) return { limit: true };
        } else if (!draft && Number.isInteger(maxOpen)) {
          const { rows } = await client.query(
            `SELECT count(*)::int AS n FROM charity_needs
             WHERE application_id = $1 AND status = 'open' AND listing_expires_at > $2`,
            [record.applicationId, iso(nowMs)]
          );
          if (rows[0].n >= maxOpen) return { limit: true };
        }
        const at = iso(nowMs);
        // One global lock for tag allocation (same key as migration 008's backfill), then
        // pick random candidates until one is unused; the unique index is the backstop.
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['charity_needs:destination_tag']);
        let destinationTag = null;
        for (let i = 0; i < TAG_ATTEMPTS && destinationTag === null; i += 1) {
          const candidate = allocateTag();
          if (!isDestinationTag(candidate)) continue;
          const taken = await client.query('SELECT 1 FROM charity_needs WHERE destination_tag = $1', [candidate]);
          if (!taken.rows[0]) destinationTag = candidate;
        }
        if (destinationTag === null) throw new Error('could not allocate a destination tag');
        const { rows } = await client.query(
          `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops,
             currency, vendor_name, vendor_address, description,
             listing_expires_at, cancel_after_days, created_at, updated_at, status, published_at,
             destination_tag, destination_tag_source, destination_tag_assigned_at, amount_usd_cents,
             shipping_tier, shipping_cutoff_seconds)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13, $14,
             CASE WHEN $14 = 'open' THEN $13::timestamptz END, $15, 'assigned', $13, $16, $17, $18)
           RETURNING ${NEED_COLUMNS}`,
          [record.id, record.applicationId, record.item, record.quantity, record.unitPriceDrops,
            record.totalDrops, record.currency, record.vendorName || null, record.vendorAddress || null,
            record.description, record.listingExpiresAt,
            record.cancelAfterDays, at, draft ? 'draft' : 'open', destinationTag, record.amountUsdCents ?? null,
            record.shippingTier ?? null, record.shippingCutoffSeconds ?? null]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'created', $2, $3, $4)`,
          [record.id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async updateNeed(id, applicationId, fields, actor, nowMs = Date.now(), { statuses = ['open', 'draft'] } = {}) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        const selected = await client.query(
          'SELECT status, listing_expires_at FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        const current = selected.rows[0];
        if (!statuses.includes(current.status)) return { conflict: true, status: current.status };
        if (current.status === 'open' && new Date(current.listing_expires_at).getTime() <= nowMs) {
          return { conflict: true, status: 'expired' };
        }
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET item = $3, quantity = $4, unit_price_drops = $5, total_drops = $6,
             currency = $7, vendor_name = $8, vendor_address = $9,
             description = $10, listing_expires_at = $11, cancel_after_days = $12, updated_at = $13, amount_usd_cents = $14,
             shipping_tier = $15, shipping_cutoff_seconds = $16
           WHERE id = $1 AND application_id = $2
           RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, fields.item, fields.quantity, fields.unitPriceDrops, fields.totalDrops,
            fields.currency, fields.vendorName || null, fields.vendorAddress || null,
            fields.description, fields.listingExpiresAt, fields.cancelAfterDays, at, fields.amountUsdCents ?? null,
            fields.shippingTier ?? null, fields.shippingCutoffSeconds ?? null]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'updated', $2, $3, $4)`,
          [id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async claimNeed(id, { vendorName, vendorAddress, claimedByMemberId = null }, actor, nowMs = Date.now()) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        const at = iso(nowMs);
        const updated = await client.query(
          `UPDATE charity_needs
              SET vendor_name = $2,
                  vendor_address = $3,
                  claimed_by_member_id = $4,
                  claimed_at = $5,
                  updated_at = $5
            WHERE id = $1
              AND status = 'open'
              AND vendor_address IS NULL
              AND listing_expires_at > $5
            RETURNING ${NEED_COLUMNS}`,
          [id, vendorName, vendorAddress, claimedByMemberId || null, at]
        );
        if (updated.rows[0]) {
          await client.query(
            `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
             VALUES ($1, 'claimed', $2, $3, $4)`,
            [id, account, method, at]
          );
          return needFromRow(updated.rows[0]);
        }
        const existing = await client.query(
          'SELECT status, vendor_address, claimed_by_member_id, listing_expires_at FROM charity_needs WHERE id = $1',
          [id]
        );
        if (!existing.rows[0]) return null;
        const row = existing.rows[0];
        if (row.vendor_address) {
          return { conflict: 'need_already_claimed', vendorAddress: row.vendor_address, claimedByMemberId: row.claimed_by_member_id || null };
        }
        if (row.status !== 'open') return { conflict: 'need_not_open', status: row.status };
        if (new Date(row.listing_expires_at).getTime() <= nowMs) return { conflict: 'need_expired', status: 'expired' };
        return { conflict: 'need_not_open', status: row.status };
      });
    },
    async withdrawNeed(id, applicationId, actor, nowMs = Date.now()) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        const selected = await client.query(
          'SELECT status FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        if (!['open', 'draft'].includes(selected.rows[0].status)) return { conflict: true, status: selected.rows[0].status };
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET status = 'withdrawn', withdrawn_at = $3, updated_at = $3
           WHERE id = $1 AND application_id = $2 RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, at]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'withdrawn', $2, $3, $4)`,
          [id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async publishNeed(id, applicationId, actor, { maxOpen, nowMs = Date.now() } = {}) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`charity_needs:${applicationId}`]);
        const selected = await client.query(
          'SELECT status, listing_expires_at FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        if (selected.rows[0].status !== 'draft') return { conflict: true, status: selected.rows[0].status };
        if (new Date(selected.rows[0].listing_expires_at).getTime() <= nowMs) return { conflict: true, status: 'expired' };
        if (Number.isInteger(maxOpen)) {
          const { rows } = await client.query(
            `SELECT count(*)::int AS n FROM charity_needs
             WHERE application_id = $1 AND status = 'open' AND listing_expires_at > $2`,
            [applicationId, iso(nowMs)]
          );
          if (rows[0].n >= maxOpen) return { limit: true };
        }
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET status = 'open', published_at = $3, updated_at = $3
           WHERE id = $1 AND application_id = $2 RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, at]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'published', $2, $3, $4)`,
          [id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async createXamanRequest(record) {
      const db = getPool();
      await db.query('DELETE FROM charity_xaman_requests WHERE expires_at < now() - interval \'1 day\'');
      await db.query(
        `INSERT INTO charity_xaman_requests (id, secret_hash, payload_uuid, nonce, message_hash, issued_at,
           ein_data, ein_nonce, ein_auth_tag, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [record.id, record.secretHash, record.payloadUuid, record.nonce, record.messageHash, iso(record.issuedAt),
          record.ein.data, record.ein.nonce, record.ein.authTag, iso(record.expiresAt)]
      );
    },
    async getXamanRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM charity_xaman_requests WHERE id = $1', [id]);
      return rows[0] ? xamanRequestFromRow(rows[0]) : null;
    },
    async finishXamanRequest(id, outcome, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_xaman_requests SET consumed_at = $2, outcome = $3 WHERE id = $1 AND consumed_at IS NULL',
        [id, iso(nowMs), outcome]
      );
      return rowCount === 1;
    },
    async countEmailCodes(emailHash, sinceMs) {
      const { rows } = await getPool().query(
        'SELECT count(*)::int AS n FROM charity_email_codes WHERE email_hash = $1 AND created_at > $2',
        [emailHash, iso(sinceMs)]
      );
      return rows[0].n;
    },
    async createEmailCode(record) {
      return inTransaction(async (client) => {
        await client.query('DELETE FROM charity_email_codes WHERE expires_at < now() - interval \'1 day\'');
        // Only the newest code for an email works.
        await client.query(
          'UPDATE charity_email_codes SET consumed_at = now() WHERE email_hash = $1 AND consumed_at IS NULL',
          [record.emailHash]
        );
        await client.query(
          `INSERT INTO charity_email_codes (id, email_hash, application_id, code_hash, created_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [record.id, record.emailHash, record.applicationId, record.codeHash, iso(record.createdAt ?? Date.now()), iso(record.expiresAt)]
        );
      });
    },
    async attemptEmailCode(emailHash, nowMs, maxAttempts) {
      const { rows } = await getPool().query(
        `UPDATE charity_email_codes SET attempts = attempts + 1
         WHERE id = (
           SELECT id FROM charity_email_codes
           WHERE email_hash = $1 AND consumed_at IS NULL AND expires_at > $2 AND attempts < $3
           ORDER BY created_at DESC LIMIT 1
           FOR UPDATE
         )
         RETURNING id, application_id, code_hash, attempts`,
        [emailHash, iso(nowMs), maxAttempts]
      );
      if (!rows[0]) return null;
      return { id: rows[0].id, applicationId: rows[0].application_id, codeHash: rows[0].code_hash, attempts: rows[0].attempts };
    },
    async consumeEmailCode(id, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_email_codes SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL',
        [id, iso(nowMs)]
      );
      return rowCount === 1;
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
        charity: publicCharity(row.application_id, row.charity_name, row.charity_account),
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
