'use strict';

/**
 * Storage for Vendor Portal v2 (migrations/015_vendor_v2_and_shipping.sql): vendor profiles,
 * one carrier shipment per gift, and the queue of charity delivery notifications.
 * Memory store for tests and local runs; Postgres store for deployments. Same interface:
 * - a carrier "delivered" update and its charity notification are written in ONE step, and the
 *   notification is unique per gift (escrow), so replays and webhook retries queue it once;
 * - "delivered" is final: a later non-delivered scan is refused (conflict), a repeated
 *   "delivered" is idempotent and keeps the first carrier delivery time;
 * - nothing here touches escrows, proofs, or release state: a notification never releases;
 * - one (carrier, tracking number) belongs to ONE gift (migrations/016_shipping_hardening.sql,
 *   now enforced on the keyed blind index by migrations/018_dv_tracking_encryption.sql):
 *   attaching a pair another gift already holds answers { conflict: 'tracking_number_in_use' };
 *   re-attaching the same gift is unchanged;
 * - claimWebhookReplay accepts each signed carrier webhook once inside its replay window.
 *
 * DV shelter privacy (migration 018): tracking numbers are NEVER stored in plaintext. Both stores
 * keep only AES-256-GCM ciphertext (bound to the gift and carrier), a deterministic HMAC-SHA-256
 * blind index for uniqueness and carrier-webhook lookups, and the last four characters for the
 * charity / funder masked display (see shippingTracking.js for the key derivation). The vendor's
 * own view decrypts on read. Keys come from APPLICATION_DATA_KEY:
 *   Key rotation: APPLICATION_DATA_KEY_PREVIOUS (or the previousApplicationDataKey option; null =
 *   none) is a READ-ONLY second key. New writes always use the current key; reads decrypt with the
 *   current key and fall back to the previous one, and the duplicate-parcel check and carrier-webhook
 *   lookup match blind indexes made under either key. resealTrackingNumbers() re-seals rows still
 *   under the previous key so it can be retired. Malformed or equal-to-current previous = throws.
 *   createPgVendorStore({ pool, applicationDataKey }) - applicationDataKey defaults to
 *     process.env.APPLICATION_DATA_KEY, read on first tracking use; missing or malformed = every
 *     tracking read / write throws (fail closed). Profiles and notifications need no key.
 *   createMemoryVendorStore({ now, applicationDataKey }) - same, but with no valid env key it uses
 *     a random per-store key (memory is ephemeral, so nothing is ever lost by that).
 * Legacy rows written before 018 (plaintext tracking_number) are sealed in place by
 * encryptLegacyTrackingNumbers(), which the Postgres store also runs once, automatically, before
 * its first tracking read or write (see docs/VERICHAR_DB_MIGRATION_RUNBOOK.md).
 */

const { Pool } = require('pg');
const { randomBytes, randomUUID } = require('node:crypto');
const {
  MAX_EVENTS,
  ShippingError,
  deriveTrackingKeys,
  normalizeTrackingPair,
  trackingBlindIndex,
  trackingBlindIndexes,
  sealTrackingNumber,
  openTrackingNumber,
  openTrackingNumberWithKeyInfo,
} = require('./shippingTracking');

/** Legacy 016 index on the plaintext column (still guards any not-yet-sealed legacy row). */
const TRACKING_UNIQUE_INDEX = 'delivery_shipping_tracking_carrier_tracking_uidx';
/** 018 index: one (carrier, blind index) per gift, with zero plaintext. */
const TRACKING_BLIND_UNIQUE_INDEX = 'delivery_shipping_tracking_carrier_blind_uidx';
const TRACKING_UNIQUE_INDEXES = new Set([TRACKING_UNIQUE_INDEX, TRACKING_BLIND_UNIQUE_INDEX]);
const MAX_MEMORY_REPLAY_KEYS = 10_000;
const LEGACY_BATCH_SIZE = 200;
const HEX_KEY_RE = /^[a-fA-F0-9]{64}$/;

const iso = (value) => (value == null ? null : new Date(value).toISOString());

function mergeEvents(existing, incoming) {
  const seen = new Set();
  const all = [...(existing || []), ...(incoming || [])].filter((e) => {
    const k = `${e.status}|${e.at}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  all.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
  return all.slice(-MAX_EVENTS);
}

/** Normalize, or null when the pair can never match a stored shipment (bad carrier / number). */
function normalizedOrNull(carrier, trackingNumber) {
  try {
    return normalizeTrackingPair(carrier, trackingNumber);
  } catch (error) {
    if (error instanceof ShippingError) return null;
    throw error;
  }
}

function jsonArray(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') { try { const v = JSON.parse(value); return Array.isArray(v) ? v : []; } catch { return []; } }
  return [];
}

function profileFromRow(r) {
  return {
    catalog: r.catalog || [],
    serviceRadiusMiles: r.service_radius_miles == null ? null : Number(r.service_radius_miles),
    websiteUrl: r.website_url || null,
    preferredPayoutMethod: r.preferred_payout_method,
    // Partner onboarding (migration 032). Rows written before 032 read as a local vendor.
    partnerType: r.partner_type || 'local_vendor',
    coverageScope: r.coverage_scope || 'local',
    defaultShippingTier: r.default_shipping_tier || null,
    businessName: r.business_name || null,
    usdotNumber: r.usdot_number || null,
    mcNumber: r.mc_number || null,
    fulfillmentMode: r.fulfillment_mode || null,
    supportedCarriers: jsonArray(r.supported_carriers),
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

/** Partner columns for a profile write, with the pre-032 defaults for anything missing. */
function partnerColumns(p) {
  return [
    p.partnerType || 'local_vendor',
    p.coverageScope || 'local',
    p.defaultShippingTier || null,
    p.businessName || null,
    p.usdotNumber || null,
    p.mcNumber || null,
    p.fulfillmentMode || null,
    JSON.stringify(Array.isArray(p.supportedCarriers) ? p.supportedCarriers : []),
  ];
}

function freightOf(input) {
  const f = input && typeof input === 'object' ? input : {};
  return {
    billOfLadingLast4: f.billOfLadingLast4 || null,
    liftgateRequired: typeof f.liftgateRequired === 'boolean' ? f.liftgateRequired : null,
    palletCount: Number.isInteger(f.palletCount) ? f.palletCount : null,
  };
}

function notificationFromRow(r) {
  return {
    id: r.id,
    escrowId: r.escrow_id,
    needId: r.need_id,
    shipmentId: r.shipment_id,
    carrier: r.carrier,
    carrierDeliveredAt: iso(r.carrier_delivered_at),
    state: r.state,
    queuedAt: iso(r.queued_at),
    seenAt: iso(r.seen_at),
  };
}

function createMemoryVendorStore({ now = Date.now, applicationDataKey, previousApplicationDataKey } = {}) {
  let keyInput = applicationDataKey;
  if (keyInput === undefined) {
    const envKey = process.env.APPLICATION_DATA_KEY;
    keyInput = typeof envKey === 'string' && HEX_KEY_RE.test(envKey) ? envKey : randomBytes(32);
  }
  const keys = deriveTrackingKeys(keyInput, previousApplicationDataKey);
  const profiles = new Map();
  const shipments = new Map(); // by escrowId; sealed records only (no plaintext tracking number)
  const notifications = new Map(); // by escrowId
  const replays = new Map(); // replay key -> expiry (ms); bounded and pruned on every claim
  const clone = (v) => (v == null ? null : JSON.parse(JSON.stringify(v)));
  const sameCarrier = (a, b) => a.toLowerCase() === b.toLowerCase();

  /** Sealed memory record -> the shipment shape (decrypted for the caller, like the Postgres store). */
  function toShipment(rec) {
    if (!rec) return null;
    return {
      id: rec.id,
      escrowId: rec.escrowId,
      needId: rec.needId,
      vendorAddress: rec.vendorAddress,
      carrier: rec.carrier,
      trackingNumber: openTrackingNumber(keys, {
        escrowId: rec.escrowId,
        carrier: rec.carrier,
        ciphertext: rec.sealed.ciphertext,
        nonce: rec.sealed.nonce,
        authTag: rec.sealed.authTag,
      }),
      trackingLast4: rec.trackingLast4,
      status: rec.status,
      carrierDeliveredAt: rec.carrierDeliveredAt,
      events: clone(rec.events),
      lastSource: rec.lastSource,
      lastCheckedAt: rec.lastCheckedAt,
      attachedAt: rec.attachedAt,
      updatedAt: rec.updatedAt,
      delayedInTransit: rec.delayedInTransit === true,
      delayReason: rec.delayReason || null,
      delayTrackingUpdate: rec.delayTrackingUpdate || null,
      delayCarrierNote: rec.delayCarrierNote || null,
      delayedAt: rec.delayedAt || null,
      delayUpdatedAt: rec.delayUpdatedAt || null,
      ...freightOf(rec),
    };
  }

  return {
    kind: 'memory',
    async getProfile(address) { return clone(profiles.get(address)); },
    // Memory store: tests may seed the vendor names charities listed for an address.
    vendorNamesByAddress: new Map(),
    async listVendorNamesForAddress(address) { return [...(this.vendorNamesByAddress.get(address) || [])]; },
    async saveProfile(address, p, nowMs = now()) {
      const prev = profiles.get(address);
      const stored = { ...p, createdAt: prev ? prev.createdAt : iso(nowMs), updatedAt: iso(nowMs) };
      profiles.set(address, stored);
      return clone(stored);
    },
    async getShipment(escrowId) { return toShipment(shipments.get(escrowId)); },
    async listShipmentsForEscrows(ids) {
      const set = new Set(ids);
      return [...shipments.values()].filter((s) => set.has(s.escrowId)).map(toShipment);
    },
    async findShipmentsByTracking(carrier, trackingNumber) {
      const p = normalizedOrNull(carrier, trackingNumber);
      if (!p) return [];
      const blind = trackingBlindIndexes(keys, p.carrier, p.trackingNumber);
      return [...shipments.values()].filter((s) => sameCarrier(s.carrier, p.carrier) && blind.includes(s.trackingBlindIndex)).map(toShipment);
    },
    async claimWebhookReplay(key, { nowMs = now(), ttlMs } = {}) {
      for (const [k, expiresAt] of replays) if (expiresAt <= nowMs) replays.delete(k);
      if (replays.has(key)) return 'replay';
      if (replays.size >= MAX_MEMORY_REPLAY_KEYS) return 'full';
      replays.set(key, nowMs + ttlMs);
      return 'claimed';
    },
    async attachShipment({ escrowId, needId, vendorAddress, carrier, trackingNumber, freight }, nowMs = now()) {
      const prev = shipments.get(escrowId);
      if (prev && prev.status === 'delivered') return { conflict: 'shipment_already_delivered' };
      const sealed = sealTrackingNumber(keys, { escrowId, carrier, trackingNumber });
      const candidates = trackingBlindIndexes(keys, sealed.carrier, sealed.trackingNumber);
      const claimed = [...shipments.values()].some((o) => o.escrowId !== escrowId
        && sameCarrier(o.carrier, sealed.carrier) && candidates.includes(o.trackingBlindIndex));
      if (claimed) return { conflict: 'tracking_number_in_use' };
      const rec = {
        id: prev ? prev.id : randomUUID(), escrowId, needId, vendorAddress, carrier: sealed.carrier,
        sealed: { ciphertext: sealed.ciphertext, nonce: sealed.nonce, authTag: sealed.authTag },
        trackingBlindIndex: sealed.blindIndex, trackingLast4: sealed.last4,
        status: 'pending', carrierDeliveredAt: null, events: [], lastSource: 'vendor_attach', lastCheckedAt: null,
        attachedAt: iso(nowMs), updatedAt: iso(nowMs),
        ...freightOf(freight),
      };
      shipments.set(escrowId, rec);
      return { shipment: toShipment(rec) };
    },
    async recordCarrierUpdate(escrowId, { status, deliveredAt, events, source }, nowMs = now()) {
      const s = shipments.get(escrowId);
      if (!s) return null;
      if (s.status === 'delivered' && status !== 'delivered') return { conflict: 'shipment_already_delivered', shipment: toShipment(s) };
      s.events = mergeEvents(s.events, events);
      s.lastSource = source;
      s.lastCheckedAt = iso(nowMs);
      s.updatedAt = iso(nowMs);
      if (s.status !== 'delivered') {
        s.status = status;
        s.carrierDeliveredAt = status === 'delivered' ? iso(deliveredAt) : null;
      }
      let queuedNow = false;
      if (s.status === 'delivered' && !notifications.has(escrowId)) {
        notifications.set(escrowId, {
          id: randomUUID(), escrowId, needId: s.needId, shipmentId: s.id, carrier: s.carrier,
          carrierDeliveredAt: s.carrierDeliveredAt, state: 'queued', queuedAt: iso(nowMs), seenAt: null,
        });
        queuedNow = true;
      }
      return { shipment: toShipment(s), notification: clone(notifications.get(escrowId) || null), queuedNow };
    },
    /**
     * Vendor flag: this attached shipment is delayed in transit. Keeps the first delayedAt and
     * records the latest update time. Never changes the carrier status.
     */
    async markShipmentDelayed(escrowId, { reason, trackingUpdate = null, carrierNote = null }, nowMs = now()) {
      const s = shipments.get(escrowId);
      if (!s) return null;
      if (s.status === 'delivered') return { conflict: 'shipment_already_delivered', shipment: toShipment(s) };
      s.delayedInTransit = true;
      s.delayReason = reason;
      s.delayTrackingUpdate = trackingUpdate;
      s.delayCarrierNote = carrierNote;
      s.delayedAt = s.delayedAt || iso(nowMs);
      s.delayUpdatedAt = iso(nowMs);
      return { shipment: toShipment(s), firstFlag: s.delayedAt === s.delayUpdatedAt };
    },
    /** Memory has no legacy plaintext rows; present for interface parity with the Postgres store. */
    async encryptLegacyTrackingNumbers() { return { sealed: 0 }; },
    /** Re-seal every record still under the previous key with the current key (rotation sweep). */
    async resealTrackingNumbers() {
      let resealed = 0;
      let scanned = 0;
      for (const rec of shipments.values()) {
        scanned += 1;
        const opened = openTrackingNumberWithKeyInfo(keys, { escrowId: rec.escrowId, carrier: rec.carrier, ...rec.sealed });
        if (!opened.usedPrevious) continue;
        const s = sealTrackingNumber(keys, { escrowId: rec.escrowId, carrier: rec.carrier, trackingNumber: opened.trackingNumber });
        rec.sealed = { ciphertext: s.ciphertext, nonce: s.nonce, authTag: s.authTag };
        rec.trackingBlindIndex = s.blindIndex;
        resealed += 1;
      }
      return { resealed, scanned };
    },
    async listNotificationsForNeeds(needIds) {
      const set = new Set(needIds);
      return [...notifications.values()].filter((n) => set.has(n.needId))
        .sort((a, b) => (a.queuedAt < b.queuedAt ? 1 : -1)).map(clone);
    },
    async markNotificationSeen(id, needIds, nowMs = now()) {
      const n = [...notifications.values()].find((x) => x.id === id && needIds.includes(x.needId));
      if (!n) return null;
      if (n.state !== 'seen') { n.state = 'seen'; n.seenAt = iso(nowMs); }
      return clone(n);
    },
  };
}

function createPgVendorStore({ pool, applicationDataKey, previousApplicationDataKey } = {}) {
  let connectionPool = pool;
  let keys = null;
  let legacySealed = null; // memoized promise: legacy plaintext rows sealed once per store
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
  /** Tracking keys, derived on first use. No valid APPLICATION_DATA_KEY = throw (fail closed). */
  function getKeys() {
    if (!keys) keys = deriveTrackingKeys(applicationDataKey !== undefined ? applicationDataKey : process.env.APPLICATION_DATA_KEY, previousApplicationDataKey);
    return keys;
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
        throw new AggregateError([error, rollbackError], 'Vendor write and rollback both failed.');
      }
      throw error;
    } finally {
      client.release();
    }
  }

  function shipmentFromRow(r) {
    let trackingNumber;
    if (r.tracking_ciphertext) {
      trackingNumber = openTrackingNumber(getKeys(), {
        escrowId: r.escrow_id,
        carrier: r.carrier,
        ciphertext: r.tracking_ciphertext,
        nonce: r.tracking_nonce,
        authTag: r.tracking_auth_tag,
      });
    } else {
      // A legacy pre-018 row that has not been sealed yet (sealed on the store's first tracking use).
      trackingNumber = r.tracking_number;
    }
    return {
      id: r.id,
      escrowId: r.escrow_id,
      needId: r.need_id,
      vendorAddress: r.vendor_address,
      carrier: r.carrier,
      trackingNumber,
      trackingLast4: r.tracking_last4 || (typeof trackingNumber === 'string' ? trackingNumber.slice(-4) : null),
      status: r.status,
      carrierDeliveredAt: iso(r.carrier_delivered_at),
      events: r.carrier_events || [],
      lastSource: r.last_source,
      lastCheckedAt: iso(r.last_checked_at),
      attachedAt: iso(r.attached_at),
      updatedAt: iso(r.updated_at),
      delayedInTransit: r.delayed_in_transit === true,
      delayReason: r.delay_reason || null,
      delayTrackingUpdate: r.delay_tracking_update || null,
      delayCarrierNote: r.delay_carrier_note || null,
      delayedAt: iso(r.delayed_at),
      delayUpdatedAt: iso(r.delay_updated_at),
      billOfLadingLast4: r.bill_of_lading_last4 || null,
      liftgateRequired: typeof r.liftgate_required === 'boolean' ? r.liftgate_required : null,
      palletCount: r.pallet_count == null ? null : Number(r.pallet_count),
    };
  }

  /**
   * Seal every legacy plaintext tracking_number in place (ciphertext + blind index + last4, then
   * tracking_number = NULL), in batches, each batch in its own transaction with row locks
   * (FOR UPDATE SKIP LOCKED, so several API instances can run it at once). Idempotent.
   * @returns {Promise<{ sealed: number }>}
   */
  async function encryptLegacyTrackingNumbers({ batchSize = LEGACY_BATCH_SIZE } = {}) {
    const k = getKeys();
    let sealed = 0;
    for (;;) {
      const n = await inTransaction(async (client) => {
        const { rows } = await client.query(
          `SELECT id, escrow_id, carrier, tracking_number FROM delivery_shipping_tracking
           WHERE tracking_number IS NOT NULL ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`,
          [batchSize]
        );
        for (const r of rows) {
          const s = sealTrackingNumber(k, { escrowId: r.escrow_id, carrier: r.carrier, trackingNumber: r.tracking_number });
          await client.query(
            `UPDATE delivery_shipping_tracking SET carrier = $2, tracking_number = NULL, tracking_ciphertext = $3, tracking_nonce = $4,
               tracking_auth_tag = $5, tracking_blind_index = $6, tracking_last4 = $7
             WHERE id = $1 AND tracking_number IS NOT NULL`,
            [r.id, s.carrier, s.ciphertext, s.nonce, s.authTag, s.blindIndex, s.last4]
          );
        }
        return rows.length;
      });
      sealed += n;
      if (n < batchSize) break;
    }
    return { sealed };
  }

  /**
   * Key-rotation sweep: re-seal every row still readable only under APPLICATION_DATA_KEY_PREVIOUS
   * (new ciphertext + blind index under the current key), in batches, each in its own transaction
   * with row locks (several API instances may run it at once). Idempotent. A row that opens under
   * neither key throws (nothing is changed for it). Once it reports zero remaining, the previous key
   * can be removed from the environment. No-op without a previous key.
   * @returns {Promise<{ resealed: number, scanned: number }>}
   */
  async function resealTrackingNumbers({ batchSize = LEGACY_BATCH_SIZE } = {}) {
    await ensureLegacySealed();
    const k = getKeys();
    if (!k.previous) return { resealed: 0, scanned: 0 };
    let resealed = 0;
    let scanned = 0;
    let lastId = '';
    for (;;) {
      const { rows } = await inTransaction(async (client) => {
        const batch = await client.query(
          `SELECT id, escrow_id, carrier, tracking_ciphertext, tracking_nonce, tracking_auth_tag FROM delivery_shipping_tracking
           WHERE tracking_ciphertext IS NOT NULL AND id::text > $2 ORDER BY id::text LIMIT $1 FOR UPDATE SKIP LOCKED`,
          [batchSize, lastId]
        );
        for (const r of batch.rows) {
          const opened = openTrackingNumberWithKeyInfo(k, {
            escrowId: r.escrow_id, carrier: r.carrier, ciphertext: r.tracking_ciphertext, nonce: r.tracking_nonce, authTag: r.tracking_auth_tag,
          });
          if (!opened.usedPrevious) continue;
          const s = sealTrackingNumber(k, { escrowId: r.escrow_id, carrier: r.carrier, trackingNumber: opened.trackingNumber });
          await client.query(
            `UPDATE delivery_shipping_tracking SET tracking_ciphertext = $2, tracking_nonce = $3, tracking_auth_tag = $4, tracking_blind_index = $5
             WHERE id = $1`,
            [r.id, s.ciphertext, s.nonce, s.authTag, s.blindIndex]
          );
          resealed += 1;
        }
        return batch;
      });
      scanned += rows.length;
      if (rows.length < batchSize) break;
      lastId = String(rows[rows.length - 1].id);
    }
    return { resealed, scanned };
  }

  async function ensureLegacySealed() {
    getKeys(); // fail closed before touching anything
    if (!legacySealed) {
      legacySealed = encryptLegacyTrackingNumbers().catch((error) => {
        legacySealed = null; // retry on the next call
        throw error;
      });
    }
    return legacySealed;
  }

  return {
    kind: 'postgres',
    /** Vendor names charities listed for this payout address (for the SAM.gov name screen). */
    async listVendorNamesForAddress(address) {
      const { rows } = await getPool().query(
        `SELECT DISTINCT vendor_name FROM charity_needs WHERE vendor_address = $1 AND vendor_name IS NOT NULL
         ORDER BY vendor_name LIMIT 10`,
        [address]
      );
      return rows.map((r) => r.vendor_name).filter((n) => typeof n === 'string' && n.trim());
    },
    async getProfile(address) {
      const { rows } = await getPool().query('SELECT * FROM vendor_profiles WHERE vendor_address = $1', [address]);
      return rows[0] ? profileFromRow(rows[0]) : null;
    },
    async saveProfile(address, p, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        `INSERT INTO vendor_profiles (vendor_address, catalog, service_radius_miles, website_url, preferred_payout_method,
           partner_type, coverage_scope, default_shipping_tier, business_name, usdot_number, mc_number, fulfillment_mode,
           supported_carriers, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $7, $8, $9, $10, $11, $12, $13, $14::jsonb, $6, $6)
         ON CONFLICT (vendor_address) DO UPDATE SET catalog = EXCLUDED.catalog, service_radius_miles = EXCLUDED.service_radius_miles,
           website_url = EXCLUDED.website_url, preferred_payout_method = EXCLUDED.preferred_payout_method,
           partner_type = EXCLUDED.partner_type, coverage_scope = EXCLUDED.coverage_scope,
           default_shipping_tier = EXCLUDED.default_shipping_tier, business_name = EXCLUDED.business_name,
           usdot_number = EXCLUDED.usdot_number, mc_number = EXCLUDED.mc_number, fulfillment_mode = EXCLUDED.fulfillment_mode,
           supported_carriers = EXCLUDED.supported_carriers, updated_at = EXCLUDED.updated_at
         RETURNING *`,
        [address, JSON.stringify(p.catalog), p.serviceRadiusMiles, p.websiteUrl, p.preferredPayoutMethod, iso(nowMs), ...partnerColumns(p)]
      );
      return profileFromRow(rows[0]);
    },
    async getShipment(escrowId) {
      await ensureLegacySealed();
      const { rows } = await getPool().query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = $1', [escrowId]);
      return rows[0] ? shipmentFromRow(rows[0]) : null;
    },
    async listShipmentsForEscrows(ids) {
      if (!ids.length) return [];
      await ensureLegacySealed();
      const { rows } = await getPool().query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = ANY($1::uuid[])', [ids]);
      return rows.map(shipmentFromRow);
    },
    async claimWebhookReplay(key, { nowMs = Date.now(), ttlMs } = {}) {
      const pool = getPool();
      await pool.query('DELETE FROM carrier_webhook_replays WHERE expires_at <= $1', [iso(nowMs)]);
      const { rows } = await pool.query(
        'INSERT INTO carrier_webhook_replays (replay_key, seen_at, expires_at) VALUES ($1, $2, $3) ON CONFLICT (replay_key) DO NOTHING RETURNING replay_key',
        [key, iso(nowMs), iso(nowMs + ttlMs)]
      );
      return rows.length === 1 ? 'claimed' : 'replay';
    },
    async findShipmentsByTracking(carrier, trackingNumber) {
      await ensureLegacySealed();
      const p = normalizedOrNull(carrier, trackingNumber);
      if (!p) return [];
      const { rows } = await getPool().query(
        'SELECT * FROM delivery_shipping_tracking WHERE lower(carrier) = $1 AND tracking_blind_index = ANY($2::text[]) ORDER BY attached_at LIMIT 50',
        [p.carrier, trackingBlindIndexes(getKeys(), p.carrier, p.trackingNumber)]
      );
      return rows.map(shipmentFromRow);
    },
    async attachShipment({ escrowId, needId, vendorAddress, carrier, trackingNumber, freight }, nowMs = Date.now()) {
      const fr = freightOf(freight);
      await ensureLegacySealed();
      const sealed = sealTrackingNumber(getKeys(), { escrowId, carrier, trackingNumber });
      try {
        return await inTransaction(async (client) => {
          const prev = await client.query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = $1 FOR UPDATE', [escrowId]);
          if (prev.rows[0] && prev.rows[0].status === 'delivered') return { conflict: 'shipment_already_delivered' };
          if (getKeys().previous) {
            // Rotation: the unique index only sees blind indexes under the CURRENT key, so a parcel
            // already held (under the previous key) by another gift must be refused here.
            const taken = await client.query(
              'SELECT 1 FROM delivery_shipping_tracking WHERE lower(carrier) = $1 AND tracking_blind_index = ANY($2::text[]) AND escrow_id <> $3 LIMIT 1',
              [sealed.carrier, trackingBlindIndexes(getKeys(), sealed.carrier, sealed.trackingNumber), escrowId]
            );
            if (taken.rows.length > 0) return { conflict: 'tracking_number_in_use' };
          }
          const { rows } = await client.query(
            `INSERT INTO delivery_shipping_tracking (id, escrow_id, need_id, vendor_address, carrier, tracking_number,
               tracking_ciphertext, tracking_nonce, tracking_auth_tag, tracking_blind_index, tracking_last4, status,
               carrier_delivered_at, carrier_events, last_source, last_checked_at, attached_at, updated_at,
               bill_of_lading_last4, liftgate_required, pallet_count)
             VALUES ($1, $2, $3, $4, $5, NULL, $6, $7, $8, $9, $10, 'pending', NULL, '[]'::jsonb, 'vendor_attach', NULL, $11, $11,
               $12, $13, $14)
             ON CONFLICT (escrow_id) DO UPDATE SET carrier = EXCLUDED.carrier, tracking_number = NULL,
               bill_of_lading_last4 = EXCLUDED.bill_of_lading_last4, liftgate_required = EXCLUDED.liftgate_required,
               pallet_count = EXCLUDED.pallet_count,
               tracking_ciphertext = EXCLUDED.tracking_ciphertext, tracking_nonce = EXCLUDED.tracking_nonce,
               tracking_auth_tag = EXCLUDED.tracking_auth_tag, tracking_blind_index = EXCLUDED.tracking_blind_index,
               tracking_last4 = EXCLUDED.tracking_last4,
               status = 'pending', carrier_delivered_at = NULL, carrier_events = '[]'::jsonb, last_source = 'vendor_attach',
               last_checked_at = NULL, attached_at = EXCLUDED.attached_at, updated_at = EXCLUDED.updated_at
               WHERE delivery_shipping_tracking.status <> 'delivered'
             RETURNING *`,
            [randomUUID(), escrowId, needId, vendorAddress, sealed.carrier, sealed.ciphertext, sealed.nonce, sealed.authTag,
              sealed.blindIndex, sealed.last4, iso(nowMs), fr.billOfLadingLast4, fr.liftgateRequired, fr.palletCount]
          );
          if (!rows[0]) return { conflict: 'shipment_already_delivered' };
          return { shipment: shipmentFromRow(rows[0]) };
        });
      } catch (error) {
        // 23505 on the (carrier, blind index) index (or the legacy 016 index): another gift already
        // holds this parcel. The transaction was rolled back, so this gift's previous shipment (if
        // any) is untouched.
        if (error && error.code === '23505' && TRACKING_UNIQUE_INDEXES.has(error.constraint)) return { conflict: 'tracking_number_in_use' };
        throw error;
      }
    },
    async recordCarrierUpdate(escrowId, { status, deliveredAt, events, source }, nowMs = Date.now()) {
      await ensureLegacySealed();
      return inTransaction(async (client) => {
        const cur = await client.query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = $1 FOR UPDATE', [escrowId]);
        if (!cur.rows[0]) return null;
        const s = shipmentFromRow(cur.rows[0]);
        if (s.status === 'delivered' && status !== 'delivered') return { conflict: 'shipment_already_delivered', shipment: s };
        const nextStatus = s.status === 'delivered' ? 'delivered' : status;
        const nextDeliveredAt = s.status === 'delivered' ? s.carrierDeliveredAt : (status === 'delivered' ? iso(deliveredAt) : null);
        const { rows } = await client.query(
          `UPDATE delivery_shipping_tracking SET status = $2, carrier_delivered_at = $3, carrier_events = $4,
             last_source = $5, last_checked_at = $6, updated_at = $6
           WHERE escrow_id = $1 RETURNING *`,
          [escrowId, nextStatus, nextDeliveredAt, JSON.stringify(mergeEvents(s.events, events)), source, iso(nowMs)]
        );
        const shipment = shipmentFromRow(rows[0]);
        let queuedNow = false;
        if (shipment.status === 'delivered') {
          const ins = await client.query(
            `INSERT INTO charity_delivery_notifications (id, escrow_id, need_id, shipment_id, carrier, carrier_delivered_at, state, queued_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'queued', $7) ON CONFLICT (escrow_id) DO NOTHING RETURNING id`,
            [randomUUID(), escrowId, shipment.needId, shipment.id, shipment.carrier, shipment.carrierDeliveredAt, iso(nowMs)]
          );
          queuedNow = ins.rows.length === 1;
        }
        const n = await client.query('SELECT * FROM charity_delivery_notifications WHERE escrow_id = $1', [escrowId]);
        return { shipment, notification: n.rows[0] ? notificationFromRow(n.rows[0]) : null, queuedNow };
      });
    },
    async markShipmentDelayed(escrowId, { reason, trackingUpdate = null, carrierNote = null }, nowMs = Date.now()) {
      await ensureLegacySealed();
      return inTransaction(async (client) => {
        const cur = await client.query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = $1 FOR UPDATE', [escrowId]);
        if (!cur.rows[0]) return null;
        if (cur.rows[0].status === 'delivered') return { conflict: 'shipment_already_delivered', shipment: shipmentFromRow(cur.rows[0]) };
        const firstFlag = cur.rows[0].delayed_in_transit !== true;
        const { rows } = await client.query(
          `UPDATE delivery_shipping_tracking SET delayed_in_transit = true, delay_reason = $2,
             delay_tracking_update = $3, delay_carrier_note = $4,
             delayed_at = COALESCE(delayed_at, $5::timestamptz), delay_updated_at = $5
           WHERE escrow_id = $1 RETURNING *`,
          [escrowId, reason, trackingUpdate, carrierNote, iso(nowMs)]
        );
        return { shipment: shipmentFromRow(rows[0]), firstFlag };
      });
    },
    encryptLegacyTrackingNumbers,
    resealTrackingNumbers,
    async listNotificationsForNeeds(needIds) {
      if (!needIds.length) return [];
      const { rows } = await getPool().query(
        'SELECT * FROM charity_delivery_notifications WHERE need_id = ANY($1::uuid[]) ORDER BY queued_at DESC, id LIMIT 500', [needIds]
      );
      return rows.map(notificationFromRow);
    },
    async markNotificationSeen(id, needIds, nowMs = Date.now()) {
      if (!needIds.length) return null;
      const { rows } = await getPool().query(
        `UPDATE charity_delivery_notifications SET state = 'seen', seen_at = COALESCE(seen_at, $3)
         WHERE id = $1 AND need_id = ANY($2::uuid[]) RETURNING *`,
        [id, needIds, iso(nowMs)]
      );
      return rows[0] ? notificationFromRow(rows[0]) : null;
    },
  };
}

function createDefaultVendorStore(env = process.env) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  // The Postgres store reads env.APPLICATION_DATA_KEY lazily (first tracking use), so boot order
  // and api.js's createDefaultVendorStore(process.env) call are unchanged.
  return url ? createPgVendorStore({ applicationDataKey: env.APPLICATION_DATA_KEY, previousApplicationDataKey: env.APPLICATION_DATA_KEY_PREVIOUS ?? null }) : createMemoryVendorStore();
}

module.exports = {
  createMemoryVendorStore,
  createPgVendorStore,
  createDefaultVendorStore,
  mergeEvents,
  TRACKING_UNIQUE_INDEX,
  TRACKING_BLIND_UNIQUE_INDEX,
};
