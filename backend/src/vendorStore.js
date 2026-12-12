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
 * - one (carrier, tracking number) belongs to ONE gift (migrations/016_shipping_hardening.sql):
 *   attaching a pair another gift already holds answers { conflict: 'tracking_number_in_use' };
 *   re-attaching the same gift is unchanged;
 * - claimWebhookReplay accepts each signed carrier webhook once inside its replay window.
 */

const { Pool } = require('pg');
const { randomUUID } = require('node:crypto');
const { MAX_EVENTS } = require('./shippingTracking');

const TRACKING_UNIQUE_INDEX = 'delivery_shipping_tracking_carrier_tracking_uidx';
const MAX_MEMORY_REPLAY_KEYS = 10_000;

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

function profileFromRow(r) {
  return {
    catalog: r.catalog || [],
    serviceRadiusMiles: r.service_radius_miles == null ? null : Number(r.service_radius_miles),
    websiteUrl: r.website_url || null,
    preferredPayoutMethod: r.preferred_payout_method,
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

function shipmentFromRow(r) {
  return {
    id: r.id,
    escrowId: r.escrow_id,
    needId: r.need_id,
    vendorAddress: r.vendor_address,
    carrier: r.carrier,
    trackingNumber: r.tracking_number,
    status: r.status,
    carrierDeliveredAt: iso(r.carrier_delivered_at),
    events: r.carrier_events || [],
    lastSource: r.last_source,
    lastCheckedAt: iso(r.last_checked_at),
    attachedAt: iso(r.attached_at),
    updatedAt: iso(r.updated_at),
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

function createMemoryVendorStore({ now = Date.now } = {}) {
  const profiles = new Map();
  const shipments = new Map(); // by escrowId
  const notifications = new Map(); // by escrowId
  const replays = new Map(); // replay key -> expiry (ms); bounded and pruned on every claim
  const clone = (v) => (v == null ? null : JSON.parse(JSON.stringify(v)));
  return {
    kind: 'memory',
    async getProfile(address) { return clone(profiles.get(address)); },
    async saveProfile(address, p, nowMs = now()) {
      const prev = profiles.get(address);
      const stored = { ...p, createdAt: prev ? prev.createdAt : iso(nowMs), updatedAt: iso(nowMs) };
      profiles.set(address, stored);
      return clone(stored);
    },
    async getShipment(escrowId) { return clone(shipments.get(escrowId)); },
    async listShipmentsForEscrows(ids) {
      const set = new Set(ids);
      return [...shipments.values()].filter((s) => set.has(s.escrowId)).map(clone);
    },
    async findShipmentsByTracking(carrier, trackingNumber) {
      return [...shipments.values()].filter((s) => s.carrier === carrier && s.trackingNumber === trackingNumber).map(clone);
    },
    async claimWebhookReplay(key, { nowMs = now(), ttlMs } = {}) {
      for (const [k, expiresAt] of replays) if (expiresAt <= nowMs) replays.delete(k);
      if (replays.has(key)) return 'replay';
      if (replays.size >= MAX_MEMORY_REPLAY_KEYS) return 'full';
      replays.set(key, nowMs + ttlMs);
      return 'claimed';
    },
    async attachShipment({ escrowId, needId, vendorAddress, carrier, trackingNumber }, nowMs = now()) {
      const prev = shipments.get(escrowId);
      if (prev && prev.status === 'delivered') return { conflict: 'shipment_already_delivered' };
      const claimed = [...shipments.values()].some((o) => o.escrowId !== escrowId
        && o.carrier.toLowerCase() === carrier.toLowerCase() && o.trackingNumber.toUpperCase() === trackingNumber.toUpperCase());
      if (claimed) return { conflict: 'tracking_number_in_use' };
      const s = {
        id: prev ? prev.id : randomUUID(), escrowId, needId, vendorAddress, carrier, trackingNumber,
        status: 'pending', carrierDeliveredAt: null, events: [], lastSource: 'vendor_attach', lastCheckedAt: null,
        attachedAt: iso(nowMs), updatedAt: iso(nowMs),
      };
      shipments.set(escrowId, s);
      return { shipment: clone(s) };
    },
    async recordCarrierUpdate(escrowId, { status, deliveredAt, events, source }, nowMs = now()) {
      const s = shipments.get(escrowId);
      if (!s) return null;
      if (s.status === 'delivered' && status !== 'delivered') return { conflict: 'shipment_already_delivered', shipment: clone(s) };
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
      return { shipment: clone(s), notification: clone(notifications.get(escrowId) || null), queuedNow };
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

function createPgVendorStore({ pool } = {}) {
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
        throw new AggregateError([error, rollbackError], 'Vendor write and rollback both failed.');
      }
      throw error;
    } finally {
      client.release();
    }
  }

  return {
    kind: 'postgres',
    async getProfile(address) {
      const { rows } = await getPool().query('SELECT * FROM vendor_profiles WHERE vendor_address = $1', [address]);
      return rows[0] ? profileFromRow(rows[0]) : null;
    },
    async saveProfile(address, p, nowMs = Date.now()) {
      const { rows } = await getPool().query(
        `INSERT INTO vendor_profiles (vendor_address, catalog, service_radius_miles, website_url, preferred_payout_method, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $6)
         ON CONFLICT (vendor_address) DO UPDATE SET catalog = EXCLUDED.catalog, service_radius_miles = EXCLUDED.service_radius_miles,
           website_url = EXCLUDED.website_url, preferred_payout_method = EXCLUDED.preferred_payout_method, updated_at = EXCLUDED.updated_at
         RETURNING *`,
        [address, JSON.stringify(p.catalog), p.serviceRadiusMiles, p.websiteUrl, p.preferredPayoutMethod, iso(nowMs)]
      );
      return profileFromRow(rows[0]);
    },
    async getShipment(escrowId) {
      const { rows } = await getPool().query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = $1', [escrowId]);
      return rows[0] ? shipmentFromRow(rows[0]) : null;
    },
    async listShipmentsForEscrows(ids) {
      if (!ids.length) return [];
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
      const { rows } = await getPool().query(
        'SELECT * FROM delivery_shipping_tracking WHERE lower(carrier) = lower($1) AND upper(tracking_number) = upper($2) ORDER BY attached_at LIMIT 50',
        [carrier, trackingNumber]
      );
      return rows.map(shipmentFromRow);
    },
    async attachShipment({ escrowId, needId, vendorAddress, carrier, trackingNumber }, nowMs = Date.now()) {
      try {
        return await inTransaction(async (client) => {
          const prev = await client.query('SELECT * FROM delivery_shipping_tracking WHERE escrow_id = $1 FOR UPDATE', [escrowId]);
          if (prev.rows[0] && prev.rows[0].status === 'delivered') return { conflict: 'shipment_already_delivered' };
          const { rows } = await client.query(
            `INSERT INTO delivery_shipping_tracking (id, escrow_id, need_id, vendor_address, carrier, tracking_number, status,
               carrier_delivered_at, carrier_events, last_source, last_checked_at, attached_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', NULL, '[]'::jsonb, 'vendor_attach', NULL, $7, $7)
             ON CONFLICT (escrow_id) DO UPDATE SET carrier = EXCLUDED.carrier, tracking_number = EXCLUDED.tracking_number,
               status = 'pending', carrier_delivered_at = NULL, carrier_events = '[]'::jsonb, last_source = 'vendor_attach',
               last_checked_at = NULL, attached_at = EXCLUDED.attached_at, updated_at = EXCLUDED.updated_at
               WHERE delivery_shipping_tracking.status <> 'delivered'
             RETURNING *`,
            [randomUUID(), escrowId, needId, vendorAddress, carrier, trackingNumber, iso(nowMs)]
          );
          if (!rows[0]) return { conflict: 'shipment_already_delivered' };
          return { shipment: shipmentFromRow(rows[0]) };
        });
      } catch (error) {
        // 23505 on the (carrier, tracking number) index: another gift already holds this parcel.
        // The transaction was rolled back, so this gift's previous shipment (if any) is untouched.
        if (error && error.code === '23505' && error.constraint === TRACKING_UNIQUE_INDEX) return { conflict: 'tracking_number_in_use' };
        throw error;
      }
    },
    async recordCarrierUpdate(escrowId, { status, deliveredAt, events, source }, nowMs = Date.now()) {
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
  return url ? createPgVendorStore() : createMemoryVendorStore();
}

module.exports = { createMemoryVendorStore, createPgVendorStore, createDefaultVendorStore, mergeEvents };
