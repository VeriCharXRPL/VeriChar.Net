'use strict';

/**
 * Carrier shipping tracking for vendor deliveries (UPS, USPS, FedEx): pure validation and
 * shaping, no network. Used by vendorPortalApi.js and stored by vendorStore.js
 * (migrations/015_vendor_v2_and_shipping.sql).
 *
 * - Tracking numbers are normalized (spaces and hyphens removed, upper case) and checked
 *   against each carrier's published formats:
 *     UPS    1Z + 16 letters/digits (18 characters)
 *     USPS   20-22 digits (for example 9400 1000 0000 0000 0000 00), or an international
 *            S10 number (two letters, nine digits, "US")
 *     FedEx  12, 15, 20, or 22 digits
 * - Carrier statuses: pending, in_transit, out_for_delivery, delivered, exception.
 *   "delivered" needs the carrier's own delivery time and is final: a later update cannot
 *   move a delivered shipment back (carriers sometimes replay older scans).
 * - Carrier events are SANITIZED to { status, at } only. Addresses, names, signatures,
 *   GPS points, and photos are dropped before anything is stored.
 * - A carrier "delivered" never releases funds. It only queues a notice asking the charity to
 *   check the delivery; payout still needs the charity's confirmation (slide to confirm +
 *   step-up) and the vendor's own release engine. VeriChar holds no funds and no fiat.
 * - Adapter webhooks are authenticated with HMAC-SHA256 using CARRIER_WEBHOOK_SECRET over
 *   `${timestamp}.${canonical JSON body}` (auditMemo.canonicalize), where timestamp is the exact
 *   X-VeriChar-Timestamp header value (Unix seconds or ISO-8601 with a zone). The timestamp is
 *   inside the signed input, so it cannot be changed without breaking the signature, and it must
 *   be within +/-300 seconds of the server clock. A signed request is accepted ONCE inside that
 *   window (replay key = SHA-256 of the signature header; see vendorStore.claimWebhookReplay).
 *   Without the secret, a timestamp, or a valid signature the hook is closed (fail closed).
 */

const { createHash, createHmac, timingSafeEqual } = require('node:crypto');
const { canonicalize } = require('./auditMemo');

const CARRIERS = Object.freeze(['ups', 'usps', 'fedex']);
const CARRIER_LABELS = Object.freeze({ ups: 'UPS', usps: 'USPS', fedex: 'FedEx' });
const STATUSES = Object.freeze(['pending', 'in_transit', 'out_for_delivery', 'delivered', 'exception']);
const STATUS_LABELS = Object.freeze({
  pending: 'Label created, waiting for the carrier',
  in_transit: 'On the way',
  out_for_delivery: 'Out for delivery today',
  delivered: 'Delivered (carrier scan)',
  exception: 'Carrier reported a problem',
});
const MAX_EVENTS = 20;
const FORMATS = Object.freeze({
  ups: [/^1Z[0-9A-Z]{16}$/],
  usps: [/^\d{20,22}$/, /^[A-Z]{2}\d{9}US$/],
  fedex: [/^\d{12}$/, /^\d{15}$/, /^\d{20}$/, /^\d{22}$/],
});
const PUBLIC_TRACKING_PAGES = Object.freeze({
  ups: (n) => `https://www.ups.com/track?tracknum=${encodeURIComponent(n)}`,
  usps: (n) => `https://tools.usps.com/go/TrackConfirmAction?tLabels=${encodeURIComponent(n)}`,
  fedex: (n) => `https://www.fedex.com/fedextrack/?trknbr=${encodeURIComponent(n)}`,
});
const WEBHOOK_SIGNATURE_RE = /^sha256=([0-9a-f]{64})$/;
const WEBHOOK_TOLERANCE_SECONDS = 300;
/** A signed webhook is accepted for at most +/-300 s, so its replay key must outlive 600 s. */
const WEBHOOK_REPLAY_TTL_MS = (2 * WEBHOOK_TOLERANCE_SECONDS + 60) * 1000;
const WEBHOOK_UNIX_SECONDS_RE = /^\d{10}$/;
const WEBHOOK_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;

class ShippingError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'ShippingError';
    this.code = code;
  }
}

function normalizeCarrier(value) {
  const c = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!CARRIERS.includes(c)) throw new ShippingError('invalid_carrier', 'Carrier must be ups, usps, or fedex.');
  return c;
}

function normalizeTrackingNumber(value) {
  if (typeof value !== 'string' || value.length > 64) throw new ShippingError('invalid_tracking_number');
  return value.replace(/[\s-]/g, '').toUpperCase();
}

/** Validate a carrier and tracking number; returns the normalized pair or throws ShippingError. */
function validateTracking(carrier, trackingNumber) {
  const c = normalizeCarrier(carrier);
  const n = normalizeTrackingNumber(trackingNumber);
  if (!FORMATS[c].some((re) => re.test(n))) {
    throw new ShippingError('invalid_tracking_number', `That does not look like a ${CARRIER_LABELS[c]} tracking number.`);
  }
  return { carrier: c, trackingNumber: n };
}

function isoOrThrow(value, code) {
  if (typeof value !== 'string' || value.length > 40) throw new ShippingError(code);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new ShippingError(code);
  return new Date(ms).toISOString();
}

/** Keep only { status, at } from carrier events, oldest first, at most MAX_EVENTS (newest kept). */
function sanitizeEvents(events, { nowMs = Date.now() } = {}) {
  if (events === undefined || events === null) return [];
  if (!Array.isArray(events) || events.length > 200) throw new ShippingError('invalid_carrier_events');
  const out = [];
  for (const e of events) {
    if (!e || typeof e !== 'object' || Array.isArray(e) || !STATUSES.includes(e.status)) throw new ShippingError('invalid_carrier_events');
    const at = isoOrThrow(e.at, 'invalid_carrier_events');
    if (Date.parse(at) > nowMs + 5 * 60_000) throw new ShippingError('carrier_event_in_future');
    out.push({ status: e.status, at });
  }
  out.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
  return out.slice(-MAX_EVENTS);
}

/**
 * A carrier status report (from the injected carrier verifier or the adapter webhook).
 * @returns {{ status: string, deliveredAt: string|null, events: {status,at}[] }}
 */
function parseCarrierUpdate(input, { nowMs = Date.now() } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new ShippingError('invalid_carrier_update');
  if (!STATUSES.includes(input.status)) throw new ShippingError('invalid_carrier_status');
  let deliveredAt = null;
  if (input.status === 'delivered') {
    if (input.deliveredAt === undefined || input.deliveredAt === null) throw new ShippingError('carrier_delivery_time_required');
    deliveredAt = isoOrThrow(input.deliveredAt, 'invalid_carrier_delivery_time');
    if (Date.parse(deliveredAt) > nowMs + 5 * 60_000) throw new ShippingError('carrier_delivery_time_in_future');
  } else if (input.deliveredAt !== undefined && input.deliveredAt !== null) {
    throw new ShippingError('delivery_time_only_when_delivered');
  }
  return { status: input.status, deliveredAt, events: sanitizeEvents(input.events, { nowMs }) };
}

/** Delivered is final; every other status may follow any other. */
function transitionAllowed(fromStatus, toStatus) {
  if (fromStatus === 'delivered') return toStatus === 'delivered';
  return STATUSES.includes(toStatus);
}

function maskTracking(n) {
  return typeof n === 'string' && n.length > 4 ? `••••${n.slice(-4)}` : null;
}

/**
 * X-VeriChar-Timestamp -> epoch milliseconds, or null when it is not Unix seconds (10 digits)
 * or an ISO-8601 time with an explicit zone.
 */
function parseWebhookTimestamp(header) {
  const t = typeof header === 'string' ? header.trim() : '';
  if (WEBHOOK_UNIX_SECONDS_RE.test(t)) return Number(t) * 1000;
  if (WEBHOOK_ISO_RE.test(t)) {
    const ms = Date.parse(t);
    return Number.isFinite(ms) ? ms : null;
  }
  return null;
}

/** 'ok' | 'missing' | 'stale' | 'future' for a timestamp header against the server clock. */
function webhookTimestampStatus(header, nowMs = Date.now(), toleranceSeconds = WEBHOOK_TOLERANCE_SECONDS) {
  const ms = parseWebhookTimestamp(header);
  if (ms === null) return 'missing';
  const skew = ms - nowMs;
  if (skew > toleranceSeconds * 1000) return 'future';
  if (skew < -toleranceSeconds * 1000) return 'stale';
  return 'ok';
}

/** sha256=<hex> over `${timestamp}.${canonical body}`; timestamp is the exact header string. */
function webhookSignature(secret, timestamp, body) {
  const ts = typeof timestamp === 'string' ? timestamp.trim() : '';
  return `sha256=${createHmac('sha256', secret).update(`${ts}.${canonicalize(body)}`, 'utf8').digest('hex')}`;
}

function verifyWebhookSignature(secret, body, signatureHeader, timestampHeader) {
  if (typeof secret !== 'string' || secret.length < 32) return false;
  if (parseWebhookTimestamp(timestampHeader) === null) return false;
  const m = WEBHOOK_SIGNATURE_RE.exec(typeof signatureHeader === 'string' ? signatureHeader.trim() : '');
  if (!m) return false;
  let expected;
  try { expected = webhookSignature(secret, timestampHeader, body).slice(7); } catch { return false; }
  return timingSafeEqual(Buffer.from(m[1], 'hex'), Buffer.from(expected, 'hex'));
}

/** Replay key for a verified signature header: SHA-256 hex (fits the carrier_webhook_replays key). */
function webhookReplayKey(signatureHeader) {
  return createHash('sha256').update(String(signatureHeader).trim().toLowerCase(), 'utf8').digest('hex');
}

/** The vendor's own view of its shipment (full tracking number and the carrier's public page). */
function presentShipmentForVendor(s) {
  if (!s) return null;
  return {
    id: s.id,
    escrowId: s.escrowId,
    needId: s.needId,
    carrier: s.carrier,
    carrierLabel: CARRIER_LABELS[s.carrier],
    trackingNumber: s.trackingNumber,
    trackingUrl: PUBLIC_TRACKING_PAGES[s.carrier](s.trackingNumber),
    status: s.status,
    statusLabel: STATUS_LABELS[s.status],
    carrierDeliveredAt: s.carrierDeliveredAt,
    events: s.events,
    lastSource: s.lastSource,
    lastCheckedAt: s.lastCheckedAt,
    attachedAt: s.attachedAt,
    updatedAt: s.updatedAt,
  };
}

/** What a charity or an enterprise funder sees: carrier, status, times, masked number. */
function presentShipmentSummary(s) {
  if (!s) return null;
  return {
    carrier: s.carrier,
    carrierLabel: CARRIER_LABELS[s.carrier],
    trackingNumberLast4: maskTracking(s.trackingNumber),
    status: s.status,
    statusLabel: STATUS_LABELS[s.status],
    carrierDeliveredAt: s.carrierDeliveredAt,
    attachedAt: s.attachedAt,
  };
}

module.exports = {
  CARRIERS,
  CARRIER_LABELS,
  STATUSES,
  STATUS_LABELS,
  MAX_EVENTS,
  ShippingError,
  validateTracking,
  normalizeTrackingNumber,
  sanitizeEvents,
  parseCarrierUpdate,
  transitionAllowed,
  maskTracking,
  WEBHOOK_TOLERANCE_SECONDS,
  WEBHOOK_REPLAY_TTL_MS,
  parseWebhookTimestamp,
  webhookTimestampStatus,
  webhookSignature,
  verifyWebhookSignature,
  webhookReplayKey,
  presentShipmentForVendor,
  presentShipmentSummary,
};
