'use strict';

/**
 * Carrier shipping tracking for vendor deliveries (UPS, USPS, FedEx, plus freight / LTL and
 * retail fulfillment carriers): pure validation and shaping, no network. Used by vendorPortalApi.js and stored by vendorStore.js
 * (migrations/015_vendor_v2_and_shipping.sql).
 *
 * - Tracking numbers are normalized (spaces and hyphens removed, upper case) and checked
 *   against each carrier's published formats:
 *     UPS    1Z + 16 letters/digits (18 characters)
 *     USPS   20-22 digits (for example 9400 1000 0000 0000 0000 00), or an international
 *            S10 number (two letters, nine digits, "US")
 *     FedEx  12, 15, 20, or 22 digits
 *   Freight / LTL and retail fulfillment carriers (self-serve tracking codes; naming a carrier
 *   here does not mean that carrier has partnered with VeriChar):
 *     fedex_freight     FedEx Freight PRO / BOL, 9-12 digits (a PRO is usually 10)
 *     ups_freight       UPS / TForce Freight PRO, 9-10 digits
 *     dhl               DHL Express 10 digits, or DHL eCommerce JD / GM / LX + 8-28 letters/digits
 *     amazon_logistics  Amazon Logistics TBA + 12-15 digits
 *     ltl_freight       generic LTL PRO / Bill of Lading, 6-20 letters/digits with at least one digit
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
 * - Tracking numbers are ENCRYPTED AT REST (migrations/018_dv_tracking_encryption.sql). A parcel
 *   number can locate a domestic-violence shelter through the carrier's public tracking page, so
 *   Postgres never holds it in plaintext:
 *     encKey   = HKDF-SHA-256(APPLICATION_DATA_KEY, salt "", info "verichar shipping tracking encryption v1")
 *     indexKey = HKDF-SHA-256(APPLICATION_DATA_KEY, salt "", info "verichar shipping tracking blind index v1")
 *     tracking_ciphertext / tracking_nonce / tracking_auth_tag = AES-256-GCM(encKey, 12-byte random
 *       nonce, normalized number), with AAD "verichar/shipping-tracking/v1|<escrowId>|<carrier>" so a
 *       ciphertext copied onto another gift or carrier fails authentication;
 *     tracking_blind_index = HMAC-SHA-256(indexKey, "tracking:<carrier>:<normalized number>") hex,
 *       deterministic, so the (carrier, blind index) unique index keeps one parcel per gift
 *       (409 tracking_number_in_use) and carrier webhooks find their shipment without plaintext;
 *     tracking_last4 = the last four characters, the only part a charity or funder ever sees.
 *   Same HKDF-label convention as charityPortal.js / emailLogin.js; separate keys per purpose.
 */

const { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } = require('node:crypto');
const { withKeyHeader, openSealedBytes } = require('./sealedRecordKey');
const { canonicalize } = require('./auditMemo');
const { getApplicationDataKey, getPreviousApplicationDataKey } = require('./applicationData');

const CARRIERS = Object.freeze(['ups', 'usps', 'fedex', 'fedex_freight', 'ups_freight', 'dhl', 'amazon_logistics', 'ltl_freight']);
const CARRIER_LABELS = Object.freeze({
  ups: 'UPS',
  usps: 'USPS',
  fedex: 'FedEx',
  fedex_freight: 'FedEx Freight',
  ups_freight: 'UPS / TForce Freight',
  dhl: 'DHL',
  amazon_logistics: 'Amazon Logistics',
  ltl_freight: 'LTL Freight (PRO / BOL)',
});
const CARRIER_LIST_TEXT = 'ups, usps, fedex, fedex_freight, ups_freight, dhl, amazon_logistics, or ltl_freight';
/** Freight / LTL carriers whose shipments may carry optional non-PII freight metadata. */
const FREIGHT_CARRIERS = Object.freeze(['fedex_freight', 'ups_freight', 'ltl_freight']);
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
  fedex_freight: [/^\d{9,12}$/],
  ups_freight: [/^\d{9,10}$/],
  dhl: [/^\d{10}$/, /^(JD|GM|LX)[0-9A-Z]{8,28}$/],
  amazon_logistics: [/^TBA\d{12,15}$/],
  ltl_freight: [/^(?=[0-9A-Z]*\d)[0-9A-Z]{6,20}$/],
});
/** Shortest / longest normalized tracking number any supported carrier accepts (6 = LTL PRO, 34 = legacy max). */
const TRACKING_LENGTH = Object.freeze({ min: 6, max: 34 });
const PUBLIC_TRACKING_PAGES = Object.freeze({
  ups: (n) => `https://www.ups.com/track?tracknum=${encodeURIComponent(n)}`,
  usps: (n) => `https://tools.usps.com/go/TrackConfirmAction?tLabels=${encodeURIComponent(n)}`,
  fedex: (n) => `https://www.fedex.com/fedextrack/?trknbr=${encodeURIComponent(n)}`,
  fedex_freight: (n) => `https://www.fedex.com/fedextrack/?trknbr=${encodeURIComponent(n)}`,
  ups_freight: (n) => `https://www.tforcefreight.com/ltl/apps/Tracking?proNumbers=${encodeURIComponent(n)}`,
  dhl: (n) => `https://www.dhl.com/us-en/home/tracking.html?tracking-id=${encodeURIComponent(n)}`,
  amazon_logistics: (n) => `https://track.amazon.com/tracking/${encodeURIComponent(n)}`,
  // Generic LTL: each LTL carrier has its own tracking page, so there is no single public link.
  ltl_freight: () => null,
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
  if (!CARRIERS.includes(c)) throw new ShippingError('invalid_carrier', `Carrier must be ${CARRIER_LIST_TEXT}.`);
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

// ---------- tracking-number encryption at rest (migration 018) ----------

const TRACKING_ENC_INFO = 'verichar shipping tracking encryption v1';
const TRACKING_INDEX_INFO = 'verichar shipping tracking blind index v1';
const TRACKING_AAD_PREFIX = 'verichar/shipping-tracking/v1';
const TRACKING_NONCE_BYTES = 12;
const TRACKING_TAG_BYTES = 16;
const BLIND_INDEX_RE = /^[0-9a-f]{64}$/;

function deriveSubkeys(master) {
  return Object.freeze({
    encKey: Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), TRACKING_ENC_INFO, 32)),
    indexKey: Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), TRACKING_INDEX_INFO, 32)),
  });
}

/**
 * Derive the tracking keys from APPLICATION_DATA_KEY (64 hex characters or a 32-byte Buffer).
 * Throws when the key is missing or malformed (fail closed: no key, no tracking writes or reads).
 *
 * Key rotation: previousApplicationDataKey (default: env APPLICATION_DATA_KEY_PREVIOUS; null = none)
 * adds a READ-ONLY `previous` key pair. Writes (seal, blind index) always use the current pair;
 * opening falls back to `previous`, and lookups also match blind indexes made under it. A
 * malformed previous key, or one equal to the current key, throws.
 * @returns {{ encKey: Buffer, indexKey: Buffer, previous: ({ encKey: Buffer, indexKey: Buffer } | null) }}
 */
function deriveTrackingKeys(applicationDataKey, previousApplicationDataKey) {
  const master = Buffer.isBuffer(applicationDataKey) ? applicationDataKey : getApplicationDataKey(applicationDataKey);
  if (master.length !== 32) throw new Error('APPLICATION_DATA_KEY must be 32 bytes encoded as 64 hexadecimal characters.');
  const previousMaster = getPreviousApplicationDataKey(previousApplicationDataKey, master);
  return Object.freeze({
    ...deriveSubkeys(master),
    previous: previousMaster ? deriveSubkeys(previousMaster) : null,
  });
}

/** Normalize a carrier + tracking number the same way the API and the 016 index do. */
function normalizeTrackingPair(carrier, trackingNumber) {
  const c = typeof carrier === 'string' ? carrier.trim().toLowerCase() : '';
  if (!CARRIERS.includes(c)) throw new ShippingError('invalid_carrier', `Carrier must be ${CARRIER_LIST_TEXT}.`);
  const n = normalizeTrackingNumber(trackingNumber);
  if (!/^[0-9A-Z]{6,34}$/.test(n)) throw new ShippingError('invalid_tracking_number');
  return { carrier: c, trackingNumber: n };
}

/** Deterministic keyed blind index (64 hex) for a (carrier, tracking number) pair, under the CURRENT key. */
function trackingBlindIndex(keys, carrier, trackingNumber) {
  const p = normalizeTrackingPair(carrier, trackingNumber);
  return createHmac('sha256', keys.indexKey).update(`tracking:${p.carrier}:${p.trackingNumber}`, 'utf8').digest('hex');
}

/**
 * Every blind index a lookup must match: [current] or [current, previous] while a rotation is in
 * progress. Use this for reads (duplicate check, webhook lookup); writes use trackingBlindIndex.
 */
function trackingBlindIndexes(keys, carrier, trackingNumber) {
  const p = normalizeTrackingPair(carrier, trackingNumber);
  const out = [trackingBlindIndex(keys, p.carrier, p.trackingNumber)];
  if (keys.previous) {
    out.push(createHmac('sha256', keys.previous.indexKey).update(`tracking:${p.carrier}:${p.trackingNumber}`, 'utf8').digest('hex'));
  }
  return out;
}

function trackingAad(escrowId, carrier) {
  return Buffer.from(`${TRACKING_AAD_PREFIX}|${String(escrowId).toLowerCase()}|${carrier}`, 'utf8');
}

/** Last four characters of a normalized tracking number (what charities and funders see). */
function trackingLast4(trackingNumber) {
  return typeof trackingNumber === 'string' && trackingNumber.length > 4 ? trackingNumber.slice(-4) : null;
}

/**
 * Seal a tracking number for storage, bound to its gift (escrow) and carrier.
 * @returns {{ carrier, trackingNumber, ciphertext: Buffer, nonce: Buffer, authTag: Buffer, blindIndex: string, last4: string }}
 */
function sealTrackingNumber(keys, { escrowId, carrier, trackingNumber }) {
  if (escrowId === undefined || escrowId === null || String(escrowId) === '') throw new Error('escrowId is required to seal a tracking number.');
  const p = normalizeTrackingPair(carrier, trackingNumber);
  const nonce = randomBytes(TRACKING_NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', keys.encKey, nonce, { authTagLength: TRACKING_TAG_BYTES });
  const header = withKeyHeader(keys.encKey, Buffer.alloc(0));
  cipher.setAAD(Buffer.concat([trackingAad(escrowId, p.carrier), header]));
  const ciphertext = withKeyHeader(keys.encKey, Buffer.concat([cipher.update(p.trackingNumber, 'utf8'), cipher.final()]));
  return {
    carrier: p.carrier,
    trackingNumber: p.trackingNumber,
    ciphertext,
    nonce,
    authTag: cipher.getAuthTag(),
    blindIndex: trackingBlindIndex(keys, p.carrier, p.trackingNumber),
    last4: trackingLast4(p.trackingNumber),
  };
}

/**
 * Open a sealed tracking number; throws if the ciphertext, AAD (gift / carrier), or key does not
 * match. Tries the current key, then the previous key during a rotation (usedPrevious = true means
 * the row should be re-sealed under the current key).
 * @returns {{ trackingNumber: string, usedPrevious: boolean }}
 */
function openTrackingNumberWithKeyInfo(keys, { escrowId, carrier, ciphertext, nonce, authTag }) {
  if (!Buffer.isBuffer(ciphertext) || !Buffer.isBuffer(nonce) || nonce.length !== TRACKING_NONCE_BYTES
    || !Buffer.isBuffer(authTag) || authTag.length !== TRACKING_TAG_BYTES) {
    throw new Error('tracking_ciphertext_invalid');
  }
  const aad = trackingAad(escrowId, String(carrier).toLowerCase());
  const open = (encKey) => (body, bodyAad) => {
    const decipher = createDecipheriv('aes-256-gcm', encKey, nonce, { authTagLength: TRACKING_TAG_BYTES });
    decipher.setAAD(bodyAad || aad);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
  };
  // Rows with a key id header and rows written before it (no header) are both read.
  const previousKey = keys.previous ? keys.previous.encKey : null;
  const opened = openSealedBytes(ciphertext, aad, [
    { key: keys.encKey, open: open(keys.encKey) },
    { key: previousKey, open: open(previousKey) },
  ]);
  if (opened) return { trackingNumber: opened.plaintext, usedPrevious: Boolean(previousKey) && opened.key === previousKey };
  try {
    open(keys.encKey)(ciphertext, aad);
  } catch (error) {
    throw error; // the current-key failure; never reveal which key was tried
  }
  throw new Error('tracking_ciphertext_invalid');
}

/** Open a sealed tracking number (current key, then the previous key during a rotation). */
function openTrackingNumber(keys, sealed) {
  return openTrackingNumberWithKeyInfo(keys, sealed).trackingNumber;
}

// ---------- optional freight metadata (migration 032) ----------

const FREIGHT_FIELDS = Object.freeze(['billOfLading', 'liftgateRequired', 'palletCount']);
const MAX_PALLET_COUNT = 99;

/**
 * Optional, non-PII freight details a vendor may attach with a freight / LTL shipment:
 *   billOfLading     the Bill of Lading number (6-20 letters/digits after normalization). It is
 *                    NEVER stored in plaintext: only its last four characters are kept
 *                    (billOfLadingLast4), the same masked-display rule as tracking numbers.
 *   liftgateRequired boolean
 *   palletCount      whole number 1-99
 * Addresses, names, signatures, and contacts are never accepted (unknown fields are refused).
 * Only freight carriers (fedex_freight, ups_freight, ltl_freight) may carry these.
 * @returns {{ billOfLadingLast4: string|null, liftgateRequired: boolean|null, palletCount: number|null }}
 */
function normalizeFreightDetails(carrier, input) {
  const empty = { billOfLadingLast4: null, liftgateRequired: null, palletCount: null };
  if (input === undefined || input === null) return empty;
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new ShippingError('invalid_freight_details');
  const unknown = Object.keys(input).find((k) => !FREIGHT_FIELDS.includes(k));
  if (unknown) throw new ShippingError('unknown_field', `Unknown freight field: ${unknown}.`);
  const hasAny = FREIGHT_FIELDS.some((k) => input[k] !== undefined && input[k] !== null && input[k] !== '');
  if (hasAny && !FREIGHT_CARRIERS.includes(carrier)) {
    throw new ShippingError('freight_details_not_allowed', 'Freight details can only be attached to a freight / LTL carrier shipment.');
  }
  const out = { ...empty };
  if (input.billOfLading !== undefined && input.billOfLading !== null && input.billOfLading !== '') {
    const bol = normalizeTrackingNumber(input.billOfLading);
    if (!/^(?=[0-9A-Z]*\d)[0-9A-Z]{6,20}$/.test(bol)) throw new ShippingError('invalid_bill_of_lading', 'A Bill of Lading number is 6-20 letters or digits and includes at least one digit.');
    out.billOfLadingLast4 = bol.slice(-4);
  }
  if (input.liftgateRequired !== undefined && input.liftgateRequired !== null) {
    if (typeof input.liftgateRequired !== 'boolean') throw new ShippingError('invalid_liftgate_required', 'liftgateRequired must be true or false.');
    out.liftgateRequired = input.liftgateRequired;
  }
  if (input.palletCount !== undefined && input.palletCount !== null && input.palletCount !== '') {
    const n = typeof input.palletCount === 'string' && /^\d{1,2}$/.test(input.palletCount.trim()) ? Number(input.palletCount.trim()) : input.palletCount;
    if (!Number.isInteger(n) || n < 1 || n > MAX_PALLET_COUNT) throw new ShippingError('invalid_pallet_count', `palletCount must be a whole number from 1 to ${MAX_PALLET_COUNT}.`);
    out.palletCount = n;
  }
  return out;
}

function presentFreightDetails(s) {
  if (!s) return null;
  const billOfLadingLast4 = s.billOfLadingLast4 || null;
  const liftgateRequired = typeof s.liftgateRequired === 'boolean' ? s.liftgateRequired : null;
  const palletCount = Number.isInteger(s.palletCount) ? s.palletCount : null;
  if (billOfLadingLast4 === null && liftgateRequired === null && palletCount === null) return null;
  return { billOfLadingLast4, liftgateRequired, palletCount };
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
    trackingUrl: typeof PUBLIC_TRACKING_PAGES[s.carrier] === 'function' ? PUBLIC_TRACKING_PAGES[s.carrier](s.trackingNumber) : null,
    freight: presentFreightDetails(s),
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
    trackingNumberLast4: s.trackingLast4 ? `••••${s.trackingLast4}` : maskTracking(s.trackingNumber),
    freight: presentFreightDetails(s),
    status: s.status,
    statusLabel: STATUS_LABELS[s.status],
    carrierDeliveredAt: s.carrierDeliveredAt,
    attachedAt: s.attachedAt,
  };
}

module.exports = {
  CARRIERS,
  CARRIER_LABELS,
  FREIGHT_CARRIERS,
  FREIGHT_FIELDS,
  TRACKING_LENGTH,
  normalizeFreightDetails,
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
  TRACKING_ENC_INFO,
  TRACKING_INDEX_INFO,
  BLIND_INDEX_RE,
  deriveTrackingKeys,
  normalizeTrackingPair,
  trackingBlindIndex,
  trackingBlindIndexes,
  trackingLast4,
  sealTrackingNumber,
  openTrackingNumber,
  openTrackingNumberWithKeyInfo,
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
