'use strict';

/**
 * Logistics-based shipping tiers.
 *
 * A tier describes how long fulfillment physically takes (a handheld local drop, an expedited
 * parcel, a pallet on LTL freight, a multi-day crew deployment, or a cross-border shipment),
 * not how urgent the need is. Each tier sets the shipment cutoff: the vendor cannot attach a
 * shipment / mark an order shipped once CancelAfter is this close (shipmentCutoffStatus).
 *
 * Every tier keeps the same two invariants from the protocol hardening:
 *   - CREDENTIAL_BUFFER_SEC (24h): an escrow must end at least 24h before the recipient's
 *     XLS-70 credential expires.
 *   - MIN_FULFILLMENT_WINDOW_SEC (24h): at least 24h for the vendor to fulfill after the
 *     escrow is created, on top of the tier's shipping cutoff.
 * so the minimum escrow window is shippingCutoffSeconds + 24h and the minimum credential
 * time remaining is shippingCutoffSeconds + 24h + 24h.
 *
 * The chosen tier AND its resolved shippingCutoffSeconds are stored on the need and
 * snapshotted onto the gift request and the escrow when the donor starts / links the gift,
 * so tuning a tier default later never changes the rules an in-flight escrow was made under.
 * Records created before shipping tiers existed (null / missing fields) fall back to
 * domestic_express (72h), the previous fixed cutoff.
 */

const HOUR = 60 * 60;
const DAY = 24 * HOUR;

const CREDENTIAL_BUFFER_SEC = 24 * HOUR;
const MIN_FULFILLMENT_WINDOW_SEC = 24 * HOUR;
const DEFAULT_SHIPPING_TIER = 'domestic_express';

function tier(id, label, shippingCutoffSeconds, description) {
  const minCancelAfterSeconds = shippingCutoffSeconds + MIN_FULFILLMENT_WINDOW_SEC;
  return Object.freeze({
    id,
    label,
    description,
    shippingCutoffSeconds,
    minCancelAfterSeconds,
    minCredentialRemainingSeconds: minCancelAfterSeconds + CREDENTIAL_BUFFER_SEC,
  });
}

const SHIPPING_TIERS = Object.freeze({
  same_day_local: tier('same_day_local', 'Same-day local', 24 * HOUR,
    'Local pickup, handheld supplies, small courier drops'),
  domestic_express: tier('domestic_express', 'Domestic express', 72 * HOUR,
    'Standard expedited parcels, medical/hygiene kits'),
  freight_pallet: tier('freight_pallet', 'Freight / pallet', 7 * DAY,
    'Pallets of water, generators, bulk food, LTL freight'),
  crew_dispatch: tier('crew_dispatch', 'Crew dispatch', 14 * DAY,
    'Linemen, utility/tree/restoration crews, multi-day jobs'),
  international_customs: tier('international_customs', 'International / customs', 14 * DAY,
    'Cross-border relief and customs clearance'),
});

const SHIPPING_TIER_IDS = Object.freeze(Object.keys(SHIPPING_TIERS));

function isShippingTier(value) {
  return typeof value === 'string' && Object.hasOwn(SHIPPING_TIERS, value);
}

class ShippingTierError extends Error {
  constructor(code, field, message) {
    super(message || code);
    this.name = 'ShippingTierError';
    this.code = code;
    this.field = field;
  }
}

/**
 * Normalize an optional tier name from a request. undefined / null / '' -> the default tier.
 * Unknown names throw ShippingTierError('invalid_shipping_tier').
 */
function normalizeShippingTier(value) {
  if (value === undefined || value === null || value === '') return DEFAULT_SHIPPING_TIER;
  if (!isShippingTier(value)) {
    throw new ShippingTierError('invalid_shipping_tier', 'shippingTier',
      `shippingTier must be one of: ${SHIPPING_TIER_IDS.join(', ')}`);
  }
  return value;
}

function isCutoff(value) {
  return Number.isInteger(value) && value >= 0;
}

/**
 * The immutable shipping snapshot for a stored need / gift request / escrow record.
 * A record written with shipping tiers carries BOTH its tier and the cutoff resolved when it
 * was written, and the stored cutoff is always used as-is (so later changes to a tier's
 * default never move an in-flight escrow). Any record where shippingTier OR
 * shippingCutoffSeconds is null / missing (records created before shipping tiers existed)
 * falls back to domestic_express (259,200 s / 72h), the previous fixed cutoff.
 */
function shippingSnapshotOf(record) {
  const r = record && typeof record === 'object' ? record : {};
  if (isShippingTier(r.shippingTier) && isCutoff(r.shippingCutoffSeconds)) {
    return { shippingTier: r.shippingTier, shippingCutoffSeconds: r.shippingCutoffSeconds, snapshotted: true };
  }
  return {
    shippingTier: DEFAULT_SHIPPING_TIER,
    shippingCutoffSeconds: SHIPPING_TIERS[DEFAULT_SHIPPING_TIER].shippingCutoffSeconds,
    snapshotted: false,
  };
}

/** A fresh snapshot for a newly chosen tier (what gets stored on a need). */
function snapshotForTier(tierId) {
  const id = normalizeShippingTier(tierId);
  return { shippingTier: id, shippingCutoffSeconds: SHIPPING_TIERS[id].shippingCutoffSeconds };
}

/** Public catalog for portal config / UI pickers. */
function shippingTierCatalog() {
  return SHIPPING_TIER_IDS.map((id) => ({ ...SHIPPING_TIERS[id], default: id === DEFAULT_SHIPPING_TIER }));
}

module.exports = {
  SHIPPING_TIERS,
  SHIPPING_TIER_IDS,
  DEFAULT_SHIPPING_TIER,
  CREDENTIAL_BUFFER_SEC,
  MIN_FULFILLMENT_WINDOW_SEC,
  ShippingTierError,
  isShippingTier,
  normalizeShippingTier,
  shippingSnapshotOf,
  snapshotForTier,
  shippingTierCatalog,
};
