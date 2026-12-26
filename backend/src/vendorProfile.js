'use strict';

/**
 * Vendor Portal v2 profile: goods / services catalog, service travel radius (miles), website,
 * and preferred payout method. Pure validation; vendorStore.js stores it
 * (migrations/015_vendor_v2_and_shipping.sql, vendor_profiles).
 *
 * Payout methods: 'bank_offramp' (default) and 'paypal' let a vendor be paid out to a bank
 * account or PayPal without ever handling crypto or Xaman, through the vendor's OWN licensed
 * off-ramp provider. 'xrp_wallet' is an explicit opt-in. The preference changes nothing on the
 * ledger: each gift is still one donor escrow (its own DestinationTag and CancelAfter) payable
 * only to the vendor's account, and VeriChar never holds funds, fiat, or keys (0% fee).
 */

const { publicHttpsUrl } = require('./publicHttpsUrl');
const { CARRIERS } = require('./shippingTracking');
const { isShippingTier, SHIPPING_TIER_IDS } = require('./shippingTiers');

/**
 * Self-serve partner onboarding tracks (migration 032). Every existing vendor is a
 * 'local_vendor' with 'local' coverage. 'freight_carrier' and 'national_retail' are tracks a
 * business can choose for itself; choosing one does not mean any named carrier or retailer
 * has signed on with VeriChar.
 */
const PARTNER_TYPES = Object.freeze(['local_vendor', 'freight_carrier', 'national_retail']);
const PARTNER_TYPE_LABELS = Object.freeze({
  local_vendor: 'Local Vendor',
  freight_carrier: 'Freight / Carrier',
  national_retail: 'National Retail',
});
const COVERAGE_SCOPES = Object.freeze(['local', 'regional', 'nationwide']);
const FULFILLMENT_MODES = Object.freeze(['direct_ship', 'freight_ltl', 'retail_order_link', 'edi_webhook']);
const PARTNER_DEFAULT_TIER = Object.freeze({
  local_vendor: 'domestic_express',
  freight_carrier: 'freight_pallet',
  national_retail: 'domestic_express',
});
const MAX_SUPPORTED_CARRIERS = CARRIERS.length;
const PARTNER_FIELDS = Object.freeze([
  'partnerType', 'coverageScope', 'defaultShippingTier', 'businessName',
  'usdotNumber', 'mcNumber', 'fulfillmentMode', 'supportedCarriers',
]);
const FREIGHT_ONLY_FIELDS = Object.freeze(['usdotNumber', 'mcNumber']);

const PAYOUT_METHODS = Object.freeze(['bank_offramp', 'paypal', 'xrp_wallet']);
const PAYOUT_LABELS = Object.freeze({
  bank_offramp: 'Bank deposit through your off-ramp provider (no crypto needed)',
  paypal: 'PayPal through your off-ramp provider (no crypto needed)',
  xrp_wallet: 'Keep XRP in my own wallet (opt-in)',
});
const CATALOG_KINDS = Object.freeze(['goods', 'services']);
const MAX_CATALOG_ITEMS = 200;
const MAX_RADIUS_MILES = 5000;
const FIELDS = Object.freeze(['catalog', 'serviceRadiusMiles', 'websiteUrl', 'preferredPayoutMethod', ...PARTNER_FIELDS]);
const ITEM_FIELDS = Object.freeze(['name', 'kind', 'description', 'unit']);
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

class VendorProfileError extends Error {
  constructor(code, field) {
    super(code);
    this.name = 'VendorProfileError';
    this.code = code;
    this.field = field || null;
  }
}

function text(value, { field, max, required = false }) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new VendorProfileError('required', field);
    return null;
  }
  if (typeof value !== 'string') throw new VendorProfileError('invalid_text', field);
  const t = value.trim().replace(/\s+/g, ' ');
  if (!t && required) throw new VendorProfileError('required', field);
  if (t.length > max || CONTROL_CHARS.test(t)) throw new VendorProfileError('invalid_text', field);
  return t || null;
}

function normalizeCatalog(value) {
  if (!Array.isArray(value) || value.length > MAX_CATALOG_ITEMS) throw new VendorProfileError('invalid_catalog', 'catalog');
  const seen = new Set();
  return value.map((raw, i) => {
    const at = `catalog[${i}]`;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new VendorProfileError('invalid_catalog_item', at);
    const unknown = Object.keys(raw).find((k) => !ITEM_FIELDS.includes(k));
    if (unknown) throw new VendorProfileError('unknown_field', `${at}.${unknown}`);
    if (!CATALOG_KINDS.includes(raw.kind)) throw new VendorProfileError('invalid_catalog_kind', `${at}.kind`);
    const name = text(raw.name, { field: `${at}.name`, max: 120, required: true });
    const key = `${raw.kind}:${name.toLowerCase()}`;
    if (seen.has(key)) throw new VendorProfileError('duplicate_catalog_item', `${at}.name`);
    seen.add(key);
    return {
      name,
      kind: raw.kind,
      description: text(raw.description, { field: `${at}.description`, max: 500 }),
      unit: text(raw.unit, { field: `${at}.unit`, max: 40 }),
    };
  });
}

function normalizeRadius(value) {
  if (value === null) return null;
  const n = typeof value === 'string' && /^\d{1,4}$/.test(value.trim()) ? Number(value.trim()) : value;
  if (!Number.isInteger(n) || n < 0 || n > MAX_RADIUS_MILES) throw new VendorProfileError('invalid_service_radius', 'serviceRadiusMiles');
  return n;
}

function normalizeWebsite(value) {
  if (value === null || value === '') return null;
  if (typeof value !== 'string' || value.length > 2048) throw new VendorProfileError('invalid_website_url', 'websiteUrl');
  const href = publicHttpsUrl(value);
  if (!href) throw new VendorProfileError('invalid_website_url', 'websiteUrl');
  return href;
}

function normalizePayout(value) {
  if (!PAYOUT_METHODS.includes(value)) throw new VendorProfileError('invalid_payout_method', 'preferredPayoutMethod');
  return value;
}

function defaultProfile() {
  return {
    catalog: [], serviceRadiusMiles: null, websiteUrl: null, preferredPayoutMethod: 'bank_offramp',
    partnerType: 'local_vendor', coverageScope: 'local', defaultShippingTier: null, businessName: null,
    usdotNumber: null, mcNumber: null, fulfillmentMode: null, supportedCarriers: [],
  };
}

function oneOf(value, allowed, code, field) {
  if (typeof value !== 'string' || !allowed.includes(value)) throw new VendorProfileError(code, field);
  return value;
}

/** Optional business name used for the OFAC / SAM.gov name screen. Not shown publicly by itself. */
function normalizeBusinessName(value) {
  return text(value, { field: 'businessName', max: 120 });
}

/** USDOT number: 1-8 digits (optional "USDOT" prefix accepted, not stored). */
function normalizeUsdot(value) {
  if (value === null || value === undefined || value === '') return null;
  const raw = typeof value === 'number' && Number.isInteger(value) ? String(value) : value;
  if (typeof raw !== 'string' || raw.length > 20) throw new VendorProfileError('invalid_usdot_number', 'usdotNumber');
  const n = raw.trim().toUpperCase().replace(/^USDOT[\s#:-]*/, '').replace(/[\s-]/g, '');
  if (!/^\d{1,8}$/.test(n)) throw new VendorProfileError('invalid_usdot_number', 'usdotNumber');
  return n;
}

/** MC (motor carrier) number: 5-7 digits, optional "MC" / "MC-" prefix accepted; stored as digits. */
function normalizeMc(value) {
  if (value === null || value === undefined || value === '') return null;
  const raw = typeof value === 'number' && Number.isInteger(value) ? String(value) : value;
  if (typeof raw !== 'string' || raw.length > 20) throw new VendorProfileError('invalid_mc_number', 'mcNumber');
  const n = raw.trim().toUpperCase().replace(/^MC[\s#:-]*/, '').replace(/[\s-]/g, '');
  if (!/^\d{5,7}$/.test(n)) throw new VendorProfileError('invalid_mc_number', 'mcNumber');
  return n;
}

function normalizeSupportedCarriers(value) {
  if (value === null) return [];
  if (!Array.isArray(value) || value.length > MAX_SUPPORTED_CARRIERS) throw new VendorProfileError('invalid_supported_carriers', 'supportedCarriers');
  const out = [];
  for (const c of value) {
    const code = typeof c === 'string' ? c.trim().toLowerCase() : '';
    if (!CARRIERS.includes(code)) throw new VendorProfileError('invalid_supported_carriers', 'supportedCarriers');
    if (!out.includes(code)) out.push(code);
  }
  return out;
}

function normalizeDefaultTier(value) {
  if (value === null || value === undefined || value === '') return null;
  if (!isShippingTier(value)) throw new VendorProfileError('invalid_shipping_tier', 'defaultShippingTier');
  return value;
}

/** The tier a partner fulfills under: its own choice, else the default for its partner type. */
function resolvedDefaultShippingTier(p) {
  if (p && isShippingTier(p.defaultShippingTier)) return p.defaultShippingTier;
  const type = p && PARTNER_TYPES.includes(p.partnerType) ? p.partnerType : 'local_vendor';
  return PARTNER_DEFAULT_TIER[type];
}

/**
 * Validate a profile update. partial (PATCH) keeps fields that are not sent; full (PUT)
 * resets them to the defaults. Throws VendorProfileError.
 */
function applyProfileUpdate(current, body, { partial = true } = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new VendorProfileError('invalid_body');
  const unknown = Object.keys(body).find((k) => !FIELDS.includes(k));
  if (unknown) throw new VendorProfileError('unknown_field', unknown);
  const base = partial ? { ...defaultProfile(), ...(current || {}) } : defaultProfile();
  const next = {
    catalog: base.catalog,
    serviceRadiusMiles: base.serviceRadiusMiles,
    websiteUrl: base.websiteUrl,
    preferredPayoutMethod: base.preferredPayoutMethod,
    partnerType: PARTNER_TYPES.includes(base.partnerType) ? base.partnerType : 'local_vendor',
    coverageScope: COVERAGE_SCOPES.includes(base.coverageScope) ? base.coverageScope : 'local',
    defaultShippingTier: isShippingTier(base.defaultShippingTier) ? base.defaultShippingTier : null,
    businessName: base.businessName || null,
    usdotNumber: base.usdotNumber || null,
    mcNumber: base.mcNumber || null,
    fulfillmentMode: FULFILLMENT_MODES.includes(base.fulfillmentMode) ? base.fulfillmentMode : null,
    supportedCarriers: Array.isArray(base.supportedCarriers) ? [...base.supportedCarriers] : [],
  };
  const previousType = next.partnerType;
  if (Object.hasOwn(body, 'catalog')) next.catalog = normalizeCatalog(body.catalog);
  if (Object.hasOwn(body, 'serviceRadiusMiles')) next.serviceRadiusMiles = normalizeRadius(body.serviceRadiusMiles);
  if (Object.hasOwn(body, 'websiteUrl')) next.websiteUrl = normalizeWebsite(body.websiteUrl);
  if (Object.hasOwn(body, 'preferredPayoutMethod')) next.preferredPayoutMethod = normalizePayout(body.preferredPayoutMethod);

  // Partner onboarding fields. On a full PUT, partner fields that are not sent keep what is
  // stored (an older page that only sends catalog / radius / website / payout never resets a
  // freight or national retail partner back to a local vendor).
  const partnerBase = partial ? next : { ...next, ...partnerFieldsOf(current) };
  for (const k of ['partnerType', 'coverageScope', 'defaultShippingTier', 'businessName', 'usdotNumber', 'mcNumber', 'fulfillmentMode', 'supportedCarriers']) {
    next[k] = partnerBase[k];
  }
  if (Object.hasOwn(body, 'partnerType')) next.partnerType = oneOf(body.partnerType, PARTNER_TYPES, 'invalid_partner_type', 'partnerType');
  if (Object.hasOwn(body, 'coverageScope')) next.coverageScope = oneOf(body.coverageScope, COVERAGE_SCOPES, 'invalid_coverage_scope', 'coverageScope');
  if (Object.hasOwn(body, 'defaultShippingTier')) next.defaultShippingTier = normalizeDefaultTier(body.defaultShippingTier);
  if (Object.hasOwn(body, 'businessName')) next.businessName = normalizeBusinessName(body.businessName);
  if (Object.hasOwn(body, 'usdotNumber')) next.usdotNumber = normalizeUsdot(body.usdotNumber);
  if (Object.hasOwn(body, 'mcNumber')) next.mcNumber = normalizeMc(body.mcNumber);
  if (Object.hasOwn(body, 'fulfillmentMode')) {
    next.fulfillmentMode = body.fulfillmentMode === null || body.fulfillmentMode === '' ? null
      : oneOf(body.fulfillmentMode, FULFILLMENT_MODES, 'invalid_fulfillment_mode', 'fulfillmentMode');
  }
  if (Object.hasOwn(body, 'supportedCarriers')) next.supportedCarriers = normalizeSupportedCarriers(body.supportedCarriers);

  // USDOT / MC numbers belong to the freight / carrier track only.
  if (next.partnerType !== 'freight_carrier') {
    const sent = FREIGHT_ONLY_FIELDS.find((k) => Object.hasOwn(body, k) && body[k] !== null && body[k] !== '');
    if (sent) throw new VendorProfileError('freight_fields_only_for_freight_carrier', sent);
    // Switching away from the freight track clears its authority numbers.
    if (previousType === 'freight_carrier' || next.usdotNumber || next.mcNumber) {
      next.usdotNumber = null;
      next.mcNumber = null;
    }
  }
  return next;
}

function partnerFieldsOf(stored) {
  const d = defaultProfile();
  const s = stored || {};
  return {
    partnerType: PARTNER_TYPES.includes(s.partnerType) ? s.partnerType : d.partnerType,
    coverageScope: COVERAGE_SCOPES.includes(s.coverageScope) ? s.coverageScope : d.coverageScope,
    defaultShippingTier: isShippingTier(s.defaultShippingTier) ? s.defaultShippingTier : null,
    businessName: s.businessName || null,
    usdotNumber: s.usdotNumber || null,
    mcNumber: s.mcNumber || null,
    fulfillmentMode: FULFILLMENT_MODES.includes(s.fulfillmentMode) ? s.fulfillmentMode : null,
    supportedCarriers: Array.isArray(s.supportedCarriers) ? s.supportedCarriers.filter((c) => CARRIERS.includes(c)) : [],
  };
}

function presentProfile(address, stored) {
  const p = stored || defaultProfile();
  return {
    vendorAddress: address,
    catalog: p.catalog,
    serviceRadiusMiles: p.serviceRadiusMiles,
    websiteUrl: p.websiteUrl,
    preferredPayoutMethod: p.preferredPayoutMethod,
    preferredPayoutLabel: PAYOUT_LABELS[p.preferredPayoutMethod],
    ...partnerFieldsOf(p),
    partnerTypeLabel: PARTNER_TYPE_LABELS[partnerFieldsOf(p).partnerType],
    resolvedDefaultShippingTier: resolvedDefaultShippingTier(partnerFieldsOf(p)),
    cryptoRequired: p.preferredPayoutMethod === 'xrp_wallet',
    createdAt: stored ? stored.createdAt : null,
    updatedAt: stored ? stored.updatedAt : null,
    saved: Boolean(stored),
  };
}

module.exports = {
  PARTNER_TYPES,
  PARTNER_TYPE_LABELS,
  COVERAGE_SCOPES,
  FULFILLMENT_MODES,
  PARTNER_DEFAULT_TIER,
  PARTNER_FIELDS,
  SHIPPING_TIER_IDS,
  resolvedDefaultShippingTier,
  partnerFieldsOf,
  PAYOUT_METHODS,
  PAYOUT_LABELS,
  CATALOG_KINDS,
  MAX_CATALOG_ITEMS,
  MAX_RADIUS_MILES,
  VendorProfileError,
  defaultProfile,
  applyProfileUpdate,
  presentProfile,
};
