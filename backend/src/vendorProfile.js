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

const PAYOUT_METHODS = Object.freeze(['bank_offramp', 'paypal', 'xrp_wallet']);
const PAYOUT_LABELS = Object.freeze({
  bank_offramp: 'Bank deposit through your off-ramp provider (no crypto needed)',
  paypal: 'PayPal through your off-ramp provider (no crypto needed)',
  xrp_wallet: 'Keep XRP in my own wallet (opt-in)',
});
const CATALOG_KINDS = Object.freeze(['goods', 'services']);
const MAX_CATALOG_ITEMS = 200;
const MAX_RADIUS_MILES = 5000;
const FIELDS = Object.freeze(['catalog', 'serviceRadiusMiles', 'websiteUrl', 'preferredPayoutMethod']);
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
  let url;
  try { url = new URL(value.trim()); } catch { throw new VendorProfileError('invalid_website_url', 'websiteUrl'); }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password || !url.hostname.includes('.')) {
    throw new VendorProfileError('invalid_website_url', 'websiteUrl');
  }
  return url.href;
}

function normalizePayout(value) {
  if (!PAYOUT_METHODS.includes(value)) throw new VendorProfileError('invalid_payout_method', 'preferredPayoutMethod');
  return value;
}

function defaultProfile() {
  return { catalog: [], serviceRadiusMiles: null, websiteUrl: null, preferredPayoutMethod: 'bank_offramp' };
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
  };
  if (Object.hasOwn(body, 'catalog')) next.catalog = normalizeCatalog(body.catalog);
  if (Object.hasOwn(body, 'serviceRadiusMiles')) next.serviceRadiusMiles = normalizeRadius(body.serviceRadiusMiles);
  if (Object.hasOwn(body, 'websiteUrl')) next.websiteUrl = normalizeWebsite(body.websiteUrl);
  if (Object.hasOwn(body, 'preferredPayoutMethod')) next.preferredPayoutMethod = normalizePayout(body.preferredPayoutMethod);
  return next;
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
    cryptoRequired: p.preferredPayoutMethod === 'xrp_wallet',
    createdAt: stored ? stored.createdAt : null,
    updatedAt: stored ? stored.updatedAt : null,
    saved: Boolean(stored),
  };
}

module.exports = {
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
