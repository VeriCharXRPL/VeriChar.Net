'use strict';

/**
 * Charity Portal (Testnet): wallet sign-in, sessions, and itemized need listings.
 *
 * Sign-in. A charity proves control of its XRPL account with the existing off-ledger
 * wallet-ownership proof (walletProof.js): a server-issued, single-use challenge bound
 * to one classic address, one EIN, the verichar.net domain, and a random nonce. The
 * portal then looks for a charity application whose encrypted EIN and XRPL account
 * match the proven pair. No match means no session (fail closed). A match opens a
 * short-lived session tied to that application; the application's current review
 * status is re-read on every request, so a charity moved out of `verified` loses
 * need-listing access immediately.
 *
 * Lookup without decrypting every row: each charity application carries
 * wallet_link_hash = HMAC-SHA256(linkKey, "charity:<ein>:<classic address>"), where
 * linkKey is derived from APPLICATION_DATA_KEY with HKDF-SHA256. The hash reveals
 * neither value without the deployment key.
 *
 * Needs. A verified charity lists a specific item, quantity, unit price, and the named
 * vendor whose XRPL account is the only escrow destination. VeriChar stores the
 * listing only: it never receives, holds, or moves funds, and a need is not a
 * donation, a receipt, or a ledger transaction.
 *
 * XRPL rules applied (checked against xrpl.org):
 * - Amounts: XRP is expressed in drops, integer strings; 1 XRP = 1,000,000 drops;
 *   at most 6 decimal places of XRP; total XRP supply is 10^17 drops.
 *   https://xrpl.org/docs/references/protocol/data-types/basic-data-types#specifying-currency-amounts
 * - Escrow: CancelAfter and FinishAfter are seconds since the Ripple Epoch
 *   (2000-01-01T00:00:00Z, Unix 946684800) and immutable; a conditional escrow must
 *   carry CancelAfter. https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * - Token escrow (TokenEscrow amendment): a trust line token can be escrowed only when
 *   its issuer has enabled Allow Trust Line Locking. RLUSD stays unavailable here until
 *   that is true for the RLUSD issuer.
 * - Destination: EscrowCreate Destination is an AccountID, so the vendor must give a
 *   classic address (an X-address is refused).
 * - Destination tag: VeriChar assigns every need its own unique, stable DestinationTag
 *   (UInt32, 1..4294967295). A donor's EscrowCreate carries it so the gift can be matched
 *   to exactly one need. Tags "do not have direct on-ledger functionality" except that an
 *   account with RequireDest (lsfRequireDestTag) refuses untagged incoming funds.
 *   https://xrpl.org/docs/concepts/transactions/source-and-destination-tags
 *   A vendor therefore must receive at an XRPL account it controls itself, not a hosted
 *   (exchange) deposit address that needs its own tag: one transaction carries one tag.
 */

const { createHash, createHmac, hkdfSync, randomBytes, randomInt, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const { normalizeEin } = require('./irsRegistry');

const SESSION_TTL_SECONDS = 2 * 60 * 60;
const SESSION_TOKEN_PREFIX = 'vcs_';
const SESSION_TOKEN_RE = /^vcs_[0-9a-f]{64}$/;
const PORTAL_PROOF_DOMAINS = Object.freeze(['verichar.net', 'www.verichar.net']);

const { normalizeShippingTier, snapshotForTier, shippingSnapshotOf, ShippingTierError } = require('./shippingTiers');
const { XRPL_EPOCH_OFFSET_SECONDS, toXrplTime, fromXrplTime } = require('./xrplEpoch');

const RIPPLE_EPOCH_UNIX = XRPL_EPOCH_OFFSET_SECONDS;
const MAX_XRP_DROPS = 100000000000000000n; // 10^17 drops: the entire XRP supply
// M6: a need's dollar invoice total, in cents (migration 023 CHECK): $0.01 .. $100,000,000.00.
const MAX_USD_CENTS = 10_000_000_000;
const MAX_QUANTITY = 1_000_000;
const MIN_CANCEL_AFTER_DAYS = 1;
const MAX_CANCEL_AFTER_DAYS = 365; // matches donationRails.MAX_CANCEL_AFTER_SECONDS
const MAX_LISTING_DAYS = 365;
const MAX_OPEN_NEEDS = 50;
const UINT32_MAX = 0xFFFFFFFF;

const NEED_FIELDS = Object.freeze([
  'item', 'quantity', 'unitPriceXrp', 'currency', 'vendorName', 'vendorAddress',
  'vendorDestinationTag', 'description', 'listingExpiresAt', 'cancelAfterDays',
  // M6: optional dollar invoice total, as dollars ("250", "250.5", 250.5) or whole cents (25050). Never both.
  'amountUsd', 'amountUsdCents',
  // Optional logistics-based shipping tier (shippingTiers.js). Omitted on create -> domestic_express;
  // omitted on edit -> the need keeps its current tier (see resolveNeedShippingTier).
  'shippingTier',
  'tradeCategory',
  'postalCode',
]);
const NEED_TRADE_CATEGORIES = Object.freeze([
  'electrical', 'plumbing', 'hvac', 'roofing_structural', 'general_contracting',
  'medical_supplies', 'logistics_freight', 'emergency_equipment', 'civil_infrastructure', 'specialized_services',
]);

const CURRENCIES = Object.freeze({
  XRP: Object.freeze({ code: 'XRP', available: true, note: 'Native XRP conditional escrow (EscrowCreate Amount in drops).' }),
  RLUSD: Object.freeze({
    code: 'RLUSD',
    available: false,
    note: 'Unavailable: escrowing a trust line token requires the issuer to enable Allow Trust Line Locking (TokenEscrow). The RLUSD issuer has not enabled it.',
  }),
});

const CHARITY_STATUS_COPY = Object.freeze({
  submitted: 'Application received. A reviewer has not started yet.',
  in_review: 'A reviewer is checking your application against public records.',
  verified: 'Verified on Testnet by a VeriChar reviewer against dated public records. This is not an IRS determination.',
  rejected: 'Not verified. Contact VeriChar@proton.me if you believe this is a mistake.',
});

class CharityPortalError extends Error {
  constructor(code, field, status = 400) {
    super(code);
    this.code = code;
    this.field = field || null;
    this.status = status;
  }
}

function safeEin(value) {
  try {
    return normalizeEin(value);
  } catch {
    return null;
  }
}

function fail(code, field, status) {
  throw new CharityPortalError(code, field, status);
}

/** 32-byte HMAC key for wallet links, derived from the application data key. */
function deriveWalletLinkKey(applicationDataKey) {
  if (!Buffer.isBuffer(applicationDataKey) || applicationDataKey.length !== 32) {
    throw new Error('application data key must be 32 bytes');
  }
  return Buffer.from(hkdfSync('sha256', applicationDataKey, Buffer.alloc(0), 'verichar charity wallet link v1', 32));
}

/** Classic address for a classic or X-address, or null. */
function toClassicAddress(address) {
  if (typeof address !== 'string') return null;
  if (xrpl.isValidClassicAddress(address)) return address;
  if (xrpl.isValidXAddress(address)) {
    try {
      return xrpl.xAddressToClassicAddress(address).classicAddress;
    } catch {
      return null;
    }
  }
  return null;
}

/** HMAC link between one EIN and one classic XRPL address, or null when either is missing. */
function walletLinkHash(linkKey, ein, address) {
  const normalized = safeEin(ein);
  const classic = toClassicAddress(address);
  if (!normalized || !classic) return null;
  return createHmac('sha256', linkKey).update(`charity:${normalized}:${classic}`, 'utf8').digest('hex');
}

/** Link hash for a charity application's decrypted private data, or null. */
function walletLinkHashForApplication(linkKey, kind, privateData) {
  if (kind !== 'charity' || !privateData) return null;
  return walletLinkHash(linkKey, privateData.taxId, privateData.xrplAccount);
}

/**
 * Marker stored for a charity application with no EIN or no XRPL account, so it is not
 * rescanned on every sign-in. Its HMAC input has a different prefix, so it can never
 * equal a real charity wallet link.
 */
function unlinkableMarker(linkKey, applicationId) {
  return createHmac('sha256', linkKey).update(`unlinkable:${applicationId}`, 'utf8').digest('hex');
}

function createSessionToken() {
  return SESSION_TOKEN_PREFIX + randomBytes(32).toString('hex');
}

function hashSessionToken(token) {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

const HOST_PORTAL_COOKIE_NAME = '__Host-vc_charity_session';
const DEV_PORTAL_COOKIE_NAME = 'vc_charity_session';
const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function isSecurePortalRequest(request, production = false) {
  if (production) return true;
  const proto = String((request && request.headers && request.headers['x-forwarded-proto']) || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  return Boolean(request && request.socket && request.socket.encrypted);
}

function appendPortalSetCookie(response, cookie) {
  if (!response || typeof response.setHeader !== 'function') return;
  const prev = typeof response.getHeader === 'function' ? response.getHeader('Set-Cookie') : undefined;
  if (!prev) response.setHeader('Set-Cookie', cookie);
  else if (Array.isArray(prev)) response.setHeader('Set-Cookie', [...prev, cookie]);
  else response.setHeader('Set-Cookie', [prev, cookie]);
}

function setPortalSessionCookie(request, response, token, { production = false, maxAgeSeconds = SESSION_TTL_SECONDS } = {}) {
  const secure = isSecurePortalRequest(request, production);
  const name = secure ? HOST_PORTAL_COOKIE_NAME : DEV_PORTAL_COOKIE_NAME;
  const parts = [name + '=' + token, 'HttpOnly', 'Path=/', 'SameSite=Strict', 'Max-Age=' + maxAgeSeconds];
  if (secure) parts.push('Secure');
  appendPortalSetCookie(response, parts.join('; '));
}

function clearPortalSessionCookie(request, response, { production = false } = {}) {
  const secure = isSecurePortalRequest(request, production);
  const clearOne = (name, withSecure) => {
    const parts = [name + '=', 'HttpOnly', 'Path=/', 'SameSite=Strict', 'Max-Age=0'];
    if (withSecure) parts.push('Secure');
    appendPortalSetCookie(response, parts.join('; '));
  };
  if (secure) {
    clearOne(HOST_PORTAL_COOKIE_NAME, true);
    clearOne(DEV_PORTAL_COOKIE_NAME, true);
  } else {
    clearOne(DEV_PORTAL_COOKIE_NAME, false);
  }
}

function readPortalSessionCookie(request, { production = false } = {}) {
  const raw = String((request && request.headers && request.headers.cookie) || '');
  if (!raw) return null;
  const accepted = isSecurePortalRequest(request, production)
    ? [HOST_PORTAL_COOKIE_NAME]
    : [DEV_PORTAL_COOKIE_NAME, HOST_PORTAL_COOKIE_NAME];
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (!accepted.includes(part.slice(0, idx).trim())) continue;
    const val = part.slice(idx + 1).trim();
    if (SESSION_TOKEN_RE.test(val)) return val;
  }
  return null;
}

function portalCookieCsrfAllowed(request, corsOrigins = null) {
  const method = String((request && request.method) || 'GET').toUpperCase();
  if (SAFE_HTTP_METHODS.has(method)) return true;
  const csrf = String((request && request.headers && request.headers['x-verichar-csrf']) || '').trim();
  if (csrf !== '1') return false;
  if (Array.isArray(corsOrigins) && corsOrigins.length > 0) {
    const origin = request && request.headers ? request.headers.origin : undefined;
    if (origin) {
      if (!corsOrigins.includes(origin)) return false;
    } else if (request && request.headers && request.headers.referer) {
      try {
        if (!corsOrigins.includes(new URL(request.headers.referer).origin)) return false;
      } catch { return false; }
    } else {
      return false;
    }
  }
  return true;
}

function extractSessionToken(request, { production = false, corsOrigins = null } = {}) {
  const header = request && request.headers && request.headers.authorization;
  if (typeof header === 'string') {
    const match = /^Bearer (\S+)$/.exec(header);
    if (match && SESSION_TOKEN_RE.test(match[1])) {
      return { token: match[1], viaCookie: false, csrfFailed: false };
    }
  }
  const fromCookie = readPortalSessionCookie(request, { production });
  if (!fromCookie) return { token: null, viaCookie: false, csrfFailed: false };
  if (!portalCookieCsrfAllowed(request, corsOrigins)) return { token: null, viaCookie: true, csrfFailed: true };
  return { token: fromCookie, viaCookie: true, csrfFailed: false };
}

/** Session token from an Authorization header or HttpOnly cookie (with CSRF check), or null. */
function readSessionToken(request, opts) {
  return extractSessionToken(request, opts).token;
}

function sameHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

/** Pick the application a proven wallet signs in to: verified first, then most recent. */
function chooseLinkedApplication(applications) {
  const charities = (applications || []).filter((a) => a && a.kind === 'charity');
  if (charities.length === 0) return null;
  const rank = { verified: 0, in_review: 1, submitted: 2, rejected: 3 };
  return [...charities].sort((a, b) => {
    const byStatus = (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
    if (byStatus !== 0) return byStatus;
    return Date.parse(b.created_at || 0) - Date.parse(a.created_at || 0);
  })[0];
}

function text(value, field, max, { required = true } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) fail('invalid_field', field);
    return '';
  }
  if (typeof value !== 'string') fail('invalid_field', field);
  // Plain text only: no control characters other than newline and tab.
  const normalized = value.replace(/\r\n?/g, '\n').trim();
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(normalized)) fail('invalid_field', field);
  if ((required && !normalized) || normalized.length > max) fail('invalid_field', field);
  return normalized;
}

/** XRP decimal string (max 6 decimals) to integer drops, as a BigInt. */
function xrpToDropsBigInt(value, field) {
  if (typeof value !== 'string' || !/^\d{1,12}(\.\d{1,6})?$/.test(value.trim())) fail('invalid_amount', field);
  let drops;
  try {
    drops = BigInt(xrpl.xrpToDrops(value.trim()));
  } catch {
    fail('invalid_amount', field);
  }
  if (drops <= 0n) fail('invalid_amount', field);
  return drops;
}

/**
 * M6: the optional dollar invoice total in whole cents, or null when none was entered.
 * Dollars: a string or number with at most 2 decimals; cents: a safe integer. Both must be > 0 and
 * <= MAX_USD_CENTS; negative, zero, NaN, Infinity, 3+ decimals and exponent forms are rejected.
 */
function usdCentsFromInput(input) {
  const blank = (v) => v === undefined || v === null || v === '';
  if (!blank(input.amountUsd) && !blank(input.amountUsdCents)) fail('invalid_amount_usd', 'amountUsd');
  if (!blank(input.amountUsdCents)) {
    const c = input.amountUsdCents;
    if (!Number.isSafeInteger(c) || c < 1 || c > MAX_USD_CENTS) fail('invalid_amount_usd', 'amountUsdCents');
    return c;
  }
  if (blank(input.amountUsd)) return null;
  const v = input.amountUsd;
  let s;
  if (typeof v === 'number') {
    if (!Number.isFinite(v) || v <= 0) fail('invalid_amount_usd', 'amountUsd');
    s = String(v);
  } else if (typeof v === 'string') {
    s = v.trim();
  } else {
    fail('invalid_amount_usd', 'amountUsd');
  }
  const m = /^(\d{1,9})(?:\.(\d{1,2}))?$/.exec(s);
  if (!m) fail('invalid_amount_usd', 'amountUsd');
  const cents = Number(m[1]) * 100 + Number((m[2] || '').padEnd(2, '0'));
  if (!Number.isSafeInteger(cents) || cents < 1 || cents > MAX_USD_CENTS) fail('invalid_amount_usd', 'amountUsd');
  return cents;
}

/** "250.00" from 25000 cents; null stays null (never a made-up amount). */
function usdCentsToString(cents) {
  if (cents === null || cents === undefined) return null;
  const c = Number(cents);
  if (!Number.isSafeInteger(c) || c < 1) return null;
  return Math.floor(c / 100) + '.' + String(c % 100).padStart(2, '0');
}

function dropsToXrpString(drops) {
  if (drops === null || drops === undefined) return null;
  const d = BigInt(drops);
  const whole = d / 1_000_000n;
  const frac = (d % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

/**
 * Validate a need create/update body. Returns normalized fields; throws CharityPortalError.
 * @param {object} input
 * @param {{ nowMs: number, charityAddress?: string|null, controlledAddresses?: Set<string> }} ctx
 */
function validateNeedInput(input, { nowMs = Date.now(), charityAddress = null, controlledAddresses = new Set() } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) fail('invalid_body');
  for (const key of Object.keys(input)) {
    if (!NEED_FIELDS.includes(key)) fail('unknown_field', key);
  }

  const currency = input.currency === undefined ? 'XRP' : input.currency;
  if (typeof currency !== 'string' || !Object.hasOwn(CURRENCIES, currency)) fail('invalid_currency', 'currency');
  if (!CURRENCIES[currency].available) fail('currency_unavailable', 'currency', 422);

  const item = text(input.item, 'item', 120);
  const description = text(input.description, 'description', 1000);

  if (input.tradeCategory !== undefined && !NEED_TRADE_CATEGORIES.includes(input.tradeCategory)) {
    fail('invalid_trade_category', 'tradeCategory');
  }
  let postalCode = null;
  if (input.postalCode !== undefined && input.postalCode !== null && input.postalCode !== '') {
    postalCode = text(input.postalCode, 'postalCode', 12);
    if (!/^[A-Za-z0-9][A-Za-z0-9 -]*$/.test(postalCode)) fail('invalid_field', 'postalCode');
  }

  const rawVendorName = input.vendorName === undefined || input.vendorName === null ? '' : (typeof input.vendorName === 'string' ? input.vendorName.trim() : input.vendorName);
  const rawVendorAddress = input.vendorAddress === undefined || input.vendorAddress === null ? '' : (typeof input.vendorAddress === 'string' ? input.vendorAddress.trim() : input.vendorAddress);
  const hasVendorName = rawVendorName !== '';
  const hasVendorAddress = rawVendorAddress !== '';

  let vendorName = null;
  let vendorAddress = null;
  if (hasVendorName || hasVendorAddress) {
    vendorName = text(input.vendorName, 'vendorName', 120);
    if (typeof rawVendorAddress !== 'string' || !xrpl.isValidClassicAddress(rawVendorAddress)) {
      fail('invalid_vendor_address', 'vendorAddress');
    }
    vendorAddress = rawVendorAddress;
    const charityClassic = toClassicAddress(charityAddress);
    if (charityClassic && vendorAddress === charityClassic) {
      // Funds go only to the vendor; a charity can never name its own account.
      fail('vendor_is_charity', 'vendorAddress');
    }
    if (controlledAddresses.has(vendorAddress)) fail('custodial_address_rejected', 'vendorAddress');
  }

  const quantity = input.quantity;
  if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > MAX_QUANTITY) fail('invalid_quantity', 'quantity');

  const amountUsdCents = usdCentsFromInput(input);
  const hasUnitXrp = input.unitPriceXrp !== undefined && input.unitPriceXrp !== null && String(input.unitPriceXrp).trim() !== '';
  let unitPriceDrops = null;
  let totalDrops = null;
  if (hasUnitXrp) {
    unitPriceDrops = xrpToDropsBigInt(input.unitPriceXrp, 'unitPriceXrp');
    totalDrops = unitPriceDrops * BigInt(quantity);
    if (totalDrops > MAX_XRP_DROPS) fail('invalid_amount', 'unitPriceXrp');
  } else if (amountUsdCents == null) {
    fail('invalid_amount_usd', 'amountUsd');
  }

  // VeriChar assigns the destination tag (allocateDestinationTag); a vendor-chosen tag
  // would collide with it, because one transaction carries one DestinationTag.
  if (input.vendorDestinationTag !== undefined && input.vendorDestinationTag !== null && input.vendorDestinationTag !== '') {
    fail('vendor_destination_tag_retired', 'vendorDestinationTag');
  }

  const cancelAfterDays = input.cancelAfterDays;
  if (!Number.isInteger(cancelAfterDays) || cancelAfterDays < MIN_CANCEL_AFTER_DAYS || cancelAfterDays > MAX_CANCEL_AFTER_DAYS) {
    fail('invalid_cancel_after_days', 'cancelAfterDays');
  }

  if (typeof input.listingExpiresAt !== 'string') fail('invalid_listing_expires_at', 'listingExpiresAt');
  const expiresMs = Date.parse(input.listingExpiresAt);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs + 60 * 60 * 1000 || expiresMs > nowMs + MAX_LISTING_DAYS * 86400 * 1000) {
    fail('invalid_listing_expires_at', 'listingExpiresAt');
  }
  // The last possible escrow CancelAfter (a gift made at the listing's final second)
  // must fit the XRPL UInt32 Ripple-epoch field.
  const latestCancelAfter = toXrplTime(expiresMs) + cancelAfterDays * 86400;
  if (latestCancelAfter > UINT32_MAX) fail('invalid_listing_expires_at', 'listingExpiresAt');

  return {
    item,
    quantity,
    unitPriceDrops: unitPriceDrops == null ? null : unitPriceDrops.toString(),
    totalDrops: totalDrops == null ? null : totalDrops.toString(),
    amountUsdCents,
    currency,
    vendorName,
    vendorAddress,
    description,
    listingExpiresAt: new Date(expiresMs).toISOString(),
    cancelAfterDays,
    // Present only when the charity sent shippingTier; the API resolves and snapshots it.
    ...(input.shippingTier === undefined ? {} : { shippingTier: shippingTierFromInput(input.shippingTier) }),
    ...(input.tradeCategory === undefined ? {} : { tradeCategory: input.tradeCategory }),
    ...(input.postalCode === undefined ? {} : { postalCode }),
  };
}

/** Optional shippingTier from a need body; unknown names are rejected. */
function shippingTierFromInput(value) {
  try {
    return normalizeShippingTier(value);
  } catch (error) {
    if (error instanceof ShippingTierError) fail(error.code, 'shippingTier');
    throw error;
  }
}

/**
 * Resolve the shipping tier snapshot stored on a need.
 * Create: omitted -> domestic_express. Edit: omitted -> keep the need's current snapshot
 * (an older need without one falls back to domestic_express). A sent tier is re-resolved
 * from the catalog and stored together with its cutoff seconds.
 */
function resolveNeedShippingTier(fields, existing = null) {
  if (fields.shippingTier !== undefined) return snapshotForTier(fields.shippingTier);
  if (existing) {
    const snap = shippingSnapshotOf(existing);
    return { shippingTier: snap.shippingTier, shippingCutoffSeconds: snap.shippingCutoffSeconds };
  }
  return snapshotForTier(undefined);
}

/**
 * A random destination tag candidate (1..4294967295). Random rather than sequential so a
 * tag reveals nothing about how many needs exist; the store retries until it is unused.
 */
function allocateDestinationTag(random = randomInt) {
  return random(1, UINT32_MAX + 1);
}

function isDestinationTag(value) {
  return Number.isInteger(value) && value >= 1 && value <= UINT32_MAX;
}

/**
 * Escrow terms a donor's own EscrowCreate would carry for this need if signed at nowMs.
 * Informational only: VeriChar does not build, sign, or submit anything here.
 */
function escrowTermsForNeed(need, nowMs = Date.now()) {
  const nowRipple = toXrplTime(nowMs);
  const cancelAfter = nowRipple + need.cancelAfterDays * 86400;
  return {
    destination: need.vendorAddress,
    destinationTag: need.destinationTag,
    destinationTagRequired: true,
    amountDrops: need.totalDrops ?? null,
    quotedAtCheckout: need.totalDrops == null,
    cancelAfterSeconds: need.cancelAfterDays * 86400,
    cancelAfterIfSignedNow: cancelAfter,
    cancelAfterIfSignedNowIso: new Date(fromXrplTime(cancelAfter)).toISOString(),
    rippleEpochUnix: RIPPLE_EPOCH_UNIX,
    condition: 'PREIMAGE-SHA-256, required',
  };
}

/** The need's shipping tier snapshot for views (older needs fall back to domestic_express, 72h). */
function shippingView(record) {
  const snap = shippingSnapshotOf(record);
  return { shippingTier: snap.shippingTier, shippingCutoffSeconds: snap.shippingCutoffSeconds };
}

/** Public/charity view of a stored need record. */
function presentNeed(record, { nowMs = Date.now(), includeEvents = false } = {}) {
  const expired = record.status === 'open' && Date.parse(record.listingExpiresAt) <= nowMs;
  const view = {
    id: record.id,
    charityId: record.applicationId,
    status: expired ? 'expired' : record.status,
    item: record.item,
    quantity: record.quantity,
    unitPriceXrp: dropsToXrpString(record.unitPriceDrops),
    unitPriceDrops: record.unitPriceDrops ?? null,
    totalXrp: dropsToXrpString(record.totalDrops),
    totalDrops: record.totalDrops ?? null,
    // M6: the charity's stored dollar invoice total ("250.00"), or null: never converted from XRP.
    amountUsd: usdCentsToString(record.amountUsdCents),
    amountUsdCents: record.amountUsdCents == null ? null : Number(record.amountUsdCents),
    currency: record.currency,
    destinationTag: record.destinationTag,
    destinationTagSource: record.destinationTagSource || 'assigned',
    vendor: record.vendorAddress ? {
      name: record.vendorName,
      address: record.vendorAddress,
      destinationTag: record.destinationTag,
    } : null,
    claimed: Boolean(record.vendorAddress),
    claimedAt: record.claimedAt || null,
    claimedByPro: Boolean(record.claimedByMemberId),
    description: record.description,
    ...(record.tradeCategory ? { tradeCategory: record.tradeCategory } : {}),
    ...(record.postalCode ? { postalCode: record.postalCode } : {}),
    listingExpiresAt: record.listingExpiresAt,
    cancelAfterDays: record.cancelAfterDays,
    ...shippingView(record),
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    withdrawnAt: record.withdrawnAt || null,
    publishedAt: record.publishedAt || null,
    network: 'testnet',
  };
  if (view.status === 'open' && record.vendorAddress) view.escrowTerms = escrowTermsForNeed(record, nowMs);
  if (includeEvents && record.events) view.events = record.events;
  return view;
}

function maskEin(ein) {
  const n = safeEin(ein);
  return n ? `XX-XXX${n.slice(5)}` : null;
}

function portalCurrencies() {
  return Object.values(CURRENCIES).map((c) => ({ ...c }));
}

module.exports = {
  CharityPortalError,
  NEED_TRADE_CATEGORIES,
  CHARITY_STATUS_COPY,
  CURRENCIES,
  MAX_CANCEL_AFTER_DAYS,
  MAX_LISTING_DAYS,
  MAX_OPEN_NEEDS,
  MAX_QUANTITY,
  MAX_XRP_DROPS,
  MAX_USD_CENTS,
  NEED_FIELDS,
  UINT32_MAX,
  PORTAL_PROOF_DOMAINS,
  RIPPLE_EPOCH_UNIX,
  SESSION_TTL_SECONDS,
  chooseLinkedApplication,
  createSessionToken,
  deriveWalletLinkKey,
  dropsToXrpString,
  escrowTermsForNeed,
  hashSessionToken,
  allocateDestinationTag,
  isDestinationTag,
  maskEin,
  portalCurrencies,
  presentNeed,
  HOST_PORTAL_COOKIE_NAME,
  DEV_PORTAL_COOKIE_NAME,
  setPortalSessionCookie,
  clearPortalSessionCookie,
  extractSessionToken,
  readSessionToken,
  portalCookieCsrfAllowed,
  sameHex,
  toClassicAddress,
  unlinkableMarker,
  usdCentsFromInput,
  usdCentsToString,
  validateNeedInput,
  resolveNeedShippingTier,
  shippingView,
  walletLinkHash,
  walletLinkHashForApplication,
};
