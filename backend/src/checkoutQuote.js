'use strict';

/**
 * Checkout XRP/USD rate resolution and server-signed quote locking.
 *
 * Charities enter plain US dollar totals (amount_usd_cents). At checkout, before a donor
 * or enterprise signs EscrowCreate, VeriChar calculates the exact XRP drops from a live
 * rate and locks the quote for a short window with a server-signed HMAC-SHA256 token.
 *
 * Rate sources (fail-closed — never invents or hardcodes a price):
 *   1. XRPL XLS-47 Price Oracle via `get_aggregate_price` (median / trimmed mean, quorum >= 2)
 *      https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/get_aggregate_price
 *   2. XRPL AMM pool via `amm_info` (allowlisted USD/RLUSD issuer, >= $50k each side, not frozen)
 *      https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/amm_info
 *   3. XRPL DEX order book via `book_offers` (depth-weighted VWAP up to max($1,000, 2x need), spread <= 2%)
 *      https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/book_offers
 *   4. Configured HTTPS feed (`XRP_USD_RATE_URL`), Testnet-only and hard-disabled on Mainnet.
 *
 * Cross-source safety:
 *   - 2+ sources must agree within 3%, or fail closed.
 *   - A single source (Testnet or multi-oracle quorum) > 5% off the 15-minute rolling median fails closed.
 *   - Hard floor ($0.01/XRP) and ceiling ($1,000/XRP) circuit breakers.
 */

const crypto = require('node:crypto');
const xrpl = require('xrpl');
const { dropsToXrpString, MAX_XRP_DROPS } = require('./charityPortal');
const { NETWORK, NETWORKS, assertNetworkRpcUrl } = require('./config');
const { validateHttpsPublicUrl } = require('./xrplEndpoint');
const { isPositiveCheckoutAmount } = require('./checkoutAsset');

const DEFAULT_QUOTE_TTL_SECONDS = 120;
const MIN_QUOTE_TTL_SECONDS = 30;
const MAX_QUOTE_TTL_SECONDS = 600;
const DEFAULT_ORACLE_MAX_AGE_SECONDS = 300;
const MAX_ORACLE_FUTURE_SKEW_SECONDS = 60;
const MAX_QUOTED_AT_FUTURE_SKEW_MS = 60_000;
const DEFAULT_HTTP_TIMEOUT_MS = 5_000;
const DEFAULT_MIN_USD_PER_XRP = '0.01';
const DEFAULT_MAX_USD_PER_XRP = '1000';
const DEFAULT_MIN_ORACLE_QUORUM = 2;
const DEFAULT_MIN_AMM_SIDE_USD = 50_000n;
const DEFAULT_MIN_BOOK_DEPTH_USD_CENTS = 100_000n; // $1,000.00
const DEFAULT_MIN_BOOK_OFFER_DROPS = 1_000_000n;   // 1 XRP dust floor
const DEFAULT_MIN_BOOK_OFFER_USD_CENTS = 100n;     // $1.00 dust floor
const DEFAULT_MAX_BOOK_SPREAD_BPS = 200n;          // 2.00%
const DEFAULT_CROSS_SOURCE_BAND_BPS = 300n;        // 3.00%
const DEFAULT_MEDIAN_BAND_BPS = 500n;              // 5.00%
const DEFAULT_HISTORY_WINDOW_MS = 15 * 60_000;     // 15 minutes
const DEFAULT_RATE_CACHE_TTL_MS = 8_000;           // 8 seconds (within 5-10s)
const RATE_DECIMAL_SCALE = 8;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Hardcoded allowlist of vetted USD / RLUSD IOU issuers per network.
const ALLOWED_USD_ISSUERS = Object.freeze({
  mainnet: Object.freeze([
    'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De', // Ripple RLUSD (Mainnet)
    'rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B',  // Bitstamp USD (Mainnet)
    'rhub8VRN55s94qWKDv6jmDy1pUykJzF3wq', // GateHub USD (Mainnet)
  ]),
  testnet: Object.freeze([
    'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV', // Ripple RLUSD (Testnet)
  ]),
});

class CheckoutQuoteError extends Error {
  constructor(code, message, status = 400) {
    super(message || code);
    this.name = 'CheckoutQuoteError';
    this.code = code;
    this.status = status;
  }
}

/**
 * Parse a positive decimal (or scientific notation) string/number into an exact BigInt rational.
 * Never uses floating point for rate arithmetic.
 */
function parseExactPositiveRational(raw) {
  let s;
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw <= 0) return null;
    s = raw.toString();
  } else if (typeof raw === 'string') {
    s = raw.trim();
  } else {
    return null;
  }
  const m = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(s);
  if (!m) return null;
  const whole = m[1];
  const frac = m[2] || '';
  const exp = m[3] ? Number.parseInt(m[3], 10) : 0;
  if (!Number.isSafeInteger(exp) || Math.abs(exp) > 30) return null;
  const digits = (whole + frac).replace(/^0+/, '');
  if (!digits) return null;
  let num = BigInt(digits);
  let scale = frac.length - exp;
  let den = 1n;
  if (scale > 0) {
    den = 10n ** BigInt(scale);
  } else if (scale < 0) {
    num *= 10n ** BigInt(-scale);
  }
  if (num <= 0n || den <= 0n) return null;
  return { num, den };
}

/** Format an exact positive BigInt rational { num, den } to a trimmed decimal string (truncated/rounded to scale digits). */
function rationalToDecimalString(num, den, scale = RATE_DECIMAL_SCALE) {
  if (num <= 0n || den <= 0n) return null;
  const factor = 10n ** BigInt(scale);
  // Half-up rounding to `scale` decimal places using pure BigInt
  const scaled = (num * factor * 2n + den) / (den * 2n);
  if (scaled <= 0n) return null;
  const whole = scaled / factor;
  const fracRaw = (scaled % factor).toString().padStart(scale, '0').replace(/0+$/, '');
  return fracRaw ? `${whole}.${fracRaw}` : whole.toString();
}

/** Compare two positive BigInt rationals: returns -1, 0, or 1. */
function compareRationals(a, b) {
  const lhs = a.num * b.den;
  const rhs = b.num * a.den;
  return lhs < rhs ? -1 : (lhs > rhs ? 1 : 0);
}

/** True when two positive rationals are within `maxBps` basis points (100 bps = 1%). */
function rationalsWithinBps(a, b, maxBps) {
  const lhs = a.num * b.den;
  const rhs = b.num * a.den;
  const diff = lhs >= rhs ? lhs - rhs : rhs - lhs;
  const base = lhs <= rhs ? lhs : rhs;
  return diff * 10_000n <= base * BigInt(maxBps);
}

/**
 * Parse a positive decimal rate string into an exact rational within circuit-breaker bounds.
 */
function parsePositiveDecimal(raw, { minRate = DEFAULT_MIN_USD_PER_XRP, maxRate = DEFAULT_MAX_USD_PER_XRP } = {}) {
  const r = parseExactPositiveRational(raw);
  if (!r) return null;
  const minR = parseExactPositiveRational(minRate);
  const maxR = parseExactPositiveRational(maxRate);
  if (minR && compareRationals(r, minR) < 0) return null;
  if (maxR && compareRationals(r, maxR) > 0) return null;
  const normalized = rationalToDecimalString(r.num, r.den, RATE_DECIMAL_SCALE);
  if (!normalized) return null;
  const normR = parseExactPositiveRational(normalized);
  if (!normR) return null;
  return { num: normR.num, den: normR.den, normalized };
}

/**
 * Exact integer drops for a USD amount in cents at rateUsdPerXrp (USD per 1 XRP).
 * Rounds up (ceiling) to the nearest drop so the vendor never receives less than the invoice total.
 */
function usdCentsToDrops(amountUsdCents, rateUsdPerXrp, bounds) {
  if (!Number.isSafeInteger(amountUsdCents) || amountUsdCents <= 0) {
    throw new CheckoutQuoteError('invalid_amount_usd', 'Need has no valid USD amount.', 400);
  }
  const rate = parsePositiveDecimal(rateUsdPerXrp, bounds);
  if (!rate) throw new CheckoutQuoteError('rate_unavailable', 'Rate is unavailable.', 503);
  const numerator = BigInt(amountUsdCents) * 10_000n * rate.den;
  const drops = (numerator + rate.num - 1n) / rate.num;
  if (drops <= 0n || drops > MAX_XRP_DROPS) {
    throw new CheckoutQuoteError('rate_unavailable', 'Calculated settlement amount is out of range.', 503);
  }
  return {
    amountDrops: drops.toString(),
    amountXrp: dropsToXrpString(drops.toString()),
    rateUsdPerXrp: rate.normalized,
  };
}

function usdCentsLabel(cents) {
  return (cents / 100).toFixed(2);
}

function deriveSigningKey(rawSecret) {
  if (rawSecret === null || rawSecret === undefined) return null;
  const s = Buffer.isBuffer(rawSecret) ? rawSecret.toString('hex') : String(rawSecret).trim();
  if (!s) return null;
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(s, 'utf8'), Buffer.from('verichar-checkout-quote-v2'), Buffer.from('hmac-key'), 32));
}

/**
 * Versioned, length-prefixed canonical JSON payload binding every quote field.
 * Prevents delimiter injection, cross-network replay, cross-need replay, and tampering.
 */
function canonicalQuotePayload(q) {
  const fields = [
    'vc-quote-v2',
    String(q.quoteId || ''),
    String(q.network || ''),
    String(q.needId || ''),
    String(q.applicationId || ''),
    String(q.vendorAddress || ''),
    q.destinationTag == null ? '' : String(q.destinationTag),
    String(q.donorBinding || ''),
    q.amountUsdCents == null ? '' : String(q.amountUsdCents),
    String(q.amountDrops || ''),
    String(q.amountXrp || ''),
    q.rateUsdPerXrp == null ? '' : String(q.rateUsdPerXrp),
    String(q.rateSource || ''),
    String(q.quotedAt || ''),
    String(q.expiresAt || ''),
  ];
  return fields.map((value) => {
    const encoded = JSON.stringify(value);
    return `${Buffer.byteLength(encoded, 'utf8')}:${encoded}`;
  }).join('|');
}

function signQuoteFields(fields, signingKey) {
  return crypto.createHmac('sha256', signingKey).update(canonicalQuotePayload(fields)).digest('hex');
}

function constantTimeHexMatch(givenHex, expectedHex) {
  const a = Buffer.from(givenHex.toLowerCase(), 'hex');
  const b = Buffer.from(expectedHex.toLowerCase(), 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function resolveTtlSeconds(env = process.env, override = null) {
  const raw = override != null ? override : env.CHECKOUT_QUOTE_TTL_SECONDS;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_QUOTE_TTL_SECONDS;
  return Math.max(MIN_QUOTE_TTL_SECONDS, Math.min(MAX_QUOTE_TTL_SECONDS, Math.floor(n)));
}

/**
 * Send one XRPL JSON-RPC command over validated HTTPS (rpcUrl).
 */
async function xrplJsonRpc(rpcUrl, method, params, { network = NETWORK, fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_HTTP_TIMEOUT_MS } = {}) {
  if (!rpcUrl || typeof fetchImpl !== 'function') return null;
  try {
    assertNetworkRpcUrl(rpcUrl, network);
  } catch {
    return null;
  }
  const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ method, params: [params] }),
      redirect: 'error',
      ...(ctl ? { signal: ctl.signal } : {}),
    });
    if (!res || !res.ok) return null;
    const data = await res.json();
    if (!data || !data.result || data.result.status === 'error' || data.result.error) return null;
    return data.result;
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function parseOraclesConfig(raw) {
  if (!raw) return [];
  try {
    const list = typeof raw === 'string' ? JSON.parse(raw) : raw;
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const out = [];
    for (const o of list) {
      if (!o || typeof o.account !== 'string' || !xrpl.isValidClassicAddress(o.account)) continue;
      if (!Number.isInteger(o.oracle_document_id) || o.oracle_document_id < 0) continue;
      const key = `${o.account}:${o.oracle_document_id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ account: o.account, oracle_document_id: o.oracle_document_id });
    }
    return out;
  } catch {
    return [];
  }
}

/**
 * 1. XRPL XLS-47 Price Oracle via get_aggregate_price.
 * Enforces >= 2 allowlisted oracle accounts, Unix time_threshold floor, strict timestamp
 * validation (finite, > 0, not stale, <= 60s future skew), and trimmed quorum >= 2.
 */
async function fetchXrplOracleRate({
  rpcUrl,
  oracles,
  network = NETWORK,
  maxAgeSeconds = DEFAULT_ORACLE_MAX_AGE_SECONDS,
  minQuorum = DEFAULT_MIN_ORACLE_QUORUM,
  nowMs = Date.now(),
  fetchImpl,
  timeoutMs,
  bounds,
}) {
  const validOracles = parseOraclesConfig(oracles);
  if (validOracles.length < minQuorum) return null;
  const nowSec = Math.floor(nowMs / 1000);
  const timeThreshold = Math.max(0, nowSec - maxAgeSeconds);
  const result = await xrplJsonRpc(rpcUrl, 'get_aggregate_price', {
    ledger_index: 'validated',
    base_asset: 'XRP',
    quote_asset: 'USD',
    trim: 20,
    time_threshold: timeThreshold,
    oracles: validOracles,
  }, { network, fetchImpl, timeoutMs });
  if (!result) return null;
  // Strict timestamp check: reject missing, 0, NaN, stale, or future (> 60s skew).
  if (result.time === undefined || result.time === null || result.time === '') return null;
  const updatedUnix = Number(result.time);
  if (!Number.isFinite(updatedUnix) || updatedUnix <= 0) return null;
  if (updatedUnix > nowSec + MAX_ORACLE_FUTURE_SKEW_SECONDS) return null;
  if (nowSec - updatedUnix > maxAgeSeconds) return null;
  // Quorum check: trimmed_set (or entire_set) must include at least minQuorum oracles.
  const trimmedSize = result.trimmed_set && result.trimmed_set.size !== undefined ? Number(result.trimmed_set.size) : null;
  const entireSize = result.entire_set && result.entire_set.size !== undefined ? Number(result.entire_set.size) : null;
  const effectiveSize = trimmedSize !== null ? trimmedSize : entireSize;
  if (!Number.isInteger(effectiveSize) || effectiveSize < minQuorum) return null;

  const rawPrice = result.median ?? (result.trimmed_set && result.trimmed_set.mean) ?? (result.entire_set && result.entire_set.mean);
  const parsed = parsePositiveDecimal(rawPrice, bounds);
  if (!parsed) return null;
  return {
    rateUsdPerXrp: parsed.normalized,
    rational: { num: parsed.num, den: parsed.den },
    source: 'xrpl_oracle',
    quorum: effectiveSize,
    observedAt: new Date(updatedUnix * 1000).toISOString(),
  };
}

/**
 * 2. XRPL AMM pool via amm_info (XRP / allowlisted USD or RLUSD IOU).
 * Requires unfrozen pool, allowlisted issuer, >= $50k liquidity on each side, and BigInt math.
 */
async function fetchXrplAmmRate({
  rpcUrl,
  currency,
  issuer,
  network = NETWORK,
  allowedIssuers = null,
  minSideUsd = DEFAULT_MIN_AMM_SIDE_USD,
  nowMs = Date.now(),
  fetchImpl,
  timeoutMs,
  bounds,
}) {
  if (!currency || !issuer || !xrpl.isValidClassicAddress(issuer)) return null;
  const allowlist = Array.isArray(allowedIssuers) ? allowedIssuers : (ALLOWED_USD_ISSUERS[network] || []);
  if (!allowlist.includes(issuer)) return null;
  const result = await xrplJsonRpc(rpcUrl, 'amm_info', {
    asset: { currency: 'XRP' },
    asset2: { currency, issuer },
    ledger_index: 'validated',
  }, { network, fetchImpl, timeoutMs });
  const amm = result && result.amm;
  if (!amm || amm.asset2_frozen === true || amm.asset_frozen === true) return null;
  if (typeof amm.amount !== 'string' || !/^[1-9]\d{0,17}$/.test(amm.amount)) return null;
  const xrpDrops = BigInt(amm.amount);
  const usdRat = amm.amount2 && typeof amm.amount2 === 'object' ? parseExactPositiveRational(amm.amount2.value) : null;
  if (!usdRat) return null;
  // Constant-product AMM holds equal USD value on both sides at spot; require >= $50k USD side.
  const minUsdBig = BigInt(minSideUsd);
  if (usdRat.num < minUsdBig * usdRat.den) return null;
  // Exact BigInt spot rate: usd / (xrpDrops / 1e6) = (usd.num * 1e6) / (usd.den * xrpDrops)
  const rateNum = usdRat.num * 1_000_000n;
  const rateDen = usdRat.den * xrpDrops;
  const rateStr = rationalToDecimalString(rateNum, rateDen, RATE_DECIMAL_SCALE);
  const parsed = parsePositiveDecimal(rateStr, bounds);
  if (!parsed) return null;
  return {
    rateUsdPerXrp: parsed.normalized,
    rational: { num: parsed.num, den: parsed.den },
    source: 'xrpl_amm',
    observedAt: new Date(nowMs).toISOString(),
  };
}

/**
 * Compute depth-weighted VWAP over funded ask offers (taker_gets XRP, taker_pays USD) using BigInt.
 * Skips dust offers (< 1 XRP or < $1), requires funded depth >= targetUsdCents, and rejects spread > 2%.
 */
function computeBookVwapFromOffers(askOffers, bidOffers, {
  targetUsdCents = DEFAULT_MIN_BOOK_DEPTH_USD_CENTS,
  minOfferDrops = DEFAULT_MIN_BOOK_OFFER_DROPS,
  minOfferUsdCents = DEFAULT_MIN_BOOK_OFFER_USD_CENTS,
  maxSpreadBps = DEFAULT_MAX_BOOK_SPREAD_BPS,
  bounds,
} = {}) {
  const qualifyingAsks = [];
  for (const offer of askOffers || []) {
    const rawDrops = typeof offer.taker_gets_funded === 'string' ? offer.taker_gets_funded : offer.TakerGets;
    if (typeof rawDrops !== 'string' || !/^[1-9]\d{0,17}$/.test(rawDrops)) continue;
    const getsDrops = BigInt(rawDrops);
    const paysObj = offer.taker_pays_funded || offer.TakerPays;
    const paysRat = paysObj && typeof paysObj === 'object' ? parseExactPositiveRational(paysObj.value) : null;
    if (!paysRat) continue;
    // Skip dust offers
    if (getsDrops < minOfferDrops) continue;
    if (paysRat.num * 100n < minOfferUsdCents * paysRat.den) continue;
    const rateNum = paysRat.num * 1_000_000n;
    const rateDen = paysRat.den * getsDrops;
    qualifyingAsks.push({ getsDrops, paysRat, rate: { num: rateNum, den: rateDen } });
  }
  if (!qualifyingAsks.length) return null;

  // Sort best ask (lowest USD per XRP for buyer, or order returned by book_offers)
  qualifyingAsks.sort((a, b) => compareRationals(a.rate, b.rate));

  // Scale all USD amounts to 1e8 precision (micro-cents) for exact BigInt accumulation
  const USD_SCALE = 100_000_000n; // 1 USD = 1e8 units, 1 cent = 1e6 units
  const targetScaled = BigInt(targetUsdCents) * 1_000_000n;
  let filledUsdScaled = 0n;
  let filledDrops = 0n;
  let bestRate = null;
  let worstFilledRate = null;

  for (const item of qualifyingAsks) {
    const offerUsdScaled = (item.paysRat.num * USD_SCALE) / item.paysRat.den;
    if (offerUsdScaled <= 0n) continue;
    const remaining = targetScaled - filledUsdScaled;
    if (remaining <= 0n) break;
    if (!bestRate) bestRate = item.rate;
    worstFilledRate = item.rate;
    if (offerUsdScaled <= remaining) {
      filledUsdScaled += offerUsdScaled;
      filledDrops += item.getsDrops;
    } else {
      // Partial fill of this level in exact BigInt
      const partialDrops = (item.getsDrops * remaining) / offerUsdScaled;
      if (partialDrops <= 0n) break;
      filledUsdScaled += remaining;
      filledDrops += partialDrops;
      break;
    }
  }

  // Reject depth shortfall
  if (filledUsdScaled < targetScaled || filledDrops <= 0n) return null;

  // Reject internal depth spread > maxSpreadBps
  if (bestRate && worstFilledRate && !rationalsWithinBps(bestRate, worstFilledRate, maxSpreadBps)) {
    return null;
  }

  // If bid offers were provided, check bid-ask spread <= maxSpreadBps
  if (Array.isArray(bidOffers) && bidOffers.length > 0) {
    let bestBid = null;
    for (const offer of bidOffers) {
      const rawDrops = typeof offer.taker_pays_funded === 'string' ? offer.taker_pays_funded : offer.TakerPays;
      if (typeof rawDrops !== 'string' || !/^[1-9]\d{0,17}$/.test(rawDrops)) continue;
      const paysDrops = BigInt(rawDrops);
      const getsObj = offer.taker_gets_funded || offer.TakerGets;
      const getsRat = getsObj && typeof getsObj === 'object' ? parseExactPositiveRational(getsObj.value) : null;
      if (!getsRat) continue;
      if (paysDrops < minOfferDrops) continue;
      if (getsRat.num * 100n < minOfferUsdCents * getsRat.den) continue;
      const bidRate = { num: getsRat.num * 1_000_000n, den: getsRat.den * paysDrops };
      if (!bestBid || compareRationals(bidRate, bestBid) > 0) bestBid = bidRate;
    }
    if (bestBid && bestRate && !rationalsWithinBps(bestRate, bestBid, maxSpreadBps)) {
      return null;
    }
  }

  // Exact BigInt VWAP: (filledUsdScaled / USD_SCALE) / (filledDrops / 1e6)
  //                  = (filledUsdScaled * 1e6) / (USD_SCALE * filledDrops)
  const vwapNum = filledUsdScaled * 1_000_000n;
  const vwapDen = USD_SCALE * filledDrops;
  const vwapStr = rationalToDecimalString(vwapNum, vwapDen, RATE_DECIMAL_SCALE);
  const parsed = parsePositiveDecimal(vwapStr, bounds);
  if (!parsed) return null;
  return {
    rateUsdPerXrp: parsed.normalized,
    rational: { num: parsed.num, den: parsed.den },
  };
}

/**
 * 3. XRPL DEX order book via book_offers (depth-weighted VWAP, allowlisted issuer, spread <= 2%).
 */
async function fetchXrplBookRate({
  rpcUrl,
  currency,
  issuer,
  network = NETWORK,
  allowedIssuers = null,
  needUsdCents = 0,
  maxSpreadBps = DEFAULT_MAX_BOOK_SPREAD_BPS,
  nowMs = Date.now(),
  fetchImpl,
  timeoutMs,
  bounds,
}) {
  if (!currency || !issuer || !xrpl.isValidClassicAddress(issuer)) return null;
  const allowlist = Array.isArray(allowedIssuers) ? allowedIssuers : (ALLOWED_USD_ISSUERS[network] || []);
  if (!allowlist.includes(issuer)) return null;
  const [askRes, bidRes] = await Promise.all([
    xrplJsonRpc(rpcUrl, 'book_offers', {
      taker_gets: { currency: 'XRP' },
      taker_pays: { currency, issuer },
      ledger_index: 'validated',
      limit: 25,
    }, { network, fetchImpl, timeoutMs }),
    xrplJsonRpc(rpcUrl, 'book_offers', {
      taker_gets: { currency, issuer },
      taker_pays: { currency: 'XRP' },
      ledger_index: 'validated',
      limit: 10,
    }, { network, fetchImpl, timeoutMs }),
  ]);
  const asks = askRes && Array.isArray(askRes.offers) ? askRes.offers : [];
  const bids = bidRes && Array.isArray(bidRes.offers) ? bidRes.offers : [];
  const needTarget = BigInt(Math.max(0, Number.isSafeInteger(needUsdCents) ? needUsdCents : 0)) * 2n;
  const targetUsdCents = needTarget > DEFAULT_MIN_BOOK_DEPTH_USD_CENTS ? needTarget : DEFAULT_MIN_BOOK_DEPTH_USD_CENTS;
  const vwap = computeBookVwapFromOffers(asks, bids, { targetUsdCents, maxSpreadBps, bounds });
  if (!vwap) return null;
  return {
    rateUsdPerXrp: vwap.rateUsdPerXrp,
    rational: vwap.rational,
    source: 'xrpl_book_offers',
    observedAt: new Date(nowMs).toISOString(),
  };
}

/**
 * 4. Configured HTTPS JSON rate feed (Testnet-only; hard-disabled on Mainnet).
 * Enforces HTTPS, blocks private/link-local/metadata IPs, and disables redirects.
 * Localhost HTTP/HTTPS is permitted ONLY when allowLocalhost === true (explicit test flag).
 */
async function fetchConfiguredUrlRate({
  url,
  network = NETWORK,
  allowLocalhost = false,
  nowMs = Date.now(),
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_HTTP_TIMEOUT_MS,
  bounds,
}) {
  if (network === 'mainnet') return null;
  if (!url || typeof fetchImpl !== 'function') return null;
  const checked = validateHttpsPublicUrl(url, { allowLocalhost: allowLocalhost === true });
  if (!checked.ok) return null;
  const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(checked.url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'error',
      ...(ctl ? { signal: ctl.signal } : {}),
    });
    if (!res || !res.ok) return null;
    const data = await res.json();
    const raw = data && (data.usdPerXrp ?? data.rate ?? data.price ?? (data.ripple && data.ripple.usd) ?? (data.XRP && data.XRP.USD));
    const parsed = parsePositiveDecimal(raw, bounds);
    if (!parsed) return null;
    return {
      rateUsdPerXrp: parsed.normalized,
      rational: { num: parsed.num, den: parsed.den },
      source: 'configured_feed',
      observedAt: new Date(nowMs).toISOString(),
    };
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Compute median of an array of positive BigInt rationals. */
function medianRational(list) {
  if (!list.length) return null;
  const sorted = [...list].sort(compareRationals);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  const a = sorted[mid - 1];
  const b = sorted[mid];
  return { num: a.num * b.den + b.num * a.den, den: 2n * a.den * b.den };
}

/**
 * Create a checkout quote service that resolves live XRP/USD rates and signs/verifies quotes.
 * Fails closed at startup if no signing secret is provided (unless allowUnconfigured: true,
 * in which case quoteNeed and verifyQuote fail closed with 503 quote_signing_unavailable).
 */
function createCheckoutQuoteService({
  signingSecret,
  previousSigningSecret,
  allowUnconfigured = false,
  ttlSeconds = null,
  network = NETWORK,
  rpcUrl = null,
  oracles = null,
  ammCurrency = null,
  ammIssuer = null,
  bookCurrency = null,
  bookIssuer = null,
  allowedIssuers = null,
  rateUrl = null,
  allowLocalhostFeed = false,
  rateProvider = null,
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
  env = process.env,
  cacheTtlMs = DEFAULT_RATE_CACHE_TTL_MS,
  crossSourceBandBps = DEFAULT_CROSS_SOURCE_BAND_BPS,
  medianBandBps = DEFAULT_MEDIAN_BAND_BPS,
  minRate = DEFAULT_MIN_USD_PER_XRP,
  maxRate = DEFAULT_MAX_USD_PER_XRP,
} = {}) {
  const rawSecret = signingSecret !== undefined
    ? signingSecret
    : (env.CHECKOUT_QUOTE_SIGNING_KEY || env.APPLICATION_DATA_KEY || null);
  const rawPrevSecret = previousSigningSecret !== undefined
    ? previousSigningSecret
    : (env.CHECKOUT_QUOTE_SIGNING_KEY_PREVIOUS || env.APPLICATION_DATA_KEY_PREVIOUS || null);

  const signingKey = deriveSigningKey(rawSecret);
  const previousSigningKey = deriveSigningKey(rawPrevSecret);
  if (!signingKey && !allowUnconfigured) {
    throw new Error('SECURITY: CHECKOUT_QUOTE_SIGNING_KEY or APPLICATION_DATA_KEY is required for checkout quote signing.');
  }

  const activeNetwork = network === 'mainnet' ? 'mainnet' : 'testnet';
  const defaultRpc = NETWORKS[activeNetwork] ? NETWORKS[activeNetwork].defaultRpcUrl : null;
  const resolvedRpcUrl = rpcUrl !== null ? rpcUrl : (env.XRPL_RPC_URL || defaultRpc);
  const resolvedAmmCurrency = ammCurrency !== null ? ammCurrency : (env.XRPL_USD_AMM_CURRENCY || env.XRPL_USD_BOOK_CURRENCY || null);
  const resolvedAmmIssuer = ammIssuer !== null ? ammIssuer : (env.XRPL_USD_AMM_ISSUER || null);
  const resolvedBookCurrency = bookCurrency !== null ? bookCurrency : (env.XRPL_USD_BOOK_CURRENCY || env.XRPL_USD_AMM_CURRENCY || null);
  const resolvedBookIssuer = bookIssuer !== null ? bookIssuer : (env.XRPL_USD_BOOK_ISSUER || env.XRPL_USD_AMM_ISSUER || null);
  const resolvedRateUrl = rateUrl !== null ? rateUrl : (env.XRP_USD_RATE_URL || null);
  const quoteTtlSeconds = resolveTtlSeconds(env, ttlSeconds);
  const oracleList = oracles !== null ? parseOraclesConfig(oracles) : parseOraclesConfig(env.XRPL_PRICE_ORACLES);
  const bounds = { minRate, maxRate };

  // 15-minute rolling rate history & short rate cache (5-10s)
  const recentRates = [];
  let cachedRate = null; // { rate, expiresAtMs, minNeedUsdCents }
  // In-memory consumed quoteIds (complemented by PG partial unique index on donor_gift_requests.quote_id)
  const consumedQuotes = new Map(); // quoteId -> expiresAtMs

  function pruneHistory(nowMs) {
    const cutoff = nowMs - DEFAULT_HISTORY_WINDOW_MS;
    while (recentRates.length && recentRates[0].atMs < cutoff) recentRates.shift();
  }

  function pruneConsumed(nowMs) {
    for (const [id, expMs] of consumedQuotes) {
      if (expMs <= nowMs) consumedQuotes.delete(id);
    }
  }

  function recordAcceptedRate(rateObj, nowMs, needUsdCents = 0) {
    pruneHistory(nowMs);
    const rat = rateObj.rational || parseExactPositiveRational(rateObj.rateUsdPerXrp);
    if (rat) recentRates.push({ atMs: nowMs, rational: rat });
    if (cacheTtlMs > 0) {
      cachedRate = { rate: rateObj, expiresAtMs: nowMs + cacheTtlMs, needUsdCents };
    }
  }

  function checkAgainstRollingMedian(candidate, nowMs) {
    pruneHistory(nowMs);
    if (!recentRates.length) return true;
    const med = medianRational(recentRates.map((r) => r.rational));
    if (!med) return true;
    const rat = candidate.rational || parseExactPositiveRational(candidate.rateUsdPerXrp);
    if (!rat) return false;
    return rationalsWithinBps(rat, med, medianBandBps);
  }

  async function resolveRate(nowMs = now(), { needUsdCents = 0, bypassCache = false } = {}) {
    // The book depth requirement grows with the need, so a cached rate only serves a need no larger than the one it was resolved for.
    if (!bypassCache && cacheTtlMs > 0 && cachedRate && nowMs < cachedRate.expiresAtMs && needUsdCents <= cachedRate.needUsdCents) {
      return cachedRate.rate;
    }

    if (typeof rateProvider === 'function') {
      const provided = await rateProvider({ nowMs, needUsdCents });
      if (!provided) return null;
      const parsed = parsePositiveDecimal(provided.rateUsdPerXrp ?? provided.rate ?? provided, bounds);
      if (!parsed) return null;
      const out = {
        rateUsdPerXrp: parsed.normalized,
        rational: { num: parsed.num, den: parsed.den },
        source: typeof provided.source === 'string' && provided.source.trim() ? provided.source.trim().slice(0, 64) : 'configured_feed',
        observedAt: provided.observedAt || new Date(nowMs).toISOString(),
      };
      recordAcceptedRate(out, nowMs, needUsdCents);
      return out;
    }

    // Query all configured sources concurrently for cross-source verification
    const [fromOracle, fromAmm, fromBook, fromUrl] = await Promise.all([
      fetchXrplOracleRate({ rpcUrl: resolvedRpcUrl, oracles: oracleList, network: activeNetwork, nowMs, fetchImpl, bounds }),
      fetchXrplAmmRate({ rpcUrl: resolvedRpcUrl, currency: resolvedAmmCurrency, issuer: resolvedAmmIssuer, network: activeNetwork, allowedIssuers, nowMs, fetchImpl, bounds }),
      fetchXrplBookRate({ rpcUrl: resolvedRpcUrl, currency: resolvedBookCurrency, issuer: resolvedBookIssuer, network: activeNetwork, allowedIssuers, needUsdCents, nowMs, fetchImpl, bounds }),
      fetchConfiguredUrlRate({ url: resolvedRateUrl, network: activeNetwork, allowLocalhost: allowLocalhostFeed, nowMs, fetchImpl, bounds }),
    ]);

    const candidates = [fromOracle, fromAmm, fromBook, fromUrl].filter(Boolean);
    if (!candidates.length) return null;

    let chosen = null;
    if (candidates.length >= 2) {
      // Require at least 2 independent sources to agree within crossSourceBandBps (default 3%).
      const agreeing = candidates.filter((c, idx) =>
        candidates.some((other, j) => j !== idx && rationalsWithinBps(c.rational, other.rational, crossSourceBandBps))
      );
      if (agreeing.length < 2) return null;
      // Pick highest-priority agreeing source (oracle > amm > book > feed)
      chosen = agreeing[0];
    } else {
      const lone = candidates[0];
      // On Mainnet, a single non-oracle source (e.g. lone AMM or lone book) is not sufficient.
      if (activeNetwork === 'mainnet' && lone.source !== 'xrpl_oracle') return null;
      // Check against 15-minute rolling median (5% band) whenever history exists.
      if (!checkAgainstRollingMedian(lone, nowMs)) return null;
      chosen = lone;
    }

    if (!chosen) return null;
    recordAcceptedRate(chosen, nowMs, needUsdCents);
    return chosen;
  }

  async function quoteNeed(need, nowMs = now(), { donorBinding = '' } = {}) {
    if (!signingKey) {
      throw new CheckoutQuoteError('quote_signing_unavailable', 'Checkout quote signing is not configured.', 503);
    }
    if (!need || !need.id) throw new CheckoutQuoteError('need_not_found', 'Need not found.', 404);
    const hasUsd = Number.isSafeInteger(need.amountUsdCents) && need.amountUsdCents > 0;
    const binding = typeof donorBinding === 'string' ? donorBinding.trim() : '';
    const baseFields = {
      network: activeNetwork,
      needId: need.id,
      applicationId: need.applicationId ? String(need.applicationId) : '',
      vendorAddress: need.vendorAddress ? String(need.vendorAddress) : '',
      destinationTag: Number.isInteger(need.destinationTag) ? need.destinationTag : null,
      donorBinding: binding,
    };

    if (!hasUsd) {
      // Legacy XRP-only need (no stored USD total): return a signed quote locking its stored drops.
      if (need.totalDrops && /^\d+$/.test(String(need.totalDrops)) && BigInt(need.totalDrops) > 0n) {
        const quotedAt = new Date(nowMs).toISOString();
        const expiresAt = new Date(nowMs + quoteTtlSeconds * 1000).toISOString();
        const fields = {
          quoteId: crypto.randomUUID(),
          ...baseFields,
          amountUsdCents: null,
          amountUsd: null,
          amountDrops: String(need.totalDrops),
          amountXrp: dropsToXrpString(String(need.totalDrops)),
          rateUsdPerXrp: null,
          rateSource: 'fixed_xrp_legacy',
          quotedAt,
          expiresAt,
        };
        return { ...fields, signature: signQuoteFields(fields, signingKey) };
      }
      throw new CheckoutQuoteError('need_amount_unavailable', 'Need has no valid amount.', 409);
    }

    const rate = await resolveRate(nowMs, { needUsdCents: need.amountUsdCents });
    if (!rate) {
      throw new CheckoutQuoteError('rate_unavailable', 'Live XRP/USD rate is temporarily unavailable. Please try again.', 503);
    }
    const calc = usdCentsToDrops(need.amountUsdCents, rate.rateUsdPerXrp, bounds);
    const quotedAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + quoteTtlSeconds * 1000).toISOString();
    const fields = {
      quoteId: crypto.randomUUID(),
      ...baseFields,
      amountUsdCents: need.amountUsdCents,
      amountUsd: usdCentsLabel(need.amountUsdCents),
      amountDrops: calc.amountDrops,
      amountXrp: calc.amountXrp,
      rateUsdPerXrp: calc.rateUsdPerXrp,
      rateSource: rate.source,
      quotedAt,
      expiresAt,
    };
    return { ...fields, signature: signQuoteFields(fields, signingKey) };
  }

  function verifyQuote(quote, {
    needId,
    need = null,
    network: expectedNetwork = activeNetwork,
    amountUsdCents = null,
    donorBinding = null,
    nowMs = now(),
    consume = false,
  } = {}) {
    if (!signingKey) {
      return { ok: false, status: 503, code: 'quote_signing_unavailable' };
    }
    if (!quote || typeof quote !== 'object' || Array.isArray(quote)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.quoteId !== 'string' || !UUID_RE.test(quote.quoteId)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.network !== 'string' || quote.network !== expectedNetwork) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.needId !== 'string' || quote.needId !== needId) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (need) {
      const expectedApp = need.applicationId ? String(need.applicationId) : '';
      const expectedVendor = need.vendorAddress ? String(need.vendorAddress) : '';
      if (String(quote.applicationId || '') !== expectedApp) {
        return { ok: false, status: 400, code: 'invalid_quote' };
      }
      if (String(quote.vendorAddress || '') !== expectedVendor) {
        return { ok: false, status: 400, code: 'invalid_quote' };
      }
      if (Number.isInteger(need.destinationTag) && Number(quote.destinationTag) !== need.destinationTag) {
        return { ok: false, status: 400, code: 'invalid_quote' };
      }
    }
    if (!isPositiveCheckoutAmount(quote.amountDrops)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (BigInt(quote.amountDrops) > MAX_XRP_DROPS) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.amountXrp !== 'string' || quote.amountXrp !== dropsToXrpString(quote.amountDrops)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    // Donor binding: if quote was bound to an authenticated donor/session, caller must match.
    const quoteBinding = typeof quote.donorBinding === 'string' ? quote.donorBinding.trim() : '';
    const callerBinding = typeof donorBinding === 'string' ? donorBinding.trim() : '';
    if (quoteBinding && callerBinding !== quoteBinding) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.signature !== 'string' || !/^[0-9a-f]{64}$/i.test(quote.signature)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }

    // Constant-time verification against current and optional previous key (for seamless rotation).
    const matchCurrent = constantTimeHexMatch(quote.signature, signQuoteFields(quote, signingKey));
    const matchPrevious = previousSigningKey
      ? constantTimeHexMatch(quote.signature, signQuoteFields(quote, previousSigningKey))
      : false;
    if (!matchCurrent && !matchPrevious) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }

    // Validate quotedAt (must be finite and not in the future beyond clock skew) and expiresAt.
    const quotedAtMs = Date.parse(quote.quotedAt);
    const expMs = Date.parse(quote.expiresAt);
    if (!Number.isFinite(quotedAtMs) || !Number.isFinite(expMs) || quotedAtMs >= expMs) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (quotedAtMs > nowMs + MAX_QUOTED_AT_FUTURE_SKEW_MS) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }

    // If the need's USD total changed after the quote was issued, reject the stale quote.
    if (amountUsdCents != null && Number(quote.amountUsdCents) !== Number(amountUsdCents)) {
      return { ok: false, status: 409, code: 'quote_expired' };
    }
    if (expMs <= nowMs) {
      return { ok: false, status: 409, code: 'quote_expired' };
    }

    pruneConsumed(nowMs);
    if (consumedQuotes.has(quote.quoteId)) {
      return { ok: false, status: 409, code: 'quote_already_used' };
    }
    if (consume) {
      consumedQuotes.set(quote.quoteId, expMs);
    }

    return {
      ok: true,
      amountDrops: quote.amountDrops,
      audit: {
        quoteId: quote.quoteId,
        quoteRateUsdPerXrp: quote.rateUsdPerXrp == null ? null : String(quote.rateUsdPerXrp),
        quoteSource: typeof quote.rateSource === 'string' ? quote.rateSource : null,
        quotedAt: quote.quotedAt || null,
        quoteExpiresAt: quote.expiresAt || null,
      },
    };
  }

  return {
    quoteNeed,
    verifyQuote,
    resolveRate,
    ttlSeconds: quoteTtlSeconds,
    network: activeNetwork,
  };
}

module.exports = {
  CheckoutQuoteError,
  DEFAULT_QUOTE_TTL_SECONDS,
  ALLOWED_USD_ISSUERS,
  createCheckoutQuoteService,
  parsePositiveDecimal,
  parseExactPositiveRational,
  rationalToDecimalString,
  usdCentsToDrops,
  computeBookVwapFromOffers,
  fetchXrplOracleRate,
  fetchXrplAmmRate,
  fetchXrplBookRate,
  fetchConfiguredUrlRate,
};
