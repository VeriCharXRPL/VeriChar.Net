'use strict';

/**
 * Checkout XRP/USD rate resolution and server-signed quote locking.
 *
 * Charities enter plain US dollar totals (amount_usd_cents). At checkout, before a donor
 * signs EscrowCreate, VeriChar calculates the exact XRP drops from a live rate and locks
 * the quote for a short window with a server-signed HMAC-SHA256 token.
 *
 * Rate source order (fail-closed — never invents or hardcodes a price):
 *   1. XRPL XLS-47 Price Oracle via `get_aggregate_price` (median / trimmed mean)
 *      https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/get_aggregate_price
 *   2. XRPL AMM pool via `amm_info` (XRP / configured USD or RLUSD IOU)
 *      https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/amm_info
 *   3. XRPL DEX order book via `book_offers` (top funded offer for XRP / configured USD or RLUSD IOU)
 *      https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/book_offers
 *   4. Documented configured HTTPS feed (`XRP_USD_RATE_URL`), for Testnet where on-ledger
 *      oracles/DEX pools may be sparse.
 *
 * If no configured source returns a fresh, positive, finite rate, quote resolution fails
 * closed with `rate_unavailable` (HTTP 503).
 */

const crypto = require('node:crypto');
const { dropsToXrpString, MAX_XRP_DROPS } = require('./charityPortal');
const { NETWORK_CONFIG } = require('./config');

const DEFAULT_QUOTE_TTL_SECONDS = 120;
const MIN_QUOTE_TTL_SECONDS = 30;
const MAX_QUOTE_TTL_SECONDS = 600;
const DEFAULT_ORACLE_MAX_AGE_SECONDS = 300;
const DEFAULT_HTTP_TIMEOUT_MS = 5_000;
const MIN_USD_PER_XRP = 0.0001;
const MAX_USD_PER_XRP = 1_000_000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

class CheckoutQuoteError extends Error {
  constructor(code, message, status = 400) {
    super(message || code);
    this.name = 'CheckoutQuoteError';
    this.code = code;
    this.status = status;
  }
}

/**
 * Parse a positive decimal string into an exact rational { num: BigInt, den: BigInt, normalized: string }.
 * Returns null when invalid or non-positive.
 */
function parsePositiveDecimal(raw) {
  const s = typeof raw === 'number'
    ? (Number.isFinite(raw) ? raw.toFixed(8).replace(/0+$/, '').replace(/\.$/, '') : '')
    : (typeof raw === 'string' ? raw.trim() : '');
  if (!/^\d{1,12}(\.\d{1,12})?$/.test(s)) return null;
  const [whole, frac = ''] = s.split('.');
  const cleanFrac = frac.replace(/0+$/, '');
  const den = 10n ** BigInt(cleanFrac.length);
  const num = BigInt(whole) * den + (cleanFrac ? BigInt(cleanFrac) : 0n);
  if (num <= 0n) return null;
  const asNum = Number(s);
  if (!Number.isFinite(asNum) || asNum < MIN_USD_PER_XRP || asNum > MAX_USD_PER_XRP) return null;
  const normalized = BigInt(whole).toString() + (cleanFrac ? '.' + cleanFrac : '');
  return { num, den, normalized };
}

/**
 * Exact integer drops for a USD amount in cents at rateUsdPerXrp (USD per 1 XRP).
 * Rounds up (ceiling) to the nearest drop so the vendor never receives less than the invoice total.
 */
function usdCentsToDrops(amountUsdCents, rateUsdPerXrp) {
  if (!Number.isSafeInteger(amountUsdCents) || amountUsdCents <= 0) {
    throw new CheckoutQuoteError('invalid_amount_usd', 'Need has no valid USD amount.', 400);
  }
  const rate = parsePositiveDecimal(rateUsdPerXrp);
  if (!rate) throw new CheckoutQuoteError('rate_unavailable', 'Rate is unavailable.', 503);
  // drops = ceil((amountUsdCents / 100) / (rate.num / rate.den) * 1_000_000)
  //       = ceil(amountUsdCents * 10_000 * rate.den / rate.num)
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
  const material = rawSecret && String(rawSecret).trim()
    ? Buffer.from(String(rawSecret).trim(), 'utf8')
    : crypto.randomBytes(32);
  return Buffer.from(crypto.hkdfSync('sha256', material, Buffer.from('verichar-checkout-quote-v1'), Buffer.from('hmac-key'), 32));
}

function canonicalQuotePayload(q) {
  return [
    'v1',
    String(q.quoteId || ''),
    String(q.needId || ''),
    String(q.amountUsdCents ?? ''),
    String(q.amountDrops || ''),
    String(q.rateUsdPerXrp || ''),
    String(q.rateSource || ''),
    String(q.quotedAt || ''),
    String(q.expiresAt || ''),
  ].join('|');
}

function signQuoteFields(fields, signingKey) {
  return crypto.createHmac('sha256', signingKey).update(canonicalQuotePayload(fields)).digest('hex');
}

function resolveTtlSeconds(env = process.env, override = null) {
  const raw = override != null ? override : env.CHECKOUT_QUOTE_TTL_SECONDS;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_QUOTE_TTL_SECONDS;
  return Math.max(MIN_QUOTE_TTL_SECONDS, Math.min(MAX_QUOTE_TTL_SECONDS, Math.floor(n)));
}

/**
 * Send one XRPL JSON-RPC command over HTTPS (rpcUrl).
 */
async function xrplJsonRpc(rpcUrl, method, params, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_HTTP_TIMEOUT_MS } = {}) {
  if (!rpcUrl || typeof fetchImpl !== 'function') return null;
  const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ method, params: [params] }),
      ...(ctl ? { signal: ctl.signal } : {}),
    });
    if (!res.ok) return null;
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
    return list.filter((o) => o && typeof o.account === 'string' && Number.isInteger(o.oracle_document_id) && o.oracle_document_id >= 0);
  } catch {
    return [];
  }
}

/**
 * 1. XRPL XLS-47 Price Oracle via get_aggregate_price.
 */
async function fetchXrplOracleRate({ rpcUrl, oracles, maxAgeSeconds = DEFAULT_ORACLE_MAX_AGE_SECONDS, nowMs = Date.now(), fetchImpl, timeoutMs }) {
  if (!oracles || !oracles.length) return null;
  const result = await xrplJsonRpc(rpcUrl, 'get_aggregate_price', {
    ledger_index: 'validated',
    base_asset: 'XRP',
    quote_asset: 'USD',
    trim: 20,
    trim_threshold: maxAgeSeconds,
    oracles,
  }, { fetchImpl, timeoutMs });
  if (!result) return null;
  const updatedUnix = Number(result.time);
  const nowSec = Math.floor(nowMs / 1000);
  if (Number.isFinite(updatedUnix) && updatedUnix > 0 && nowSec - updatedUnix > maxAgeSeconds) return null;
  const rawPrice = result.median ?? (result.trimmed_set && result.trimmed_set.mean) ?? (result.entire_set && result.entire_set.mean);
  const parsed = parsePositiveDecimal(rawPrice);
  if (!parsed) return null;
  return { rateUsdPerXrp: parsed.normalized, source: 'xrpl_oracle', observedAt: Number.isFinite(updatedUnix) && updatedUnix > 0 ? new Date(updatedUnix * 1000).toISOString() : new Date(nowMs).toISOString() };
}

/**
 * 2. XRPL AMM pool via amm_info (XRP / configured USD or RLUSD IOU).
 */
async function fetchXrplAmmRate({ rpcUrl, currency, issuer, nowMs = Date.now(), fetchImpl, timeoutMs }) {
  if (!currency || !issuer) return null;
  const result = await xrplJsonRpc(rpcUrl, 'amm_info', {
    asset: { currency: 'XRP' },
    asset2: { currency, issuer },
    ledger_index: 'validated',
  }, { fetchImpl, timeoutMs });
  const amm = result && result.amm;
  if (!amm || amm.asset2_frozen === true) return null;
  const xrpDrops = typeof amm.amount === 'string' ? Number(amm.amount) : NaN;
  const usdVal = amm.amount2 && typeof amm.amount2 === 'object' ? Number(amm.amount2.value) : NaN;
  if (!Number.isFinite(xrpDrops) || xrpDrops <= 0 || !Number.isFinite(usdVal) || usdVal <= 0) return null;
  const spot = usdVal / (xrpDrops / 1_000_000);
  const parsed = parsePositiveDecimal(spot);
  if (!parsed) return null;
  return { rateUsdPerXrp: parsed.normalized, source: 'xrpl_amm', observedAt: new Date(nowMs).toISOString() };
}

/**
 * 3. XRPL DEX order book via book_offers (top funded offer for XRP / configured USD or RLUSD IOU).
 */
async function fetchXrplBookRate({ rpcUrl, currency, issuer, nowMs = Date.now(), fetchImpl, timeoutMs }) {
  if (!currency || !issuer) return null;
  const result = await xrplJsonRpc(rpcUrl, 'book_offers', {
    taker_gets: { currency: 'XRP' },
    taker_pays: { currency, issuer },
    ledger_index: 'validated',
    limit: 5,
  }, { fetchImpl, timeoutMs });
  const offers = result && Array.isArray(result.offers) ? result.offers : [];
  for (const offer of offers) {
    const getsDrops = typeof offer.taker_gets_funded === 'string' ? Number(offer.taker_gets_funded)
      : (typeof offer.TakerGets === 'string' ? Number(offer.TakerGets) : NaN);
    const paysObj = offer.taker_pays_funded || offer.TakerPays;
    const paysUsd = paysObj && typeof paysObj === 'object' ? Number(paysObj.value) : NaN;
    if (Number.isFinite(getsDrops) && getsDrops > 0 && Number.isFinite(paysUsd) && paysUsd > 0) {
      const rate = paysUsd / (getsDrops / 1_000_000);
      const parsed = parsePositiveDecimal(rate);
      if (parsed) return { rateUsdPerXrp: parsed.normalized, source: 'xrpl_book_offers', observedAt: new Date(nowMs).toISOString() };
    }
  }
  return null;
}

/**
 * 4. Configured HTTPS JSON rate feed (e.g. for Testnet where XRPL oracles/DEX may be sparse).
 * Accepts { usdPerXrp }, { rate }, { ripple: { usd } }, or { price }.
 */
async function fetchConfiguredUrlRate({ url, nowMs = Date.now(), fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_HTTP_TIMEOUT_MS }) {
  if (!url || typeof fetchImpl !== 'function') return null;
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return null;
  }
  if (parsedUrl.protocol !== 'https:' && parsedUrl.hostname !== '127.0.0.1' && parsedUrl.hostname !== 'localhost') return null;
  const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      ...(ctl ? { signal: ctl.signal } : {}),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const raw = data && (data.usdPerXrp ?? data.rate ?? data.price ?? (data.ripple && data.ripple.usd) ?? (data.XRP && data.XRP.USD));
    const parsed = parsePositiveDecimal(raw);
    if (!parsed) return null;
    return { rateUsdPerXrp: parsed.normalized, source: 'configured_feed', observedAt: new Date(nowMs).toISOString() };
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Create a checkout quote service that resolves live XRP/USD rates and signs/verifies quotes.
 */
function createCheckoutQuoteService({
  signingSecret = process.env.CHECKOUT_QUOTE_SIGNING_KEY || process.env.DATA_ENCRYPTION_KEY || process.env.CHARITY_PORTAL_KEY || null,
  ttlSeconds = null,
  rpcUrl = process.env.XRPL_RPC_URL || (NETWORK_CONFIG && NETWORK_CONFIG.rpcUrl) || null,
  oracles = null,
  ammCurrency = process.env.XRPL_USD_AMM_CURRENCY || process.env.XRPL_USD_BOOK_CURRENCY || null,
  ammIssuer = process.env.XRPL_USD_AMM_ISSUER || null,
  bookCurrency = process.env.XRPL_USD_BOOK_CURRENCY || process.env.XRPL_USD_AMM_CURRENCY || null,
  bookIssuer = process.env.XRPL_USD_BOOK_ISSUER || process.env.XRPL_USD_AMM_ISSUER || null,
  rateUrl = process.env.XRP_USD_RATE_URL || null,
  rateProvider = null,
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
  env = process.env,
} = {}) {
  const signingKey = deriveSigningKey(signingSecret);
  const quoteTtlSeconds = resolveTtlSeconds(env, ttlSeconds);
  const oracleList = oracles !== null ? parseOraclesConfig(oracles) : parseOraclesConfig(env.XRPL_PRICE_ORACLES);

  async function resolveRate(nowMs = now()) {
    if (typeof rateProvider === 'function') {
      const provided = await rateProvider({ nowMs });
      if (!provided) return null;
      const parsed = parsePositiveDecimal(provided.rateUsdPerXrp ?? provided.rate ?? provided);
      if (!parsed) return null;
      return {
        rateUsdPerXrp: parsed.normalized,
        source: typeof provided.source === 'string' && provided.source.trim() ? provided.source.trim().slice(0, 64) : 'configured_feed',
        observedAt: provided.observedAt || new Date(nowMs).toISOString(),
      };
    }
    const fromOracle = await fetchXrplOracleRate({ rpcUrl, oracles: oracleList, nowMs, fetchImpl });
    if (fromOracle) return fromOracle;
    const fromAmm = await fetchXrplAmmRate({ rpcUrl, currency: ammCurrency, issuer: ammIssuer, nowMs, fetchImpl });
    if (fromAmm) return fromAmm;
    const fromBook = await fetchXrplBookRate({ rpcUrl, currency: bookCurrency, issuer: bookIssuer, nowMs, fetchImpl });
    if (fromBook) return fromBook;
    const fromUrl = await fetchConfiguredUrlRate({ url: rateUrl, nowMs, fetchImpl });
    if (fromUrl) return fromUrl;
    return null;
  }

  async function quoteNeed(need, nowMs = now()) {
    if (!need || !need.id) throw new CheckoutQuoteError('need_not_found', 'Need not found.', 404);
    const hasUsd = Number.isSafeInteger(need.amountUsdCents) && need.amountUsdCents > 0;
    if (!hasUsd) {
      // Legacy XRP-only need (no stored USD total): return a signed quote locking its stored drops.
      if (need.totalDrops && /^\d+$/.test(String(need.totalDrops)) && BigInt(need.totalDrops) > 0n) {
        const quotedAt = new Date(nowMs).toISOString();
        const expiresAt = new Date(nowMs + quoteTtlSeconds * 1000).toISOString();
        const fields = {
          quoteId: crypto.randomUUID(),
          needId: need.id,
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

    const rate = await resolveRate(nowMs);
    if (!rate) {
      throw new CheckoutQuoteError('rate_unavailable', 'Live XRP/USD rate is temporarily unavailable. Please try again.', 503);
    }
    const calc = usdCentsToDrops(need.amountUsdCents, rate.rateUsdPerXrp);
    const quotedAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + quoteTtlSeconds * 1000).toISOString();
    const fields = {
      quoteId: crypto.randomUUID(),
      needId: need.id,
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

  function verifyQuote(quote, { needId, amountUsdCents = null, nowMs = now() } = {}) {
    if (!quote || typeof quote !== 'object' || Array.isArray(quote)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.quoteId !== 'string' || !UUID_RE.test(quote.quoteId)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.needId !== 'string' || quote.needId !== needId) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.amountDrops !== 'string' || !/^[1-9]\d{0,17}$/.test(quote.amountDrops)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (BigInt(quote.amountDrops) > MAX_XRP_DROPS) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    if (typeof quote.signature !== 'string' || !/^[0-9a-f]{64}$/i.test(quote.signature)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    const expected = signQuoteFields(quote, signingKey);
    const a = Buffer.from(quote.signature.toLowerCase(), 'hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { ok: false, status: 400, code: 'invalid_quote' };
    }
    // If the need's USD total changed after the quote was issued, reject the stale quote.
    if (amountUsdCents != null && Number(quote.amountUsdCents) !== Number(amountUsdCents)) {
      return { ok: false, status: 409, code: 'quote_expired' };
    }
    const expMs = Date.parse(quote.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      return { ok: false, status: 409, code: 'quote_expired' };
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
  };
}

module.exports = {
  CheckoutQuoteError,
  DEFAULT_QUOTE_TTL_SECONDS,
  createCheckoutQuoteService,
  parsePositiveDecimal,
  usdCentsToDrops,
  fetchXrplOracleRate,
  fetchXrplAmmRate,
  fetchXrplBookRate,
  fetchConfiguredUrlRate,
};
