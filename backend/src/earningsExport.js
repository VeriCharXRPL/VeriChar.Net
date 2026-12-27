'use strict';

/**
 * Reusable earnings and bookkeeping export for released escrows (VeriChar vendors; VeriPro can
 * reuse it with scope 'veripro' behind its own authentication). This module does not authenticate.
 *
 * XRP is the exact sum of released escrow amounts. VeriChar records USD only as each need's
 * invoice total (charity_needs.amount_usd_cents); it is counted once per need and never derived
 * from XRP with an exchange rate.
 */

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const BOOKKEEPING_NOTE = 'XRPL Testnet convenience bookkeeping export. These are payments for goods and services, not charitable donations. This is not Form 1099-K. VeriChar fee: 0%. XRPL network fees are separate and not included.';
const USD_NOTE = 'USD invoice amounts are the dollar totals entered for each need and are counted once per need. They are invoice amounts, not an XRP-to-USD conversion. VeriChar does not record a separate USD amount for each gift.';

class EarningsError extends Error {
  constructor(code, field, status = 400) {
    super(code);
    this.code = code;
    this.field = field || null;
    this.status = status;
  }
}
const invalid = (field, code = 'invalid_query') => { throw new EarningsError(code, field); };

function yearBounds(year) {
  if (!Number.isInteger(year) || year < 2000 || year > 9998) invalid('year', 'invalid_year');
  return { start: `${year}-01-01T00:00:00.000Z`, end: `${year + 1}-01-01T00:00:00.000Z` };
}

function timeOf(value) {
  if (value == null || value === '') return null;
  const t = value instanceof Date ? value.getTime() : Date.parse(value);
  return Number.isFinite(t) ? t : null;
}

function encodeCursor({ year, scope, closedAt, id }) {
  return Buffer.from(JSON.stringify({ v: 1, y: year, s: scope, c: closedAt, i: String(id).toLowerCase() }), 'utf8').toString('base64url');
}

function decodeCursor(cursor, { year, scope }) {
  if (cursor == null) return null;
  if (typeof cursor === 'object') {
    // Already decoded by parseEarningsQuery.
    if (cursor.year !== year || cursor.scope !== scope) invalid('cursor', 'invalid_cursor');
    return cursor;
  }
  try {
    if (typeof cursor !== 'string' || cursor.length > 500 || !/^[A-Za-z0-9_-]+$/.test(cursor)) throw new Error('bad cursor');
    const c = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (!c || c.v !== 1 || c.y !== year || c.s !== scope || typeof c.c !== 'string'
        || new Date(c.c).toISOString() !== c.c || typeof c.i !== 'string' || !UUID_RE.test(c.i)) throw new Error('bad cursor');
    return { year, scope, closedAt: c.c, id: c.i.toLowerCase() };
  } catch {
    return invalid('cursor', 'invalid_cursor');
  }
}

function parseYear(value, field) {
  if (!/^\d{4}$/.test(value)) invalid(field, 'invalid_year');
  const year = Number(value);
  if (year < 2000 || year > 9998) invalid(field, 'invalid_year');
  return year;
}

function parseEarningsQuery(searchParams, { nowMs = Date.now(), scope = 'verichar', forceCsv = false } = {}) {
  const allowed = new Set(['year', 'taxYear', 'limit', 'cursor', 'format', 'timeZone']);
  for (const key of searchParams.keys()) {
    if (!allowed.has(key)) invalid(key);
    if (searchParams.getAll(key).length > 1) invalid(key, 'duplicate_query_parameter');
  }
  if (searchParams.has('timeZone') && searchParams.get('timeZone') !== 'UTC') invalid('timeZone', 'invalid_time_zone');
  const y = searchParams.has('year') ? parseYear(searchParams.get('year'), 'year') : null;
  const ty = searchParams.has('taxYear') ? parseYear(searchParams.get('taxYear'), 'taxYear') : null;
  if (y !== null && ty !== null && y !== ty) invalid('taxYear', 'conflicting_years');
  const year = y ?? ty ?? new Date(nowMs).getUTCFullYear();
  yearBounds(year);

  let format = searchParams.has('format') ? searchParams.get('format') : (forceCsv ? 'csv' : 'json');
  if (format !== 'json' && format !== 'csv') invalid('format', 'invalid_format');
  if (forceCsv && format !== 'csv') invalid('format', 'invalid_format');

  let limit = DEFAULT_LIMIT;
  if (searchParams.has('limit')) {
    const raw = searchParams.get('limit');
    if (!/^[1-9]\d{0,2}$/.test(raw) || Number(raw) > MAX_LIMIT) invalid('limit', 'invalid_limit');
    limit = Number(raw);
  }
  const cursor = searchParams.has('cursor') ? decodeCursor(searchParams.get('cursor'), { year, scope }) : null;
  if (format === 'csv' && (searchParams.has('limit') || searchParams.has('cursor'))) {
    // A CSV download always contains the whole year; never return a partial file.
    invalid(searchParams.has('cursor') ? 'cursor' : 'limit', 'csv_pagination_not_supported');
  }
  return { year, limit, cursor, format, scope, all: format === 'csv' };
}

function drops(value) {
  const s = typeof value === 'bigint' ? value.toString() : String(value);
  if (!/^\d+$/.test(s)) throw new Error('invalid stored drop amount');
  return BigInt(s);
}

function cents(value) {
  if (value == null || value === '') return null;
  const s = typeof value === 'bigint' ? value.toString() : String(value);
  if (!/^\d+$/.test(s)) throw new Error('invalid stored USD amount');
  const n = Number(s);
  if (!Number.isSafeInteger(n)) throw new Error('invalid stored USD amount');
  return n;
}

function dropsToXrp(value) {
  const d = drops(value);
  const whole = d / 1000000n;
  const frac = (d % 1000000n).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

function centsToUsd(value) {
  if (value == null) return null;
  const c = BigInt(value);
  return `${c / 100n}.${(c % 100n).toString().padStart(2, '0')}`;
}

function safeNumber(value) {
  const n = Number(value);
  if (!Number.isSafeInteger(n)) throw new Error('USD total exceeds safe integer range');
  return n;
}

/** Whitelisted bookkeeping record. No donor, location, tracking, contact, or key data. */
function earningsRecord(e, need) {
  const t = timeOf(e.closedAt);
  return {
    id: String(e.id).toLowerCase(),
    needId: e.needId,
    item: need && need.item != null ? String(need.item) : '',
    quantity: need && need.quantity != null ? Number(need.quantity) : null,
    charityName: need && typeof need.charityName === 'string' ? need.charityName : '',
    invoiceUsd: centsToUsd(need ? cents(need.amountUsdCents) : null),
    totalXrp: dropsToXrp(e.amountDrops),
    currency: 'XRP',
    giftId: e.giftId || null,
    status: e.status,
    closedAt: t == null ? null : new Date(t).toISOString(),
    destinationTag: e.destinationTag == null ? null : Number(e.destinationTag),
    cancelAfter: e.cancelAfter == null ? null : Number(e.cancelAfter),
    amountDrops: drops(e.amountDrops).toString(),
    amountXrp: dropsToXrp(e.amountDrops),
    amountUsdCents: cents(e.amountUsdCents),
    createTxHash: e.createTxHash || null,
    closeTxHash: e.closeTxHash || null,
    need: need ? {
      id: need.id,
      item: need.item == null ? '' : String(need.item),
      quantity: need.quantity == null ? null : Number(need.quantity),
      unitPriceDrops: need.unitPriceDrops == null ? null : drops(need.unitPriceDrops).toString(),
      totalDrops: need.totalDrops == null ? null : drops(need.totalDrops).toString(),
      invoiceUsdCents: cents(need.amountUsdCents),
    } : null,
  };
}

function compare(a, b) {
  const d = timeOf(b.closedAt) - timeOf(a.closedAt);
  if (d !== 0) return d;
  if (a.id === b.id) return 0;
  return a.id < b.id ? 1 : -1;
}

function summarize(records) {
  let totalDrops = 0n;
  let giftUsd = 0n;
  let giftUsdRecorded = 0;
  let usdUnavailableCount = 0;
  const needs = new Map();
  for (const r of records) {
    totalDrops += drops(r.amountDrops);
    if (r.amountUsdCents == null) usdUnavailableCount += 1;
    else { giftUsd += BigInt(r.amountUsdCents); giftUsdRecorded += 1; }
    const key = r.needId;
    const invoice = r.need ? r.need.invoiceUsdCents : null;
    if (!needs.has(key)) needs.set(key, invoice);
    else if (needs.get(key) !== invoice) throw new Error('inconsistent USD invoice for one need');
  }
  let invoiceUsd = 0n;
  let invoiceRecorded = 0;
  for (const value of needs.values()) {
    if (value != null) { invoiceUsd += BigInt(value); invoiceRecorded += 1; }
  }
  const giftTotal = records.length === 0 ? 0 : giftUsdRecorded > 0 ? safeNumber(giftUsd) : null;
  const invoiceTotal = records.length === 0 ? 0 : invoiceRecorded > 0 ? safeNumber(invoiceUsd) : null;
  return {
    count: records.length,
    needCount: needs.size,
    amountDrops: totalDrops.toString(),
    amountXrp: dropsToXrp(totalDrops),
    giftUsdCents: giftTotal,
    giftUsd: centsToUsd(giftTotal),
    usdUnavailableCount,
    invoiceUsdCents: invoiceTotal,
    invoiceUsd: centsToUsd(invoiceTotal),
    invoiceUsdUnavailableNeedCount: needs.size - invoiceRecorded,
    vericharFeePercent: 0,
  };
}

/** Filter, sort, total, and paginate normalized records. */
function buildEarningsPage(records, { year, limit = DEFAULT_LIMIT, cursor = null, all = false, scope = 'verichar' } = {}) {
  const { start, end } = yearBounds(year);
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIMIT) invalid('limit', 'invalid_limit');
  const decoded = decodeCursor(cursor, { year, scope });
  const seen = new Set();
  const selected = [];
  let missingClosedAtCount = 0;
  for (const r of records) {
    if (!r || r.status !== 'released') continue;
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    const t = timeOf(r.closedAt);
    if (t == null) { missingClosedAtCount += 1; continue; }
    if (t >= Date.parse(start) && t < Date.parse(end)) selected.push(r);
  }
  selected.sort(compare);
  const totals = summarize(selected);
  const remaining = decoded ? selected.filter((r) => compare(r, decoded) > 0) : selected;
  const page = all ? remaining : remaining.slice(0, limit);
  const hasMore = !all && remaining.length > page.length;
  const last = page[page.length - 1];
  return {
    orders: page,
    totals,
    limit: all ? null : limit,
    nextCursor: hasMore && last ? encodeCursor({ year, scope, closedAt: last.closedAt, id: last.id }) : null,
    hasMore,
    missingClosedAtCount,
  };
}

function earningsResponse(page, { year, vendorAddress, network = 'testnet', scope = 'verichar', nowMs = Date.now() }) {
  const { start, end } = yearBounds(year);
  return {
    network,
    scope,
    vendorAddress,
    year,
    taxYear: year,
    timeZone: 'UTC',
    period: { start, endExclusive: end },
    filter: { year, timeZone: 'UTC', from: start, to: end, dateField: 'closedAt' },
    undatedReleased: page.missingClosedAtCount || 0,
    orderBy: 'closedAt DESC, id DESC',
    orders: page.orders,
    totals: page.totals,
    limit: page.limit,
    nextCursor: page.nextCursor,
    hasMore: page.hasMore,
    missingClosedAtCount: page.missingClosedAtCount || 0,
    usdNote: USD_NOTE,
    bookkeepingNote: BOOKKEEPING_NOTE,
    generatedAt: new Date(nowMs).toISOString(),
  };
}

/** RFC 4180 cell with the same spreadsheet formula neutralization as enterpriseTrail.js. */
function csvCell(value) {
  let s = value == null ? '' : String(value);
  if (/^[\t\r\n]/.test(s) || /^\s*[=+\-@]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) || /^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const CSV_COLUMNS = Object.freeze([
  'record_type', 'tax_year', 'time_zone', 'escrow_id', 'need_id', 'settled_at_utc', 'status',
  'item', 'quantity', 'destination_tag', 'amount_drops', 'amount_xrp',
  'gift_usd_cents', 'need_invoice_usd_cents', 'invoice_usd_cents_counted',
  'escrow_create_tx_hash', 'escrow_finish_tx_hash', 'note',
]);

function earningsCsv(report) {
  const line = (obj) => CSV_COLUMNS.map((c) => csvCell(obj[c])).join(',');
  const lines = [CSV_COLUMNS.map(csvCell).join(',')];
  const counted = new Set();
  for (const o of report.orders) {
    const invoice = o.need ? o.need.invoiceUsdCents : null;
    let countedInvoice = null;
    if (!counted.has(o.needId)) {
      counted.add(o.needId);
      countedInvoice = invoice;
    }
    lines.push(line({
      record_type: 'order',
      tax_year: report.year,
      time_zone: 'UTC',
      escrow_id: o.id,
      need_id: o.needId,
      settled_at_utc: o.closedAt,
      status: o.status,
      item: o.need ? o.need.item : '',
      quantity: o.need ? o.need.quantity : null,
      destination_tag: o.destinationTag,
      amount_drops: o.amountDrops,
      amount_xrp: o.amountXrp,
      gift_usd_cents: o.amountUsdCents,
      need_invoice_usd_cents: invoice,
      invoice_usd_cents_counted: countedInvoice,
      escrow_create_tx_hash: o.createTxHash,
      escrow_finish_tx_hash: o.closeTxHash,
      note: '',
    }));
  }
  const t = report.totals;
  lines.push(line({
    record_type: 'total',
    tax_year: report.year,
    time_zone: 'UTC',
    amount_drops: t.amountDrops,
    amount_xrp: t.amountXrp,
    gift_usd_cents: t.giftUsdCents,
    invoice_usd_cents_counted: t.invoiceUsdCents,
    note: `Released escrows: ${t.count}. Escrows without per-gift USD: ${t.usdUnavailableCount}. Needs without invoice USD: ${t.invoiceUsdUnavailableNeedCount}.`,
  }));
  lines.push(line({ record_type: 'note', tax_year: report.year, time_zone: 'UTC', note: `${BOOKKEEPING_NOTE} ${USD_NOTE}` }));
  return `${lines.join('\r\n')}\r\n`;
}

module.exports = {
  DEFAULT_LIMIT, MAX_LIMIT, BOOKKEEPING_NOTE, USD_NOTE, CSV_COLUMNS, EarningsError,
  yearBounds, timeOf, encodeCursor, decodeCursor, parseEarningsQuery,
  dropsToXrp, centsToUsd, earningsRecord, compare, summarize, buildEarningsPage,
  earningsResponse, csvCell, earningsCsv,
};
