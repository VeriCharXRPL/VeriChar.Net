'use strict';

/**
 * Ready-made records for each branch: VeriPro workers, charities, donors, and VeriCare clinicians.
 * Reuses the earnings helpers (query parsing, cursor pagination, CSV cell rules, USD cents) from
 * earningsExport.js. This module does not authenticate; each route checks its own session first and
 * passes only that account's records.
 *
 * USD is only the dollar amount stored on the need or job. Nothing is converted from XRP.
 * A JSON page is paginated with nextCursor/hasMore; a CSV always contains every matching record.
 */

const { createHash } = require('node:crypto');
const earnings = require('./earningsExport');
const { protectedApplication, PROTECTED_CHARITY } = require('./charityBio');

const { EarningsError, csvCell, dropsToXrp, centsToUsd, yearBounds } = earnings;

// Approved vendor wording, reused as-is for VeriPro workers (payments for services, 0% fee, not a 1099).
const VERIPRO_NOTE = earnings.BOOKKEEPING_NOTE;
const VERIPRO_USD_NOTE = 'USD amounts are the amounts entered for each job and are counted once per job.';

// PLACEHOLDER notes for Brianne's approval. Keep them minimal until she approves final wording.
const CHARITY_NOTE = 'Testnet records for your bookkeeping. VeriChar fee: 0%.';
const DONOR_NOTE = 'Testnet bookkeeping export of your gifts for your records. VeriChar issues no tax receipts.';
const CLINICIAN_NOTE = 'Testnet bookkeeping export of your payouts for your records. VeriChar fee: 0%.';

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const invalid = (field, code = 'invalid_query') => { throw new EarningsError(code, field); };

function parseYear(value, field) {
  if (!/^\d{4}$/.test(value)) invalid(field, 'invalid_year');
  const year = Number(value);
  if (year < 2000 || year > 9998) invalid(field, 'invalid_year');
  return year;
}

function encodeCursor(scope, sortAt, id) {
  return Buffer.from(JSON.stringify({ v: 1, s: scope, t: isoOrNull(sortAt), i: String(id).toLowerCase() }), 'utf8').toString('base64url');
}

function decodeCursor(cursor, scope) {
  if (cursor == null) return null;
  try {
    if (typeof cursor !== 'string' || cursor.length > 500 || !/^[A-Za-z0-9_-]+$/.test(cursor)) throw new Error('bad');
    const c = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (!c || c.v !== 1 || c.s !== scope || (c.t !== null && (typeof c.t !== 'string' || new Date(c.t).toISOString() !== c.t))
        || typeof c.i !== 'string' || !UUID_RE.test(c.i)) throw new Error('bad');
    return { sortAt: c.t, id: c.i.toLowerCase() };
  } catch {
    return invalid('cursor', 'invalid_cursor');
  }
}

/**
 * ?year= (optional; omitted means all years), ?limit=, ?cursor=, ?format=json|csv.
 * CSV never accepts limit or cursor, so a download is never a partial file.
 */
function parseRecordsQuery(searchParams, { scope, forceCsv = false, allowYear = true } = {}) {
  const allowed = new Set(['limit', 'cursor', 'format', ...(allowYear ? ['year', 'taxYear'] : [])]);
  for (const key of searchParams.keys()) {
    if (!allowed.has(key)) invalid(key);
    if (searchParams.getAll(key).length > 1) invalid(key, 'duplicate_query_parameter');
  }
  const y = searchParams.has('year') ? parseYear(searchParams.get('year'), 'year') : null;
  const ty = searchParams.has('taxYear') ? parseYear(searchParams.get('taxYear'), 'taxYear') : null;
  if (y !== null && ty !== null && y !== ty) invalid('taxYear', 'conflicting_years');
  const year = y ?? ty;
  let format = searchParams.has('format') ? searchParams.get('format') : (forceCsv ? 'csv' : 'json');
  if (format !== 'json' && format !== 'csv') invalid('format', 'invalid_format');
  if (forceCsv && format !== 'csv') invalid('format', 'invalid_format');
  let limit = DEFAULT_LIMIT;
  if (searchParams.has('limit')) {
    const raw = searchParams.get('limit');
    if (!/^[1-9]\d{0,2}$/.test(raw) || Number(raw) > MAX_LIMIT) invalid('limit', 'invalid_limit');
    limit = Number(raw);
  }
  const cursor = searchParams.has('cursor') ? decodeCursor(searchParams.get('cursor'), scope) : null;
  if (format === 'csv' && (searchParams.has('limit') || searchParams.has('cursor'))) {
    invalid(searchParams.has('cursor') ? 'cursor' : 'limit', 'csv_pagination_not_supported');
  }
  return { year, limit, cursor, format, scope };
}

const timeOf = (v) => {
  if (v == null || v === '') return null;
  const t = v instanceof Date ? v.getTime() : Date.parse(v);
  return Number.isFinite(t) ? t : null;
};
const isoOrNull = (v) => { const t = timeOf(v); return t === null ? null : new Date(t).toISOString(); };

/** Newest first by sortAt, then id. Records without a sort date go last. */
function compareDesc(a, b) {
  const at = timeOf(a.sortAt);
  const bt = timeOf(b.sortAt);
  if (at === null && bt !== null) return 1;
  if (bt === null && at !== null) return -1;
  if (at !== null && bt !== null && at !== bt) return bt - at;
  const ai = String(a.id).toLowerCase();
  const bi = String(b.id).toLowerCase();
  return ai < bi ? 1 : ai > bi ? -1 : 0;
}

function inYear(value, year) {
  if (year === null || year === undefined) return true;
  const t = timeOf(value);
  if (t === null) return false;
  const { start, end } = yearBounds(year);
  return t >= Date.parse(start) && t < Date.parse(end);
}

/**
 * Filter by year on dateField, sort newest first, and cut one page.
 * Records whose dateField is missing are counted in undated and only shown when no year is chosen.
 */
function paginate(records, { scope, year = null, limit = DEFAULT_LIMIT, cursor = null, all = false, dateField }) {
  const seen = new Set();
  const selected = [];
  let undated = 0;
  for (const r of records) {
    if (!r || seen.has(r.id)) continue;
    seen.add(r.id);
    const dated = timeOf(r[dateField]) !== null;
    if (!dated) undated += 1;
    if (year !== null && !inYear(r[dateField], year)) continue;
    selected.push({ ...r, sortAt: isoOrNull(r[dateField]) || isoOrNull(r.fallbackAt) });
  }
  selected.sort(compareDesc);
  let remaining = selected;
  if (cursor && !all) {
    const after = { sortAt: cursor.sortAt, id: cursor.id };
    remaining = selected.filter((r) => compareDesc(r, after) > 0);
  }
  const page = all ? remaining : remaining.slice(0, limit);
  const hasMore = !all && remaining.length > page.length;
  const last = page[page.length - 1];
  return {
    all: selected,
    page: page.map(({ sortAt, fallbackAt, ...r }) => r),
    nextCursor: hasMore && last ? encodeCursor(scope, last.sortAt, last.id) : null,
    hasMore,
    undated,
    limit: all ? null : limit,
  };
}

function usdCents(value) {
  if (value == null || value === '') return null;
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

/** Sum stored USD once per group key (need or job). */
function sumUsdOnce(rows, keyOf, usdOf) {
  const groups = new Map();
  for (const r of rows) {
    const k = keyOf(r);
    if (!groups.has(k)) groups.set(k, usdOf(r));
  }
  let total = 0;
  let missing = 0;
  for (const v of groups.values()) {
    if (v == null) missing += 1;
    else total += v;
  }
  return { count: groups.size, usdCents: groups.size === 0 ? 0 : (missing === groups.size ? null : total), missing };
}

function sumDrops(rows) {
  let total = 0n;
  for (const r of rows) if (/^\d+$/.test(String(r.amountDrops))) total += BigInt(r.amountDrops);
  return total;
}

function csvFrom(columns, rows, footer) {
  const lines = [columns.map(csvCell).join(',')];
  for (const r of rows) lines.push(columns.map((c) => csvCell(r[c])).join(','));
  for (const f of footer) lines.push(f.map(csvCell).join(','));
  return lines.join('\r\n') + '\r\n';
}

function sendCsv(response, body, filename) {
  response.writeHead(200, {
    'content-type': 'text/csv; charset=utf-8',
    'content-disposition': 'attachment; filename="' + filename + '"',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    // Same tamper-check header as the Enterprise trail export.
    'x-verichar-export-hash': createHash('sha256').update(body).digest('hex'),
  });
  response.end(body);
}

const periodLabel = (year) => (year === null || year === undefined ? 'All years (UTC)' : String(year) + ' (UTC)');

// ---------------------------------------------------------------- VeriPro

/**
 * VeriPro earnings for one member: released escrows paid to the member's own wallet, scope 'veripro'.
 * Uses donorStore.listReleasedEarnings (the vendor earnings store path) and adds the job's stored USD
 * and the poster organization as the counterparty.
 */
async function veriproEarnings({ donorStore, veriproStore, member, query, network = 'testnet', nowMs = Date.now(), sources = {} }) {
  const address = member.xrplAddress;
  const year = query.year ?? new Date(nowMs).getUTCFullYear();
  const page = await donorStore.listReleasedEarnings({
    destination: address,
    year,
    limit: query.limit,
    cursor: query.cursor,
    all: query.format === 'csv',
    scope: 'veripro',
    sources,
  });
  // Full-year set for totals and the counterparty lookup.
  const full = query.format === 'csv' ? page : await donorStore.listReleasedEarnings({
    destination: address, year, all: true, scope: 'veripro', sources,
  });
  const jobs = new Map();
  const posters = new Map();
  const enrich = async (o) => {
    if (!jobs.has(o.needId)) jobs.set(o.needId, veriproStore && typeof veriproStore.getJob === 'function' ? await veriproStore.getJob(o.needId) : null);
    const job = jobs.get(o.needId);
    let posterName = '';
    if (job && job.posterMemberId && veriproStore && typeof veriproStore.getMember === 'function') {
      if (!posters.has(job.posterMemberId)) posters.set(job.posterMemberId, await veriproStore.getMember(job.posterMemberId));
      const poster = posters.get(job.posterMemberId);
      posterName = poster && typeof poster.organizationName === 'string' ? poster.organizationName : '';
    }
    const jobUsd = job && job.amountUsd != null && Number.isFinite(Number(job.amountUsd))
      ? Math.round(Number(job.amountUsd) * 100) : null;
    const invoice = jobUsd ?? (o.need ? o.need.invoiceUsdCents : null);
    return {
      id: o.id,
      jobId: o.needId,
      jobTitle: job && job.jobTitle ? String(job.jobTitle) : (o.item || ''),
      tradeCategory: job ? job.tradeCategory || null : null,
      counterparty: posterName,
      amountUsd: centsToUsd(invoice),
      amountUsdCents: invoice,
      amountDrops: o.amountDrops,
      amountXrp: o.amountXrp,
      currency: 'XRP',
      status: o.status,
      settledAt: o.closedAt,
      createTxHash: o.createTxHash,
      settleTxHash: o.closeTxHash,
    };
  };
  const orders = [];
  for (const o of page.orders) orders.push(await enrich(o));
  const allRows = [];
  for (const o of full.orders) allRows.push(query.format === 'csv' ? orders.find((x) => x.id === o.id) : await enrich(o));
  const usd = sumUsdOnce(allRows, (r) => r.jobId, (r) => r.amountUsdCents);
  const drops = sumDrops(allRows);
  return {
    network,
    scope: 'veripro',
    memberAddress: address,
    year,
    taxYear: year,
    timeZone: 'UTC',
    orders,
    totals: {
      count: allRows.length,
      jobCount: usd.count,
      amountUsdCents: usd.usdCents,
      amountUsd: centsToUsd(usd.usdCents),
      jobsWithoutUsd: usd.missing,
      amountDrops: drops.toString(),
      amountXrp: dropsToXrp(drops),
      vericharFeePercent: 0,
    },
    limit: page.limit,
    nextCursor: page.nextCursor,
    hasMore: page.hasMore,
    undatedReleased: page.missingClosedAtCount || 0,
    bookkeepingNote: VERIPRO_NOTE,
    usdNote: VERIPRO_USD_NOTE,
    generatedAt: new Date(nowMs).toISOString(),
  };
}

const VERIPRO_COLUMNS = ['settled_at_utc', 'job_id', 'escrow_id', 'job_title', 'trade_category', 'client',
  'amount_usd', 'amount_usd_counted', 'amount_xrp', 'amount_drops', 'status', 'escrow_create_tx_hash', 'settle_tx_hash'];

function veriproEarningsCsv(report) {
  const counted = new Set();
  const rows = report.orders.map((o) => {
    let c = '';
    if (!counted.has(o.jobId)) { counted.add(o.jobId); c = o.amountUsd ?? ''; }
    return {
      settled_at_utc: o.settledAt, job_id: o.jobId, escrow_id: o.id, job_title: o.jobTitle,
      trade_category: o.tradeCategory, client: o.counterparty, amount_usd: o.amountUsd, amount_usd_counted: c,
      amount_xrp: o.amountXrp, amount_drops: o.amountDrops, status: 'paid', escrow_create_tx_hash: o.createTxHash,
      settle_tx_hash: o.settleTxHash,
    };
  });
  return csvFrom(VERIPRO_COLUMNS, rows, [
    [],
    ['Total', '', '', '', '', '', '', report.totals.amountUsd ?? '', report.totals.amountXrp],
    ['Period', periodLabel(report.year)],
    ['Paid jobs', report.totals.count],
    ...(report.totals.jobsWithoutUsd ? [['Jobs without a dollar amount', report.totals.jobsWithoutUsd]] : []),
    ...(report.undatedReleased ? [['Paid jobs without a settlement date', report.undatedReleased]] : []),
    ['Note', VERIPRO_NOTE],
    ['Note', VERIPRO_USD_NOTE],
  ]);
}

// ---------------------------------------------------------------- Charity

function pickProof(proofs, escrowId) {
  const mine = proofs.filter((p) => p.escrowId === escrowId);
  return mine.find((p) => p.status === 'confirmed') || mine.find((p) => p.status === 'pending')
    || mine.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0] || null;
}

/** Received gifts and deliveries for one charity's own needs. One row per gift escrow. */
async function charityRecords({ portalStore, deliveryStore, applicationId, query, network = 'testnet', nowMs = Date.now() }) {
  const listNeeds = portalStore.listAllNeedsForCharity || portalStore.listNeedsForCharity;
  const needs = (await listNeeds.call(portalStore, applicationId)).filter((n) => n.applicationId === applicationId && n.status !== 'draft');
  const byId = new Map(needs.map((n) => [n.id, n]));
  const listEscrows = deliveryStore.listAllEscrowsForNeeds || deliveryStore.listEscrowsForNeeds;
  const escrows = needs.length ? await listEscrows.call(deliveryStore, needs.map((n) => n.id)) : [];
  const listProofs = deliveryStore.listAllProofsForEscrows || deliveryStore.listProofsForEscrows;
  const proofs = escrows.length ? await listProofs.call(deliveryStore, escrows.map((e) => e.id)) : [];
  const records = [];
  for (const e of escrows) {
    const need = byId.get(e.needId);
    if (!need) continue;
    const proof = pickProof(proofs, e.id);
    const usd = usdCents(need.amountUsdCents);
    records.push({
      id: String(e.id).toLowerCase(),
      needId: need.id,
      need: need.item || '',
      quantity: need.quantity ?? null,
      amountUsd: centsToUsd(usd),
      amountUsdCents: usd,
      vendor: need.vendorName || '',
      amountDrops: String(e.amountDrops),
      amountXrp: dropsToXrp(e.amountDrops),
      currency: 'XRP',
      status: e.status,
      proofStatus: proof ? proof.status : null,
      receivedAt: e.createdOnLedgerAt || e.linkedAt || null,
      deliveredAt: proof && proof.bundle ? proof.bundle.delivered_at || null : null,
      confirmedAt: proof && proof.status === 'confirmed' ? proof.decidedAt || null : null,
      releasedAt: e.status === 'released' ? e.closedAt || null : null,
      returnedAt: e.status === 'refunded' ? e.closedAt || null : null,
      createTxHash: e.createTxHash || null,
      closeTxHash: e.closeTxHash || null,
      fallbackAt: e.linkedAt || null,
    });
  }
  const p = paginate(records, { ...query, all: query.format === 'csv', dateField: 'receivedAt' });
  const released = p.all.filter((r) => r.status === 'released');
  const usdReceived = sumUsdOnce(released, (r) => r.needId, (r) => r.amountUsdCents);
  const needsCount = new Set(p.all.map((r) => r.needId)).size;
  const dropsReleased = sumDrops(released);
  return {
    network,
    scope: 'charity',
    year: query.year,
    timeZone: 'UTC',
    dateField: 'receivedAt',
    records: p.page,
    totals: {
      gifts: p.all.length,
      needs: needsCount,
      released: released.length,
      returned: p.all.filter((r) => r.status === 'refunded').length,
      inProgress: p.all.filter((r) => r.status === 'funded').length,
      delivered: p.all.filter((r) => r.deliveredAt).length,
      amountUsdCents: usdReceived.usdCents,
      amountUsd: centsToUsd(usdReceived.usdCents),
      needsWithoutUsd: usdReceived.missing,
      releasedDrops: dropsReleased.toString(),
      releasedXrp: dropsToXrp(dropsReleased),
      amountDrops: sumDrops(p.all).toString(),
      amountXrp: dropsToXrp(sumDrops(p.all)),
      vericharFeePercent: 0,
    },
    limit: p.limit,
    nextCursor: p.nextCursor,
    hasMore: p.hasMore,
    undated: p.undated,
    note: CHARITY_NOTE,
    generatedAt: new Date(nowMs).toISOString(),
  };
}

const CHARITY_COLUMNS = ['received_at_utc', 'need_id', 'escrow_id', 'need', 'quantity', 'amount_usd', 'amount_usd_counted',
  'vendor', 'amount_xrp', 'status', 'proof_status', 'delivered_at_utc', 'confirmed_at_utc', 'released_at_utc',
  'returned_at_utc', 'escrow_create_tx_hash', 'escrow_close_tx_hash'];

function charityRecordsCsv(report) {
  const counted = new Set();
  const rows = report.records.map((r) => {
    let c = '';
    if (r.status === 'released' && !counted.has(r.needId)) { counted.add(r.needId); c = r.amountUsd ?? ''; }
    return {
      received_at_utc: r.receivedAt, need_id: r.needId, escrow_id: r.id, need: r.need, quantity: r.quantity,
      amount_usd: r.amountUsd, amount_usd_counted: c, vendor: r.vendor, amount_xrp: r.amountXrp, status: r.status,
      proof_status: r.proofStatus, delivered_at_utc: r.deliveredAt, confirmed_at_utc: r.confirmedAt,
      released_at_utc: r.releasedAt, returned_at_utc: r.returnedAt, escrow_create_tx_hash: r.createTxHash,
      escrow_close_tx_hash: r.closeTxHash,
    };
  });
  const t = report.totals;
  return csvFrom(CHARITY_COLUMNS, rows, [
    [],
    ['Total USD (once per need)', t.amountUsd ?? ''],
    ['Period', periodLabel(report.year)],
    ['Gifts', t.gifts],
    ['Released', t.released],
    ['Returned to donors', t.returned],
    ['Released XRP', t.releasedXrp],
    ['Note', CHARITY_NOTE],
  ]);
}

// ---------------------------------------------------------------- Donor

/** Every gift funded by one donor address, all statuses. Public ledger facts only. The route checks that the address belongs to the signed-in donor. */
async function donorGiftRecords({ portalStore, deliveryStore, resolveCharity, account, query, network = 'testnet', nowMs = Date.now() }) {
  const listOwned = deliveryStore.listAllEscrowsByOwner || deliveryStore.listEscrowsByOwner;
  const escrows = (await listOwned.call(deliveryStore, account)).filter((e) => e.owner === account);
  const needs = new Map();
  const charities = new Map();
  const records = [];
  for (const e of escrows) {
    if (!needs.has(e.needId)) needs.set(e.needId, await portalStore.getNeed(e.needId));
    const need = needs.get(e.needId);
    let charityName = '';
    if (need && typeof resolveCharity === 'function') {
      if (!charities.has(need.applicationId)) charities.set(need.applicationId, await resolveCharity(need.applicationId));
      const c = charities.get(need.applicationId);
      charityName = protectedApplication(c) ? PROTECTED_CHARITY : (c && typeof c.public_name === 'string' ? c.public_name : '');
    }
    const usd = need ? usdCents(need.amountUsdCents) : null;
    records.push({
      id: String(e.id).toLowerCase(),
      needId: e.needId,
      need: need ? need.item || '' : '',
      quantity: need ? need.quantity ?? null : null,
      charity: charityName,
      vendor: need ? need.vendorName || '' : '',
      amountUsd: centsToUsd(usd),
      amountUsdCents: usd,
      amountDrops: String(e.amountDrops),
      amountXrp: dropsToXrp(e.amountDrops),
      currency: 'XRP',
      status: e.status,
      givenAt: e.createdOnLedgerAt || e.linkedAt || null,
      releasedAt: e.status === 'released' ? e.closedAt || null : null,
      returnedAt: e.status === 'refunded' ? e.closedAt || null : null,
      createTxHash: e.createTxHash || null,
      closeTxHash: e.closeTxHash || null,
      fallbackAt: e.linkedAt || null,
    });
  }
  const p = paginate(records, { ...query, all: query.format === 'csv', dateField: 'givenAt' });
  const usdAll = sumUsdOnce(p.all, (r) => r.needId, (r) => r.amountUsdCents);
  const drops = sumDrops(p.all);
  return {
    network,
    scope: 'donor',
    account,
    year: query.year,
    timeZone: 'UTC',
    dateField: 'givenAt',
    records: p.page,
    totals: {
      gifts: p.all.length,
      released: p.all.filter((r) => r.status === 'released').length,
      returned: p.all.filter((r) => r.status === 'refunded').length,
      amountUsdCents: usdAll.usdCents,
      amountUsd: centsToUsd(usdAll.usdCents),
      amountDrops: drops.toString(),
      amountXrp: dropsToXrp(drops),
      vericharFeePercent: 0,
    },
    limit: p.limit,
    nextCursor: p.nextCursor,
    hasMore: p.hasMore,
    undated: p.undated,
    note: DONOR_NOTE,
    generatedAt: new Date(nowMs).toISOString(),
  };
}

const DONOR_COLUMNS = ['given_at_utc', 'need_id', 'escrow_id', 'need', 'quantity', 'charity', 'vendor', 'amount_usd',
  'amount_usd_counted', 'amount_xrp', 'status', 'released_at_utc', 'returned_at_utc', 'escrow_create_tx_hash', 'escrow_close_tx_hash'];

function donorGiftRecordsCsv(report) {
  const counted = new Set();
  const rows = report.records.map((r) => {
    let c = '';
    if (!counted.has(r.needId)) { counted.add(r.needId); c = r.amountUsd ?? ''; }
    return {
      given_at_utc: r.givenAt, need_id: r.needId, escrow_id: r.id, need: r.need, quantity: r.quantity,
      charity: r.charity, vendor: r.vendor, amount_usd: r.amountUsd, amount_usd_counted: c, amount_xrp: r.amountXrp,
      status: r.status, released_at_utc: r.releasedAt, returned_at_utc: r.returnedAt,
      escrow_create_tx_hash: r.createTxHash, escrow_close_tx_hash: r.closeTxHash,
    };
  });
  const t = report.totals;
  return csvFrom(DONOR_COLUMNS, rows, [
    [],
    ['Total USD (once per need)', t.amountUsd ?? ''],
    ['Period', periodLabel(report.year)],
    ['Gifts', t.gifts],
    ['Released', t.released],
    ['Returned', t.returned],
    ['Total XRP', t.amountXrp],
    ['Note', DONOR_NOTE],
  ]);
}

// ---------------------------------------------------------------- Clinician

const CLINICIAN_COLUMNS = ['funded_at_utc', 'need_id', 'category', 'amount_xrp', 'amount_drops', 'status', 'escrow_status',
  'week', 'closed_at_utc', 'escrow_create_tx_hash', 'release_tx_hash'];

function clinicianPayoutsCsv(payouts, { year = null } = {}) {
  const rows = payouts.settlements.filter((s) => year === null || inYear(s.closedAt || s.fundedAt, year)).map((s) => ({
    funded_at_utc: s.fundedAt, need_id: s.needId, category: s.category, amount_xrp: s.amountXrp, amount_drops: s.amountDrops,
    status: s.status, escrow_status: s.escrowStatus, week: s.week, closed_at_utc: s.closedAt,
    escrow_create_tx_hash: s.createTxHash, release_tx_hash: s.finishTxHash,
  }));
  const released = rows.filter((r) => r.escrow_status === 'released').reduce((t, r) => t + BigInt(r.amount_drops), 0n);
  return csvFrom(CLINICIAN_COLUMNS, rows, [
    [],
    ['Released XRP', dropsToXrp(released)],
    ['Period', periodLabel(year)],
    ['Payouts', rows.length],
    ['Note', CLINICIAN_NOTE],
  ]);
}

module.exports = {
  EarningsError, DEFAULT_LIMIT, MAX_LIMIT,
  VERIPRO_NOTE, VERIPRO_USD_NOTE, CHARITY_NOTE, DONOR_NOTE, CLINICIAN_NOTE,
  parseRecordsQuery, paginate, sendCsv,
  veriproEarnings, veriproEarningsCsv,
  charityRecords, charityRecordsCsv,
  donorGiftRecords, donorGiftRecordsCsv,
  clinicianPayoutsCsv,
};
