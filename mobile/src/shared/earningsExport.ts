/**
 * Shared, product-neutral earnings and bookkeeping export (VeriChar and VeriPro).
 * Pure data in / data out: this module holds no sessions or credentials. Each app calls its own
 * authenticated API and passes plain records here; VeriChar vendor and VeriPro sessions never mix here.
 * Only released payments count. Dollar values come only from stored invoice totals; nothing is converted.
 */
export const EARNINGS_DISCLAIMER =
  'Testnet bookkeeping export for your records. These are payments for goods and services, not charitable donations, and this is not a Form 1099-K. VeriChar fee: 0%. Network fees are separate.';
export const EARNINGS_USD_NOTE =
  'USD amounts are the invoice totals entered for each need and are counted once per need.';
export const VERIPRO_USD_NOTE = 'USD amounts are the amounts entered for each job and are counted once per job.';

function usdNoteFor(report: EarningsReport): string {
  return report.product === 'VeriPro' ? VERIPRO_USD_NOTE : EARNINGS_USD_NOTE;
}

export interface CompletedOrder {
  id: string;
  needId: string;
  status: string;
  item: string;
  quantity: number | null;
  charityName: string;
  invoiceUsd: string | null;
  amountDrops: string;
  totalXrp: string;
  currency: string;
  closedAt: string | null;
  closeTxHash: string | null;
}

export interface CompletedOrdersPage {
  network: string;
  orders: CompletedOrder[];
  nextCursor: string | null;
  filter: { year: number | null; timeZone: string; from: string | null; to: string | null; dateField: string };
  undatedReleased?: number;
  totals?: { count: number; invoiceUsdCents: number | null; amountXrp: string };
}

/** Product-neutral completed payment. invoiceGroup identifies one invoice shared by one or more payments. */
export interface EarningsRecord {
  id: string;
  invoiceGroup: string;
  status: string;
  description: string;
  customer: string;
  quantity: number | null;
  invoiceUsd: string | null;
  settlementAmount: string | null;
  settlementCurrency: string | null;
  completedAt: string | null;
  paymentReference: string | null;
}

export interface EarningsRow extends EarningsRecord {
  /** Dollars counted for this row; null when missing or already counted on another row of the same invoice. */
  countedUsdCents: number | null;
  usdNote: '' | 'Invoice total pending' | 'Included with another payment for the same invoice';
}

export interface EarningsReport {
  product: string;
  year: number | null;
  timeZone: 'UTC';
  rows: EarningsRow[];
  completedCount: number;
  totalUsdCents: number;
  totalUsd: string;
  missingUsdCount: number;
  undatedCount: number;
}

export function usdToCents(v: unknown): number | null {
  if (typeof v !== 'string' || !/^\d{1,12}(\.\d{1,2})?$/.test(v.trim())) return null;
  const [w, f = ''] = v.trim().split('.');
  const cents = Number(w) * 100 + Number(f.padEnd(2, '0'));
  return Number.isSafeInteger(cents) ? cents : null;
}

export function centsToDecimal(cents: number): string {
  if (!Number.isSafeInteger(cents) || cents < 0) throw new Error('invalid_cents');
  return Math.floor(cents / 100).toString() + '.' + String(cents % 100).padStart(2, '0');
}

export function formatUsd(cents: number): string {
  const [w, f] = centsToDecimal(cents).split('.');
  return '$' + w!.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + '.' + f;
}

export function recordsFromCompletedOrders(orders: readonly CompletedOrder[]): EarningsRecord[] {
  return orders.map((o) => ({
    id: o.id,
    invoiceGroup: o.needId,
    status: o.status,
    description: o.item || 'Charity order',
    customer: o.charityName || '',
    quantity: o.quantity ?? null,
    invoiceUsd: o.invoiceUsd ?? null,
    settlementAmount: o.totalXrp ?? null,
    settlementCurrency: o.currency ?? null,
    completedAt: o.closedAt ?? null,
    paymentReference: o.closeTxHash ?? null,
  }));
}

function validTime(v: string | null): number | null {
  if (typeof v !== 'string' || !v) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

export function availableYears(records: readonly EarningsRecord[]): number[] {
  const years = new Set<number>();
  for (const r of records) {
    if (r.status !== 'released') continue;
    const t = validTime(r.completedAt);
    if (t !== null) years.add(new Date(t).getUTCFullYear());
  }
  return [...years].sort((a, b) => b - a);
}

export function buildEarningsReport(records: readonly EarningsRecord[], options: { year?: number | null; product?: string } = {}): EarningsReport {
  const year = options.year ?? null;
  const seen = new Set<string>();
  const selected: EarningsRecord[] = [];
  let undatedCount = 0;
  for (const r of records) {
    if (!r || r.status !== 'released' || !r.id || seen.has(r.id)) continue;
    seen.add(r.id);
    const t = validTime(r.completedAt);
    if (t === null) undatedCount += 1;
    if (year !== null && (t === null || new Date(t).getUTCFullYear() !== year)) continue;
    selected.push(r);
  }
  selected.sort((a, b) => {
    const at = validTime(a.completedAt), bt = validTime(b.completedAt);
    if (at === null && bt !== null) return 1;
    if (bt === null && at !== null) return -1;
    if (at !== null && bt !== null && at !== bt) return at - bt;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  const invoices = new Set<string>();
  let total = 0;
  let missingUsdCount = 0;
  const rows: EarningsRow[] = selected.map((r) => {
    const group = r.invoiceGroup || r.id;
    if (invoices.has(group)) return { ...r, countedUsdCents: null, usdNote: 'Included with another payment for the same invoice' };
    invoices.add(group);
    const cents = usdToCents(r.invoiceUsd);
    if (cents === null) {
      missingUsdCount += 1;
      return { ...r, countedUsdCents: null, usdNote: 'Invoice total pending' };
    }
    total += cents;
    if (!Number.isSafeInteger(total)) throw new Error('earnings_total_too_large');
    return { ...r, countedUsdCents: cents, usdNote: '' };
  });
  return {
    product: options.product ?? 'VeriChar',
    year, timeZone: 'UTC', rows,
    completedCount: rows.length,
    totalUsdCents: total,
    totalUsd: formatUsd(total),
    missingUsdCount,
    undatedCount,
  };
}

/** RFC 4180 cell with spreadsheet formula neutralization, matching backend/src/enterpriseTrail.js. */
export function csvCell(value: unknown): string {
  let s = value == null ? '' : String(value);
  if (/^[\t\r\n]/.test(s) || /^\s*[=+\-@]/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) || /^\s|\s$/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

export function earningsCsv(report: EarningsReport): string {
  const lines: unknown[][] = [
    ['Completed at (UTC)', 'Order ID', 'Invoice ID', 'Description', 'Customer', 'Quantity', 'Amount (USD)', 'USD note', 'Settlement amount', 'Settlement currency', 'Status', 'Payment reference'],
  ];
  for (const r of report.rows) {
    const t = validTime(r.completedAt);
    lines.push([
      t === null ? '' : new Date(t).toISOString(),
      r.id, r.invoiceGroup, r.description, r.customer, r.quantity ?? '',
      r.countedUsdCents === null ? '' : centsToDecimal(r.countedUsdCents),
      r.usdNote, r.settlementAmount ?? '', r.settlementCurrency ?? '', 'Paid', r.paymentReference ?? '',
    ]);
  }
  lines.push([]);
  lines.push(['Total', '', '', '', '', '', centsToDecimal(report.totalUsdCents)]);
  lines.push(['Period', report.year === null ? 'All years (UTC)' : String(report.year) + ' (UTC)']);
  lines.push(['Completed orders', report.completedCount]);
  if (report.missingUsdCount) lines.push(['Orders without a dollar amount', report.missingUsdCount]);
  if (report.undatedCount) lines.push(['Orders without a completion date', report.undatedCount]);
  lines.push(['Note', EARNINGS_DISCLAIMER]);
  lines.push(['Note', usdNoteFor(report)]);
  return lines.map((l) => l.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

export function earningsSummary(report: EarningsReport): string {
  const lines = [
    report.product + ' completed orders and earnings',
    'Period: ' + (report.year === null ? 'All years' : String(report.year)) + ' (UTC)',
    'Completed orders: ' + report.completedCount,
    'Total earned: ' + report.totalUsd,
  ];
  if (report.missingUsdCount) lines.push('Orders without a dollar amount (not included in the total): ' + report.missingUsdCount);
  if (report.undatedCount) lines.push('Orders without a completion date: ' + report.undatedCount + (report.year === null ? '' : ' (shown under All years)'));
  lines.push(EARNINGS_DISCLAIMER);
  lines.push(usdNoteFor(report));
  return lines.join('\n');
}

export function earningsFileName(report: EarningsReport): string {
  const product = report.product.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'earnings';
  return product + '-earnings-' + (report.year === null ? 'all' : String(report.year)) + '.csv';
}

/** Load every page or fail. A broken or repeating cursor never produces a partial export. */
export async function loadAllCompletedOrders(
  fetchPage: (cursor: string | null) => Promise<CompletedOrdersPage>,
): Promise<{ orders: CompletedOrder[]; undatedReleased: number }> {
  const orders: CompletedOrder[] = [];
  const ids = new Set<string>();
  const cursors = new Set<string>();
  let cursor: string | null = null;
  let undatedReleased = 0;
  for (;;) {
    const page = await fetchPage(cursor);
    if (!page || page.network !== 'testnet' || !Array.isArray(page.orders)) throw new Error('invalid_completed_orders');
    for (const o of page.orders) {
      if (o && !ids.has(o.id)) { ids.add(o.id); orders.push(o); }
    }
    undatedReleased = Math.max(undatedReleased, page.undatedReleased ?? 0);
    if (page.nextCursor === null || page.nextCursor === undefined) break;
    if (typeof page.nextCursor !== 'string' || !page.nextCursor || cursors.has(page.nextCursor)) throw new Error('invalid_completed_orders_cursor');
    cursors.add(page.nextCursor);
    cursor = page.nextCursor;
  }
  return { orders, undatedReleased };
}


// ---------- Vendor earnings API adapter ----------
// GET /v1/vendor/earnings returns one UTC tax year (backend/src/earningsExport.js).
// The API client sends X-VeriChar-Account-Session for every /v1/vendor/* route.
export const VENDOR_EARNINGS_PATH = '/v1/vendor/earnings';

export interface VendorEarningsQuery { year?: number | null; cursor?: string | null; limit?: number }

export function currentTaxYear(nowMs = Date.now()): number {
  return new Date(nowMs).getUTCFullYear();
}

export function vendorEarningsRequest(o: VendorEarningsQuery = {}): { path: string; query: Record<string, string> } {
  const limit = o.limit ?? 100;
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('invalid_limit');
  const query: Record<string, string> = { limit: String(limit), timeZone: 'UTC' };
  if (o.year != null) {
    if (!Number.isInteger(o.year) || o.year < 2000 || o.year > 9998) throw new Error('invalid_year');
    query.taxYear = String(o.year);
  }
  if (o.cursor) query.cursor = o.cursor;
  return { path: VENDOR_EARNINGS_PATH, query };
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Obj : null);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const count = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

export function dropsToDecimal(v: string): string | null {
  if (!/^\d+$/.test(v)) return null;
  const d = BigInt(v);
  const f = (d % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return (d / 1_000_000n).toString() + (f ? '.' + f : '');
}

/** Parse one page strictly: a malformed page fails the whole load instead of exporting a partial report. */
export function parseVendorEarningsPage(raw: unknown): CompletedOrdersPage {
  const page = obj(raw);
  if (!page || page.network !== 'testnet' || page.scope !== 'verichar' || page.timeZone !== 'UTC') throw new Error('invalid_completed_orders');
  const year = page.taxYear;
  if (typeof year !== 'number' || !Number.isInteger(year) || year < 2000 || year > 9998 || page.year !== year) throw new Error('invalid_completed_orders');
  const list = Array.isArray(page.orders) ? page.orders : null;
  if (!list) throw new Error('invalid_completed_orders');
  const next = page.nextCursor;
  if (next !== null && (typeof next !== 'string' || !next)) throw new Error('invalid_completed_orders_cursor');
  if (typeof page.hasMore !== 'boolean' || page.hasMore !== (next !== null)) throw new Error('invalid_completed_orders_cursor');

  const totals = obj(page.totals);
  if (!totals || totals.vericharFeePercent !== 0 || !count(totals.count)) throw new Error('invalid_completed_orders');
  const invoiceCents = totals.invoiceUsdCents;
  if (invoiceCents !== null && !count(invoiceCents)) throw new Error('invalid_completed_orders');
  if (invoiceCents === null ? totals.invoiceUsd !== null : totals.invoiceUsd !== centsToDecimal(invoiceCents)) throw new Error('invalid_completed_orders');
  if (typeof totals.amountXrp !== 'string' || !/^\d+(\.\d{1,6})?$/.test(totals.amountXrp)) throw new Error('invalid_completed_orders');

  const orders: CompletedOrder[] = list.map((entry) => {
    const o = obj(entry);
    if (!o) throw new Error('invalid_completed_orders');
    const id = str(o.id);
    const needId = str(o.needId);
    const status = str(o.status);
    if (!id || !needId || !status) throw new Error('invalid_completed_orders');
    const amountDrops = str(o.amountDrops) ?? '';
    const settlement = dropsToDecimal(amountDrops);
    if (settlement === null || o.amountXrp !== settlement || o.currency !== 'XRP') throw new Error('invalid_completed_orders');
    // Only the need's invoice total is a dollar amount. Per-payment amountUsdCents is not recorded.
    const usd = o.invoiceUsd;
    if (usd !== null && (typeof usd !== 'string' || usdToCents(usd) === null)) throw new Error('invalid_completed_orders');
    const closedAt = str(o.closedAt);
    const t = validTime(closedAt);
    if (t === null || new Date(t).getUTCFullYear() !== year) throw new Error('invalid_completed_orders');
    return {
      id, needId, status,
      item: str(o.item) || 'Charity order',
      quantity: typeof o.quantity === 'number' && Number.isFinite(o.quantity) ? o.quantity : null,
      charityName: str(o.charityName) ?? '',
      invoiceUsd: typeof usd === 'string' ? usd : null,
      amountDrops,
      totalXrp: settlement,
      currency: 'XRP',
      closedAt,
      closeTxHash: str(o.closeTxHash),
    };
  });
  const f = obj(page.filter);
  const undated = count(page.undatedReleased) ? page.undatedReleased : count(page.missingClosedAtCount) ? page.missingClosedAtCount : 0;
  return {
    network: 'testnet',
    orders,
    nextCursor: next as string | null,
    filter: {
      year,
      timeZone: 'UTC',
      from: str(f?.from), to: str(f?.to),
      dateField: str(f?.dateField) ?? 'closedAt',
    },
    undatedReleased: undated,
    totals: { count: totals.count, invoiceUsdCents: invoiceCents as number | null, amountXrp: totals.amountXrp },
  };
}

/** Load one tax year and verify it against the server's full-year totals before showing or exporting it. */
export async function loadVendorEarningsYear(
  fetchPage: (q: VendorEarningsQuery) => Promise<CompletedOrdersPage>,
  year: number,
): Promise<{ orders: CompletedOrder[]; undatedReleased: number }> {
  let expected: CompletedOrdersPage['totals'];
  const all = await loadAllCompletedOrders(async (cursor) => {
    const page = await fetchPage({ year, cursor, limit: 100 });
    if (page.filter.year !== year || page.filter.timeZone !== 'UTC' || !page.totals) throw new Error('invalid_completed_orders');
    if (expected && (expected.count !== page.totals.count || expected.invoiceUsdCents !== page.totals.invoiceUsdCents || expected.amountXrp !== page.totals.amountXrp)) {
      throw new Error('completed_orders_changed');
    }
    expected = page.totals;
    return page;
  });
  const report = buildEarningsReport(recordsFromCompletedOrders(all.orders), { year });
  let totalDrops = 0n;
  for (const o of all.orders) {
    if (o.status === 'released') totalDrops += BigInt(o.amountDrops);
  }
  if (!expected || report.completedCount !== expected.count || report.totalUsdCents !== (expected.invoiceUsdCents ?? 0)
      || dropsToDecimal(totalDrops.toString()) !== expected.amountXrp) {
    throw new Error('completed_orders_changed');
  }
  return all;
}
