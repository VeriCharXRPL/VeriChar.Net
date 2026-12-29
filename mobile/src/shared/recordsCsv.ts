/**
 * Records CSV builders for charity and donor bookkeeping exports in the app.
 * Same columns and cell rules as backend/src/branchRecords.js. Pure data in / data out.
 */
import { csvCell } from './earningsExport.ts';

// PLACEHOLDER notes for Brianne's approval.
export const CHARITY_RECORDS_NOTE = 'Testnet records for your bookkeeping. VeriChar fee: 0%.';
export const DONOR_RECORDS_NOTE = 'Testnet bookkeeping export of your gifts for your records. VeriChar issues no tax receipts.';

export interface CharityRecord {
  id: string;
  needId: string;
  need: string;
  quantity: number | null;
  amountUsd: string | null;
  vendor: string;
  amountXrp: string;
  currency?: string;
  status: string;
  proofStatus: string | null;
  receivedAt: string | null;
  deliveredAt: string | null;
  confirmedAt: string | null;
  releasedAt: string | null;
  returnedAt: string | null;
  createTxHash: string | null;
  closeTxHash: string | null;
}

export interface DonorRecord {
  id: string;
  needId: string;
  need: string;
  quantity: number | null;
  charity: string;
  vendor: string;
  amountUsd: string | null;
  amountXrp: string;
  status: string;
  givenAt: string | null;
  releasedAt: string | null;
  returnedAt: string | null;
  createTxHash: string | null;
  closeTxHash: string | null;
}

export interface RecordsPage<T> {
  network: string;
  year: number | null;
  records: T[];
  totals: { gifts: number; amountUsd: string | null; [k: string]: unknown };
  nextCursor: string | null;
  hasMore: boolean;
}

function csv(lines: unknown[][]): string {
  return lines.map((l) => l.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function countedUsd(seen: Set<string>, key: string, usd: string | null): string {
  if (seen.has(key)) return '';
  seen.add(key);
  return usd ?? '';
}

export function charityRecordsCsv(rows: readonly CharityRecord[], totals: { amountUsd: string | null; gifts: number; released?: unknown; releasedXrp?: unknown }): string {
  const seen = new Set<string>();
  const lines: unknown[][] = [[
    'received_at_utc', 'need_id', 'escrow_id', 'need', 'quantity', 'amount_usd', 'amount_usd_counted', 'vendor', 'amount_xrp',
    'status', 'proof_status', 'delivered_at_utc', 'confirmed_at_utc', 'released_at_utc', 'returned_at_utc',
    'escrow_create_tx_hash', 'escrow_close_tx_hash',
  ]];
  for (const r of rows) {
    lines.push([r.receivedAt, r.needId, r.id, r.need, r.quantity, r.amountUsd, r.status === 'released' ? countedUsd(seen, r.needId, r.amountUsd) : '', r.vendor, r.amountXrp,
      r.status, r.proofStatus, r.deliveredAt, r.confirmedAt, r.releasedAt, r.returnedAt, r.createTxHash, r.closeTxHash]);
  }
  lines.push([]);
  lines.push(['Total USD (once per need)', totals.amountUsd ?? '']);
  lines.push(['Gifts', totals.gifts]);
  if (totals.released !== undefined) lines.push(['Released', totals.released]);
  if (totals.releasedXrp !== undefined) lines.push(['Released XRP', totals.releasedXrp]);
  lines.push(['Note', CHARITY_RECORDS_NOTE]);
  return csv(lines);
}

export function donorRecordsCsv(rows: readonly DonorRecord[], totals: { amountUsd: string | null; gifts: number }): string {
  const seen = new Set<string>();
  const lines: unknown[][] = [[
    'given_at_utc', 'need_id', 'escrow_id', 'need', 'quantity', 'charity', 'vendor', 'amount_usd', 'amount_usd_counted',
    'amount_xrp', 'status', 'released_at_utc', 'returned_at_utc', 'escrow_create_tx_hash', 'escrow_close_tx_hash',
  ]];
  for (const r of rows) {
    lines.push([r.givenAt, r.needId, r.id, r.need, r.quantity, r.charity, r.vendor, r.amountUsd, countedUsd(seen, r.needId, r.amountUsd),
      r.amountXrp, r.status, r.releasedAt, r.returnedAt, r.createTxHash, r.closeTxHash]);
  }
  lines.push([]);
  lines.push(['Total USD (once per need)', totals.amountUsd ?? '']);
  lines.push(['Gifts', totals.gifts]);
  lines.push(['Note', DONOR_RECORDS_NOTE]);
  return csv(lines);
}

/** Load every page or fail, so an export is never a partial list presented as complete. */
export async function loadAllRecords<T extends { id: string }>(
  fetchPage: (cursor: string | null) => Promise<RecordsPage<T>>,
): Promise<{ records: T[]; totals: RecordsPage<T>['totals'] }> {
  const records: T[] = [];
  const ids = new Set<string>();
  const cursors = new Set<string>();
  let cursor: string | null = null;
  let totals: RecordsPage<T>['totals'] | null = null;
  for (;;) {
    const page = await fetchPage(cursor);
    if (!page || page.network !== 'testnet' || !Array.isArray(page.records) || !page.totals) throw new Error('invalid_records');
    for (const r of page.records) if (r && !ids.has(r.id)) { ids.add(r.id); records.push(r); }
    if (totals && totals.gifts !== page.totals.gifts) throw new Error('records_changed');
    totals = page.totals;
    if (!page.nextCursor) break;
    if (cursors.has(page.nextCursor)) throw new Error('invalid_records_cursor');
    cursors.add(page.nextCursor);
    cursor = page.nextCursor;
  }
  if (!totals || records.length !== totals.gifts) throw new Error('records_changed');
  return { records, totals };
}
