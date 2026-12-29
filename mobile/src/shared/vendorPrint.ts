/**
 * Printable institutional-banking HTML templates for expo-print (PDF / Android Print).
 * Pure TypeScript, zero RN imports, every dynamic value HTML-escaped.
 */
import { EARNINGS_DISCLAIMER, EARNINGS_USD_NOTE, formatUsd, type EarningsReport } from './earningsExport.ts';

function esc(v: unknown): string {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] ?? c
  ));
}

const BASE_CSS = [
  '* { box-sizing: border-box; }',
  'body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #0b1a2e; margin: 0; padding: 28px; font-size: 13px; line-height: 1.5; background: #ffffff; }',
  '.head { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #08182e; padding-bottom: 14px; margin-bottom: 20px; }',
  '.brand { font-size: 18px; font-weight: 700; letter-spacing: -0.01em; color: #08182e; }',
  '.sub { font-size: 11px; text-transform: uppercase; letter-spacing: 0.09em; color: #0e7a48; font-weight: 600; margin-top: 2px; }',
  '.badge { font-size: 11px; border: 1px solid #08182e; border-radius: 999px; padding: 3px 10px; font-weight: 600; color: #08182e; }',
  'h1 { font-size: 20px; margin: 0 0 6px; color: #08182e; }',
  'h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; color: #2b4263; margin: 20px 0 8px; border-bottom: 1px solid #d7e0ec; padding-bottom: 4px; }',
  '.summary { display: flex; gap: 24px; padding: 14px 16px; background: #f4f7fb; border: 1px solid #d7e0ec; border-radius: 8px; margin: 14px 0 18px; }',
  '.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #4b5d75; }',
  '.kpi-val { font-size: 22px; font-weight: 700; color: #08182e; margin-top: 2px; }',
  'table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }',
  'th { text-align: left; padding: 8px 6px; border-bottom: 1.5px solid #08182e; color: #2b4263; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }',
  'td { padding: 8px 6px; border-bottom: 1px solid #e3e9f2; vertical-align: top; }',
  '.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; word-break: break-all; }',
  '.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }',
  '.note { color: #4b5d75; font-size: 11.5px; margin-top: 10px; }',
  '.foot { margin-top: 26px; padding-top: 12px; border-top: 1px solid #d7e0ec; font-size: 11px; color: #4b5d75; }',
].join('\n');

function wrapHtml(title: string, body: string): string {
  return '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>' + esc(title) + '</title>\n<style>' + BASE_CSS + '</style>\n</head>\n<body>'
    + '<div class="head"><div><div class="brand">VeriChar</div><div class="sub">Vendor · Printable Record</div></div><div class="badge">Testnet only</div></div>'
    + body
    + '<div class="foot">VeriChar never holds your money or keys. 0% VeriChar fee.</div>'
    + '</body>\n</html>';
}

export function buildEarningsPrintHtml(report: EarningsReport, vendorAddress?: string | null): string {
  const period = report.year == null ? 'All years' : String(report.year);
  const rowsHtml = report.rows.length
    ? report.rows.map((r) => {
        const usd = r.countedUsdCents !== null ? formatUsd(r.countedUsdCents) : (r.usdNote || '—');
        return '<tr><td>' + esc(r.completedAt ? r.completedAt.slice(0, 10) : '—') + '</td>'
          + '<td>' + esc(r.description) + (r.quantity ? ' &times; ' + esc(r.quantity) : '') + '</td>'
          + '<td>' + esc(r.customer || '—') + '</td>'
          + '<td class="num">' + esc(usd) + '</td></tr>';
      }).join('')
    : '<tr><td colspan="4" class="note">No completed orders for this period.</td></tr>';

  const body = '<h1>Completed orders &amp; earnings</h1>'
    + '<p class="note">Period: <b>' + esc(period) + '</b>' + (vendorAddress ? ' &middot; Account: <span class="mono">' + esc(vendorAddress) + '</span>' : '') + '</p>'
    + '<div class="summary"><div><div class="kpi-label">Total earned</div><div class="kpi-val">' + esc(report.totalUsd) + '</div></div>'
    + '<div><div class="kpi-label">Completed orders</div><div class="kpi-val">' + esc(report.completedCount) + '</div></div></div>'
    + (report.missingUsdCount ? '<p class="note">' + esc(report.missingUsdCount) + ' order(s) have no dollar amount and are not included in this total.</p>' : '')
    + '<h2>Itemized orders</h2><table><thead><tr><th>Paid (UTC)</th><th>Item</th><th>Charity</th><th class="num">Amount (USD)</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>'
    + '<p class="note">' + esc(EARNINGS_DISCLAIMER) + '</p>'
    + '<p class="note">' + esc(EARNINGS_USD_NOTE) + '</p>';
  return wrapHtml('VeriChar Vendor Earnings — ' + period, body);
}

export interface DeliveryReceiptPrintInput {
  needId: string;
  itemLabel?: string | null;
  charityName?: string | null;
  deliveredAt: string;
  where?: string | null;
  note?: string | null;
  files: readonly { kind: string; sha256: string }[];
}

export function buildDeliveryReceiptPrintHtml(input: DeliveryReceiptPrintInput): string {
  const rowsHtml = input.files.length
    ? input.files.map((f) => '<tr><td>' + esc(f.kind) + '</td><td class="mono">' + esc(f.sha256) + '</td></tr>').join('')
    : '<tr><td colspan="2" class="note">No files attached.</td></tr>';

  const body = '<h1>Delivery proof summary</h1>'
    + '<p class="note">Order ID: <span class="mono">' + esc(input.needId) + '</span></p>'
    + '<table><tbody>'
    + (input.itemLabel ? '<tr><th>Order</th><td>' + esc(input.itemLabel) + '</td></tr>' : '')
    + (input.charityName ? '<tr><th>Charity</th><td>' + esc(input.charityName) + '</td></tr>' : '')
    + '<tr><th>Delivered on</th><td>' + esc(input.deliveredAt) + '</td></tr>'
    + (input.where ? '<tr><th>Where it was delivered</th><td>' + esc(input.where) + '</td></tr>' : '')
    + (input.note ? '<tr><th>Notes</th><td>' + esc(input.note) + '</td></tr>' : '')
    + '</tbody></table>'
    + '<h2>Evidence fingerprints (SHA-256)</h2><table><thead><tr><th>Kind</th><th>Fingerprint</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>'
    + '<p class="note">Files never left your device. Only their SHA-256 fingerprints were submitted with your proof.</p>';
  return wrapHtml('VeriChar Delivery Proof — ' + input.needId.slice(0, 8), body);
}

export interface OrderSummaryPrintInput {
  needId: string;
  item: string;
  quantity: number;
  amountLabel: string;
  charityName: string;
  vendorName: string;
  stage: string;
  destinationTag?: number | null;
  visualCode?: string | null;
  refundWindowOpensAt?: string | null;
}

export function buildOrderSummaryPrintHtml(input: OrderSummaryPrintInput): string {
  const body = '<h1>' + esc(input.quantity) + ' &times; ' + esc(input.item) + '</h1>'
    + '<p class="note">Order ID: <span class="mono">' + esc(input.needId) + '</span></p>'
    + '<table><tbody>'
    + '<tr><th>Status</th><td>' + esc(input.stage) + '</td></tr>'
    + '<tr><th>Amount</th><td>' + esc(input.amountLabel) + '</td></tr>'
    + '<tr><th>Charity</th><td>' + esc(input.charityName) + '</td></tr>'
    + '<tr><th>Vendor</th><td>' + esc(input.vendorName) + '</td></tr>'
    + (input.destinationTag != null ? '<tr><th>Gift tag</th><td class="mono">' + esc(input.destinationTag) + '</td></tr>' : '')
    + (input.visualCode ? '<tr><th>Delivery code</th><td class="mono">' + esc(input.visualCode) + '</td></tr>' : '')
    + (input.refundWindowOpensAt ? '<tr><th>Refund window opens</th><td>' + esc(input.refundWindowOpensAt) + '</td></tr>' : '')
    + '</tbody></table>';
  return wrapHtml('VeriChar Order — ' + input.needId.slice(0, 8), body);
}
