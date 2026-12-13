/**
 * Dollars everywhere outside checkout (Brianne's rule). The app shows a dollar (USD) amount only when the
 * server actually returns one (e.g. amountUsd / totalUsd / invoiceTotalUsd). It NEVER converts from XRP/drops
 * with a made-up rate: conversion is shown only at checkout, when funds actually move (web, not this app).
 * Testnet order and delivery records today carry only XRP-denominated amounts (charityPortal.js presentNeed,
 * deliveryConfirmation.js presentEscrow, donorApi.js kitView), so rows show a plain fallback with no coin text.
 */
export const AMOUNT_PENDING = 'Invoice total pending';

const USD_KEYS = ['amountUsd', 'totalUsd', 'invoiceTotalUsd', 'invoiceUsd'] as const;

/** "$120.00" from a real server USD field, else the plain fallback. Scans only the given objects (no guessing). */
export function dollars(...sources: (Record<string, unknown> | null | undefined)[]): string {
  for (const src of sources) {
    if (!src || typeof src !== 'object') continue;
    for (const k of USD_KEYS) {
      const v = src[k];
      const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d+(\.\d{1,2})?$/.test(v) ? Number(v) : NaN;
      if (Number.isFinite(n) && n >= 0) return '$' + n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    }
  }
  return AMOUNT_PENDING;
}
