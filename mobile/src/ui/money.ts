/**
 * Dollars everywhere outside checkout (Brianne's rule). The app shows a dollar (USD) amount only when the
 * server actually returns one (e.g. amountUsd / totalUsd / invoiceTotalUsd). It NEVER converts from XRP/drops
 * with a made-up rate: conversion is shown only at checkout, when funds actually move (web, not this app).
 * M6: each need now stores the charity's real dollar invoice total (migration 023); the server returns it as the
 * need's amountUsd ("250.00", or null when none was entered) on the charity deliveries list and on each vendor order
 * (release queue entry.need). With no stored dollar amount, rows show the plain fallback with no coin text.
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

type Source = Record<string, unknown> | null | undefined;

/**
 * M6 (Brianne's rule): the need's exact settlement amount, revealed only when the dollar amount is tapped, e.g.
 * "Settles as 1,250.5" + the need's own currency code from the server. Shown exactly as stored (totalXrp), never
 * computed from dollars with a rate. null when the server sent no exact amount and currency code.
 */
export function settlement(...sources: Source[]): string | null {
  for (const src of sources) {
    if (!src || typeof src !== 'object') continue;
    const amount = src.totalXrp;
    const code = src.currency;
    if (typeof amount !== 'string' || !/^\d{1,12}(\.\d{1,6})?$/.test(amount) || typeof code !== 'string' || !/^[A-Z]{3,5}$/.test(code)) continue;
    const [whole, frac] = amount.split('.');
    return 'Settles as ' + BigInt(whole!).toLocaleString('en-US') + (frac ? '.' + frac : '') + ' ' + code;
  }
  return null;
}

/** A row's amount: plain dollars, plus the settlement line a tap can reveal (only when real dollars are shown). */
export function amountView(...sources: Source[]): { text: string; reveal: string | null } {
  const text = dollars(...sources);
  return { text, reveal: text === AMOUNT_PENDING ? null : settlement(...sources) };
}

/** Tap-to-reveal state: at most one row open; tapping the open row's amount closes it. */
export function toggleReveal(open: string | null, id: string): string | null {
  return open === id ? null : id;
}
