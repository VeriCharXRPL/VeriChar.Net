/** Charity itemized needs: exact payload of backend/src/charityPortal.js validateNeedInput. */
export interface CharityNeed {
  [key: string]: unknown;
  id: string;
  status: 'draft' | 'open' | 'withdrawn' | 'expired' | string;
  item: string;
  quantity: number;
  unitPriceXrp: string;
  totalXrp: string;
  amountUsd: string | null;
  currency: string;
  destinationTag?: number;
  vendor: { name: string; address: string; destinationTag?: number } | null;
  claimed?: boolean;
  claimedByPro?: boolean;
  funded?: boolean;
  description: string;
  listingExpiresAt: string;
  cancelAfterDays: number;
  shippingTier?: string;
  tradeCategory?: string;
  postalCode?: string | null;
}

export interface NeedInput {
  tradeCategory?: string;
  postalCode?: string | null;
  item: string;
  quantity: number;
  unitPriceXrp: string;
  amountUsd: string;
  currency: 'XRP';
  vendorName?: string;
  vendorAddress?: string;
  description: string;
  listingExpiresAt: string;
  cancelAfterDays: number;
  shippingTier?: string;
}

export interface NeedForm {
  tradeCategory?: string;
  postalCode?: string;
  item: string;
  quantity: string;
  amountUsd: string;
  unitPriceXrp: string;
  description: string;
  listingDays: string;
  cancelAfterDays: string;
  shippingTier: string;
}

export const DEFAULT_SHIPPING_TIERS = [
  { id: 'same_day_local', label: 'Same-day local' },
  { id: 'domestic_express', label: 'Domestic express' },
  { id: 'freight_pallet', label: 'Freight / pallet' },
  { id: 'crew_dispatch', label: 'Crew dispatch' },
  { id: 'international_customs', label: 'International / customs' },
];

export const SETTLEMENT_FIELD_LABEL = 'Settlement amount per item (XRP)';
const DAY = 86_400_000;
const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;

export function emptyNeedForm(): NeedForm {
  return { item: '', quantity: '1', amountUsd: '', unitPriceXrp: '', description: '', listingDays: '30', cancelAfterDays: '30', shippingTier: 'domestic_express' };
}

export function formFromNeed(n: CharityNeed, nowMs = Date.now()): NeedForm {
  const remaining = Math.ceil((Date.parse(n.listingExpiresAt) - nowMs) / DAY);
  return {
    item: n.item, quantity: String(n.quantity), amountUsd: n.amountUsd ?? '', unitPriceXrp: n.unitPriceXrp,
    description: n.description,
    listingDays: String(Number.isFinite(remaining) && remaining >= 1 ? Math.min(remaining, 364) : 30),
    cancelAfterDays: String(n.cancelAfterDays), shippingTier: n.shippingTier ?? 'domestic_express',
    tradeCategory: n.tradeCategory ?? 'general_contracting', postalCode: n.postalCode ?? '',
  };
}

function drops(v: string): bigint | null {
  if (!/^\d{1,12}(\.\d{1,6})?$/.test(v)) return null;
  const [w, f = ''] = v.split('.');
  return BigInt(w!) * 1_000_000n + BigInt(f.padEnd(6, '0'));
}
function dropsText(d: bigint): string {
  const f = (d % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return (d / 1_000_000n).toString() + (f ? '.' + f : '');
}

/** Preview for the existing dollar-first Amount component. No exchange rate is invented. */
export function needPreview(f: NeedForm): Record<string, unknown> {
  const unit = drops(f.unitPriceXrp.trim());
  const qty = /^\d+$/.test(f.quantity.trim()) ? Number(f.quantity.trim()) : 0;
  return {
    amountUsd: f.amountUsd.trim(),
    totalXrp: unit !== null && Number.isSafeInteger(qty) && qty > 0 ? dropsText(unit * BigInt(qty)) : null,
    currency: 'XRP',
  };
}

export type NeedValidation = { ok: true; body: NeedInput } | { ok: false; error: string };

export function validateNeedForm(f: NeedForm, nowMs = Date.now(), existing?: CharityNeed | null): NeedValidation {
  const bad = (error: string): NeedValidation => ({ ok: false, error });
  const item = f.item.trim(), description = f.description.trim();
  if (!item || item.length > 120) return bad('Enter an item name (up to 120 characters).');
  if (!description || description.length > 1000) return bad('Enter a description (up to 1,000 characters).');
  const quantity = Number(f.quantity.trim());
  if (!/^\d+$/.test(f.quantity.trim()) || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 1_000_000) return bad('Enter a whole quantity from 1 to 1,000,000.');
  const usd = f.amountUsd.trim();
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(usd) || Number(usd) <= 0 || Number(usd) > 100_000_000) return bad('Enter the total dollar amount, for example 250.00.');
  const unit = drops(f.unitPriceXrp.trim());
  if (unit === null || unit <= 0n || unit * BigInt(quantity) > 100_000_000_000_000_000n) return bad('Enter the settlement amount per item from the vendor invoice (up to 6 decimal places).');

  const days = Number(f.listingDays.trim());
  if (!/^\d+$/.test(f.listingDays.trim()) || days < 1 || days > 364) return bad('Keep the listing open for 1 to 364 days.');
  const refund = Number(f.cancelAfterDays.trim());
  if (!/^\d+$/.test(f.cancelAfterDays.trim()) || refund < 1 || refund > 365) return bad('Enter a refund window from 1 to 365 days.');
  let listingExpiresAt = new Date(nowMs + days * DAY).toISOString();
  if (existing && f.listingDays === formFromNeed(existing, nowMs).listingDays && Date.parse(existing.listingExpiresAt) > nowMs + 60 * 60_000) {
    listingExpiresAt = existing.listingExpiresAt;
  }
  const body: NeedInput = {
    item, quantity, unitPriceXrp: f.unitPriceXrp.trim(), amountUsd: Number(usd).toFixed(2), currency: 'XRP',
    description, listingExpiresAt, cancelAfterDays: refund,
  };
  if (f.tradeCategory !== undefined) body.tradeCategory = f.tradeCategory;
  if (f.postalCode !== undefined && (!existing || f.postalCode !== (existing.postalCode ?? ''))) body.postalCode = f.postalCode.trim() || null;
  // An edit that keeps the same delivery option preserves the server's stored shipping snapshot.
  if (!existing || f.shippingTier !== (existing.shippingTier ?? 'domestic_express')) body.shippingTier = f.shippingTier;
  return { ok: true, body };
}

export type NeedFilter = 'open' | 'draft' | 'closed';
export function filterNeeds(needs: readonly CharityNeed[], filter: NeedFilter): CharityNeed[] {
  return needs.filter((n) => filter === 'closed' ? n.status !== 'open' && n.status !== 'draft' : n.status === filter);
}
export const canManageNeed = (n: CharityNeed): boolean => n.status === 'open' || n.status === 'draft';
export function needStatusLabel(status: string): string {
  return ({ open: 'Open', draft: 'Draft', withdrawn: 'Withdrawn', expired: 'Expired' } as Record<string, string>)[status] ?? 'Closed';
}

export interface VendorChoice { name: string; address: string }
/** Vendors already named on this charity's needs or on public needs; the user picks by name. */
export function vendorChoices(...lists: readonly (readonly CharityNeed[] | null | undefined)[]): VendorChoice[] {
  const seen = new Map<string, VendorChoice>();
  for (const list of lists) for (const n of list ?? []) {
    if (n?.vendor?.name && CLASSIC.test(n.vendor.address ?? '') && !seen.has(n.vendor.address)) seen.set(n.vendor.address, { name: n.vendor.name, address: n.vendor.address });
  }
  return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name));
}
