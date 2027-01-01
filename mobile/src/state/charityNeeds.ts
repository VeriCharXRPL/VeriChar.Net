/** Charity itemized needs: exact payload of backend/src/charityPortal.js validateNeedInput. */
export interface CharityNeed {
  [key: string]: unknown;
  id: string;
  status: 'draft' | 'open' | 'withdrawn' | 'expired' | string;
  item: string;
  quantity: number;
  unitPriceXrp: string | null;
  totalXrp: string | null;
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
  unitPriceXrp?: string;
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
  description: string;
  listingDays: string;
  cancelAfterDays: string;
  shippingTier: string;
}

export type NeedFieldKey = 'item' | 'quantity' | 'amountUsd' | 'description' | 'listingDays' | 'cancelAfterDays';

export const NEED_FIELD_ORDER: readonly NeedFieldKey[] = [
  'item', 'quantity', 'amountUsd', 'description', 'listingDays', 'cancelAfterDays',
];

export const DEFAULT_SHIPPING_TIERS = [
  { id: 'same_day_local', label: 'Same-day local' },
  { id: 'domestic_express', label: 'Domestic express' },
  { id: 'freight_pallet', label: 'Freight / pallet' },
  { id: 'crew_dispatch', label: 'Crew dispatch' },
  { id: 'international_customs', label: 'International / customs' },
];

const DAY = 86_400_000;
const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;

export function emptyNeedForm(): NeedForm {
  return { item: '', quantity: '1', amountUsd: '', description: '', listingDays: '30', cancelAfterDays: '30', shippingTier: 'domestic_express' };
}

export function formFromNeed(n: CharityNeed, nowMs = Date.now()): NeedForm {
  const remaining = Math.ceil((Date.parse(n.listingExpiresAt) - nowMs) / DAY);
  return {
    item: n.item, quantity: String(n.quantity), amountUsd: n.amountUsd ?? '',
    description: n.description,
    listingDays: String(Number.isFinite(remaining) && remaining >= 1 ? Math.min(remaining, 364) : 30),
    cancelAfterDays: String(n.cancelAfterDays), shippingTier: n.shippingTier ?? 'domestic_express',
    tradeCategory: n.tradeCategory ?? 'general_contracting', postalCode: n.postalCode ?? '',
  };
}

/** Preview for the dollar-first Amount component. Charities enter plain USD only. */
export function needPreview(f: NeedForm): Record<string, unknown> {
  return {
    amountUsd: f.amountUsd.trim(),
    totalXrp: null,
    currency: 'XRP',
  };
}

export type NeedValidation =
  | { ok: true; body: NeedInput }
  | { ok: false; field: NeedFieldKey; error: string; errors: Partial<Record<NeedFieldKey, string>> };

export function validateNeedForm(f: NeedForm, nowMs = Date.now(), existing?: CharityNeed | null): NeedValidation {
  const errors: Partial<Record<NeedFieldKey, string>> = {};
  const item = f.item.trim(), description = f.description.trim();
  if (!item || item.length > 120) errors.item = 'Enter an item name (up to 120 characters).';
  const quantity = Number(f.quantity.trim());
  if (!/^\d+$/.test(f.quantity.trim()) || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 1_000_000) {
    errors.quantity = 'Enter a whole quantity from 1 to 1,000,000.';
  }
  const usd = f.amountUsd.trim();
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(usd) || Number(usd) <= 0 || Number(usd) > 100_000_000) {
    errors.amountUsd = 'Enter the total dollar amount, for example 250.00.';
  }
  if (!description || description.length > 1000) errors.description = 'Enter a description (up to 1,000 characters).';
  const days = Number(f.listingDays.trim());
  if (!/^\d+$/.test(f.listingDays.trim()) || days < 1 || days > 364) {
    errors.listingDays = 'Keep the listing open for 1 to 364 days.';
  }
  const refund = Number(f.cancelAfterDays.trim());
  if (!/^\d+$/.test(f.cancelAfterDays.trim()) || refund < 1 || refund > 365) {
    errors.cancelAfterDays = 'Enter a refund window from 1 to 365 days.';
  }

  for (const field of NEED_FIELD_ORDER) {
    if (errors[field]) return { ok: false, field, error: errors[field]!, errors };
  }

  let listingExpiresAt = new Date(nowMs + days * DAY).toISOString();
  if (existing && f.listingDays === formFromNeed(existing, nowMs).listingDays && Date.parse(existing.listingExpiresAt) > nowMs + 60 * 60_000) {
    listingExpiresAt = existing.listingExpiresAt;
  }
  const body: NeedInput = {
    item, quantity, amountUsd: Number(usd).toFixed(2), currency: 'XRP',
    description, listingExpiresAt, cancelAfterDays: refund,
  };
  if (f.tradeCategory !== undefined) body.tradeCategory = f.tradeCategory;
  if (f.postalCode !== undefined && (!existing || f.postalCode !== (existing.postalCode ?? ''))) body.postalCode = f.postalCode.trim() || null;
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
