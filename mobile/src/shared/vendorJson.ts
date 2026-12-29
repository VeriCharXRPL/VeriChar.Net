/**
 * Pure vendor JSON export builders, strict JSON import validators, Need-link parser,
 * and carrier tracking number validation (parity with web/vendor.html).
 * Zero React Native imports so Node tests cover every edge case directly.
 */
import { looksLikeFamilySeed, looksLikeMnemonic } from '../security/seedGuard.ts';
import type { EarningsReport } from './earningsExport.ts';

export const MAX_JSON_IMPORT_BYTES = 256 * 1024;
export const MAX_CATALOG_ITEMS = 200;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_FIND = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
// Reject accidental paste/upload of secrets, tokens, or seeds in any imported JSON.
const SECRET_PATTERN = /\b(sEd[A-Za-z0-9]{20,}|s[1-9A-HJ-NP-Za-km-z]{25,}|vcas_[0-9a-f]{64}|vcs_[0-9a-f]{64})\b/;
const PEM_PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/i;
const HEX_SECRET = /[0-9a-f]{64}/i;

export type CatalogKind = 'goods' | 'services';
export interface VendorCatalogItem {
  name: string;
  kind: CatalogKind;
  unit: string;
  description: string;
}

export type PayoutMethod = 'bank_offramp' | 'paypal' | 'xrp_wallet';
export type PartnerType = 'local_vendor' | 'freight_carrier' | 'national_retail';
export type CoverageScope = 'local' | 'regional' | 'nationwide';

export interface VendorProfileData {
  vendorAddress?: string;
  catalog: VendorCatalogItem[];
  serviceRadiusMiles: number | null;
  websiteUrl: string | null;
  preferredPayoutMethod: PayoutMethod;
  partnerType: PartnerType;
  coverageScope: CoverageScope;
  businessName: string | null;
  usdotNumber: string | null;
  mcNumber: string | null;
  updatedAt?: string | null;
}

export interface DeliveryDetailsInput {
  needId: string;
  escrowOwner?: string | null;
  escrowSequence?: number | null;
  deliveredAt: string;
  where?: string | null;
  note?: string | null;
  files: readonly { kind: string; sha256: string }[];
}

export interface ImportedDeliveryDetails {
  needId: string | null;
  deliveredAt: string;
  where: string;
  note: string;
}

export type CarrierCode =
  | 'ups'
  | 'usps'
  | 'fedex'
  | 'fedex_freight'
  | 'ups_freight'
  | 'dhl'
  | 'amazon_logistics'
  | 'ltl_freight';

export const CARRIER_OPTIONS: readonly { code: CarrierCode; label: string }[] = [
  { code: 'ups', label: 'UPS' },
  { code: 'usps', label: 'USPS' },
  { code: 'fedex', label: 'FedEx' },
  { code: 'fedex_freight', label: 'FedEx Freight' },
  { code: 'ups_freight', label: 'UPS / TForce Freight' },
  { code: 'dhl', label: 'DHL' },
  { code: 'amazon_logistics', label: 'Amazon Logistics' },
  { code: 'ltl_freight', label: 'LTL Freight (PRO / BOL)' },
];

export const CARRIER_FORMATS: Record<CarrierCode, readonly RegExp[]> = {
  ups: [/^1Z[0-9A-Z]{16}$/],
  usps: [/^\d{20,22}$/, /^[A-Z]{2}\d{9}US$/],
  fedex: [/^\d{12}$/, /^\d{15}$/, /^\d{20}$/, /^\d{22}$/],
  fedex_freight: [/^\d{9,12}$/],
  ups_freight: [/^\d{9,10}$/],
  dhl: [/^\d{10}$/, /^(JD|GM|LX)[0-9A-Z]{8,28}$/],
  amazon_logistics: [/^TBA\d{12,15}$/],
  ltl_freight: [/^(?=[0-9A-Z]*\d)[0-9A-Z]{6,20}$/],
};

export const CARRIER_LABEL: Record<string, string> = Object.fromEntries(
  CARRIER_OPTIONS.map((c) => [c.code, c.label]),
);

export const SHIP_STATUS_LABEL: Record<string, string> = {
  pending: 'Label created',
  in_transit: 'On the way',
  out_for_delivery: 'Out for delivery',
  delivered: 'Delivered (carrier scan)',
  exception: 'Carrier reported a problem',
};

export function normalizeTrackingNumber(raw: string): string {
  return raw.replace(/[\s-]+/g, '').toUpperCase();
}

export function isValidTrackingNumber(carrier: string, raw: string): boolean {
  const formats = CARRIER_FORMATS[carrier as CarrierCode];
  if (!formats) return false;
  const cleaned = normalizeTrackingNumber(raw);
  return formats.some((re) => re.test(cleaned));
}

/** Extract a Need UUID from a pasted link (https://verichar.net/vendor?need=...) or bare UUID. */
export function extractNeedId(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (UUID_RE.test(trimmed)) return trimmed.toLowerCase();
  try {
    const u = new URL(trimmed);
    const q = u.searchParams.get('need');
    if (q && UUID_RE.test(q.trim())) return q.trim().toLowerCase();
  } catch {
    // Not a full URL; fall through to UUID scan.
  }
  const m = UUID_FIND.exec(trimmed);
  return m ? m[0].toLowerCase() : null;
}

function containsSecret(text: string): boolean {
  const normalized = text.replace(/\s+/g, ' ');
  return looksLikeFamilySeed(text) || looksLikeMnemonic(text) || looksLikeMnemonic(normalized)
    || SECRET_PATTERN.test(text) || PEM_PRIVATE_KEY.test(text) || HEX_SECRET.test(text);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Delivery-details files carry public SHA-256 fingerprints. The delivery importer discards these
 * fields; only the exact fingerprint locations in a delivery-details import are exempt from the hex check.
 */
function deliveryFingerprintFields(parsed: unknown): Map<object, Set<string>> {
  const fields = new Map<object, Set<string>>();
  if (!isRecord(parsed) || parsed.kind !== 'verichar/delivery-details' || (parsed.v !== 1 && parsed.v !== 2)) return fields;
  const add = (obj: unknown, key: string) => {
    if (isRecord(obj) && typeof obj[key] === 'string' && /^[0-9a-f]{64}$/i.test(obj[key] as string)) {
      let keys = fields.get(obj);
      if (!keys) { keys = new Set<string>(); fields.set(obj, keys); }
      keys.add(key);
    }
  };
  if (Array.isArray(parsed.files)) {
    for (const file of parsed.files) add(file, 'sha256');
  }
  add(parsed.photo, 'sha256');
  add(parsed.photo, 'metaSha256');
  return fields;
}

function hasImportedSecret(parsed: unknown, fingerprintFields: Map<object, Set<string>>): boolean {
  const stack: unknown[] = [parsed];
  while (stack.length > 0) {
    const value = stack.pop();
    if (typeof value === 'string') {
      if (containsSecret(value)) return true;
    } else if (Array.isArray(value)) {
      for (const child of value) stack.push(child);
    } else if (isRecord(value)) {
      for (const [key, child] of Object.entries(value)) {
        if (containsSecret(key)) return true;
        if (fingerprintFields.get(value)?.has(key) && typeof child === 'string') {
          if (looksLikeFamilySeed(child) || looksLikeMnemonic(child) || SECRET_PATTERN.test(child) || PEM_PRIVATE_KEY.test(child)) return true;
          continue;
        }
        stack.push(child);
      }
    }
  }
  return false;
}

/** Safe JSON parse with size limit, secret-pattern refusal, and prototype-pollution guard. */
export function safeParseJson(rawText: string): { ok: true; value: unknown } | { ok: false; error: string } {
  return parseJson(rawText, false);
}

function parseJson(rawText: string, allowDeliveryFingerprints: boolean): { ok: true; value: unknown } | { ok: false; error: string } {
  if (typeof rawText !== 'string' || !rawText.trim()) return { ok: false, error: 'That file is empty.' };
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > MAX_JSON_IMPORT_BYTES) return { ok: false, error: 'That JSON file is too large (max 256 KB).' };
  const refused = { ok: false as const, error: 'Refused: this file looks like it contains a secret or session key.' };
  if (SECRET_PATTERN.test(rawText) || PEM_PRIVATE_KEY.test(rawText)) return refused;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText, (key, value) => {
      if (FORBIDDEN_KEYS.has(key)) throw new Error('forbidden_key');
      return value;
    });
  } catch (e) {
    if (e instanceof Error && e.message === 'forbidden_key') {
      return { ok: false, error: 'That JSON file contains disallowed property names.' };
    }
    return { ok: false, error: 'That file is not valid JSON.' };
  }
  if (parsed === null || typeof parsed !== 'object') {
    return { ok: false, error: 'JSON must be an object or array.' };
  }
  const fingerprints = allowDeliveryFingerprints ? deliveryFingerprintFields(parsed) : new Map<object, Set<string>>();
  if (hasImportedSecret(parsed, fingerprints)) return refused;
  return { ok: true, value: parsed };
}

function cleanText(value: unknown, max: number): string | null {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') return null;
  const s = value.trim().replace(/\s+/g, ' ');
  if (s.length > max || CONTROL_CHARS.test(s)) return null;
  return s;
}

/**
 * Strictly validate an imported catalog JSON file.
 * Accepts:
 *  - a VeriChar vendor profile export ({ kind: 'verichar/vendor-profile', catalog: [...] })
 *  - { catalog: [...] }
 *  - a plain array of catalog items ([{ name, kind, unit?, description? }])
 */
export function parseCatalogImportJson(rawText: string): { ok: true; items: VendorCatalogItem[] } | { ok: false; error: string } {
  const parsed = safeParseJson(rawText);
  if (!parsed.ok) return parsed;
  const val = parsed.value;
  let arr: unknown;
  if (Array.isArray(val)) {
    arr = val;
  } else if (typeof val === 'object' && val !== null && Array.isArray((val as Record<string, unknown>).catalog)) {
    arr = (val as Record<string, unknown>).catalog;
  } else {
    return { ok: false, error: 'JSON must contain a catalog array of items.' };
  }
  if (!Array.isArray(arr)) return { ok: false, error: 'JSON must contain a catalog array of items.' };
  if (arr.length === 0) return { ok: false, error: 'That catalog file has no items.' };
  if (arr.length > MAX_CATALOG_ITEMS) return { ok: false, error: 'Up to 200 catalog items.' };

  const items: VendorCatalogItem[] = [];
  for (let i = 0; i < arr.length; i++) {
    const row = arr[i];
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      return { ok: false, error: 'Item #' + (i + 1) + ' must be an object.' };
    }
    const r = row as Record<string, unknown>;
    const name = cleanText(r.name, 120);
    if (!name) return { ok: false, error: 'Item #' + (i + 1) + ' needs a valid name (1 to 120 characters).' };
    const kind = r.kind === 'services' ? 'services' : r.kind === 'goods' || r.kind === undefined ? 'goods' : null;
    if (!kind) return { ok: false, error: 'Item #' + (i + 1) + ' kind must be "goods" or "services".' };
    const unit = cleanText(r.unit, 40);
    if (unit === null) return { ok: false, error: 'Item #' + (i + 1) + ' unit must be 40 characters or less.' };
    const description = cleanText(r.description, 500);
    if (description === null) return { ok: false, error: 'Item #' + (i + 1) + ' description must be 500 characters or less.' };
    items.push({ name, kind, unit, description });
  }
  return { ok: true, items };
}

/**
 * Strictly validate an imported verichar/delivery-details v2 JSON file.
 */
export function parseDeliveryDetailsImportJson(rawText: string, expectedNeedId?: string): { ok: true; details: ImportedDeliveryDetails } | { ok: false; error: string } {
  const parsed = parseJson(rawText, true);
  if (!parsed.ok) return parsed;
  if (Array.isArray(parsed.value) || typeof parsed.value !== 'object' || parsed.value === null) {
    return { ok: false, error: 'Delivery details JSON must be an object.' };
  }
  const obj = parsed.value as Record<string, unknown>;
  if (obj.kind !== 'verichar/delivery-details') {
    return { ok: false, error: 'Expected kind "verichar/delivery-details".' };
  }
  if (obj.v !== 2 && obj.v !== 1) {
    return { ok: false, error: 'Unsupported delivery details version.' };
  }
  const needId = obj.needId == null ? null : (typeof obj.needId === 'string' && UUID_RE.test(obj.needId.trim()) ? obj.needId.trim().toLowerCase() : undefined);
  if (needId === undefined) return { ok: false, error: 'Invalid needId in delivery details.' };
  if (typeof obj.deliveredAt !== 'string' || !Number.isFinite(Date.parse(obj.deliveredAt))) {
    return { ok: false, error: 'Invalid deliveredAt date in delivery details.' };
  }
  if (expectedNeedId !== undefined && needId !== null && needId !== expectedNeedId.trim().toLowerCase()) {
    return { ok: false, error: 'Invalid needId in delivery details.' };
  }
  const where = cleanText(obj.where, 200);
  if (where === null) return { ok: false, error: 'Invalid "where" field (max 200 characters).' };
  const note = cleanText(obj.note, 300);
  if (note === null) return { ok: false, error: 'Invalid "note" field (max 300 characters).' };
  return {
    ok: true,
    details: { needId, deliveredAt: new Date(obj.deliveredAt).toISOString(), where, note },
  };
}

/** Build the exact verichar/delivery-details v2 JSON matching web/vendor.html. */
export function buildDeliveryDetailsJson(input: DeliveryDetailsInput): string {
  const payload: Record<string, unknown> = {
    kind: 'verichar/delivery-details',
    v: 2,
    needId: input.needId,
    ...(input.escrowOwner ? { escrowOwner: input.escrowOwner } : {}),
    ...(input.escrowSequence != null ? { escrowSequence: input.escrowSequence } : {}),
    deliveredAt: input.deliveredAt,
    where: (input.where ?? '').trim(),
    note: (input.note ?? '').trim(),
    files: input.files.map((f) => ({ kind: f.kind, sha256: f.sha256 })),
  };
  return JSON.stringify(payload, null, 2) + '\n';
}

export function buildVendorEarningsJson(report: EarningsReport): string {
  return JSON.stringify({
    kind: 'verichar/vendor-earnings',
    v: 1,
    year: report.year,
    totalUsd: report.totalUsd,
    totalUsdCents: report.totalUsdCents,
    completedCount: report.completedCount,
    missingUsdCount: report.missingUsdCount,
    rows: report.rows,
  }, null, 2) + '\n';
}

export function buildVendorProfileJson(profile: VendorProfileData): string {
  return JSON.stringify({
    kind: 'verichar/vendor-profile',
    v: 1,
    catalog: profile.catalog,
    serviceRadiusMiles: profile.serviceRadiusMiles,
    websiteUrl: profile.websiteUrl,
    preferredPayoutMethod: profile.preferredPayoutMethod,
    partnerType: profile.partnerType,
    coverageScope: profile.coverageScope,
    businessName: profile.businessName,
    usdotNumber: profile.usdotNumber,
    mcNumber: profile.mcNumber,
  }, null, 2) + '\n';
}

export const MAX_EXPORT_FILENAME_LENGTH = 100;

/** Keep export names within a single safe path component, preserving a short extension when truncating. */
export function sanitizeExportFilename(filename: string): string {
  const clean = (value: string): string => value
    .replace(/[^A-Za-z0-9._-]/g, '')
    .replace(/\.{2,}/g, '');
  let safe = clean(String(filename)).replace(/^\.+/, '');
  if (!safe) return 'export';
  if (safe.length > MAX_EXPORT_FILENAME_LENGTH) {
    const extMatch = /\.[A-Za-z0-9]{1,10}$/.exec(safe);
    const ext = extMatch ? extMatch[0] : '';
    const stem = safe.slice(0, MAX_EXPORT_FILENAME_LENGTH - ext.length).replace(/\.+$/, '');
    safe = clean(stem + ext);
  }
  return safe || 'export';
}

export function buildDeliveryDetailsFilename(needId: string): string {
  return sanitizeExportFilename('verichar-delivery-details-' + needId.slice(0, 8).toLowerCase() + '.json');
}

export function buildDeliveryProofFilename(needId: string): string {
  return sanitizeExportFilename('verichar-delivery-proof-' + needId.slice(0, 8).toLowerCase() + '.pdf');
}

export function buildReleasePackageFilename(owner: string, sequence: number): string {
  return sanitizeExportFilename('verichar-release-' + owner.slice(0, 8) + '-' + String(sequence) + '.json');
}

export function buildReleaseKitBackupFilename(condition: string): string {
  return sanitizeExportFilename('verichar-release-kit-' + condition.slice(0, 12).toLowerCase() + '.json');
}
