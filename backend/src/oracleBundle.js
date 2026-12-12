'use strict';

/**
 * Oracle evidence bundle v2 (design section 4.1). Pure; no I/O.
 *
 * Every file is fingerprinted on the vendor's device with SHA-256 (the primary
 * fingerprint, the same hash XRPL uses for PREIMAGE-SHA-256 conditions) and SHA3-256
 * (FIPS 202, a different construction, so a flaw in one family would not unpin the
 * file). Files never leave the device for this; only the fingerprints do.
 *
 * The bundle is canonical JSON (sorted keys, auditMemo.canonicalize) holding the need,
 * the escrow (owner and sequence), the gift tag, the vendor address, a structured
 * invoice summary, the evidence fingerprints, the delivery time, and the rule book
 * version. bundleHash = SHA-256 of the canonical bundle. Statements and memos name the
 * bundle hash, so anyone holding a file can follow it file -> bundle -> statement -> memo.
 *
 * Privacy: the bundle is public. It holds no names, contact details, street addresses,
 * tracking numbers, or invoice numbers. The invoice number is only ever kept as a keyed
 * hash (invoiceNumberHash), for the reuse rule R28.
 *
 * XRPL facts used:
 * - DestinationTag is a UInt32 (0 to 4294967295):
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * - Amounts of XRP are strings of whole drops:
 *   https://xrpl.org/docs/references/protocol/data-types/basic-data-types
 */

const { createHash, createHmac } = require('node:crypto');
const xrpl = require('xrpl');
const { canonicalize, hashCanonical, assertNoSecretKeys } = require('./auditMemo');

const BUNDLE_KIND = 'verichar-evidence-bundle';
const BUNDLE_VERSION = 2;
const MAX_FILES = 20;
const MAX_ITEM_CHARS = 120;
const MAX_DROPS = 100000000000000000n; // the need total limit in migration 004
const UINT32_MAX = 4294967295;
const HEX64 = /^[0-9a-f]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const DROPS_RE = /^[1-9]\d{0,17}$/;
const VERSION_RE = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const FILE_KINDS = Object.freeze(['invoice', 'receipt', 'photo', 'carrier_tracking', 'signed_delivery_note', 'other']);
// The invoice summary is public: refuse anything that looks like contact details.
const CONTACT_LIKE = /@|https?:|www\.|\d[\d\s().-]{7,}\d/i;

class BundleError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'BundleError';
    this.reason = reason;
  }
}
const fail = (reason) => { throw new BundleError(reason); };

/** SHA-256 and SHA3-256 (FIPS 202) of the exact file bytes, lowercase hex. */
function fingerprintFile(bytes) {
  if (!(bytes instanceof Uint8Array)) fail('file_bytes_required');
  return {
    sha256: createHash('sha256').update(bytes).digest('hex'),
    sha3_256: createHash('sha3-256').update(bytes).digest('hex'),
  };
}

function normalizeItemText(text) {
  return String(text).normalize('NFKC').replace(/\s+/g, ' ').trim();
}

function isValidDate(text) {
  if (typeof text !== 'string' || !DATE_RE.test(text)) return false;
  const d = new Date(text + 'T00:00:00.000Z');
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === text;
}

function isValidIso(text) {
  return typeof text === 'string' && ISO_RE.test(text) && new Date(text).toISOString() === text;
}

function checkInvoice(invoice) {
  if (!invoice || typeof invoice !== 'object' || Array.isArray(invoice)) fail('invoice_summary_required');
  const keys = Object.keys(invoice).sort().join(',');
  if (keys !== 'currency,invoice_date,item,quantity,total_drops,unit_price_drops') fail('invoice_summary_fields');
  if (typeof invoice.item !== 'string') fail('invoice_item_invalid');
  const item = normalizeItemText(invoice.item);
  if (item.length === 0 || item.length > MAX_ITEM_CHARS || item !== invoice.item) fail('invoice_item_invalid');
  if (CONTACT_LIKE.test(item)) fail('invoice_item_looks_like_contact_details');
  if (!Number.isInteger(invoice.quantity) || invoice.quantity < 1 || invoice.quantity > 1000000) fail('invoice_quantity_invalid');
  for (const key of ['unit_price_drops', 'total_drops']) {
    if (typeof invoice[key] !== 'string' || !DROPS_RE.test(invoice[key]) || BigInt(invoice[key]) > MAX_DROPS) fail('invoice_amount_invalid');
  }
  if (BigInt(invoice.unit_price_drops) * BigInt(invoice.quantity) !== BigInt(invoice.total_drops)) fail('invoice_total_not_unit_times_quantity');
  if (invoice.currency !== 'XRP') fail('invoice_currency_invalid');
  if (!isValidDate(invoice.invoice_date)) fail('invoice_date_invalid');
}

function checkEvidence(evidence) {
  if (!Array.isArray(evidence) || evidence.length === 0) fail('evidence_required');
  if (evidence.length > MAX_FILES) fail('too_many_files');
  for (const e of evidence) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) fail('evidence_entry_invalid');
    if (Object.keys(e).sort().join(',') !== 'kind,sha256,sha3_256') fail('evidence_entry_invalid');
    if (!FILE_KINDS.includes(e.kind)) fail('evidence_kind_invalid');
    if (typeof e.sha256 !== 'string' || !HEX64.test(e.sha256)) fail('evidence_fingerprint_invalid');
    if (typeof e.sha3_256 !== 'string' || !HEX64.test(e.sha3_256)) fail('evidence_fingerprint_invalid');
  }
}

const evidenceOrder = (a, b) => (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : a.sha256 < b.sha256 ? -1 : a.sha256 > b.sha256 ? 1 : 0);

/**
 * Strictly validate a v2 bundle object. Throws BundleError with a reason code.
 * A valid bundle is in canonical form already: evidence sorted by kind then sha256.
 */
function validateBundle(bundle) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) fail('bundle_required');
  const expected = 'delivered_at,escrow_owner,escrow_sequence,evidence,gift_tag,invoice,kind,need_id,rules_version,v,vendor_address';
  if (Object.keys(bundle).sort().join(',') !== expected) fail('bundle_fields');
  if (bundle.v !== BUNDLE_VERSION || bundle.kind !== BUNDLE_KIND) fail('bundle_version');
  if (typeof bundle.need_id !== 'string' || !UUID_RE.test(bundle.need_id)) fail('bundle_need_invalid');
  if (typeof bundle.escrow_owner !== 'string' || !xrpl.isValidClassicAddress(bundle.escrow_owner)) fail('bundle_escrow_owner_invalid');
  if (!Number.isInteger(bundle.escrow_sequence) || bundle.escrow_sequence < 1 || bundle.escrow_sequence > UINT32_MAX) fail('bundle_escrow_sequence_invalid');
  if (!Number.isInteger(bundle.gift_tag) || bundle.gift_tag < 0 || bundle.gift_tag > UINT32_MAX) fail('bundle_gift_tag_invalid');
  if (typeof bundle.vendor_address !== 'string' || !xrpl.isValidClassicAddress(bundle.vendor_address)) fail('bundle_vendor_invalid');
  if (!isValidIso(bundle.delivered_at)) fail('bundle_delivered_at_invalid');
  if (typeof bundle.rules_version !== 'string' || !VERSION_RE.test(bundle.rules_version)) fail('bundle_rules_version_invalid');
  checkInvoice(bundle.invoice);
  checkEvidence(bundle.evidence);
  const sorted = [...bundle.evidence].sort(evidenceOrder);
  if (sorted.some((e, i) => e !== bundle.evidence[i])) fail('bundle_evidence_not_sorted');
  assertNoSecretKeys(bundle, 'bundle');
  return bundle;
}

/**
 * Build a canonical v2 bundle from vendor input. Evidence is sorted so the same files
 * always give the same bundle hash.
 */
function buildBundle(input) {
  if (!input || typeof input !== 'object') fail('bundle_required');
  const bundle = {
    v: BUNDLE_VERSION,
    kind: BUNDLE_KIND,
    need_id: input.needId,
    escrow_owner: input.escrowOwner,
    escrow_sequence: input.escrowSequence,
    gift_tag: input.giftTag,
    vendor_address: input.vendorAddress,
    invoice: input.invoice && {
      item: typeof input.invoice.item === 'string' ? normalizeItemText(input.invoice.item) : input.invoice.item,
      quantity: input.invoice.quantity,
      unit_price_drops: input.invoice.unitPriceDrops,
      total_drops: input.invoice.totalDrops,
      currency: input.invoice.currency,
      invoice_date: input.invoice.invoiceDate,
    },
    evidence: Array.isArray(input.evidence)
      ? input.evidence.map((e) => ({ kind: e && e.kind, sha256: e && e.sha256, sha3_256: e && e.sha3_256 })).sort(evidenceOrder)
      : input.evidence,
    delivered_at: input.deliveredAt,
    rules_version: input.rulesVersion,
  };
  return validateBundle(bundle);
}

/** SHA-256 of the canonical bundle (lowercase hex). */
function bundleHash(bundle) {
  validateBundle(bundle);
  return hashCanonical(bundle);
}

/** The canonical bundle text, as anyone re-checking it would hash it. */
function canonicalBundle(bundle) {
  validateBundle(bundle);
  return canonicalize(bundle);
}

/** "owner:sequence", the escrow id memos use. */
function escrowId(owner, sequence) {
  if (typeof owner !== 'string' || !xrpl.isValidClassicAddress(owner)) fail('escrow_owner_invalid');
  if (!Number.isInteger(sequence) || sequence < 1 || sequence > UINT32_MAX) fail('escrow_sequence_invalid');
  return owner + ':' + sequence;
}

/**
 * Keyed hash of an invoice number (HMAC-SHA-256), so reuse can be detected (R28)
 * without storing or publishing the number. Spaces are removed and letters upper-cased
 * first, so "inv 001" and "INV001" are the same invoice. The key is a server secret of
 * at least 32 bytes and never leaves the server.
 */
function invoiceNumberHash(key, invoiceNumber) {
  if (!(key instanceof Uint8Array) || key.length < 32) fail('invoice_hash_key_too_short');
  if (typeof invoiceNumber !== 'string') fail('invoice_number_required');
  const normalized = invoiceNumber.normalize('NFKC').replace(/\s+/g, '').toUpperCase();
  if (normalized.length === 0 || normalized.length > 64) fail('invoice_number_required');
  return createHmac('sha256', key).update('verichar-invoice-number/1\n' + normalized, 'utf8').digest('hex');
}

module.exports = {
  BUNDLE_KIND,
  BUNDLE_VERSION,
  FILE_KINDS,
  MAX_FILES,
  BundleError,
  fingerprintFile,
  normalizeItemText,
  validateBundle,
  buildBundle,
  bundleHash,
  canonicalBundle,
  escrowId,
  invoiceNumberHash,
  isValidDate,
  isValidIso,
};
