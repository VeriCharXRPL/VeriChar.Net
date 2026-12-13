'use strict';

/**
 * Zero-PHI care vouchers (Phase 2 Licensed Medical Professionals portal, XRPL Testnet only).
 * Pure functions, Node crypto only, no I/O. Spec:
 * /workspace/verichar-medical-portal-security-legal-spec.md §1.4-§1.6, §3, §5.
 *
 * Model (no new money flow, nothing custodial, 0% fee, no pool):
 *   - A charity defines a CAPACITY BLOCK of 1-10 vouchers for ONE closed service category and
 *     ONE vetted clinician, before any beneficiary is chosen (IRC 170 charitable class; Rev.
 *     Rul. 62-113 "full control and discretion"). The block is a normal charity need: one donor
 *     EscrowCreate from the donor's own wallet, Destination = the clinician's own payee account,
 *     PREIMAGE-SHA-256 condition made on the donor's device, CancelAfter refund date.
 *   - VeriChar generates random UUIDv4 voucher ids (not derived from any person, 45 CFR
 *     164.514(c)); the charity's BROWSER makes one 128-bit secret r per voucher and sends only
 *     the commitment c = SHA-256(DOMAIN || 0x00 || voucher_id || 0x00 || r). Cards are printed
 *     locally and handed out offline by the charity; VeriChar never learns who holds one.
 *   - At the visit the clinician's front desk types voucher id + code, nothing else. VeriChar
 *     checks the commitment (constant time), marks the voucher redeemed for the ISO WEEK only,
 *     and discards r (never stored, logged, or returned).
 *   - When all k vouchers are redeemed, the clinician's wallet signs ONE fixed-template,
 *     category-level attestation (no free text) that includes the mandatory certification that
 *     no federal or commercial payer (or the patient) is billed. The charity confirms with its
 *     green slider + device unlock + passcode / 2-step step-up and its wallet countersignature;
 *     the clinician's own release engine then submits EscrowFinish (existing own-oracle flow).
 *   - On-ledger: only the existing hash-only memos (verichar/need UUID; verichar/vendor-pod-
 *     verified hashes). The category, voucher ids, counts, NPI and weeks never go on-ledger;
 *     the attestation hash carries a 256-bit server salt kept off-ledger (MH-2).
 */

const { createHash, createHmac, hkdfSync, randomBytes, randomUUID, timingSafeEqual } = require('node:crypto');
const { CARE_CATEGORY_DOORS } = require('./compliance');

const VOUCHER_DOMAIN = 'verichar/care-voucher/v1';
const ATTEST_TEMPLATE = 'verichar/care-attest/v1';
const ATTEST_HEADER = 'VeriChar care completion attestation v1';
const MIN_VOUCHERS = 1;
const MAX_VOUCHERS = 10;
const DEFAULT_VOUCHERS = 5;
// Voucher expiry must leave time for the attestation and the charity's confirmation before the
// escrow's CancelAfter (spec §1.4.1: expires_at <= CancelAfter - 7 days).
const VOUCHER_EXPIRY_MARGIN_DAYS = 7;
const MIN_CANCEL_AFTER_DAYS = VOUCHER_EXPIRY_MARGIN_DAYS + 7;
const VOUCHER_IDS_TOKEN_TTL_MS = 30 * 60_000;
const CODE_RE = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const UUID4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const STATE_RE = /^[A-Z]{2}$/;
const US_STATES = Object.freeze(['AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'DC', 'FL', 'GA', 'HI', 'ID', 'IL', 'IN', 'IA', 'KS', 'KY', 'LA', 'ME', 'MD', 'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ', 'NM', 'NY', 'NC', 'ND', 'OH', 'OK', 'OR', 'PA', 'RI', 'SC', 'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY', 'PR', 'GU', 'VI', 'AS', 'MP']);

/**
 * Closed controlled vocabulary (spec Table 1.4.2). Ceilings are the published per-voucher USD
 * policy caps (Testnet placeholders; counsel sets the final numbers under mainnetReadiness gate
 * aks_ekra_stark_opinion) and are ALSO enforced by migration 017's CHECK
 * care_voucher_blocks_category_ceiling. NUCC taxonomy lists are the spec's examples, to be
 * re-verified against https://taxonomy.nucc.org/ with counsel and a clinical advisor.
 */
const SERVICE_CATEGORIES = Object.freeze({
  pediatric_dental_exam: Object.freeze({
    tier: 'standard', label: 'Pediatric dental exam', ceilingUsdCents: 30000,
    taxonomies: Object.freeze(['1223P0221X', '122300000X', '1223G0001X']), professions: Object.freeze(['dds_dmd']),
  }),
  vision_screening_exam: Object.freeze({
    tier: 'standard', label: 'Vision screening exam', ceilingUsdCents: 20000,
    taxonomies: Object.freeze(['152W00000X', '207W00000X']), professions: Object.freeze(['od', 'md_do']),
  }),
  eyeglasses_pair: Object.freeze({
    tier: 'restricted', label: 'Eyeglasses (one pair)', ceilingUsdCents: 30000,
    taxonomies: Object.freeze(['152W00000X', '156FX1800X']), professions: Object.freeze(['od', 'md_do']),
  }),
  primary_care_visit: Object.freeze({
    tier: 'standard', label: 'Primary care visit', ceilingUsdCents: 30000,
    taxonomies: Object.freeze(['207Q00000X', '208000000X', '207R00000X', '363L00000X', '363A00000X', '261QF0400X']),
    professions: Object.freeze(['md_do', 'np_aprn', 'pa']),
  }),
  nutrition_consult: Object.freeze({
    tier: 'standard', label: 'Nutrition consult', ceilingUsdCents: 20000,
    taxonomies: Object.freeze(['133V00000X', '133N00000X']), professions: Object.freeze(['rd_ldn']),
  }),
  behavioral_health_session: Object.freeze({
    tier: 'sensitive', label: 'Behavioral health session', ceilingUsdCents: 25000,
    taxonomies: Object.freeze(['1041C0700X', '103T00000X', '101YM0800X']), professions: Object.freeze(['lcsw', 'psychologist', 'lmhc']),
  }),
});
const CATEGORY_CODES = Object.freeze(Object.keys(SERVICE_CATEGORIES));

/** Permanently excluded in v1: no enum value exists for any of these (spec §1.4.2, §3.2, §3.3). */
const EXCLUDED_SERVICES = Object.freeze([
  'substance_use_disorder_treatment', 'laboratory_testing', 'diagnostic_testing', 'imaging',
  'physical_therapy', 'occupational_therapy', 'home_health', 'prescriptions', 'durable_medical_equipment',
  'reproductive_or_sexual_health', 'gender_affirming_care', 'hiv_sti', 'genetic_testing',
]);

const LICENSE_PROFESSIONS = Object.freeze(['md_do', 'dds_dmd', 'od', 'rd_ldn', 'np_aprn', 'pa', 'lcsw', 'psychologist', 'lmhc']);
const LICENSE_STATUSES = Object.freeze(['active', 'inactive', 'expired', 'disciplined', 'pending_review']);
/** Care-specific closed dispute enum: no 'other', no free text (spec §1.5 step 6). */
const DISPUTE_REASONS = Object.freeze(['voucher_not_redeemed', 'wrong_clinician', 'service_not_in_category', 'duplicate_redemption', 'screening_lapse']);

/** Fixed, non-editable certifications in every attestation (spec §3.2 guardrail 3, §3.3). */
const CERTIFICATIONS = Object.freeze({
  noOtherPayerBilling: 'No part of these services has been or will be billed to Medicare, Medicaid, CHIP, TRICARE, the VA, any other Federal or State health care program, a commercial insurer, or the patient.',
  noRelatedParty: 'I have no ownership, employment, compensation or family relationship with the issuing charity or its officers, and I did not fund these vouchers.',
  noPatientInformation: 'No patient information was entered into VeriChar: only voucher ids and codes.',
});
const CERTIFICATION_KEYS = Object.freeze(Object.keys(CERTIFICATIONS));
const CLOSING = 'VeriChar exercises no clinical judgment, sets no price, and takes no fee (0%). Signing sends nothing and costs nothing.';

class CareVoucherError extends Error {
  constructor(code, field = null, status = 400) {
    super(code);
    this.name = 'CareVoucherError';
    this.code = code;
    this.field = field;
    this.status = status;
  }
}
const fail = (code, field = null, status = 400) => { throw new CareVoucherError(code, field, status); };
const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');

// ---------------------------------------------------------------- categories and doors

/** A category is usable only when it exists AND its door is open in compliance.js (source). */
function categoryOpen(code) {
  if (!CATEGORY_CODES.includes(code)) return false;
  return CARE_CATEGORY_DOORS[code] !== false;
}

function categoryView(code) {
  const c = SERVICE_CATEGORIES[code];
  return { code, label: c.label, tier: c.tier, ceilingUsdCents: c.ceilingUsdCents, enabled: categoryOpen(code) };
}

/** Taxonomy allowed for a category: exact code, or a specialization of a broad "xxxx00000X" code. */
function taxonomyAllowed(code, category) {
  const c = SERVICE_CATEGORIES[category];
  if (!c || typeof code !== 'string') return false;
  return c.taxonomies.some((t) => t === code || (t.endsWith('00000X') && code.startsWith(t.slice(0, 4))));
}

// ---------------------------------------------------------------- NPI

/** CMS NPI check digit: Luhn over "80840" + the 10 digits. Same as verichar_npi_luhn_ok(). */
function npiLuhnOk(npi) {
  if (typeof npi !== 'string' || !/^[0-9]{10}$/.test(npi)) return false;
  const s = '80840' + npi;
  let total = 0;
  for (let i = 0; i < s.length; i += 1) {
    let d = Number(s[s.length - 1 - i]);
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    total += d;
  }
  return total % 10 === 0;
}

// ---------------------------------------------------------------- weeks (never exact dates)

/** Monday (UTC) of the ISO week containing ms, as YYYY-MM-DD. Same as date_trunc('week', ...). */
function isoWeekStart(ms) {
  const d = new Date(ms);
  const day = (d.getUTCDay() + 6) % 7; // Monday = 0
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - day)).toISOString().slice(0, 10);
}
/** ISO-8601 week label, e.g. 2026-W50. */
function isoWeekLabel(ms) {
  const d = new Date(ms);
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const dayNum = (t.getUTCDay() + 6) % 7;
  t.setUTCDate(t.getUTCDate() - dayNum + 3); // Thursday of this week decides the year
  const year = t.getUTCFullYear();
  const firstThursday = new Date(Date.UTC(year, 0, 4));
  const week = 1 + Math.round(((t - firstThursday) / 86_400_000 - 3 + ((firstThursday.getUTCDay() + 6) % 7)) / 7);
  return year + '-W' + String(week).padStart(2, '0');
}

// ---------------------------------------------------------------- voucher ids and commitments

/** Normalize a printed voucher code (dashes / spaces allowed) to 32 lower-case hex, or throw. */
function normalizeCode(code) {
  const c = typeof code === 'string' ? code.toLowerCase().replace(/[\s-]/g, '') : '';
  if (!CODE_RE.test(c)) fail('invalid_voucher_code', 'code');
  return c;
}

function normalizeVoucherId(id) {
  const v = typeof id === 'string' ? id.toLowerCase() : '';
  if (!UUID4_RE.test(v)) fail('invalid_voucher_id', 'voucherId');
  return v;
}

/** c = SHA-256(UTF-8 DOMAIN || 0x00 || UTF-8 voucher_id || 0x00 || 16 bytes of r). */
function commitmentFor(voucherId, code) {
  const id = normalizeVoucherId(voucherId);
  const r = Buffer.from(normalizeCode(code), 'hex');
  return createHash('sha256').update(Buffer.concat([Buffer.from(VOUCHER_DOMAIN, 'utf8'), Buffer.from([0]), Buffer.from(id, 'utf8'), Buffer.from([0]), r])).digest('hex');
}

/** Constant-time check of a presented code against the stored commitment. */
function verifyCommitment(voucherId, code, commitment) {
  if (typeof commitment !== 'string' || !HEX64.test(commitment)) return false;
  let got;
  try { got = commitmentFor(voucherId, code); } catch { return false; }
  return timingSafeEqual(Buffer.from(got, 'hex'), Buffer.from(commitment, 'hex'));
}

/** Test / reference helper: what the charity's browser does (a fresh 128-bit code). */
function newVoucherCode() {
  return randomBytes(16).toString('hex');
}

function voucherIdsKey(applicationDataKey) {
  if (!Buffer.isBuffer(applicationDataKey) || applicationDataKey.length !== 32) fail('care_key_unavailable', null, 503);
  return Buffer.from(hkdfSync('sha256', applicationDataKey, Buffer.from('verichar/care-voucher-ids'), Buffer.from('v1 server-issued voucher ids'), 32));
}
function idsMac(key, charityId, issuedAtMs, ids) {
  return createHmac('sha256', key).update(['verichar/care-voucher-ids/v1', charityId, String(issuedAtMs), ids.join(',')].join('\u0000')).digest('base64url');
}

/**
 * Server-generated voucher ids (spec A2: UUIDs are server-generated). Stateless: the ids come
 * back with an HMAC token bound to the charity and the time, valid 30 minutes, so the
 * charity's browser can compute the commitments before the block is created.
 */
function issueVoucherIds({ count, charityId, applicationDataKey, nowMs }) {
  if (!Number.isInteger(count) || count < MIN_VOUCHERS || count > MAX_VOUCHERS) fail('invalid_voucher_count', 'count');
  const ids = Array.from({ length: count }, () => randomUUID());
  const issuedAtMs = Math.floor(nowMs);
  return { voucherIds: ids, issuedAt: issuedAtMs, idsToken: idsMac(voucherIdsKey(applicationDataKey), charityId, issuedAtMs, ids), expiresAt: new Date(issuedAtMs + VOUCHER_IDS_TOKEN_TTL_MS).toISOString() };
}

function verifyVoucherIds({ voucherIds, issuedAt, idsToken, charityId, applicationDataKey, nowMs }) {
  if (!Number.isSafeInteger(issuedAt) || issuedAt > nowMs + 60_000 || nowMs - issuedAt > VOUCHER_IDS_TOKEN_TTL_MS) fail('voucher_ids_expired', 'idsToken');
  if (typeof idsToken !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(idsToken)) fail('voucher_ids_invalid', 'idsToken');
  const expected = idsMac(voucherIdsKey(applicationDataKey), charityId, issuedAt, voucherIds);
  if (!timingSafeEqual(Buffer.from(expected), Buffer.from(idsToken))) fail('voucher_ids_invalid', 'idsToken');
}

// ---------------------------------------------------------------- public template text

const categoryWords = (code) => code.replace(/_/g, ' ');
/** Same text as the verichar_care_need_template() trigger in migration 017. */
function templateItem(code) { return 'Care voucher: ' + categoryWords(code); }
function templateDescription(code) {
  return 'Charity-funded care vouchers (' + categoryWords(code) + '). Beneficiaries are chosen privately by the charity. No patient information is collected by VeriChar.';
}

// ---------------------------------------------------------------- block input

const BLOCK_FIELDS = Object.freeze(['clinicianId', 'serviceCategory', 'serviceState', 'unitPriceXrp', 'capUsdCentsPerVoucher',
  'listingExpiresAt', 'cancelAfterDays', 'vouchers', 'issuedAt', 'idsToken']);
const BLOCK_OPTIONAL = Object.freeze(['beneficiaryCriteriaSha256']);

/**
 * Validate a care-block request. Returns the normalized block. Voucher count = vouchers.length.
 * Behavioral health and any closed category answer 403 care_category_closed.
 */
function validateBlockInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) fail('invalid_body');
  for (const k of Object.keys(body)) if (!BLOCK_FIELDS.includes(k) && !BLOCK_OPTIONAL.includes(k)) fail('unknown_field', k);
  for (const k of BLOCK_FIELDS) if (body[k] === undefined) fail('missing_field', k);
  if (!CATEGORY_CODES.includes(body.serviceCategory)) fail('invalid_service_category', 'serviceCategory');
  if (!categoryOpen(body.serviceCategory)) fail('care_category_closed', 'serviceCategory', 403);
  if (typeof body.serviceState !== 'string' || !STATE_RE.test(body.serviceState) || !US_STATES.includes(body.serviceState)) fail('invalid_service_state', 'serviceState');
  if (typeof body.clinicianId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(body.clinicianId)) fail('invalid_clinician_id', 'clinicianId');
  const cap = body.capUsdCentsPerVoucher;
  if (!Number.isSafeInteger(cap) || cap < 100) fail('invalid_cap', 'capUsdCentsPerVoucher');
  if (cap > SERVICE_CATEGORIES[body.serviceCategory].ceilingUsdCents) fail('cap_above_category_ceiling', 'capUsdCentsPerVoucher');
  if (!Number.isInteger(body.cancelAfterDays) || body.cancelAfterDays < MIN_CANCEL_AFTER_DAYS || body.cancelAfterDays > 365) fail('invalid_cancel_after_days', 'cancelAfterDays');
  if (!Array.isArray(body.vouchers) || body.vouchers.length < MIN_VOUCHERS || body.vouchers.length > MAX_VOUCHERS) fail('invalid_voucher_count', 'vouchers');
  const ids = new Set();
  const commitments = new Set();
  const vouchers = body.vouchers.map((v) => {
    if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).sort().join(',') !== 'commitment,voucherId') fail('invalid_voucher', 'vouchers');
    const voucherId = normalizeVoucherId(v.voucherId);
    if (typeof v.commitment !== 'string' || !HEX64.test(v.commitment)) fail('invalid_commitment', 'vouchers');
    if (ids.has(voucherId)) fail('duplicate_voucher_id', 'vouchers');
    if (commitments.has(v.commitment)) fail('duplicate_commitment', 'vouchers');
    ids.add(voucherId); commitments.add(v.commitment);
    return { voucherId, commitment: v.commitment };
  });
  let criteria = null;
  if (body.beneficiaryCriteriaSha256 !== undefined && body.beneficiaryCriteriaSha256 !== null) {
    if (typeof body.beneficiaryCriteriaSha256 !== 'string' || !HEX64.test(body.beneficiaryCriteriaSha256)) fail('invalid_beneficiary_criteria_sha256', 'beneficiaryCriteriaSha256');
    criteria = body.beneficiaryCriteriaSha256;
  }
  return {
    clinicianId: body.clinicianId.toLowerCase(),
    serviceCategory: body.serviceCategory,
    serviceState: body.serviceState,
    capUsdCentsPerVoucher: cap,
    cancelAfterDays: body.cancelAfterDays,
    listingExpiresAt: body.listingExpiresAt,
    unitPriceXrp: body.unitPriceXrp,
    voucherCount: vouchers.length,
    vouchers,
    beneficiaryCriteriaSha256: criteria,
    issuedAt: body.issuedAt,
    idsToken: body.idsToken,
  };
}

/** Voucher expiry: the listing's last possible CancelAfter minus 7 days, never later. */
function voucherExpiry(listingExpiresAtMs, cancelAfterDays, nowMs) {
  // Earliest possible CancelAfter (a gift made now) bounds the expiry, so it holds for any gift.
  const earliestCancel = nowMs + cancelAfterDays * 86_400_000;
  return new Date(earliestCancel - VOUCHER_EXPIRY_MARGIN_DAYS * 86_400_000).toISOString();
}

// ---------------------------------------------------------------- clinician profile

const PROFILE_FIELDS = Object.freeze(['npi', 'npiType', 'displayName', 'legalName', 'practiceState', 'taxonomyCodes', 'certifications']);
const PROFILE_OPTIONAL = Object.freeze(['preferredPayoutMethod']);
const PROFILE_CERTS = Object.freeze(['noRelatedParty', 'noOtherPayerBilling']);

function validateCertifications(certs, keys) {
  if (!certs || typeof certs !== 'object' || Array.isArray(certs)) fail('certifications_required', 'certifications');
  for (const k of Object.keys(certs)) if (!keys.includes(k)) fail('unknown_field', 'certifications.' + k);
  for (const k of keys) if (certs[k] !== true) fail('certification_required', 'certifications.' + k);
}

// ---------------------------------------------------------------- attestation (fixed template)

const ATTEST_FIELDS = Object.freeze(['template', 'need_id', 'escrow_owner', 'escrow_sequence', 'condition', 'service_category',
  'redeemed_count', 'vouchers_sha256', 'attested_week', 'clinician_npi', 'payee_address', 'salt']);

/** SHA-256 over the sorted, comma-joined voucher ids (the ids themselves stay off the text). */
function vouchersDigest(voucherIds) {
  return sha256Hex([...voucherIds].map((v) => normalizeVoucherId(v)).sort().join(','));
}

/**
 * The fixed attestation text (no free text anywhere). Its SHA-256 is the single 'other'
 * evidence hash of the Tier 2 proof bundle the clinician's wallet signs, so the signature
 * commits to every line, including the three certifications. The salt (256-bit, server-made,
 * kept off-ledger) stops anyone from brute-forcing the category from the on-ledger hashes.
 */
function buildAttestation(f) {
  const v = { template: ATTEST_TEMPLATE, ...f, escrow_sequence: String(f.escrow_sequence), redeemed_count: String(f.redeemed_count) };
  if (!CATEGORY_CODES.includes(v.service_category)) fail('invalid_service_category');
  if (!/^\d{4}-W\d{2}$/.test(v.attested_week)) fail('invalid_attested_week');
  if (!npiLuhnOk(v.clinician_npi)) fail('invalid_npi');
  if (!HEX64.test(v.salt) || !HEX64.test(v.vouchers_sha256)) fail('invalid_attestation');
  const lines = [ATTEST_HEADER, ...ATTEST_FIELDS.map((k) => k + ': ' + v[k]),
    ...CERTIFICATION_KEYS.map((k) => 'certify: ' + CERTIFICATIONS[k]), CLOSING];
  const text = lines.join('\n');
  return { text, sha256: sha256Hex(Buffer.from(text, 'utf8')) };
}

const newSalt = () => randomBytes(32).toString('hex');

module.exports = {
  VOUCHER_DOMAIN,
  ATTEST_TEMPLATE,
  ATTEST_HEADER,
  MIN_VOUCHERS,
  MAX_VOUCHERS,
  DEFAULT_VOUCHERS,
  VOUCHER_EXPIRY_MARGIN_DAYS,
  MIN_CANCEL_AFTER_DAYS,
  US_STATES,
  SERVICE_CATEGORIES,
  CATEGORY_CODES,
  EXCLUDED_SERVICES,
  LICENSE_PROFESSIONS,
  LICENSE_STATUSES,
  DISPUTE_REASONS,
  CERTIFICATIONS,
  CERTIFICATION_KEYS,
  PROFILE_FIELDS,
  PROFILE_OPTIONAL,
  PROFILE_CERTS,
  CareVoucherError,
  categoryOpen,
  categoryView,
  taxonomyAllowed,
  npiLuhnOk,
  isoWeekStart,
  isoWeekLabel,
  normalizeCode,
  normalizeVoucherId,
  commitmentFor,
  verifyCommitment,
  newVoucherCode,
  issueVoucherIds,
  verifyVoucherIds,
  templateItem,
  templateDescription,
  validateBlockInput,
  voucherExpiry,
  validateCertifications,
  vouchersDigest,
  buildAttestation,
  newSalt,
};
