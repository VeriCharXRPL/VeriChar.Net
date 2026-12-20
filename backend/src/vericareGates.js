'use strict';

/**
 * VeriCare feature gates (net-new module; not wired into server.js or compliance.js yet, see
 * vericare/VERICARE_PLAN.md section 4.6 for the exact wire-up hooks).
 *
 * Approved by Brianne, December 12, 2026:
 *   - Dentistry has its OWN closed flag (dentalCare), separate from careVouchers, so Clinical
 *     Services and Dentistry can launch independently as state medical and dental board
 *     sign-offs clear.
 *   - Veterinary has its OWN dedicated flag (VERICARE_VET_TESTNET), independent of the vendor
 *     Testnet gates AND of the healthcare counsel gates.
 *
 * Conventions are copied from Wave 4 (compliance.js careVouchersDoor, careGuard.js):
 *   - Closed in source: VERICARE_CLOSED is frozen and every flag is false. Opening a wing is an
 *     edit to this file after counsel (or Brianne's launch approval for Veterinary), never an
 *     environment variable alone.
 *   - Any network that is not exactly 'testnet' (Mainnet included) is closed: 403 compliance_closed.
 *   - On Testnet a wing is closed (503 <wing>_disabled) unless the operator explicitly sets its
 *     own *_TESTNET flag to exactly 'enabled' (a Testnet pilot, same as CARE_VOUCHERS_TESTNET).
 *   - Zero-PHI enforcement is NOT re-implemented here: it is careGuard.js, re-exported below.
 *
 * Compliance fixes (Chuck Norris audit, December 12, 2026):
 *   BL-2  The Veterinary door can never open on Mainnet from one boolean: see evaluateVeterinaryGate.
 *   BL-3  Dentistry cannot be reached through the Clinical door: see evaluateCareCategoryGate.
 *
 * Result shape: { allowed, code, reason }
 *   allowed  true only when the wing is open
 *   code     HTTP status to answer when closed: 403 (compliance_closed) or 503 (disabled)
 *            (200 when allowed)
 *   reason   the same error string the Wave 4 door uses as "error" (compliance_closed,
 *            dental_care_disabled, veterinary_care_disabled, care_vouchers_disabled), or 'open'
 */

const { careVouchersDoor, CLOSED } = require('./compliance');
const careGuard = require('./careGuard');
const { SERVICE_CATEGORIES } = require('./careVouchers');
const { MAINNET_GATES, evaluateMainnetReadiness } = require('./mainnetReadiness');

/** Closed in source. dentalCare is independent of CLOSED.careVouchers in compliance.js. */
const VERICARE_CLOSED = Object.freeze({
  clinicalCare: false,
  dentalCare: false,
  veterinaryCare: false,
});

const COMPLIANCE_CLOSED = Object.freeze({ allowed: false, code: 403, reason: 'compliance_closed' });

const flagEnabled = (env, name) => String((env && env[name]) || '').trim() === 'enabled';

function closedResult(base, wing) {
  return { ...base, ...(wing ? { wing } : {}) };
}

/**
 * Clinical Services door. Reuses Wave 4's careVouchersDoor so Clinical Services keeps exactly
 * the Care Vouchers behavior (403 compliance_closed off-Testnet, 503 care_vouchers_disabled on
 * Testnet unless CARE_VOUCHERS_TESTNET=enabled). It never reads the dental or veterinary flags.
 * @param {object} [env]  process.env-like
 * @param {string} network  'testnet' | 'mainnet' | ...
 */
function evaluateClinicalCareGate(env = process.env, network) {
  const door = careVouchersDoor({ network, env });
  if (door.open) return { allowed: true, code: 200, reason: 'open', wing: 'clinicalCare' };
  return closedResult({ allowed: false, code: door.status, reason: door.error }, 'clinicalCare');
}

/**
 * Dentistry door: its own flag, VERICARE_DENTAL_TESTNET, and its own source constant
 * VERICARE_CLOSED.dentalCare. It never reads CLOSED.careVouchers or CARE_VOUCHERS_TESTNET, so
 * opening Clinical Services does not open Dentistry (and the reverse).
 *   - network !== 'testnet': closed, 403 compliance_closed (every Mainnet path, no exceptions).
 *   - Testnet, VERICARE_DENTAL_TESTNET not exactly 'enabled': closed, 503 dental_care_disabled.
 *   - Testnet and VERICARE_DENTAL_TESTNET === 'enabled': open (Testnet pilot only, the same
 *     explicit-operator-flag pattern as careVouchersDoor).
 * Dental data is human PHI / HIPAA scope: every dental route must also run careGuard's
 * assertNoPhi / assertJsonOnly (re-exported below) before reading a body.
 * @param {object} [env]
 * @param {string} network
 */
function evaluateDentalCareGate(env = process.env, network) {
  if (network !== 'testnet') return closedResult(COMPLIANCE_CLOSED, 'dentalCare');
  if (!flagEnabled(env, 'VERICARE_DENTAL_TESTNET')) return closedResult({ allowed: false, code: 503, reason: 'dental_care_disabled' }, 'dentalCare');
  return { allowed: true, code: 200, reason: 'open', wing: 'dentalCare' };
}

/**
 * Care categories that belong to Dentistry: every Wave 4 category whose licensed profession is a
 * dentist (dds_dmd). Derived from the category table, not typed by hand, so a future dental
 * category cannot slip past the Dentistry door by being forgotten here.
 */
const DENTAL_CARE_CATEGORIES = Object.freeze(
  Object.entries(SERVICE_CATEGORIES).filter(([, c]) => c.professions.includes('dds_dmd')).map(([code]) => code),
);
const isDentalCareCategory = (code) => typeof code === 'string' && DENTAL_CARE_CATEGORIES.includes(code);

/**
 * BL-3: the door for ONE care category. Wave 4's careVouchersDoor guards the whole care-voucher
 * route family, and pediatric_dental_exam is one of its categories, so CARE_VOUCHERS_TESTNET=enabled
 * alone used to be enough to create, fund, attest and confirm dental vouchers. This closes that bypass:
 *   - a dental category (isDentalCareCategory) is answered by evaluateDentalCareGate ONLY, so it also
 *     needs VERICARE_DENTAL_TESTNET=enabled (403 compliance_closed off-Testnet, 503 dental_care_disabled);
 *   - any other known category is answered by evaluateClinicalCareGate (unchanged Wave 4 behavior);
 *   - an unknown or non-string category fails closed (403 compliance_closed).
 * careApi.js calls this on every route that carries a category (gateOk, block creation, config).
 * @param {string} category  a SERVICE_CATEGORIES code
 * @param {object} [env]
 * @param {string} network
 */
function evaluateCareCategoryGate(category, env = process.env, network) {
  if (typeof category !== 'string' || !Object.prototype.hasOwnProperty.call(SERVICE_CATEGORIES, category)) return closedResult(COMPLIANCE_CLOSED);
  return isDentalCareCategory(category) ? evaluateDentalCareGate(env, network) : evaluateClinicalCareGate(env, network);
}

/**
 * BL-2: counsel sign-offs the Veterinary wing needs before it can ever open on Mainnet (Chuck Norris
 * audit H-5, Q-V1 to Q-V3). They are checked by id against the readiness gate list, and they are NOT
 * yet rows in mainnetReadiness.js (adding them is audit item BL-1 and changes the published 34-gate
 * counts), so today they are all missing and the Veterinary wing is closed on Mainnet by construction.
 * When counsel work starts, add each id there as pending_signoff; the door then opens only after every
 * one is verified_testnet.
 */
const VET_COUNSEL_GATE_IDS = Object.freeze([
  'vet_irc170_charitable_gift_opinion',
  'vet_charity_solicitation_platform_review',
  'vet_state_practice_vcpr_review',
  'vet_boarding_kennel_licensing_review',
]);

/** Names of Mainnet blockers for the Veterinary wing (never values). Empty only when every one is cleared. */
function vetMainnetBlockers({ mainnetOpen = CLOSED.mainnet, gates = MAINNET_GATES } = {}) {
  const list = Array.isArray(gates) ? gates : [];
  const blockers = [];
  if (mainnetOpen !== true) blockers.push('compliance_mainnet_closed');
  // Goods readiness is judged without the vet rows: an unknown id counts as a core Goods gate, and a pending vet
  // counsel gate must block only the Veterinary wing, never Goods Mainnet.
  const goodsRows = list.filter((g) => !(g && VET_COUNSEL_GATE_IDS.includes(g.id)));
  if (evaluateMainnetReadiness({ gates: goodsRows }).ready_for_mainnet !== true) blockers.push('goods_mainnet_readiness_not_ready');
  for (const id of VET_COUNSEL_GATE_IDS) {
    const rows = list.filter((g) => g && g.id === id);
    const ok = rows.length === 1 && rows[0].status === 'verified_testnet' && rows[0].category === 'legal_compliance'
      && rows[0].blocker_for_mainnet === true && typeof rows[0].evidence === 'string' && rows[0].evidence.length > 0;
    if (!ok) blockers.push(id);
  }
  return blockers;
}

/**
 * Veterinary Services door: dedicated flag VERICARE_VET_TESTNET, closed by default. It reads
 * no vendor Testnet gate, no CARE_VOUCHERS_TESTNET, no VERICARE_DENTAL_TESTNET and no healthcare
 * counsel gate (veterinary records are about animals, so the HIPAA / human-PHI gates do not apply).
 *   - Testnet, VERICARE_VET_TESTNET not exactly 'enabled': closed, 503 veterinary_care_disabled.
 *   - Testnet and VERICARE_VET_TESTNET === 'enabled': open (Testnet pilot only).
 *   - Any other network: closed, 403 compliance_closed. It opens only on exactly 'mainnet' when ALL of
 *     these hold (BL-2, fail closed; vetMainnetBlockers names whatever is missing):
 *       1. closed.veterinaryCare === true  (VERICARE_CLOSED edited after Brianne's launch approval),
 *       2. compliance.js CLOSED.mainnet === true  (the founder opened Mainnet itself),
 *       3. evaluateMainnetReadiness().ready_for_mainnet === true  (every core Goods gate verified),
 *       4. every VET_COUNSEL_GATE_IDS gate is present and verified_testnet.
 *     Flipping the one VERICARE_CLOSED boolean is therefore never enough on its own.
 * @param {object} [env]
 * @param {string} network
 * @param {{veterinaryCare:boolean}} [closed]  the source flags; injectable for tests only
 * @param {{mainnetOpen?:boolean, gates?:object[]}} [deps]  Mainnet door and readiness gate list; injectable for tests only
 */
function evaluateVeterinaryGate(env = process.env, network, closed = VERICARE_CLOSED, deps = {}) {
  if (network === 'testnet') {
    if (!flagEnabled(env, 'VERICARE_VET_TESTNET')) return closedResult({ allowed: false, code: 503, reason: 'veterinary_care_disabled' }, 'veterinaryCare');
    return { allowed: true, code: 200, reason: 'open', wing: 'veterinaryCare' };
  }
  if (network === 'mainnet' && closed && closed.veterinaryCare === true) {
    const blockers = vetMainnetBlockers(deps);
    if (blockers.length === 0) return { allowed: true, code: 200, reason: 'open', wing: 'veterinaryCare' };
    return { ...closedResult(COMPLIANCE_CLOSED, 'veterinaryCare'), blockers };
  }
  return closedResult(COMPLIANCE_CLOSED, 'veterinaryCare');
}

module.exports = {
  VERICARE_CLOSED,
  evaluateClinicalCareGate,
  evaluateDentalCareGate,
  evaluateVeterinaryGate,
  evaluateCareCategoryGate,
  DENTAL_CARE_CATEGORIES,
  isDentalCareCategory,
  VET_COUNSEL_GATE_IDS,
  vetMainnetBlockers,
  // Zero-PHI enforcement is Wave 4's careGuard.js, reused as is.
  assertNoPhi: careGuard.assertNoPhi,
  assertJsonOnly: careGuard.assertJsonOnly,
  sendCareGuardError: careGuard.sendCareGuardError,
  CareGuardError: careGuard.CareGuardError,
};
