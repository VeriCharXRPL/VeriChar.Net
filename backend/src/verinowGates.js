'use strict';

/**
 * VeriNow (VeriChar Emergency Relief branch) feature gate. Net-new module; not wired into
 * server.js, api.js or compliance.js yet (see verinow/VERINOW_PLAN.md section 4.6 for the wire-up hooks).
 * Mirrors backend/src/vericareGates.js (VeriCare's dedicated Veterinary door) with the
 * VeriNow parameters swapped in:
 *   - Closed in source: VERINOW_CLOSED is frozen and emergencyRelief is false. Opening VeriNow is an
 *     edit to this file after Brianne's launch approval, never an environment variable alone.
 *   - On Testnet VeriNow is closed (503 verinow_disabled) unless the operator explicitly sets its own
 *     dedicated flag VERINOW_TESTNET to exactly 'enabled' (a Testnet pilot).
 *   - It reads no vendor Testnet gate, no Care Vouchers flag and no VeriCare flag.
 *   - Any other network is closed, 403 compliance_closed. On exactly 'mainnet' it opens only when ALL of
 *     these hold (fail closed; verinowMainnetBlockers names whatever is missing):
 *       1. closed.emergencyRelief === true  (VERINOW_CLOSED edited after Brianne's launch approval),
 *       2. compliance.js CLOSED.mainnet === true  (the founder opened Mainnet itself),
 *       3. evaluateMainnetReadiness().ready_for_mainnet === true  (every core Goods gate verified),
 *       4. every VERINOW_COUNSEL_GATE_IDS gate is present and verified_testnet.
 *     Flipping the one VERINOW_CLOSED boolean is therefore never enough on its own.
 *
 * Result shape: { allowed, code, reason, wing }
 *   allowed  true only when VeriNow is open
 *   code     HTTP status to answer when closed: 403 (compliance_closed) or 503 (verinow_disabled)
 *            (200 when allowed)
 *   reason   'compliance_closed', 'verinow_disabled', or 'open'
 */

const { CLOSED } = require('./compliance');
const { MAINNET_GATES, evaluateMainnetReadiness } = require('./mainnetReadiness');

/** Closed in source. Independent of every other VeriChar, vendor and VeriCare flag. */
const VERINOW_CLOSED = Object.freeze({
  emergencyRelief: false,
});

const COMPLIANCE_CLOSED = Object.freeze({ allowed: false, code: 403, reason: 'compliance_closed' });

const flagEnabled = (env, name) => String((env && env[name]) || '').trim() === 'enabled';

function closedResult(base) {
  return { ...base, wing: 'emergencyRelief' };
}

/**
 * Counsel sign-offs VeriNow needs before it can ever open on Mainnet. They are checked by id against
 * the readiness gate list and are NOT yet rows in mainnetReadiness.js, so today they are all missing
 * and VeriNow is closed on Mainnet by construction. When counsel work starts, add each id there as
 * pending_signoff; the door then opens only after every one is verified_testnet.
 */
const VERINOW_COUNSEL_GATE_IDS = Object.freeze([
  'verinow_public_official_applicant_authority_review',
  'verinow_government_applicant_verification_review',
  'verinow_disaster_relief_charity_solicitation_review',
  'verinow_irc170_relief_gift_opinion',
]);

/** Names of Mainnet blockers for VeriNow (never values). Empty only when every one is cleared. */
function verinowMainnetBlockers({ mainnetOpen = CLOSED.mainnet, gates = MAINNET_GATES } = {}) {
  const list = Array.isArray(gates) ? gates : [];
  const blockers = [];
  if (mainnetOpen !== true) blockers.push('compliance_mainnet_closed');
  // Goods readiness is judged without the VeriNow rows: an unknown id counts as a core Goods gate, and a
  // pending VeriNow counsel gate must block only VeriNow, never Goods Mainnet.
  const goodsRows = list.filter((g) => !(g && VERINOW_COUNSEL_GATE_IDS.includes(g.id)));
  if (evaluateMainnetReadiness({ gates: goodsRows }).ready_for_mainnet !== true) blockers.push('goods_mainnet_readiness_not_ready');
  for (const id of VERINOW_COUNSEL_GATE_IDS) {
    const rows = list.filter((g) => g && g.id === id);
    const ok = rows.length === 1 && rows[0].status === 'verified_testnet' && rows[0].category === 'legal_compliance'
      && rows[0].blocker_for_mainnet === true && typeof rows[0].evidence === 'string' && rows[0].evidence.length > 0;
    if (!ok) blockers.push(id);
  }
  return blockers;
}

/**
 * VeriNow Emergency Relief door: dedicated flag VERINOW_TESTNET, closed by default.
 * @param {object} [env]  process.env-like
 * @param {string} network  'testnet' | 'mainnet' | ...
 * @param {{emergencyRelief:boolean}} [closed]  the source flags; injectable for tests only
 * @param {{mainnetOpen?:boolean, gates?:object[]}} [deps]  Mainnet door and readiness gate list; injectable for tests only
 */
function evaluateVeriNowGate(env = process.env, network, closed = VERINOW_CLOSED, deps = {}) {
  if (network === 'testnet') {
    if (!flagEnabled(env, 'VERINOW_TESTNET')) return closedResult({ allowed: false, code: 503, reason: 'verinow_disabled' });
    return { allowed: true, code: 200, reason: 'open', wing: 'emergencyRelief' };
  }
  if (network === 'mainnet' && closed && closed.emergencyRelief === true) {
    const blockers = verinowMainnetBlockers(deps);
    if (blockers.length === 0) return { allowed: true, code: 200, reason: 'open', wing: 'emergencyRelief' };
    return { ...closedResult(COMPLIANCE_CLOSED), blockers };
  }
  return closedResult(COMPLIANCE_CLOSED);
}

module.exports = {
  VERINOW_CLOSED,
  VERINOW_COUNSEL_GATE_IDS,
  verinowMainnetBlockers,
  evaluateVeriNowGate,
};
