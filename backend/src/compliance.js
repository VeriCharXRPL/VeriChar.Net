'use strict';

/**
 * Product gates. Closed in source.
 * Opening one is an edit to this file after counsel, not an environment variable.
 * A passing check is not a registration, a license, or legal advice.
 * Lab helpers used by Testnet CI are not product doors and do not call this module.
 */

const CLOSED = Object.freeze({
  acceptDonation: false,
  markCharityVerified: false,
  issueTaxReceipt: false,
  submitLedgerTransaction: false,
  mainnet: false,
  // Phase 2 care vouchers (Licensed Medical Professionals portal). Closed for production /
  // Mainnet in source until every counsel gate in mainnetReadiness.js (CARE_COUNSEL_GATE_IDS)
  // is signed off; opening it is an edit to this file, never an environment variable.
  careVouchers: false,
});

/**
 * Care-voucher service categories that stay closed in source on EVERY network, Testnet
 * included (spec §1.4.2: behavioral health is "Sensitive — disabled by default"; enable only
 * after counsel sign-off on state_health_privacy_opinion and aks_ekra_stark_opinion).
 * Opening one is an edit to this file after counsel, not an environment variable.
 */
const CARE_CATEGORY_DOORS = Object.freeze({
  behavioral_health_session: false,
});

/**
 * Where the care-voucher routes stand. Fail closed:
 *   - Mainnet (or any network that is not exactly 'testnet'): closed, 403 compliance_closed
 *     (CLOSED.careVouchers is false in source).
 *   - Testnet: closed (503 care_vouchers_disabled) unless the operator explicitly sets
 *     CARE_VOUCHERS_TESTNET=enabled for a Testnet MVP pilot.
 * @returns {{ open: boolean, status?: number, error?: string }}
 */
function careVouchersDoor({ network, env = process.env } = {}) {
  if (network !== 'testnet') return { open: false, status: 403, error: 'compliance_closed' };
  if (String(env.CARE_VOUCHERS_TESTNET || '').trim() !== 'enabled') return { open: false, status: 503, error: 'care_vouchers_disabled' };
  return { open: true };
}

class ComplianceClosed extends Error {
  constructor(action) {
    super(`COMPLIANCE: ${action} is closed.`);
    this.name = 'ComplianceClosed';
    this.code = 'compliance_closed';
    this.action = action;
  }
}

function assertClosed(action) {
  // Both branches throw. Setting a flag to true does not open the door.
  if (CLOSED[action] !== false) {
    throw new ComplianceClosed(action);
  }
  throw new ComplianceClosed(action);
}

function assertMayAcceptDonation() {
  assertClosed('acceptDonation');
}

function assertMayMarkCharityVerified() {
  assertClosed('markCharityVerified');
}

function assertMayIssueTaxReceipt() {
  assertClosed('issueTaxReceipt');
}

function assertMaySubmitLedgerTransaction() {
  assertClosed('submitLedgerTransaction');
}

function assertMainnetClosed() {
  assertClosed('mainnet');
}

/** Production / Mainnet care vouchers: always throws (counsel gates first). */
function assertMayOperateCareVouchers() {
  assertClosed('careVouchers');
}

module.exports = {
  CLOSED,
  ComplianceClosed,
  assertMayAcceptDonation,
  assertMayMarkCharityVerified,
  assertMayIssueTaxReceipt,
  assertMaySubmitLedgerTransaction,
  assertMainnetClosed,
  CARE_CATEGORY_DOORS,
  careVouchersDoor,
  assertMayOperateCareVouchers,
};
