'use strict';

/**
 * Product gates. Closed in source.
 * Opening one is an edit to this file after counsel, not an environment variable.
 * A passing check is not a registration, a license, or legal advice.
 * Lab helpers used by Testnet CI are not product doors and do not call this module.
 */

const { validateDedicatedMainnetWssUrl } = require('./xrplEndpoint');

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

/**
 * Why an APPLICATION_DATA_KEY is unusable, or null when it is acceptable for Mainnet. The key must be
 * exactly 32 bytes as 64 hex characters (as applicationData.js requires) and must not look like a
 * placeholder: all one byte (incl. all zeros), a short repeating pattern, an arithmetic byte
 * sequence (00 01 02 ..., ff fe fd ...), or too few distinct bytes. The tracking encryption and
 * blind-index keys are HKDF-SHA-256 subkeys of it (shippingTracking.js deriveTrackingKeys), so
 * there are no separate tracking key variables. Never returns or logs the value.
 * @param {unknown} value
 * @returns {string | null}
 */
function applicationDataKeyProblem(value) {
  if (typeof value !== 'string' || value.trim() === '') return 'is not set';
  const hex = value.trim();
  if (!/^[a-fA-F0-9]{64}$/.test(hex)) return 'must be 32 bytes encoded as 64 hexadecimal characters';
  const bytes = Array.from(Buffer.from(hex, 'hex'));
  if (new Set(hex.toLowerCase()).size < 8) return 'looks low-entropy (too few distinct hex digits)';
  if (new Set(bytes).size < 16) return 'looks low-entropy (too few distinct bytes)';
  for (const period of [1, 2, 4, 8, 16]) {
    if (bytes.every((b, i) => b === bytes[i % period])) return 'looks low-entropy (a repeating byte pattern)';
  }
  const step = (bytes[1] - bytes[0] + 256) % 256;
  if (bytes.every((b, i) => i === 0 || (b - bytes[i - 1] + 256) % 256 === step)) return 'looks low-entropy (a sequential byte pattern)';
  return null;
}

/** DATABASE_SSL values that switch database TLS off (db clients only honour "false"; the Mainnet boot refuses all of these). */
const DATABASE_SSL_OFF_VALUES = Object.freeze(new Set(['false', '0', 'off', 'no', 'disable', 'disabled']));

/**
 * Environment problems that must stop a Mainnet boot (names and reasons only, never values).
 * Required: a strong APPLICATION_DATA_KEY, a postgres:// or postgresql:// DATABASE_URL with TLS not
 * disabled (neither DATABASE_SSL=false / 0 / off / no / disable(d) nor sslmode=disable in the URL),
 * TURNSTILE_SECRET_KEY and CARRIER_WEBHOOK_SECRET, and a dedicated Mainnet XRPL RPC
 * (XRPL_MAINNET_DEDICATED_WSS_URL, validated by xrplEndpoint.js) so Mainnet never falls back to the
 * shared public clusters; when XRPL_WS_URL is set it must be wss:, without credentials, and use the
 * dedicated endpoint's host.
 * @param {Record<string, string | undefined>} [env]
 * @returns {string[]}
 */
function mainnetBootEnvProblems(env = process.env) {
  const text = (name) => (typeof env[name] === 'string' ? env[name].trim() : '');
  const problems = [];
  const keyProblem = applicationDataKeyProblem(env.APPLICATION_DATA_KEY);
  if (keyProblem) problems.push('APPLICATION_DATA_KEY ' + keyProblem);
  const pepperProblem = applicationDataKeyProblem(env.VAULT_VERIFIER_PEPPER);
  if (pepperProblem) problems.push('VAULT_VERIFIER_PEPPER ' + pepperProblem);

  const databaseUrl = text('DATABASE_URL');
  if (databaseUrl === '') problems.push('DATABASE_URL is not set');
  else {
    let parsed = null;
    try { parsed = new URL(databaseUrl); } catch { /* reported below */ }
    if (!parsed || (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') || !parsed.hostname) {
      problems.push('DATABASE_URL must be a postgres:// or postgresql:// URL');
    } else if ((parsed.searchParams.get('sslmode') || '').toLowerCase() === 'disable') {
      problems.push('DATABASE_URL must not use sslmode=disable');
    }
  }
  if (Object.hasOwn(env, 'DATABASE_SSL') && env.DATABASE_SSL !== undefined && DATABASE_SSL_OFF_VALUES.has(text('DATABASE_SSL').toLowerCase())) {
    problems.push('DATABASE_SSL must not disable database TLS');
  }
  if (text('TURNSTILE_SECRET_KEY') === '') problems.push('TURNSTILE_SECRET_KEY is not set');
  if (text('CARRIER_WEBHOOK_SECRET') === '') problems.push('CARRIER_WEBHOOK_SECRET is not set');

  const dedicatedRaw = text('XRPL_MAINNET_DEDICATED_WSS_URL');
  const dedicated = dedicatedRaw === '' ? null : validateDedicatedMainnetWssUrl(dedicatedRaw);
  if (dedicatedRaw === '') problems.push('XRPL_MAINNET_DEDICATED_WSS_URL is not set (Mainnet needs a dedicated provider RPC, not the shared public clusters)');
  else if (!dedicated.ok) problems.push('XRPL_MAINNET_DEDICATED_WSS_URL ' + dedicated.reason);
  const wsRaw = text('XRPL_WS_URL');
  if (wsRaw !== '' && dedicated && dedicated.ok) {
    let ws = null;
    try { ws = new URL(wsRaw); } catch { /* reported below */ }
    if (!ws || ws.protocol !== 'wss:' || ws.username || ws.password || ws.hostname !== dedicated.host) {
      problems.push('XRPL_WS_URL must be wss:, without credentials, and use the XRPL_MAINNET_DEDICATED_WSS_URL host');
    }
  }
  return problems;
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
  applicationDataKeyProblem,
  mainnetBootEnvProblems,
  DATABASE_SSL_OFF_VALUES,
};
