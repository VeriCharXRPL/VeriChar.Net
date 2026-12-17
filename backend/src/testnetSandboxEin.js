'use strict';

/**
 * Testnet-only sandbox EIN for reviewer demos (for example "VeriChar Testnet Demo Charity").
 *
 * On XRPL Testnet only, EIN 99-0000001 is treated as passing the four automatic registry
 * checks (IRS EO BMF, IRS Publication 78, IRS auto-revocation, OFAC SDN), even when those
 * datasets are not loaded. The wallet-ownership proof and the six manual reviewer checks
 * still apply unchanged.
 *
 * Fail closed: the sandbox applies only when the network is exactly the string 'testnet'.
 * On 'mainnet', any other value, or undefined, there is zero sandbox treatment.
 */

const { NETWORK } = require('./config');

const TESTNET_SANDBOX_EIN = '990000001';
const TESTNET_SANDBOX_NOTE = 'Testnet-only sandbox EIN 99-0000001 (disabled on Mainnet)';

function normalizeEinOrNull(ein) {
  if (typeof ein !== 'string') return null;
  const normalized = ein.trim().replace(/-/g, '');
  return /^\d{9}$/.test(normalized) ? normalized : null;
}

/**
 * True only on Testnet and only for the one sandbox EIN. The network must be passed explicitly
 * (server code passes the validated NETWORK); anything other than exactly 'testnet', including
 * undefined, fails closed.
 */
function isTestnetSandboxEin(ein, network) {
  return network === 'testnet' && normalizeEinOrNull(ein) === TESTNET_SANDBOX_EIN;
}

/** Screening details recorded for the sandbox EIN on Testnet (same shape as screenCharity). */
function sandboxScreeningDetails() {
  return {
    policy: 'verichar/public-registries/v1',
    eligible: true,
    reasons: [],
    datasetProblems: [],
    checks: {
      eoBmf: { found: true, subsectionCode: '03', sandbox: true },
      pub78: { listed: true, deductibilityStatus: null, sandbox: true },
      autoRevocation: { listed: false, activeRevocations: 0, sandbox: true },
      ofacSdn: { nameMatches: [], xrplAddressMatches: [], sandbox: true },
    },
    datasetHashes: {},
    subjectHash: null,
    reportHash: null,
    sandbox: true,
    sandboxNote: TESTNET_SANDBOX_NOTE,
  };
}

module.exports = {
  TESTNET_SANDBOX_EIN,
  TESTNET_SANDBOX_NOTE,
  isTestnetSandboxEin,
  sandboxScreeningDetails,
};
