'use strict';

/**
 * VeriChar backend config.
 *
 * ONE fail-closed network switch. NETWORK is "testnet" (the default) or "mainnet".
 *   - An unset NETWORK is testnet. Any other value (typos, "devnet", "main") refuses to start.
 *   - "mainnet" refuses to start unless MAINNET_ENABLED=true is also set. That flag is the
 *     explicit sign-off switch and must stay unset until every gate in mainnetReadiness.js
 *     is signed off. Mainnet is closed by default.
 *   - XRPL_WS_URL must be wss: and on the allowlist of the ACTIVE network only. A Testnet
 *     process never accepts a Mainnet host and the reverse.
 * The explorer URL, Xaman force_network and the network label all come from NETWORK_CONFIG,
 * so they cannot disagree with the host allowlist.
 * Hosts: https://xrpl.org/docs/tutorials/public-servers
 * Xaman force_network: https://docs.xaman.dev/concepts/payloads-sign-requests
 */
require('dotenv').config();

const NETWORKS = Object.freeze({
  testnet: Object.freeze({
    name: 'testnet',
    label: 'XRPL Testnet',
    xamanNetwork: 'TESTNET',
    networkId: 1,
    explorer: 'https://testnet.xrpl.org/',
    defaultWsUrl: 'wss://s.altnet.rippletest.net:51233',
    hosts: Object.freeze([
      's.altnet.rippletest.net',
      'clio.altnet.rippletest.net',
      'testnet.honeycluster.io',
      'testnet.xrpl-labs.com',
    ]),
  }),
  mainnet: Object.freeze({
    name: 'mainnet',
    label: 'XRPL Mainnet',
    xamanNetwork: 'MAINNET',
    networkId: 0,
    explorer: 'https://livenet.xrpl.org/',
    defaultWsUrl: 'wss://xrplcluster.com',
    hosts: Object.freeze(['xrplcluster.com', 's1.ripple.com', 's2.ripple.com']),
  }),
});

/**
 * Resolve the active network from an environment. Pure (tests pass their own env).
 * @param {Record<string, string | undefined>} env
 * @returns {typeof NETWORKS.testnet}
 */
function resolveNetwork(env = process.env) {
  const raw = env.NETWORK === undefined || env.NETWORK === '' ? 'testnet' : env.NETWORK;
  if (!Object.hasOwn(NETWORKS, raw)) {
    throw new Error(`SECURITY: NETWORK must be "testnet" or "mainnet" (got ${JSON.stringify(raw)}). Refusing to start.`);
  }
  if (raw === 'mainnet' && env.MAINNET_ENABLED !== 'true') {
    throw new Error('SECURITY: Mainnet is closed. NETWORK=mainnet needs MAINNET_ENABLED=true after every readiness gate is signed off. Refusing to start.');
  }
  return NETWORKS[raw];
}

const NETWORK_CONFIG = resolveNetwork();
const NETWORK = NETWORK_CONFIG.name;

/** Hostnames of the Testnet allowlist (kept for older callers). */
const ALLOWED_TESTNET_HOSTS = new Set(NETWORKS.testnet.hosts);

/**
 * Require wss: and a hostname exactly on the allowlist of one network.
 * @param {string} urlString
 * @param {'testnet' | 'mainnet'} [network] defaults to the active network
 * @returns {string} the validated URL
 */
function assertNetworkUrl(urlString, network = NETWORK) {
  const spec = Object.hasOwn(NETWORKS, network) ? NETWORKS[network] : null;
  if (!spec) throw new Error('SECURITY: unknown network. Refusing to start.');
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error(
      'SECURITY: XRPL_WS_URL is not a valid URL. Refusing to start.'
    );
  }

  if (parsed.protocol !== 'wss:') {
    throw new Error(
      'SECURITY: XRPL_WS_URL must use wss:. Refusing to start.'
    );
  }

  if (!spec.hosts.includes(parsed.hostname)) {
    throw new Error(
      `SECURITY: XRPL_WS_URL hostname is not an allowed ${spec.name === 'testnet' ? 'Testnet' : 'Mainnet'} host. Refusing to start.`
    );
  }

  return urlString;
}

/** Testnet-only check (the allowlist of the Testnet network, whatever NETWORK says). */
function assertTestnetUrl(urlString) {
  return assertNetworkUrl(urlString, 'testnet');
}

const XRPL_WS_URL = assertNetworkUrl(
  process.env.XRPL_WS_URL || NETWORK_CONFIG.defaultWsUrl
);

const API_SCOPES = new Set([
  'tenant:read',
  'ledger:read',
  'applications:review',
]);

function readApiTokens(value = process.env.API_TOKENS_JSON || '[]') {
  let records;
  try {
    records = JSON.parse(value);
  } catch {
    throw new Error('SECURITY: API_TOKENS_JSON must be valid JSON.');
  }

  if (!Array.isArray(records)) {
    throw new Error('SECURITY: API_TOKENS_JSON must be a JSON array.');
  }

  const hashes = new Set();
  return records.map((record) => {
    if (
      !record
      || typeof record.keyHash !== 'string'
      || !/^[a-fA-F0-9]{64}$/.test(record.keyHash)
      || typeof record.tenantId !== 'string'
      || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(record.tenantId)
      || !Array.isArray(record.scopes)
      || record.scopes.some((scope) => !API_SCOPES.has(scope))
    ) {
      throw new Error(
        'SECURITY: API_TOKENS_JSON entries need a SHA-256 keyHash, tenantId, and supported scopes.'
      );
    }

    const keyHash = record.keyHash.toLowerCase();
    if (hashes.has(keyHash)) {
      throw new Error('SECURITY: API_TOKENS_JSON contains a duplicate keyHash.');
    }
    hashes.add(keyHash);

    return {
      keyHash,
      tenantId: record.tenantId,
      scopes: [...new Set(record.scopes)],
    };
  });
}

function readApiCorsOrigins(value = process.env.API_CORS_ORIGINS || '[]') {
  let origins;
  try {
    origins = JSON.parse(value);
  } catch {
    throw new Error('SECURITY: API_CORS_ORIGINS must be valid JSON.');
  }

  if (!Array.isArray(origins)) {
    throw new Error('SECURITY: API_CORS_ORIGINS must be a JSON array.');
  }

  const seen = new Set();
  return origins.map((origin) => {
    if (typeof origin !== 'string') {
      throw new Error('SECURITY: API_CORS_ORIGINS entries must be exact origins.');
    }

    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new Error('SECURITY: API_CORS_ORIGINS contains an invalid origin.');
    }

    const isLocalHttp = parsed.protocol === 'http:'
      && ['localhost', '127.0.0.1'].includes(parsed.hostname);
    if (
      parsed.origin !== origin
      || (parsed.protocol !== 'https:' && !isLocalHttp)
      || parsed.username
      || parsed.password
    ) {
      throw new Error(
        'SECURITY: API_CORS_ORIGINS entries must be HTTPS origins (HTTP is allowed only for localhost development).'
      );
    }

    if (seen.has(origin)) {
      throw new Error('SECURITY: API_CORS_ORIGINS contains a duplicate origin.');
    }
    seen.add(origin);
    return origin;
  });
}

const API_TOKENS = readApiTokens();
const API_CORS_ORIGINS = readApiCorsOrigins();

module.exports = {
  NETWORK,
  NETWORK_CONFIG,
  NETWORKS,
  resolveNetwork,
  XRPL_WS_URL,
  assertNetworkUrl,
  assertTestnetUrl,
  ALLOWED_TESTNET_HOSTS,
  API_TOKENS,
  API_SCOPES,
  readApiTokens,
  API_CORS_ORIGINS,
  readApiCorsOrigins,
};
