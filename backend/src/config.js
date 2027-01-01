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
 *   - Mainnet only: an operator may add ONE dedicated provider endpoint with
 *     XRPL_MAINNET_DEDICATED_WSS_URL (strict wss:, no credentials, no localhost / private / link-local
 *     / unspecified IP, no Testnet / Devnet / Altnet host; see xrplEndpoint.js). Its host joins the
 *     Mainnet allowlist and it becomes the default XRPL_WS_URL. An invalid value refuses to start on
 *     Mainnet; on Testnet the variable is ignored, so it can never loosen a Testnet check.
 * The explorer URL, Xaman force_network and the network label all come from NETWORK_CONFIG,
 * so they cannot disagree with the host allowlist.
 * Hosts: https://xrpl.org/docs/tutorials/public-servers
 * Xaman force_network: https://docs.xaman.dev/concepts/payloads-sign-requests
 */
require('dotenv').config();

const { validateDedicatedMainnetWssUrl, assertDedicatedMainnetWssUrl } = require('./xrplEndpoint');

const NETWORKS = Object.freeze({
  testnet: Object.freeze({
    name: 'testnet',
    label: 'XRPL Testnet',
    xamanNetwork: 'TESTNET',
    networkId: 1,
    explorer: 'https://testnet.xrpl.org/',
    defaultWsUrl: 'wss://s.altnet.rippletest.net:51233',
    defaultRpcUrl: 'https://s.altnet.rippletest.net:51234',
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
    defaultRpcUrl: 'https://xrplcluster.com',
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

/**
 * The validated dedicated Mainnet endpoint from an environment, or null when unset (or when the
 * network is not Mainnet: the variable is ignored there). Throws SECURITY on an invalid value.
 * @param {Record<string, string | undefined>} env
 * @param {'testnet' | 'mainnet'} [network]
 * @returns {{ url: string, host: string } | null}
 */
function readDedicatedMainnetEndpoint(env = process.env, network = resolveNetwork(env).name) {
  if (network !== 'mainnet') return null;
  const raw = typeof env.XRPL_MAINNET_DEDICATED_WSS_URL === 'string' ? env.XRPL_MAINNET_DEDICATED_WSS_URL.trim() : '';
  if (raw === '') return null;
  const { url, host } = assertDedicatedMainnetWssUrl(raw);
  return { url, host };
}

const NETWORK_CONFIG = resolveNetwork();
const NETWORK = NETWORK_CONFIG.name;
/** Dedicated Mainnet RPC when configured and valid on a Mainnet process; otherwise null. */
const XRPL_MAINNET_DEDICATED = readDedicatedMainnetEndpoint(process.env, NETWORK);

/** Hostnames of the Testnet allowlist (kept for older callers). */
const ALLOWED_TESTNET_HOSTS = new Set(NETWORKS.testnet.hosts);

/**
 * Require wss: and a hostname exactly on the allowlist of one network.
 * @param {string} urlString
 * @param {'testnet' | 'mainnet'} [network] defaults to the active network
 * @param {{ host: string } | null} [dedicated] extra allowed Mainnet host from readDedicatedMainnetEndpoint (never used for Testnet)
 * @returns {string} the validated URL
 */
function assertNetworkUrl(urlString, network = NETWORK, dedicated = network === 'mainnet' ? XRPL_MAINNET_DEDICATED : null) {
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

  const dedicatedHost = spec.name === 'mainnet' && dedicated && typeof dedicated.host === 'string' ? dedicated.host : null;
  if (!spec.hosts.includes(parsed.hostname) && parsed.hostname !== dedicatedHost) {
    throw new Error(
      `SECURITY: XRPL_WS_URL hostname is not an allowed ${spec.name === 'testnet' ? 'Testnet' : 'Mainnet'} host. Refusing to start.`
    );
  }

  return urlString;
}

/**
 * Require https:, no embedded credentials, and a hostname on the allowlist of one network
 * for XRPL JSON-RPC requests (XRPL_RPC_URL).
 */
function assertNetworkRpcUrl(urlString, network = NETWORK, dedicated = network === 'mainnet' ? XRPL_MAINNET_DEDICATED : null) {
  const spec = Object.hasOwn(NETWORKS, network) ? NETWORKS[network] : null;
  if (!spec) throw new Error('SECURITY: unknown network. Refusing to start.');
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error('SECURITY: XRPL_RPC_URL is not a valid URL. Refusing to start.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('SECURITY: XRPL_RPC_URL must use https:. Refusing to start.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('SECURITY: XRPL_RPC_URL must not embed credentials. Refusing to start.');
  }
  const dedicatedHost = spec.name === 'mainnet' && dedicated && typeof dedicated.host === 'string' ? dedicated.host : null;
  if (!spec.hosts.includes(parsed.hostname) && parsed.hostname !== dedicatedHost) {
    throw new Error(
      `SECURITY: XRPL_RPC_URL hostname is not an allowed ${spec.name === 'testnet' ? 'Testnet' : 'Mainnet'} host. Refusing to start.`
    );
  }
  return urlString;
}

function resolveXrplRpcUrl(env = process.env) {
  const spec = resolveNetwork(env);
  const dedicated = readDedicatedMainnetEndpoint(env, spec.name);
  const raw = typeof env.XRPL_RPC_URL === 'string' && env.XRPL_RPC_URL.trim() ? env.XRPL_RPC_URL.trim() : spec.defaultRpcUrl;
  return assertNetworkRpcUrl(raw, spec.name, dedicated);
}

/** Testnet-only check (the allowlist of the Testnet network, whatever NETWORK says). */
function assertTestnetUrl(urlString) {
  return assertNetworkUrl(urlString, 'testnet');
}

/**
 * The XRPL WebSocket URL an environment resolves to: XRPL_WS_URL when set, else the dedicated
 * Mainnet endpoint when configured, else the network default. Validated against the allowlist.
 * @param {Record<string, string | undefined>} env
 */
function resolveXrplWsUrl(env = process.env) {
  const spec = resolveNetwork(env);
  const dedicated = readDedicatedMainnetEndpoint(env, spec.name);
  return assertNetworkUrl(env.XRPL_WS_URL || (dedicated ? dedicated.url : spec.defaultWsUrl), spec.name, dedicated);
}

const XRPL_WS_URL = assertNetworkUrl(
  process.env.XRPL_WS_URL || (XRPL_MAINNET_DEDICATED ? XRPL_MAINNET_DEDICATED.url : NETWORK_CONFIG.defaultWsUrl)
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

/**
 * Post-quantum ML-KEM-768 release-key enforcement. Fail-closed on both networks:
 * - Mainnet and Testnet ALWAYS require hybrid ML-KEM-768 + P-256 release keys for new
 *   registrations and new gifts; setting REQUIRE_POST_QUANTUM=false refuses to start.
 * - Gifts already locked to classical keys are not affected: their release and refund
 *   paths never check this setting, so they still release or refund after CancelAfter.
 * Any value other than unset, "true" or "false" refuses to start.
 */
function resolveRequirePostQuantum(env = process.env, network = resolveNetwork(env).name) {
  const raw = env.REQUIRE_POST_QUANTUM === undefined ? '' : String(env.REQUIRE_POST_QUANTUM).trim();
  if (raw !== '' && raw !== 'true' && raw !== 'false') {
    throw new Error(`SECURITY: REQUIRE_POST_QUANTUM must be "true" or "false" (got ${JSON.stringify(raw)}). Refusing to start.`);
  }
  if (raw === 'false') {
    const label = network === 'mainnet' ? 'Mainnet' : 'Testnet';
    throw new Error(`SECURITY: REQUIRE_POST_QUANTUM cannot be disabled on ${label}. Refusing to start.`);
  }
  return true;
}

const REQUIRE_POST_QUANTUM = resolveRequirePostQuantum(process.env, NETWORK);
const API_TOKENS = readApiTokens();
const API_CORS_ORIGINS = readApiCorsOrigins();

module.exports = {
  NETWORK,
  NETWORK_CONFIG,
  NETWORKS,
  resolveNetwork,
  XRPL_WS_URL,
  XRPL_MAINNET_DEDICATED,
  readDedicatedMainnetEndpoint,
  resolveXrplWsUrl,
  validateDedicatedMainnetWssUrl,
  assertNetworkUrl,
  assertNetworkRpcUrl,
  resolveXrplRpcUrl,
  assertTestnetUrl,
  ALLOWED_TESTNET_HOSTS,
  REQUIRE_POST_QUANTUM,
  resolveRequirePostQuantum,
  API_TOKENS,
  API_SCOPES,
  readApiTokens,
  API_CORS_ORIGINS,
  readApiCorsOrigins,
};
