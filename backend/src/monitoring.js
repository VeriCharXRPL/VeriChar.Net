'use strict';

/**
 * Read-only operational health for GET /v1/monitoring/status (and any uptime monitor).
 *
 * Checks, each bounded so the endpoint stays fast:
 * - api:      this process is answering.
 * - network:  the configured XRPL network is Testnet (mainnetReadiness.js guardrails).
 * - database: when DATABASE_URL is set, a `SELECT 1` through applicationStore.ping().
 * - xrpl:     the Testnet WebSocket answers server_info within the timeout. The result is
 *             cached briefly so a public endpoint cannot be used to open many connections.
 * - config:   which production settings are present, as booleans ONLY. A value, a length,
 *             or a prefix of a secret is never read into the response.
 *
 * `status` is `ok` only when every required check passes; otherwise `degraded` and the API
 * answers 503 so an external monitor alerts. Nothing here writes, signs, or opens a
 * product door. Distinct from monitor.js, which watches XRPL account transactions.
 */

const { evaluateMainnetReadiness } = require('./mainnetReadiness');
const { getApplicationDataKey } = require('./applicationData');

const POLICY = 'verichar/monitoring/v1';
const DEFAULT_TIMEOUT_MS = 2500;
const XRPL_CACHE_MS = 30_000;

function present(env, name) {
  return typeof env[name] === 'string' && env[name].trim().length > 0;
}

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('timeout')), ms);
  });
  return Promise.race([Promise.resolve().then(() => promise), timeout]).finally(() => clearTimeout(timer));
}

/** True when the setting parses to a non-empty JSON array ("[]" counts as not configured). */
function nonEmptyJsonArray(env, name) {
  if (!present(env, name)) return false;
  try {
    const parsed = JSON.parse(env[name]);
    return Array.isArray(parsed) && parsed.length > 0;
  } catch {
    return false;
  }
}

/** Boolean presence (and key-format validity) only. Never returns a value. */
function configPresence(env = process.env) {
  let applicationDataKeyValid = false;
  if (present(env, 'APPLICATION_DATA_KEY')) {
    try { getApplicationDataKey(env.APPLICATION_DATA_KEY); applicationDataKeyValid = true; } catch { applicationDataKeyValid = false; }
  }
  return {
    database_url: present(env, 'DATABASE_URL'),
    application_data_key: present(env, 'APPLICATION_DATA_KEY'),
    application_data_key_valid: applicationDataKeyValid,
    turnstile_secret_key: present(env, 'TURNSTILE_SECRET_KEY'),
    api_tokens: nonEmptyJsonArray(env, 'API_TOKENS_JSON'),
    vendor_oracle_registry: nonEmptyJsonArray(env, 'VENDOR_ORACLE_REGISTRY_JSON'),
    vendor_pod_trusted_receivers: nonEmptyJsonArray(env, 'VENDOR_POD_TRUSTED_RECEIVERS_JSON'),
  };
}

async function probeDatabase({ env, applicationStore, timeoutMs }) {
  if (!present(env, 'DATABASE_URL')) return { status: 'not_configured' };
  if (!applicationStore || typeof applicationStore.ping !== 'function') return { status: 'unavailable' };
  const started = Date.now();
  try {
    const ok = await withTimeout(applicationStore.ping(), timeoutMs);
    return ok === true ? { status: 'ok', latency_ms: Date.now() - started } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** One server_info round trip on a fresh Testnet client, closed afterwards. */
async function probeXrplOnce({ openTestnetClient, timeoutMs }) {
  const started = Date.now();
  let client;
  let settled = false;
  const close = async (c) => {
    try {
      if (c?.isConnected?.()) await c.disconnect();
    } catch {
      // Closing failed; the probe result already stands.
    }
  };
  try {
    const result = await withTimeout((async () => {
      client = await openTestnetClient();
      // A connection that only opens after the timeout is closed at once.
      if (settled) { await close(client); throw new Error('timeout'); }
      const response = await client.request({ command: 'server_info' });
      const info = response?.result?.info || {};
      const seq = info.validated_ledger?.seq;
      return {
        status: Number.isSafeInteger(seq) ? 'ok' : 'unavailable',
        validated_ledger: Number.isSafeInteger(seq) ? seq : null,
        server_state: typeof info.server_state === 'string' ? info.server_state : null,
      };
    })(), timeoutMs);
    return { ...result, latency_ms: Date.now() - started };
  } catch {
    return { status: 'unavailable', validated_ledger: null, server_state: null };
  } finally {
    settled = true;
    await close(client);
  }
}

/** Cache the XRPL probe so repeated public requests reuse one recent result. */
function createXrplProbe({ openTestnetClient, timeoutMs = DEFAULT_TIMEOUT_MS, cacheMs = XRPL_CACHE_MS, now = Date.now } = {}) {
  let cached = null;
  let inflight = null;
  return async function probe() {
    if (cached && now() - cached.at < cacheMs) return { ...cached.value, cached: true };
    if (!inflight) {
      inflight = probeXrplOnce({ openTestnetClient, timeoutMs }).then((value) => {
        cached = { at: now(), value };
        inflight = null;
        return value;
      });
    }
    return { ...(await inflight), cached: false };
  };
}

/**
 * @param {{ env?: object, applicationStore?: object, xrplProbe?: Function|null,
 *   skipXrpl?: boolean, timeoutMs?: number, now?: Function, codeHash?: string }} [opts]
 * @returns {Promise<{ httpStatus: number, body: object }>}
 */
async function evaluateOperationalStatus({
  env = process.env,
  applicationStore,
  xrplProbe = null,
  skipXrpl = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  now = Date.now,
  codeHash = env.RENDER_GIT_COMMIT,
} = {}) {
  const readiness = evaluateMainnetReadiness();
  const config = configPresence(env);
  const [database, xrpl] = await Promise.all([
    probeDatabase({ env, applicationStore, timeoutMs }),
    skipXrpl || !xrplProbe ? Promise.resolve({ status: 'skipped' }) : xrplProbe(),
  ]);

  const network = readiness.active_network;
  const degradedBy = [];
  if (network !== 'testnet') degradedBy.push('network_not_testnet');
  if (database.status !== 'ok') degradedBy.push(`database_${database.status}`);
  if (xrpl.status === 'unavailable') degradedBy.push('xrpl_testnet_unavailable');
  if (!config.application_data_key_valid) degradedBy.push('application_data_key_missing_or_invalid');
  if (!config.turnstile_secret_key) degradedBy.push('turnstile_secret_key_missing');

  const warnings = [];
  if (!config.vendor_oracle_registry) warnings.push('vendor_oracle_registry_empty: Tier 1 releases fail closed');
  if (!config.vendor_pod_trusted_receivers) warnings.push('vendor_pod_trusted_receivers_empty: Tier 2 releases fail closed');
  if (!config.api_tokens) warnings.push('api_tokens_not_configured: tenant and reviewer routes refuse every request');
  if (!readiness.ready_for_mainnet) {
    warnings.push(`mainnet_not_ready: ${readiness.summary.pending_signoff} readiness gates pending sign-off`);
  }

  const status = degradedBy.length === 0 ? 'ok' : 'degraded';
  const version = typeof codeHash === 'string' && /^[a-fA-F0-9]{7,64}$/.test(codeHash) ? codeHash.slice(0, 7).toLowerCase() : null;
  return {
    httpStatus: status === 'ok' ? 200 : 503,
    body: {
      policy: POLICY,
      status,
      checked_at: new Date(now()).toISOString(),
      code_version: version,
      degraded_by: degradedBy,
      checks: {
        api: { status: 'ok' },
        network: { status: network === 'testnet' ? 'ok' : 'unavailable', active_network: network },
        database,
        xrpl_testnet: xrpl,
      },
      config,
      guardrails: { ...readiness.guardrails, ready_for_mainnet: readiness.ready_for_mainnet, mainnet_enabled: readiness.mainnet_enabled },
      warnings,
    },
  };
}

module.exports = {
  POLICY,
  DEFAULT_TIMEOUT_MS,
  XRPL_CACHE_MS,
  configPresence,
  createXrplProbe,
  evaluateOperationalStatus,
};
