'use strict';

/**
 * Per-network amendment capabilities.
 *
 * Asks the connected server which amendments are enabled on its latest ledger with the
 * public `feature` method, and caches the answer per network for a short time (TTL).
 * Anything unknown fails closed: if the server cannot be reached, answers with an error,
 * or does not list the amendment, isEnabled() resolves to false.
 *
 * https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/server-info-methods/feature
 * https://xrpl.org/resources/known-amendments
 */

const { NETWORK } = require('./config');

const DEFAULT_TTL_MS = 5 * 60 * 1000;

/**
 * Amendment name -> enabled, from a `feature` response. Servers return the map either as
 * result.features or directly under result. An amendment counts as enabled only when it is
 * enabled on the ledger and the answering server supports it.
 * @returns {Map<string, boolean>|null} null when the response is not a feature map
 */
function parseFeatureResponse(response) {
  const result = response && response.result;
  if (!result || typeof result !== 'object' || (result.status && result.status !== 'success')) return null;
  const features = result.features && typeof result.features === 'object' ? result.features : result;
  const byName = new Map();
  for (const [id, entry] of Object.entries(features)) {
    if (!/^[0-9A-F]{64}$/i.test(id) || !entry || typeof entry !== 'object') continue;
    if (typeof entry.name !== 'string' || typeof entry.enabled !== 'boolean') continue;
    byName.set(entry.name, entry.enabled === true && entry.supported !== false);
  }
  return byName.size ? byName : null;
}

/**
 * @param {{ request: (req: object) => Promise<object> }} client connected XRPL client
 * @param {{ network?: string, ttlMs?: number, now?: () => number }} [options]
 */
function createAmendmentCapabilities(client, { network = NETWORK, ttlMs = DEFAULT_TTL_MS, now = Date.now } = {}) {
  if (!client || typeof client.request !== 'function') throw new Error('an XRPL client is required');
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error('ttlMs must be a positive number');
  let cached = null; // { at, byName }
  let pending = null;

  async function load() {
    if (cached && now() - cached.at < ttlMs) return cached.byName;
    if (!pending) {
      pending = Promise.resolve()
        .then(() => client.request({ command: 'feature' }))
        .then((response) => {
          const byName = parseFeatureResponse(response);
          // A failed read is not cached, so the next call asks again; until then it fails closed.
          cached = byName ? { at: now(), byName } : null;
          return byName;
        })
        .catch(() => { cached = null; return null; })
        .finally(() => { pending = null; });
    }
    return pending;
  }

  /** True only when the amendment is known and enabled on this network. */
  async function isEnabled(name) {
    if (typeof name !== 'string' || name === '') return false;
    const byName = await load();
    return Boolean(byName && byName.get(name) === true);
  }

  function clear() { cached = null; }

  return { network, isEnabled, clear };
}

module.exports = { DEFAULT_TTL_MS, parseFeatureResponse, createAmendmentCapabilities };
