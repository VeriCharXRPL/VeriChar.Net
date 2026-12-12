'use strict';

/**
 * Fail-closed screening gate at gift start and at the charity-half step (M4, December 2026
 * hardening pass). Before VeriChar records a new gift or accepts the charity half that lets
 * the vendor's own engine release a gift, it checks that:
 *   1. every required public screening dataset (OFAC SDN, IRS EO BMF, Pub 78, Automatic
 *      Revocation, SAM.gov Exclusions; registryDatasets.DATASET_KEYS) is LOADED and FRESH (not older than its
 *      staleAfterDays). Stale or missing data now BLOCKS (503 screening_stale /
 *      screening_unavailable) instead of being display-only;
 *   2. the need's vendor address (re-checked at every gift start, not only at onboarding) and
 *      the donor's account (when the donor named one) are not XRP addresses on the OFAC SDN
 *      list (exact match on the official "Digital Currency Address - XRP" entries;
 *      403 vendor_screening_hit / donor_screening_hit). A hit is a screen for human review,
 *      not a legal finding (publicRegistryCheck.screenOfac);
 *   3. the need's vendor (its name as listed on the need, and its SAM.gov Unique Entity ID
 *      when one is known) is not on the SAM.gov Exclusions extract (automated daily dataset,
 *      samExclusionsSync.js; same normalized-name / UEI matching as vendorRegistryCheck;
 *      403 vendor_screening_hit with list 'sam_exclusions'). A vendor name the gate cannot
 *      screen fails closed (503 screening_unavailable).
 * Any error inside the gate fails closed (503 screening_unavailable).
 *
 * Honest limits (for counsel and the readiness checklist): the gate screens the vendor name
 * the charity listed on the need; the full name / DBA / officer / UEI screen stays at vendor
 * review (vendorRegistryCheck.js). Name screening of donors is out of scope (donors are
 * pseudonymous XRPL accounts; VeriChar collects no donor identity).
 */

const { DATASET_KEYS } = require('./registryDatasets');

function createScreeningGate({
  getStatus, screenAddresses, screenSamExclusions, now = Date.now, requiredDatasets = DATASET_KEYS,
} = {}) {
  if (typeof getStatus !== 'function' || typeof screenAddresses !== 'function') throw new Error('screening gate needs getStatus and screenAddresses');
  const samRequired = requiredDatasets.includes('sam_exclusions');
  if (samRequired && typeof screenSamExclusions !== 'function') throw new Error('screening gate needs screenSamExclusions');
  return {
    async check({ vendorAddress, vendorName = null, vendorUei = null, donorAccount = null } = {}) {
      try {
        const status = await getStatus(now());
        const datasets = Array.isArray(status && status.datasets) ? status.datasets : [];
        const byKey = new Map(datasets.map((d) => [d.key, d]));
        const missing = requiredDatasets.filter((k) => !byKey.get(k) || !byKey.get(k).loaded);
        if (missing.length) return { ok: false, status: 503, error: 'screening_unavailable', datasets: missing };
        const stale = requiredDatasets.filter((k) => byKey.get(k).state !== 'fresh');
        if (stale.length) return { ok: false, status: 503, error: 'screening_stale', datasets: stale };
        const addresses = [vendorAddress, donorAccount].filter((a) => typeof a === 'string' && a);
        const screened = await screenAddresses(addresses);
        if (!screened || screened.loaded !== true) return { ok: false, status: 503, error: 'screening_unavailable', datasets: ['ofac_sdn'] };
        const hits = new Set(screened.hits || []);
        if (hits.has(vendorAddress)) return { ok: false, status: 403, error: 'vendor_screening_hit' };
        if (donorAccount && hits.has(donorAccount)) return { ok: false, status: 403, error: 'donor_screening_hit' };
        if (samRequired) {
          if (typeof vendorName !== 'string' || !vendorName.trim()) return { ok: false, status: 503, error: 'screening_unavailable', datasets: ['sam_exclusions'] };
          const sam = await screenSamExclusions({ names: [vendorName], ueis: typeof vendorUei === 'string' && vendorUei ? [vendorUei] : [] });
          if (!sam || sam.loaded !== true) return { ok: false, status: 503, error: 'screening_unavailable', datasets: ['sam_exclusions'] };
          if ((sam.nameHits || []).length || (sam.ueiHits || []).length) return { ok: false, status: 403, error: 'vendor_screening_hit', list: 'sam_exclusions' };
        }
        return { ok: true };
      } catch {
        return { ok: false, status: 503, error: 'screening_unavailable' };
      }
    },
  };
}

/** A gate that always refuses (Mainnet without a screening database). */
function createClosedScreeningGate() {
  return { async check() { return { ok: false, status: 503, error: 'screening_unavailable' }; } };
}

/**
 * Default gate: with a database, the real registry tables; on Mainnet without one, closed;
 * on Testnet without a database (local development and the in-memory test server), off.
 */
function createDefaultScreeningGate({ env = process.env, network, getPool, getRegistryStatus, createRegistryLookup, now = Date.now } = {}) {
  const hasDb = typeof env.DATABASE_URL === 'string' && env.DATABASE_URL.trim() !== '';
  if (hasDb && typeof getPool === 'function') {
    const pool = getPool();
    const lookup = createRegistryLookup(pool);
    return createScreeningGate({
      getStatus: (nowMs) => getRegistryStatus(pool, nowMs),
      screenAddresses: (a) => lookup.screenAddresses(a),
      screenSamExclusions: (q) => lookup.screenSamExclusions(q),
      now,
    });
  }
  if (network === 'mainnet') return createClosedScreeningGate();
  return null;
}

module.exports = { createScreeningGate, createClosedScreeningGate, createDefaultScreeningGate };
