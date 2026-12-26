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
    async check({ vendorAddress, vendorName = null, vendorUei = null, donorAccount = null, addressOnly = false } = {}) {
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
        // addressOnly: the caller has no name to screen (a local vendor profile save with no
        // known name). Datasets and the OFAC address screen above still apply; the SAM.gov name
        // screen is skipped only when no name was given. Without addressOnly a missing name
        // still fails closed.
        if (samRequired && !(addressOnly === true && !(typeof vendorName === 'string' && vendorName.trim()) && !(typeof vendorUei === 'string' && vendorUei))) {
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

/**
 * Fail-closed CARE screening gate (Phase 2 care vouchers, spec §2.4 / A7). Run at care-block
 * listing, gift start, the clinician's redemption and attestation, the charity's confirmation,
 * and again at the charity-half step (the M4 place). Order, first refusal wins:
 *   1. datasets: every registry dataset (DATASET_KEYS) AND the HHS-OIG LEIE must be loaded and
 *      fresh: 503 screening_unavailable / screening_stale (datasets: [...]);
 *   2. OFAC SDN address screen of the clinician payee (and donor, when named):
 *      403 clinician_screening_hit (list 'ofac_sdn') / donor_screening_hit;
 *   3. OFAC SDN name screen and SAM.gov Exclusions name screen of the clinician's legal and
 *      display names: a name-only match is a screen for human review: 403
 *      clinician_screening_review (list 'ofac_sdn' | 'sam_exclusions');
 *   4. LEIE: exact non-zero NPI => 403 clinician_screening_hit (list 'leie'); normalized name
 *      or business name in the same STATE => 403 clinician_screening_review (list 'leie') until
 *      a reviewer clears it for the current LEIE file;
 *   5. CMS NPPES v2.1 (checkNppes): unreachable => 503 screening_unavailable (['nppes']);
 *      inactive / mismatched => 403 clinician_npi_inactive (reason);
 *   6. primary-source state license (checkLicense): 503 when missing / stale, 403
 *      clinician_license_expired / clinician_license_inactive.
 * Any error inside the gate answers 503 screening_unavailable. The goods gate above is unchanged.
 */
function createCareScreeningGate({
  getStatus, getLeieStatus, screenAddresses, screenOfacNames, screenSamExclusions, screenLeie,
  checkNppes, checkLicense, leieReviewCleared = async () => false, now = Date.now, requiredDatasets = DATASET_KEYS,
} = {}) {
  for (const [name, fn] of Object.entries({ getStatus, getLeieStatus, screenAddresses, screenOfacNames, screenSamExclusions, screenLeie, checkNppes, checkLicense })) {
    if (typeof fn !== 'function') throw new Error('care screening gate needs ' + name);
  }
  const refuse = (status, error, extra = {}) => ({ ok: false, status, error, ...extra });
  return {
    async check({ clinician, serviceState, category = null, donorAccount = null } = {}) {
      try {
        if (!clinician || typeof clinician.payeeAddress !== 'string') return refuse(503, 'screening_unavailable');
        const nowMs = now();
        const status = await getStatus(nowMs);
        const leie = await getLeieStatus(nowMs);
        const datasets = [...(Array.isArray(status && status.datasets) ? status.datasets : []), leie || { key: 'leie', loaded: false }];
        const byKey = new Map(datasets.map((d) => [d.key, d]));
        const required = [...requiredDatasets, 'leie'];
        const missing = required.filter((k) => !byKey.get(k) || !byKey.get(k).loaded);
        if (missing.length) return refuse(503, 'screening_unavailable', { datasets: missing });
        const stale = required.filter((k) => byKey.get(k).state !== 'fresh');
        if (stale.length) return refuse(503, 'screening_stale', { datasets: stale });

        const addresses = [clinician.payeeAddress, donorAccount].filter((a) => typeof a === 'string' && a);
        const screened = await screenAddresses(addresses);
        if (!screened || screened.loaded !== true) return refuse(503, 'screening_unavailable', { datasets: ['ofac_sdn'] });
        const hits = new Set(screened.hits || []);
        if (hits.has(clinician.payeeAddress)) return refuse(403, 'clinician_screening_hit', { list: 'ofac_sdn' });
        if (donorAccount && hits.has(donorAccount)) return refuse(403, 'donor_screening_hit');

        const names = [clinician.legalName, clinician.displayName].filter((n) => typeof n === 'string' && n.trim());
        if (!names.length) return refuse(503, 'screening_unavailable', { datasets: ['ofac_sdn'] });
        const ofacNames = await screenOfacNames(names);
        if (!ofacNames || ofacNames.loaded !== true) return refuse(503, 'screening_unavailable', { datasets: ['ofac_sdn'] });
        if ((ofacNames.nameHits || []).length) return refuse(403, 'clinician_screening_review', { list: 'ofac_sdn' });
        const sam = await screenSamExclusions({ names, ueis: [] });
        if (!sam || sam.loaded !== true) return refuse(503, 'screening_unavailable', { datasets: ['sam_exclusions'] });
        if ((sam.nameHits || []).length || (sam.ueiHits || []).length) return refuse(403, 'clinician_screening_review', { list: 'sam_exclusions' });

        const leieHit = await screenLeie({ npi: clinician.npi, names, state: clinician.practiceState });
        if (!leieHit || leieHit.loaded !== true) return refuse(503, 'screening_unavailable', { datasets: ['leie'] });
        if (leieHit.npiHit) return refuse(403, 'clinician_screening_hit', { list: 'leie' });
        if (leieHit.nameHit && !(await leieReviewCleared(clinician, leieHit.syncId))) return refuse(403, 'clinician_screening_review', { list: 'leie' });

        const nppes = await checkNppes(clinician, { category, serviceState });
        if (!nppes || nppes.outcome === 'unavailable') return refuse(503, 'screening_unavailable', { datasets: ['nppes'] });
        if (nppes.outcome !== 'clear') return refuse(403, 'clinician_npi_inactive', { reason: nppes.reason || 'npi_not_verified' });

        if (typeof serviceState !== 'string' || !serviceState) return refuse(503, 'screening_unavailable', { datasets: ['state_license'] });
        const license = await checkLicense(clinician, { state: serviceState, category });
        if (!license || license.ok !== true) {
          return refuse((license && license.status) || 503, (license && license.error) || 'screening_unavailable', license && license.datasets ? { datasets: license.datasets } : {});
        }
        return { ok: true };
      } catch {
        return refuse(503, 'screening_unavailable');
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

module.exports = { createScreeningGate, createCareScreeningGate, createClosedScreeningGate, createDefaultScreeningGate };
