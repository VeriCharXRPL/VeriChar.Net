'use strict';

/**
 * Screen one charity application, or re-screen every verified charity, against the IRS
 * and OFAC snapshots kept in Postgres (registryDatasets.js). Decisions come only from
 * publicRegistryCheck.evaluatePublicRegistries.
 *
 * Re-screening never deletes anything and never changes an application's status. A
 * verified charity with a reason the reviewer has not already accepted is flagged:
 * flagged charities drop out of the public directory and public needs and cannot list
 * or edit needs until the reviewer clears the flag or changes the status.
 *
 * Fail-closed: if any dataset is missing, the run is `failed_closed` and no flag is
 * raised or cleared, because a missing snapshot cannot tell a real hit from no data.
 * Recorded per screen: reason codes, check results, dataset hashes, and a report hash.
 * No EIN, name, or contact data is written into the trail.
 */

const { hashCanonical } = require('./auditMemo');
const { NETWORK } = require('./config');
const { decryptPrivateData } = require('./applicationData');
const { isTestnetSandboxEin, sandboxScreeningDetails } = require('./testnetSandboxEin');
const { evaluatePublicRegistries } = require('./publicRegistryCheck');
const { toClassicAddress } = require('./charityPortal');

const SYSTEM_REVIEWER = 'system:rescreen';

/**
 * @returns {Promise<{ details: object, eoBmfRecord: object|null }>}
 */
async function screenCharity(options) {
  const { privateData, lookup } = options;
  // Omitted network: the server's active network. A passed network (even undefined) is used exactly.
  const network = Object.hasOwn(options, 'network') ? options.network : NETWORK;
  // Testnet-only sandbox EIN: passes the automatic registry checks on Testnet only.
  if (isTestnetSandboxEin(privateData.taxId, network)) {
    return { eoBmfRecord: null, details: sandboxScreeningDetails() };
  }
  let registries;
  let eoBmfRecord = null;
  try {
    ({ registries, eoBmfRecord } = await lookup.forEin(privateData.taxId));
  } catch (error) {
    if (error?.message !== 'invalid_ein') throw error;
    registries = undefined;
  }
  const account = toClassicAddress(privateData.xrplAccount) || privateData.xrplAccount || null;
  const report = registries
    ? evaluatePublicRegistries({
      ein: privateData.taxId, legalName: privateData.organizationName, xrplAddress: account, datasets: registries,
    })
    : { eligible: false, reasons: ['invalid_ein'], checks: {}, datasetHashes: {}, auditData: { reasons: ['invalid_ein'] } };
  const datasetProblems = report.reasons.filter((r) => r.startsWith('dataset_'));
  return {
    eoBmfRecord,
    details: {
      policy: 'verichar/public-registries/v1',
      eligible: report.eligible,
      reasons: report.reasons,
      datasetProblems,
      checks: report.checks,
      datasetHashes: report.datasetHashes,
      subjectHash: report.auditData.subjectHash || null,
      reportHash: hashCanonical(report.auditData),
    },
  };
}

/** Reasons that are new relative to what the reviewer accepted. */
function unacceptedReasons(reasons, accepted) {
  const ok = new Set(Array.isArray(accepted) ? accepted : []);
  return reasons.filter((r) => !ok.has(r));
}

/**
 * Re-screen every verified charity. Returns a summary with counts only.
 */
async function rescreenVerifiedCharities({
  reviewStore, lookup, dataKey, now = Date.now, trigger = 'reviewer', reviewerId = SYSTEM_REVIEWER,
}) {
  const runAt = now();
  const charities = await reviewStore.listVerifiedCharities();
  const counts = { screened: 0, clean: 0, flaggedNew: 0, alreadyFlagged: 0, failedClosed: 0, errors: 0 };
  const problems = new Set();
  for (const row of charities) {
    let privateData;
    try {
      privateData = decryptPrivateData(row, dataKey);
    } catch {
      counts.errors += 1;
      continue;
    }
    const { details } = await screenCharity({ privateData, lookup });
    counts.screened += 1;
    await reviewStore.addEvent(row.id, { eventType: 'screening', details: { ...details, trigger }, reviewerId });
    if (details.datasetProblems.length) {
      counts.failedClosed += 1;
      details.datasetProblems.forEach((p) => problems.add(p));
      continue;
    }
    const state = await reviewStore.getReviewState(row.id);
    const fresh = unacceptedReasons(details.reasons, state?.acceptedReasons);
    if (!fresh.length) {
      counts.clean += 1;
      continue;
    }
    if (state?.flaggedAt) {
      counts.alreadyFlagged += 1;
      continue;
    }
    if (await reviewStore.raiseFlag(row.id, fresh, runAt)) {
      counts.flaggedNew += 1;
      await reviewStore.addEvent(row.id, {
        eventType: 'flag_raised', details: { reasons: fresh, reportHash: details.reportHash, trigger }, reviewerId,
      });
    }
  }
  const status = problems.size ? 'failed_closed' : (counts.flaggedNew || counts.alreadyFlagged ? 'flagged' : 'clean');
  const run = {
    trigger, status, runAt: new Date(runAt).toISOString(), counts, datasetProblems: [...problems].sort(),
  };
  await reviewStore.recordRescreenRun(run);
  return run;
}

module.exports = { SYSTEM_REVIEWER, screenCharity, rescreenVerifiedCharities, unacceptedReasons };
