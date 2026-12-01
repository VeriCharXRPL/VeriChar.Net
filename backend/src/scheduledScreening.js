'use strict';

/**
 * Scheduled re-screening of registered charities, vendors, and donor wallets against
 * the latest public snapshots (IRS EO BMF, IRS Pub 78, IRS Auto-Revocation, OFAC SDN,
 * SAM.gov Exclusions). Deterministic, off-chain, fail-closed, and read-only.
 *
 * Nothing is re-implemented here. Every decision comes from code that already exists:
 * - charities: publicRegistryCheck.js loadPublicRegistries / evaluatePublicRegistries
 * - vendors:   vendorRegistryCheck.js evaluateVendorRegistries (+ parseSamExclusionsCsv)
 * - donors:    publicRegistryCheck.js screenOfac (XRPL address only)
 * - credential action: credentialLifecycle.js decideCredentialAction, and the unsigned
 *   CredentialDelete from buildCredentialDeleteTx (hash-only verichar/credential-delete memo)
 * - expired escrows: escrowAutoCancel.js buildEscrowCancelTx (unsigned EscrowCancel; the
 *   XRP always returns to the escrow Owner, the donor)
 *
 * What it never does: sign, submit, accept, or hold a seed; open a product door in
 * compliance.js; issue a credential (issuance stays a reviewer decision); write names,
 * EINs, or other personal data into its report. The report carries ids the caller chose,
 * SHA-256 hashes, reason codes, public XRPL addresses of credential subjects, and
 * unsigned transactions.
 *
 * Fail-closed rules:
 * - If any required dataset is missing or unreadable, the run is `failed_closed`: nobody is
 *   reported clean and no revocation is prepared, because a broken snapshot cannot tell a
 *   real hit from a parsing error. Fix the data and re-run.
 * - A charity that is not eligible gets the same action reconcileOrganizationCredential
 *   would take (decideCredentialAction): an existing credential is revoked.
 * - A vendor with an OFAC / SAM.gov exclusion hit or invalid identity data is revoked. A
 *   vendor whose only problems are onboarding evidence that has aged out (state record,
 *   domain token, wallet proof, licenses, SAM registration) is `evidence_refresh_due`: not
 *   cleared, flagged for a reviewer, and its credential still lapses at its own
 *   Expiration (credentialLifecycle.js DEFAULT_EXPIRATION_SECONDS, 31 days).
 * - If the caller does not know whether a credential exists on the ledger, the runner
 *   assumes it does, so a revocation is always prepared for a flagged subject. Deleting a
 *   credential that is already gone simply fails on-ledger (tecNO_ENTRY) and changes nothing.
 * - OFAC and SAM.gov hits are screens for human review, not legal findings.
 */

const xrpl = require('xrpl');
const { hashCanonical } = require('./auditMemo');
const { normalizeEin } = require('./irsRegistry');
const {
  REQUIRED_DATASETS: CHARITY_DATASETS,
  loadPublicRegistries,
  evaluatePublicRegistries,
  screenOfac,
  sha256Hex,
} = require('./publicRegistryCheck');
const {
  REQUIRED_DATASETS: VENDOR_DATASETS,
  parseSamExclusionsCsv,
  evaluateVendorRegistries,
} = require('./vendorRegistryCheck');
const { buildCredentialDeleteTx, decideCredentialAction } = require('./credentialLifecycle');
const { buildEscrowCancelTx } = require('./escrowAutoCancel');
const { CREDENTIAL_TYPE } = require('./organizationCredential');

const POLICY = 'verichar/scheduled-screening/v1';
const REQUIRED_DATASETS = Object.freeze([...new Set([...CHARITY_DATASETS, ...VENDOR_DATASETS])].sort());
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_SUBJECTS = 10000;

// Vendor reasons that mean "onboarding evidence aged out or is absent", not a screening hit.
const VENDOR_EVIDENCE_REASON = /^(state_|domain_|wallet_proof_|license|sam_registration_|sam_uei_invalid$)/;
// Reasons that are a sanctions / exclusion screen: a human must review before anything is cleared.
const HUMAN_REVIEW_REASONS = Object.freeze(new Set([
  'ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match', 'sam_exclusion_name_match', 'sam_exclusion_uei_match',
]));

function isDatasetReason(reason) {
  return reason.startsWith('dataset_missing:') || reason.startsWith('dataset_invalid:');
}

function assertId(id, field) {
  if (typeof id !== 'string' || !ID_RE.test(id)) throw new Error(`${field} must match ${ID_RE}`);
}

function list(value, field) {
  if (value == null) return [];
  if (!Array.isArray(value) || value.length > MAX_SUBJECTS) throw new Error(`${field} must be an array of at most ${MAX_SUBJECTS}`);
  return value;
}

/** Credential state as the caller knows it; unknown means "assume it exists" (fail-closed). */
function credentialState(entry) {
  const c = entry?.credential;
  if (c == null || typeof c.exists !== 'boolean') return { exists: true, expired: false, known: false };
  return { exists: c.exists, expired: c.expired === true, known: true };
}

/** Validate every dataset once, before anyone is screened. */
function loadDatasets(datasets = {}) {
  const eoBmf = datasets.eoBmf;
  const records = eoBmf && typeof eoBmf === 'object' && eoBmf.records && typeof eoBmf.records === 'object'
    ? eoBmf.records : null;
  const registries = loadPublicRegistries({
    ...datasets,
    // One record per organization is looked up below; the loader validates the checksums.
    eoBmf: eoBmf == null ? undefined : { checksums: eoBmf.checksums, record: null },
  });
  const problems = [...registries.problems];
  if (eoBmf != null && !records && !problems.includes('dataset_invalid:eoBmf')) problems.push('dataset_invalid:eoBmf');
  const hashes = { ...registries.hashes };
  if (datasets.samExclusions == null) {
    problems.push('dataset_missing:samExclusions');
  } else {
    try {
      parseSamExclusionsCsv(datasets.samExclusions);
      hashes.samExclusions = sha256Hex(datasets.samExclusions);
    } catch {
      problems.push('dataset_invalid:samExclusions');
    }
  }
  if (records) hashes.eoBmfRecords = hashCanonical(records);
  return {
    registries,
    records,
    problems: [...new Set(problems)].sort(),
    hashes: Object.fromEntries(Object.entries(hashes).sort()),
  };
}

function eoBmfRecordFor(records, ein) {
  if (!records) return null;
  try {
    return records[normalizeEin(ein)] ?? null;
  } catch {
    return null;
  }
}

function revocationFor({ kind, id, subject, issuer, credentialType, report, codeHash, runAt }) {
  return {
    kind,
    id,
    subject,
    reasons: report.reasons,
    tx: buildCredentialDeleteTx({
      account: issuer,
      issuer,
      subject,
      credentialType,
      audit: {
        codeHash,
        // Same data shape reconcileOrganizationCredential hashes, plus the run context.
        data: {
          event: 'credential-delete', issuer, subject, credentialType, registries: report.auditData, screening: { policy: POLICY, runAt },
        },
      },
    }),
    signed: false,
  };
}

/**
 * Run one scheduled screening pass. Pure: same inputs give the same report and reportHash.
 * @param {object} input
 * @param {string} input.issuer            classic address of the credential issuer (multi-signed)
 * @param {string} input.codeHash          40/64-hex commit of the code that ran (RENDER_GIT_COMMIT)
 * @param {number} input.nowMs             run time, ms since Unix epoch (vendor freshness checks)
 * @param {object} input.datasets          { eoBmf: { checksums, records: { [ein]: { ein, subsectionCode } } },
 *                                           pub78, autoRevocation, ofacSdn, ofacAlt, ofacSdnComments, samExclusions }
 * @param {object[]} [input.charities]     [{ id, ein, legalName, xrplAddress, credential?: { exists, expired } }]
 * @param {object[]} [input.vendors]       [{ id, legalName, ein, payoutAddress, tier, dbaNames?, officerNames?,
 *                                           samRegistration?, stateRegistration?, domainProof?, walletProof?, licenses?,
 *                                           credential?: { exists, expired } }]
 * @param {object[]} [input.donorWallets]  [{ id, address }]
 * @param {object[]} [input.expiredEscrows] [{ escrowId, owner, offerSequence, cancelAfter }], the `expired`
 *                                           list from escrowAutoCancel.findExpiredEscrows
 * @param {string} [input.sweepSubmitter]  any classic address that will submit the EscrowCancel payloads
 */
function runScheduledScreening(input = {}) {
  const {
    issuer, codeHash, nowMs, datasets = {}, credentialType = CREDENTIAL_TYPE, sweepSubmitter,
  } = input;
  if (typeof issuer !== 'string' || !xrpl.isValidClassicAddress(issuer)) throw new Error('issuer must be a classic XRPL address');
  if (typeof codeHash !== 'string' || !/^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(codeHash)) {
    throw new Error('codeHash must be a 40- or 64-character hexadecimal commit hash');
  }
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('nowMs must be a millisecond timestamp');
  const charities = list(input.charities, 'charities');
  const vendors = list(input.vendors, 'vendors');
  const donorWallets = list(input.donorWallets, 'donorWallets');
  const expiredEscrows = list(input.expiredEscrows, 'expiredEscrows');
  const ids = new Set();
  for (const [kind, entries] of [['charity', charities], ['vendor', vendors], ['donor', donorWallets]]) {
    for (const entry of entries) {
      assertId(entry?.id, `${kind}.id`);
      const key = `${kind}:${entry.id}`;
      if (ids.has(key)) throw new Error(`duplicate ${kind} id ${entry.id}`);
      ids.add(key);
    }
  }

  const runAt = new Date(nowMs).toISOString();
  const loaded = loadDatasets(datasets);
  const failedClosed = loaded.problems.length > 0;
  const results = [];
  const revocations = [];

  for (const c of charities) {
    const state = credentialState(c);
    if (failedClosed) {
      results.push({ kind: 'charity', id: c.id, eligible: false, action: 'unscreened', reasons: loaded.problems, credentialStateKnown: state.known });
      continue;
    }
    const report = evaluatePublicRegistries({
      ein: c.ein,
      legalName: c.legalName,
      xrplAddress: c.xrplAddress,
      datasets: { ...loaded.registries, eoBmf: { checksums: loaded.registries.eoBmf.checksums, record: eoBmfRecordFor(loaded.records, c.ein) } },
    });
    const decision = decideCredentialAction(state, report);
    const validSubject = typeof c.xrplAddress === 'string' && xrpl.isValidClassicAddress(c.xrplAddress);
    let action = 'none';
    if (decision === 'revoke') action = validSubject ? 'revoke' : 'review_invalid_subject';
    else if (decision === 'issue' || decision === 'renew') action = 'reviewer_renewal_due';
    else if (!report.eligible) action = 'flagged_no_credential';
    results.push({
      kind: 'charity',
      id: c.id,
      eligible: report.eligible,
      action,
      reasons: report.reasons,
      humanReview: report.reasons.some((r) => HUMAN_REVIEW_REASONS.has(r)),
      subjectHash: report.auditData.subjectHash,
      reportHash: hashCanonical(report.auditData),
      credentialStateKnown: state.known,
    });
    if (action === 'revoke') {
      revocations.push(revocationFor({
        kind: 'charity', id: c.id, subject: c.xrplAddress, issuer, credentialType, report, codeHash, runAt,
      }));
    }
  }

  for (const v of vendors) {
    const state = credentialState(v);
    if (failedClosed) {
      results.push({ kind: 'vendor', id: v.id, eligible: false, action: 'unscreened', reasons: loaded.problems, credentialStateKnown: state.known });
      continue;
    }
    const report = evaluateVendorRegistries({
      legalName: v.legalName,
      dbaNames: v.dbaNames,
      officerNames: v.officerNames,
      ein: v.ein,
      payoutAddress: v.payoutAddress,
      tier: v.tier,
      stateRegistration: v.stateRegistration,
      samRegistration: v.samRegistration,
      domainProof: v.domainProof,
      walletProof: v.walletProof,
      licenses: v.licenses,
      datasets: {
        ofacSdn: datasets.ofacSdn, ofacAlt: datasets.ofacAlt, ofacSdnComments: datasets.ofacSdnComments, samExclusions: datasets.samExclusions,
      },
      nowMs,
    });
    const evidenceOnly = !report.eligible && report.reasons.every((r) => VENDOR_EVIDENCE_REASON.test(r));
    const decision = evidenceOnly ? 'noop' : decideCredentialAction(state, report);
    const validSubject = typeof v.payoutAddress === 'string' && xrpl.isValidClassicAddress(v.payoutAddress);
    let action = 'none';
    if (evidenceOnly) action = 'evidence_refresh_due';
    else if (decision === 'revoke') action = validSubject ? 'revoke' : 'review_invalid_subject';
    else if (decision === 'issue' || decision === 'renew') action = 'reviewer_renewal_due';
    else if (!report.eligible) action = 'flagged_no_credential';
    results.push({
      kind: 'vendor',
      id: v.id,
      eligible: report.eligible,
      action,
      reasons: report.reasons,
      humanReview: report.reasons.some((r) => HUMAN_REVIEW_REASONS.has(r)),
      subjectHash: report.auditData.subjectHash,
      reportHash: hashCanonical(report.auditData),
      credentialStateKnown: state.known,
    });
    if (action === 'revoke') {
      revocations.push(revocationFor({
        kind: 'vendor', id: v.id, subject: v.payoutAddress, issuer, credentialType, report, codeHash, runAt,
      }));
    }
  }

  for (const d of donorWallets) {
    const valid = typeof d.address === 'string' && xrpl.isValidClassicAddress(d.address);
    if (failedClosed || !valid) {
      results.push({
        kind: 'donor', id: d.id, eligible: false, action: failedClosed ? 'unscreened' : 'review_invalid_subject',
        reasons: failedClosed ? loaded.problems : ['invalid_xrpl_address'],
      });
      continue;
    }
    const hit = screenOfac(loaded.registries.ofac, { xrplAddresses: [d.address] });
    const reasons = hit.xrplAddressMatches.length ? ['ofac_sdn_xrpl_address_match'] : [];
    results.push({
      kind: 'donor',
      id: d.id,
      eligible: reasons.length === 0,
      // Donors hold no VeriChar credential; a hit is for human review before any gift is accepted.
      action: reasons.length ? 'human_review' : 'none',
      reasons,
      humanReview: reasons.length > 0,
      walletHash: sha256Hex(d.address),
    });
  }

  // Permissionless donor refunds for escrows already past CancelAfter (never signed here).
  const escrowCancels = [];
  if (expiredEscrows.length) {
    if (typeof sweepSubmitter !== 'string' || !xrpl.isValidClassicAddress(sweepSubmitter)) {
      throw new Error('sweepSubmitter must be a classic XRPL address when expiredEscrows are given');
    }
    for (const e of expiredEscrows) {
      escrowCancels.push({
        escrowId: e.escrowId ?? null,
        owner: e.owner,
        offerSequence: e.offerSequence,
        tx: buildEscrowCancelTx({
          account: sweepSubmitter,
          owner: e.owner,
          offerSequence: e.offerSequence,
          // Same data shape escrowAutoCancel.sweepExpiredEscrows hashes into its memo.
          audit: {
            codeHash,
            data: {
              cancelAfter: e.cancelAfter ?? null, escrowId: e.escrowId ?? null, offerSequence: e.offerSequence, owner: e.owner,
            },
          },
        }),
        signed: false,
      });
    }
  }

  const count = (kind) => {
    const rows = results.filter((r) => r.kind === kind);
    return {
      screened: failedClosed ? 0 : rows.length,
      eligible: rows.filter((r) => r.eligible).length,
      flagged: rows.filter((r) => !r.eligible).length,
    };
  };
  const anyFlagged = results.some((r) => !r.eligible);
  const report = {
    policy: POLICY,
    network: 'testnet',
    mode: 'report_only',
    runAt,
    codeHash: codeHash.toLowerCase(),
    issuer,
    status: failedClosed ? 'failed_closed' : anyFlagged ? 'flagged' : 'clean',
    datasets: loaded.hashes,
    requiredDatasets: REQUIRED_DATASETS,
    datasetProblems: loaded.problems,
    counts: {
      charities: count('charity'),
      vendors: count('vendor'),
      donorWallets: count('donor'),
      humanReview: results.filter((r) => r.humanReview).length,
      revocationsPrepared: revocations.length,
      escrowCancelsPrepared: escrowCancels.length,
    },
    results,
    revocations,
    escrowCancels,
    signing: 'none: every transaction in this report is unsigned; VeriChar holds no seed and submits nothing',
    note: 'A screen of dated public snapshots for human review, not an IRS determination or a legal sanctions clearance.',
  };
  return { ...report, reportHash: hashCanonical(report) };
}

/** Exit code for a cron wrapper: 0 clean, 2 flagged (needs review), 1 failed closed. */
function exitCodeFor(report) {
  if (report?.status === 'clean') return 0;
  if (report?.status === 'flagged') return 2;
  return 1;
}

module.exports = {
  POLICY,
  REQUIRED_DATASETS,
  HUMAN_REVIEW_REASONS,
  runScheduledScreening,
  exitCodeFor,
};
