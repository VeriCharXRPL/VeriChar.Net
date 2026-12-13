'use strict';

/**
 * Mainnet readiness gate. Fail-closed, read-only, and honest.
 *
 * Every gate VeriChar must clear before Mainnet can even be considered is listed here
 * with its evidence. A gate is either `verified_testnet` (built and proven on XRPL
 * Testnet, with the test that proves it) or `pending_signoff` (needs a legal, audit,
 * oracle-partner, operational, or founder sign-off that code cannot give itself).
 *
 * `ready_for_mainnet` is true only if every gate is well-formed and `verified_testnet`.
 * Even then this module opens nothing: config.js still accepts only Testnet hosts,
 * compliance.js still refuses `mainnet`, and the API still answers Mainnet paths with
 * 404 `network_unavailable`. Turning Mainnet on is a reviewed source change by the
 * founder after every sign-off, never an environment variable or an API call.
 * Plain-English version for charities, vendors, and auditors: MAINNET_READINESS.md.
 */

const { XRPL_WS_URL, ALLOWED_TESTNET_HOSTS } = require('./config');
const { CLOSED } = require('./compliance');

const STATUSES = Object.freeze(['verified_testnet', 'pending_signoff']);
const CATEGORIES = Object.freeze(['technical_xrpl', 'security_audit', 'legal_compliance', 'operational_oracle']);

const gate = (id, category, title, status, evidence) => Object.freeze({
  id, category, title, status, blocker_for_mainnet: true, evidence,
});

const MAINNET_GATES = Object.freeze([
  // Technical / XRPL — built and proven on live XRPL Testnet.
  gate('testnet_e2e_escrow', 'technical_xrpl',
    'Conditional escrow end to end on Testnet (EscrowCreate, EscrowFinish, EscrowCancel) with hash-only verichar/* audit memos',
    'verified_testnet',
    'backend/tests/escrow_test.js; backend/tests/audit_memo_testnet_test.js (live Testnet, memos re-read with the tx method)'),
  gate('multisig_2of2_disable_master', 'technical_xrpl',
    'Own-oracle release (Plan v8; gate id kept for history): no release account and no multisig. The donor device seals the fulfillment; its key is split 2-of-2 to the need\'s vendor key and the charity\'s device-bound key; one half alone opens nothing; EscrowFinish is submitted by the vendor only after delivery proof and charity confirmation. (The earlier 2-of-2 SignerListSet + asfDisableMaster release account remains tested in multisig.js but is not the release path.)',
    'verified_testnet',
    'backend/src/releaseKit.js, releaseEngine.js; backend/tests/donor_testnet_test.js (live Testnet: automatic EscrowFinish), releaseKit_test.js, releaseEngine_test.js'),
  gate('zero_custody_fulfillment', 'technical_xrpl',
    'Zero-custody fulfillment sealing: AES-256-GCM bound to the escrow, sealing key split 2-of-2 over GF(256); VeriChar never holds the fulfillment',
    'verified_testnet',
    'backend/src/fulfillmentCustody.js; backend/tests/multisig_custody_testnet_test.js'),
  gate('deposit_auth_preauth', 'technical_xrpl',
    'DepositAuth plus credential-based DepositPreauth and Permissioned Domain gating',
    'verified_testnet',
    'backend/src/depositGating.js; backend/tests/core_gating_testnet_test.js'),
  gate('permissionless_escrow_cancel', 'technical_xrpl',
    'Permissionless third-party EscrowCancel after CancelAfter returns XRP to the donor',
    'verified_testnet',
    'backend/src/escrowAutoCancel.js; backend/tests/core_gating_testnet_test.js'),
  gate('two_tier_vendor_verification', 'technical_xrpl',
    'Two-tier vendor verification: Tier 1 registered-oracle attestations (two roles) and Tier 2 vendor-signed, charity-countersigned proof of delivery, feeding a fail-closed EscrowFinish gate',
    'verified_testnet',
    'backend/src/vendorVerification.js; backend/tests/vendorVerification_test.js (live Testnet EscrowCreate, Tier 2 verification, EscrowFinish with a verichar/vendor-pod-verified memo)'),
  gate('zero_signing_seed_endpoints', 'technical_xrpl',
    'No API endpoint accepts or returns a signing seed; ledger writes are prepared unsigned or refused (POST /v1/networks/testnet/credentials answers 405)',
    'verified_testnet',
    'backend/src/api.js; backend/tests/api_test.js; backend/tests/vendorVerification_test.js'),

  // Security & audit.
  gate('independent_security_audit', 'security_audit',
    'Independent security audit of the protocol design and code (escrow, custody, multisig, vendor verification)',
    'pending_signoff', 'Not started; no auditor has been engaged. Audit scope packet prepared for an auditor: SECURITY_AUDIT_SCOPE.md (file-by-file map, non-custodial invariants, threat model). Requires an independent auditor\'s written report and remediation of findings.'),
  gate('key_ceremony_signer_custody', 'security_audit',
    'Key ceremony and hardware (HSM) or equivalent custody for every oracle and multisig signer key, none held by VeriChar',
    'pending_signoff', 'Not started; no ceremony has been performed. Protocol drafted in KEY_CEREMONY_PROTOCOL.md (witnessed HSM / hardware-wallet generation, SignerListSet 2-of-2, AccountSet asfDisableMaster, public-key verification, witness log). Signer-list drift is checked by evaluateOracleAccountHealth in backend/src/monitoring.js. Requires a documented, witnessed key ceremony with each independent signer.'),
  gate('penetration_test', 'security_audit',
    'External penetration test of verichar.net and api.verichar.net',
    'pending_signoff', 'Not started; no tester has been engaged. Pentest readiness built: security headers, per-IP rate limiting (429 rate_limited), and a JSON depth cap (400 invalid_json_depth) in backend/src/securityHeaders.js, tested in backend/tests/mainnetHardening_test.js; rules of engagement in SECURITY_AUDIT_SCOPE.md. Requires a third-party test report and fixes.'),
  gate('incident_response_runbook', 'security_audit',
    'Incident response and revocation runbook (oracle key compromise, credential revocation, signer-list rotation, disclosure)',
    'pending_signoff', 'Drafted in INCIDENT_RESPONSE_RUNBOOK.md. A tabletop walkthrough of sections 0-6 was recorded on 1 December 2026 in OPS_DRILL_EVIDENCE_2026-12-01.md. Still requires an independent review and reviewer sign-off. Scenario E (external monitor acknowledgment) cannot be completed until an external uptime monitor and on-call owner exist. This tabletop does not close the gate.'),

  // Legal & compliance.
  gate('non_custodial_legal_opinion', 'legal_compliance',
    'Written legal opinion on money-transmitter status and the non-custodial design',
    'pending_signoff', 'Not obtained. Requires counsel\'s written opinion.'),
  gate('charity_verification_signoff', 'legal_compliance',
    '501(c)(3) verification process sign-off (IRS public-registry checks and reviewer process)',
    'pending_signoff', 'Not obtained. Requires counsel or tax-adviser sign-off; reviewer status is not an IRS determination.'),
  gate('sanctions_screening', 'legal_compliance',
    'OFAC / sanctions screening of donor, charity, and vendor wallets on a documented schedule',
    'pending_signoff', 'Re-screening runner built (backend/src/scheduledScreening.js, npm run screening:run; tests in backend/tests/scheduledScreening_test.js), report-only. Automated OFAC SDN download from the official Treasury exports with SHA-256 provenance and fail-closed checks: backend/src/ofacDatasetSync.js (--sync-ofac / OFAC_SDN_SYNC_URL in backend/src/runScreeningCron.js; tests in backend/tests/mainnetHardening_test.js). Combined cadence runner: backend/src/runOpsCadence.js (npm run ops:cadence). Live official Treasury sync exercised 1 December 2026 and recorded in OPS_DRILL_EVIDENCE_2026-12-01.md. Render Cron Job command and cadence documented in INCIDENT_RESPONSE_RUNBOOK.md. IRS (EO BMF, Pub 78, Automatic Revocation) and SAM.gov Exclusions downloads are automated into Postgres with SHA-256 provenance (backend/src/registryDatasets.js, backend/src/samExclusionsSync.js; npm run registry:sync, npm run sam:sync; SAM.gov needs SAM_GOV_API_KEY), and the fail-closed gift-start / charity-half gate (backend/src/screeningGate.js) requires all five fresh and screens the vendor against OFAC SDN and SAM.gov Exclusions. Not yet scheduled in production: still requires the live Render Cron Job, a production SAM.gov API key, and counsel review of the cadence.'),
  gate('privacy_review', 'legal_compliance',
    'Privacy review (GDPR / CCPA): data map, retention, notices; confirm nothing personal goes on-chain',
    'pending_signoff', 'Not obtained; no counsel has reviewed it. Data map drafted for counsel: PRIVACY_DATA_MAP.md (every Postgres table, AES-256-GCM encryption with APPLICATION_DATA_KEY, hash-only verichar/* memos, sub-processors, retention, DSAR procedure). Requires a privacy review by counsel.'),

  // Phase 2 care vouchers (Licensed Medical Professionals portal): licensed-counsel sign-offs
  // from /workspace/verichar-medical-portal-security-legal-spec.md §5.3. Each fails closed
  // (pending_signoff) and compliance.js keeps CLOSED.careVouchers false until all are verified.
  gate('hipaa_non_ba_opinion', 'legal_compliance',
    'Care vouchers: HIPAA opinion that VeriChar is neither a covered entity nor a business associate (zero-PHI voucher design, SSA 1179 not relied on, FTC Health Breach Notification Rule)',
    'pending_signoff', 'Not obtained. Code guardrails built (Testnet): zero-PHI schema and 3-layer PHI rejection in backend/src/careGuard.js and backend/migrations/017_medical_care_vouchers.sql. Requires healthcare-privacy counsel\'s written opinion.'),
  gate('state_health_privacy_opinion', 'legal_compliance',
    'Care vouchers: state consumer-health-data review (WA My Health My Data Act RCW 19.373, CA CMIA, similar laws; sensitive categories such as behavioral health)',
    'pending_signoff', 'Not obtained. Behavioral health stays closed in source (compliance.js CARE_CATEGORY_DOORS); care routes refuse photos, uploads and location. Requires healthcare-privacy counsel.'),
  gate('aks_ekra_stark_opinion', 'legal_compliance',
    'Care vouchers: Anti-Kickback Statute, beneficiary-inducement CMP, EKRA, and Stark review, including the final category list and per-category caps',
    'pending_signoff', 'Not obtained. Closed category enum and Testnet placeholder ceilings in backend/src/careVouchers.js and migration 017 (care_voucher_blocks_category_ceiling); 0% fee; mandatory no-other-payer certification. Requires healthcare-regulatory counsel.'),
  gate('cpom_fee_splitting_survey', 'legal_compliance',
    'Care vouchers: corporate practice of medicine and fee-splitting survey for launch states',
    'pending_signoff', 'Not obtained. VeriChar takes 0% and sets no clinical rules or prices. Requires a state-by-state counsel survey.'),
  gate('irc170_care_voucher_opinion', 'legal_compliance',
    'Care vouchers: IRC 170 charitable-class / anti-earmarking design, donor-to-clinician escrow at charity direction, conditional-gift timing, acknowledgment wording',
    'pending_signoff', 'Not obtained. Capacity blocks are funded before any beneficiary is chosen; the charity assigns vouchers offline; related-party gifts are refused. Requires exempt-organization tax counsel.'),
  gate('charity_solicitation_platform_review', 'legal_compliance',
    'Care vouchers: state charitable-solicitation and fundraising-platform review (for example IL 225 ILCS 460, CA Gov. Code 12599.9)',
    'pending_signoff', 'Not obtained. Requires nonprofit-regulation counsel.'),
  gate('offramp_partner_msb_review', 'legal_compliance',
    'Care vouchers: off-ramp partner licensing review (bank_offramp default is the clinician\'s own licensed provider; no VeriChar revenue share)',
    'pending_signoff', 'Not obtained. VeriChar holds no funds, fiat or keys; the payout preference changes nothing on the ledger. Requires fintech / MSB counsel.'),
  gate('tax_info_reporting_opinion', 'legal_compliance',
    'Care vouchers: information-reporting opinion (1099-NEC / 1099-K / 1099-DA) for clinician service income paid by donor escrows',
    'pending_signoff', 'Not obtained. VeriChar issues no tax forms (compliance.js issueTaxReceipt closed). Requires tax counsel.'),
  gate('clinician_credentialing_policy', 'legal_compliance',
    'Care vouchers: clinician credentialing policy (state-board primary-source lookups, aggregator equivalence, LEIE name-match review, record retention)',
    'pending_signoff', 'Not obtained. Fail-closed screening built (Testnet): HHS-OIG LEIE, CMS NPPES API v2.1, primary-source license expiry, OFAC, SAM.gov in backend/src/screeningGate.js createCareScreeningGate and backend/src/careScreening.js. Requires healthcare-compliance counsel sign-off.'),
  gate('care_terms_privacy_copy', 'legal_compliance',
    'Care vouchers: final privacy and terms copy, the fixed clinician attestation text (no double billing, no related party), and the charity beneficiary-criteria template',
    'pending_signoff', 'Not obtained. Draft attestation text in backend/src/careVouchers.js (CERTIFICATIONS). Requires healthcare and privacy counsel.'),

  // Operational / oracle.
  gate('live_intake_database_turnstile', 'operational_oracle',
    'Live database with encrypted application intake and Cloudflare Turnstile in production',
    'verified_testnet', 'Live on Render production (XRPL Testnet only), checked 30 November 2026: GET https://api.verichar.net/v1/monitoring/status answered status ok with database ok (Postgres reachable, migrations applied at boot by backend/src/server.js), application_data_key_valid true (AES-256-GCM, backend/src/applicationData.js), and turnstile_secret_key true; https://verichar.net serves Turnstile site key 0x4AAAAAAGaifTetgq1SppMC. Tests: backend/tests/applications_api_test.js, backend/tests/monitoring_test.js. This verifies configuration, not a privacy, legal, or security sign-off.'),
  gate('production_monitoring', 'operational_oracle',
    'Production monitoring and alerting (API health, ledger monitor, escrow expiry, oracle liveness)',
    'pending_signoff', 'Health probes built (backend/src/monitoring.js, GET /v1/monitoring/status; tests in backend/tests/monitoring_test.js) and live on api.verichar.net. Escrow-expiry watchdog, oracle-liveness / signer-list drift monitor, and secret-free alert payload built (evaluateEscrowExpiries, evaluateOracleAccountHealth, buildAlertPayload in backend/src/monitoring.js; CLI backend/src/runMonitoringWatch.js; unit and live Testnet tests in backend/tests/mainnetHardening_test.js). Combined cadence runner: backend/src/runOpsCadence.js (npm run ops:cadence). Live status probe, Testnet watchdog, and cadence run recorded 1 December 2026 in OPS_DRILL_EVIDENCE_2026-12-01.md. Not yet live: still requires an external uptime monitor, a scheduled watch job with alert routing, and an on-call owner.'),
  gate('oracle_partner_and_pod_pilot', 'operational_oracle',
    'At least one large-vendor oracle partner (Tier 1) and one small-vendor proof-of-delivery pilot (Tier 2) signed off',
    'pending_signoff', 'No vendor relationship is claimed. Requires signed partner terms and a completed pilot.'),
  gate('founder_signoff', 'operational_oracle',
    'Founder sign-off by Brianne Salato after every other gate is closed',
    'pending_signoff', 'Given last, in writing, only after all other gates are verified.'),
]);

/** The ten counsel sign-offs that keep Phase 2 care vouchers closed for production (spec §5.3). */
const CARE_COUNSEL_GATE_IDS = Object.freeze([
  'hipaa_non_ba_opinion', 'state_health_privacy_opinion', 'aks_ekra_stark_opinion', 'cpom_fee_splitting_survey',
  'irc170_care_voucher_opinion', 'charity_solicitation_platform_review', 'offramp_partner_msb_review',
  'tax_info_reporting_opinion', 'clinician_credentialing_policy', 'care_terms_privacy_copy',
]);

/**
 * Care-voucher production readiness. Fails closed: a missing, malformed, or unverified counsel
 * gate keeps care vouchers closed, and even with every gate verified compliance.js
 * CLOSED.careVouchers stays false until the founder edits it.
 */
function evaluateCareVoucherReadiness({ gates = MAINNET_GATES } = {}) {
  const list = Array.isArray(gates) ? gates : [];
  const byId = new Map(list.filter((g) => isWellFormed(g)).map((g) => [g.id, g]));
  const blockers = CARE_COUNSEL_GATE_IDS.filter((id) => !byId.has(id) || byId.get(id).status !== 'verified_testnet' || byId.get(id).category !== 'legal_compliance');
  return {
    ready_for_production: blockers.length === 0 && CLOSED.careVouchers === true,
    compliance_care_vouchers_closed: CLOSED.careVouchers === false,
    counsel_gates: CARE_COUNSEL_GATE_IDS.length,
    blockers,
  };
}

function isWellFormed(g) {
  return Boolean(g)
    && typeof g.id === 'string' && g.id.length > 0
    && CATEGORIES.includes(g.category)
    && STATUSES.includes(g.status)
    && g.blocker_for_mainnet === true
    && typeof g.evidence === 'string' && g.evidence.length > 0;
}

function activeNetworkIsTestnet(wsUrl = XRPL_WS_URL) {
  try {
    const { protocol, hostname } = new URL(wsUrl);
    return protocol === 'wss:' && ALLOWED_TESTNET_HOSTS.has(hostname);
  } catch {
    return false;
  }
}

/**
 * Evaluate readiness. Unknown statuses, malformed gates, or an empty list fail closed.
 * @param {{ gates?: object[], wsUrl?: string }} [opts]
 */
function evaluateMainnetReadiness({ gates = MAINNET_GATES, wsUrl = XRPL_WS_URL } = {}) {
  const list = Array.isArray(gates) ? gates : [];
  const ids = new Set();
  const malformed = [];
  for (const g of list) {
    if (!isWellFormed(g) || ids.has(g.id)) malformed.push(g && typeof g.id === 'string' ? g.id : null);
    else ids.add(g.id);
  }
  const pending = list.filter((g) => isWellFormed(g) && g.status !== 'verified_testnet').map((g) => g.id);
  const verified = list.filter((g) => isWellFormed(g) && g.status === 'verified_testnet').length;
  const byCategory = Object.fromEntries(CATEGORIES.map((category) => {
    const inCat = list.filter((g) => g && g.category === category);
    return [category, {
      total: inCat.length,
      verified_testnet: inCat.filter((g) => g.status === 'verified_testnet').length,
      pending_signoff: inCat.filter((g) => g.status === 'pending_signoff').length,
    }];
  }));
  const testnetOnly = activeNetworkIsTestnet(wsUrl);
  const ready = list.length > 0 && malformed.length === 0 && pending.length === 0;

  return {
    ready_for_mainnet: ready,
    active_network: testnetOnly ? 'testnet' : 'unknown',
    mainnet_enabled: false,
    guardrails: {
      config_testnet_only: testnetOnly,
      compliance_mainnet_closed: CLOSED.mainnet === false,
      mainnet_api: '404 network_unavailable',
      product_doors: '403 compliance_closed',
      signing_seed_endpoints: 'none',
    },
    summary: {
      total: list.length,
      verified_testnet: verified,
      pending_signoff: pending.length,
      malformed: malformed.length,
      by_category: byCategory,
    },
    blockers: [...pending, ...malformed.filter(Boolean)],
    gates: list.map((g) => ({ ...g })),
    note: 'Readiness is a checklist, not a switch. Mainnet stays disabled in source until every gate is signed off and the founder deliberately changes config.js and compliance.js.',
  };
}

module.exports = {
  STATUSES,
  CATEGORIES,
  MAINNET_GATES,
  CARE_COUNSEL_GATE_IDS,
  evaluateMainnetReadiness,
  evaluateCareVoucherReadiness,
};
