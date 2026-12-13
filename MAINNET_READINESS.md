# VeriChar Mainnet Readiness Checklist

**Status on 1 December 2026: VeriChar is not ready for XRP Ledger Mainnet. It runs on XRPL Testnet only.** A Step 1 operational drill (live OFAC SDN sync, production monitoring probe, Testnet watchdog, live DepositAuth / wallet-proof / third-party EscrowCancel, and a tabletop of the incident runbook and key-ceremony protocol) is recorded in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md). Step 2 pre-engagement templates — a legal counsel outreach packet, a security-audit and penetration-test RFP, and an independent-oracle selection rubric — are in [`LEGAL_COUNSEL_OUTREACH_PACKET.md`](LEGAL_COUNSEL_OUTREACH_PACKET.md), [`SECURITY_AUDIT_RFP.md`](SECURITY_AUDIT_RFP.md), and [`ORACLE_PARTNER_SELECTION_RUBRIC.md`](ORACLE_PARTNER_SELECTION_RUBRIC.md). No counsel, auditor, tester, or oracle partner has been engaged, and those templates do not close any gate. Since then (12 December 2026) Wave 4 added ten Phase 2 Care Voucher counsel gates (section 5) and Wave 5 (H-1) added five Goods-scope legal gates (section 3), so the live score is **34 gates (24 Core Goods + 10 Care Vouchers): 8 of 34 verified, 26 pending sign-off, `ready_for_mainnet: false`.** Nothing was newly verified: the original gates did not change status.

VeriChar is a solo-founder project by Brianne Salato. This page is for charities, vendors, donors, auditors, and anyone else who wants to see exactly where things stand. It lists every gate that has to be closed before Mainnet can even be considered: what has been built and proven on XRPL Testnet, and what still needs legal, audit, oracle-partner, operational, or founder sign-off.

The same list is in code at [`backend/src/mainnetReadiness.js`](backend/src/mainnetReadiness.js), and the API serves it live at `GET /v1/mainnet/readiness`. While any gate below is **Pending sign-off**, that endpoint reports `ready_for_mainnet: false`.

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, the two oracles are now the need's vendor and its verified charity. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper. **December 12, 2026 (Wave 5) update:** the network, release, and control wording in this file's body has been updated to Plan v8; the release account now appears only as an optional Testnet helper, not the release path.

## What "ready" does not do

A finished checklist does not switch anything on. Mainnet stays off in the source code:

- `backend/src/config.js` uses one fail-closed `NETWORK` switch: it defaults to `testnet`, rejects unknown values, refuses `NETWORK=mainnet` unless `MAINNET_ENABLED=true` is also set, and accepts only WebSocket hosts on the active network's allowlist.
- `backend/src/server.js` (M2, December 2026) refuses to start on Mainnet unless this checklist reports `ready_for_mainnet: true`, account passcode + 2FA enforcement is not switched off, and rate limiting is on.
- `backend/src/compliance.js` keeps all four product doors closed (accepting donations, marking a charity verified, issuing tax receipts, submitting ledger transactions). Those endpoints answer `403 compliance_closed`.
- While `NETWORK` is `testnet`, every Mainnet API path answers `404 network_unavailable`.
- No endpoint accepts or returns a signing seed. `POST /v1/networks/testnet/credentials` answers `405`.

Turning Mainnet on would be a deliberate, reviewed change by the founder, made only after every gate here is closed. The gate statuses and the product doors live in source code, so the environment switch alone (`NETWORK=mainnet` plus `MAINNET_ENABLED=true`) cannot start a Mainnet server while any gate is pending. It is never an API call.

## How to read the statuses

- **Verified on Testnet**: built, and proven by an automated test against the live XRP Ledger Testnet. The file that proves it is named. Testnet XRP has no value, so this proves the mechanics, not production safety. One operational gate (`live_intake_database_turnstile`) carries this status because its production configuration was checked live on Render; that is a configuration check, not a sign-off.
- **Pending sign-off**: needs a person or organization outside the code (counsel, an auditor, a vendor partner, the founder) to review and sign off. Code cannot give itself this sign-off.

## 1. Technical and XRPL gates

| Gate | What it means | Status | Evidence |
| --- | --- | --- | --- |
| `testnet_e2e_escrow` | A donor's conditional escrow (PREIMAGE-SHA-256 condition, required `CancelAfter`) can be created, finished, and cancelled, each with a hash-only `verichar/*` audit memo | Verified on Testnet | `backend/tests/escrow_test.js`, `backend/tests/audit_memo_testnet_test.js` |
| `multisig_2of2_disable_master` | Own-oracle release (Plan v8; the gate id is kept for history): no release account and no multisig. The donor's device seals the fulfillment; its key is split 2-of-2 to the need's vendor key and the charity's device-bound key; one half alone opens nothing; `EscrowFinish` is submitted by the vendor only after delivery proof and charity confirmation. (The earlier 2-of-2 `SignerListSet` + `asfDisableMaster` release account remains tested in `multisig.js` but is not the release path.) | Verified on Testnet | `backend/src/releaseKit.js`, `backend/src/releaseEngine.js`; `backend/tests/donor_testnet_test.js` (live Testnet: automatic `EscrowFinish`), `backend/tests/releaseKit_test.js`, `backend/tests/releaseEngine_test.js` |
| `zero_custody_fulfillment` | The fulfillment is sealed (AES-256-GCM, bound to one escrow) and its key is split 2-of-2 between two independent key-share holders (under Plan v8, the need's vendor key and the charity's device-bound key). VeriChar never holds it | Verified on Testnet | `backend/tests/multisig_custody_testnet_test.js` |
| `deposit_auth_preauth` | Charity accounts can accept deposits only from credentialed parties (`DepositAuth` plus credential `DepositPreauth`, Permissioned Domains) | Verified on Testnet | `backend/tests/core_gating_testnet_test.js` |
| `permissionless_escrow_cancel` | After `CancelAfter`, anyone can return an unfinished escrow to the donor (`EscrowCancel`) | Verified on Testnet | `backend/tests/core_gating_testnet_test.js` |
| `two_tier_vendor_verification` | Vendors prove delivery before payment releases: Tier 1 (large vendors) through two registered, independent oracle attestations; Tier 2 (small vendors) through a vendor-signed, charity-countersigned proof of delivery made of evidence hashes. Either tier feeds a fail-closed gate that prepares an unsigned `EscrowFinish` | Verified on Testnet | `backend/tests/vendorVerification_test.js` (live `EscrowCreate`, Tier 2 verification, then `EscrowFinish` with a `verichar/vendor-pod-verified` memo) |
| `zero_signing_seed_endpoints` | No endpoint takes or returns a seed. Ledger writes are either prepared unsigned or refused | Verified on Testnet | `backend/tests/api_test.js`, `backend/tests/vendorVerification_test.js` |

## 2. Security and audit gates

| Gate | What it needs | Status |
| --- | --- | --- |
| `independent_security_audit` | An independent audit of the protocol design and code (escrow, custody, multisig, vendor verification), with findings fixed. Not started; no auditor engaged. Scope packet ready: [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md). Outreach RFP (template only, no firm engaged): [`SECURITY_AUDIT_RFP.md`](SECURITY_AUDIT_RFP.md) | Pending sign-off |
| `key_ceremony_signer_custody` | A documented, witnessed key ceremony, plus hardware (HSM) or equivalent custody for every oracle and multisig signer key. VeriChar holds none of them. No ceremony performed yet. Protocol and witness log: [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md); drift check: `evaluateOracleAccountHealth` in `backend/src/monitoring.js`. Selecting the two independent signers (neither may be VeriChar) uses the pre-engagement rubric [`ORACLE_PARTNER_SELECTION_RUBRIC.md`](ORACLE_PARTNER_SELECTION_RUBRIC.md); no partner is engaged | Pending sign-off |
| `penetration_test` | An external penetration test of verichar.net and api.verichar.net, with fixes. Not started; no tester engaged. Readiness work done: security headers on every response, per-IP rate limiting (`429 rate_limited`), JSON depth cap (`400 invalid_json_depth`) in `backend/src/securityHeaders.js`; rules of engagement in [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md). Outreach RFP (template only, no firm engaged): [`SECURITY_AUDIT_RFP.md`](SECURITY_AUDIT_RFP.md) | Pending sign-off |
| `incident_response_runbook` | A reviewed runbook for oracle key compromise, credential revocation, signer-list rotation, and public disclosure, tested in a tabletop exercise. A draft is in [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md). A tabletop walkthrough was recorded on 1 December 2026 in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md); it has not been independently reviewed, and Scenario E cannot be finished until an external uptime monitor and on-call owner exist | Pending sign-off |

## 3. Legal and compliance gates

| Gate | What it needs | Status |
| --- | --- | --- |
| `non_custodial_legal_opinion` | A written legal opinion on money-transmitter status and the non-custodial design. Outreach packet (template only, no counsel engaged): [`LEGAL_COUNSEL_OUTREACH_PACKET.md`](LEGAL_COUNSEL_OUTREACH_PACKET.md) | Pending sign-off |
| `charity_verification_signoff` | Sign-off by counsel or a tax adviser on the 501(c)(3) verification process. A reviewer's "verified" status is not an IRS determination. IRC §170 completed-gift and acknowledgment questions are in [`LEGAL_COUNSEL_OUTREACH_PACKET.md`](LEGAL_COUNSEL_OUTREACH_PACKET.md) (template only, no counsel engaged) | Pending sign-off |
| `sanctions_screening` | OFAC and sanctions screening of donor, charity, and vendor wallets on a documented schedule. The report-only re-screening runner is built (`backend/src/scheduledScreening.js`, `npm run screening:run`), and OFAC SDN downloads are now automated from the official Treasury exports with SHA-256 provenance and fail-closed checks (`backend/src/ofacDatasetSync.js`, `--sync-ofac`). A combined cadence runner (`backend/src/runOpsCadence.js`, `npm run ops:cadence`) was exercised against the live official Treasury exports on 1 December 2026 ([`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md)). IRS and SAM.gov downloads are also automated (`npm run registry:sync`, `npm run sam:sync` with `SAM_GOV_API_KEY`). The Render Cron Job command and daily schedule are written down in [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md). **Not yet done:** the Render Cron Job that runs the OFAC, IRS, and SAM.gov jobs has not been created, the production `SAM_GOV_API_KEY` is not set, and counsel has not reviewed the cadence. Counsel questions on cadence and record retention are in [`LEGAL_COUNSEL_OUTREACH_PACKET.md`](LEGAL_COUNSEL_OUTREACH_PACKET.md) | Pending sign-off |
| `privacy_review` | A GDPR and CCPA privacy review covering the data map, retention, and notices, and confirming that nothing personal goes on-chain. Not reviewed by counsel yet. Data map for counsel: [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md). Included in the outreach packet [`LEGAL_COUNSEL_OUTREACH_PACKET.md`](LEGAL_COUNSEL_OUTREACH_PACKET.md) | Pending sign-off |
| `irc170_goods_completed_gift_review` | Exempt-organization tax counsel on IRC §170 completed-gift and acknowledgment questions for ordinary goods gifts: revocable `CancelAfter` escrow, donor dominion and control, charity-issued acknowledgment wording. VeriChar issues no receipts and promises no deductibility; donors should ask their own tax adviser. Added in Wave 5 so Goods Mainnet no longer relies on the care-scoped `irc170_care_voucher_opinion` to force this review | Pending sign-off |
| `goods_charity_solicitation_platform_review` | A state charitable-solicitation and fundraising-platform review for the goods flow (IL 225 ILCS 460, CA AB 488 / Cal. Gov. Code §12599.9 and other launch states): platform-charity, commercial co-venturer and professional-fundraiser registration, consent and disclosure rules. VeriChar charges 0% and never holds donor funds | Pending sign-off |
| `il_dacpa_applicability_review` | Illinois fintech / digital-asset counsel on whether the Illinois Digital Assets and Consumer Protection Act (205 ILCS 731) reaches non-custodial software that never holds or controls user assets, and the timing of any registration. VeriChar holds no keys, seeds, fiat or digital assets | Pending sign-off |
| `bipa_webauthn_counsel_review` | Privacy counsel on Illinois BIPA (740 ILCS 14): confirm WebAuthn / passkey PRF use is device-only, so no biometric identifier, template, attestation object or authenticator data reaches VeriChar. Code guardrails: attestation `none`, biometric-looking fields rejected (`backend/src/accountSecurity.js`, `backend/src/keyVault.js`) | Pending sign-off |
| `unclaimed_property_cancelafter_review` | Unclaimed-property counsel on whether any state abandoned-property regime reaches escrows that expire to the donor by `CancelAfter` or are stuck by a lost charity key. Expired escrows return 100% to the donor by permissionless `EscrowCancel`; VeriChar holds no funds | Pending sign-off |

## 4. Operational and oracle gates

| Gate | What it needs | Status |
| --- | --- | --- |
| `live_intake_database_turnstile` | A live database with encrypted application intake and Cloudflare Turnstile in production. Checked live on 30 November 2026: `GET https://api.verichar.net/v1/monitoring/status` reports `database: ok` (Render Postgres, migrations applied at boot), `application_data_key_valid: true` (AES-256-GCM), and `turnstile_secret_key: true`; `verichar.net` serves Turnstile site key `0x4AAAAAAGaifTetgq1SppMC`. Still XRPL Testnet only | Verified (production configuration; code status `verified_testnet`) |
| `production_monitoring` | Production monitoring and alerting for API health, the ledger, escrow expiry, and oracle liveness, with an on-call owner. Health probes are built and live (`backend/src/monitoring.js`, `GET /v1/monitoring/status`). The escrow-expiry watchdog, oracle-liveness and signer-list drift monitor, and secret-free alert payload are built and tested on live Testnet (`evaluateEscrowExpiries`, `evaluateOracleAccountHealth`, `buildAlertPayload`; CLI `npm run monitor:watch`). A combined cadence runner (`npm run ops:cadence`) and a live status / Testnet watchdog drill were recorded on 1 December 2026 ([`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md)). No external uptime monitor, scheduled watch job, alert routing, or on-call owner is in place yet | Pending sign-off |
| `oracle_partner_and_pod_pilot` | At least one large-vendor oracle partner (Tier 1) and one small-vendor proof-of-delivery pilot (Tier 2), signed off. No vendor relationship is claimed today. Neither oracle may be VeriChar or under VeriChar's common control. Pre-engagement selection rubric (no partner engaged or named): [`ORACLE_PARTNER_SELECTION_RUBRIC.md`](ORACLE_PARTNER_SELECTION_RUBRIC.md) | Pending sign-off |
| `founder_signoff` | Written sign-off by Brianne Salato, given last and only after every other gate is closed | Pending sign-off |

## 5. Phase 2 care-voucher gates (Licensed Medical Professionals portal, Testnet only)

Added in Wave 4 (migration `017`, `backend/src/care*.js`, the clinician hub at `/clinician`). The care-voucher routes are closed by default: `compliance.js` keeps `CLOSED.careVouchers` false, so they answer `403 compliance_closed` on any network but Testnet, and `503 care_vouchers_disabled` on Testnet unless an operator sets `CARE_VOUCHERS_TESTNET=enabled` for a pilot. Behavioral health stays closed in source. VeriChar stores no patient information (see [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md)). Every gate below needs licensed counsel; code cannot give itself these sign-offs. They appear in `GET /v1/mainnet/readiness`, and `evaluateCareVoucherReadiness()` reports them on their own.

| Gate | What it needs | Status |
| --- | --- | --- |
| `hipaa_non_ba_opinion` | A written opinion from healthcare-privacy counsel that VeriChar is neither a HIPAA covered entity nor a business associate (zero-PHI voucher design; SSA §1179 is not relied on; FTC Health Breach Notification Rule reviewed). Code guardrails are built on Testnet: the zero-PHI schema and three-layer PHI rejection in `backend/src/careGuard.js` and migration `017` | Pending sign-off |
| `state_health_privacy_opinion` | A state consumer-health-data review (Washington My Health My Data Act RCW 19.373, California CMIA, similar laws; sensitive categories such as behavioral health). Behavioral health stays closed in source (`compliance.js` `CARE_CATEGORY_DOORS`); care routes refuse photos, uploads and location | Pending sign-off |
| `aks_ekra_stark_opinion` | An Anti-Kickback Statute, beneficiary-inducement CMP, EKRA and Stark review, including the final category list and per-category caps. Built: closed category enum and Testnet placeholder ceilings (`backend/src/careVouchers.js`, migration `017`), a 0% fee, and a mandatory no-other-payer certification | Pending sign-off |
| `cpom_fee_splitting_survey` | A corporate-practice-of-medicine and fee-splitting survey for launch states. VeriChar takes 0% and sets no clinical rules or prices | Pending sign-off |
| `irc170_care_voucher_opinion` | Exempt-organization tax counsel on the IRC §170 charitable-class and anti-earmarking design, donor-to-clinician escrow at the charity's direction, conditional-gift timing and acknowledgment wording. Capacity blocks are funded before any beneficiary is chosen; related-party gifts are refused | Pending sign-off |
| `charity_solicitation_platform_review` | A state charitable-solicitation and fundraising-platform review (for example IL 225 ILCS 460, CA Gov. Code 12599.9) | Pending sign-off |
| `offramp_partner_msb_review` | A licensing review of the off-ramp partner. The `bank_offramp` default is the clinician's own licensed provider, with no VeriChar revenue share; VeriChar holds no funds, fiat or keys | Pending sign-off |
| `tax_info_reporting_opinion` | A tax opinion on information reporting (1099-NEC, 1099-K, 1099-DA) for clinician service income paid from donor escrows. VeriChar issues no tax forms | Pending sign-off |
| `clinician_credentialing_policy` | A clinician credentialing policy: state-board primary-source lookups, aggregator equivalence, LEIE name-match review, record retention. Fail-closed screening is built on Testnet (HHS-OIG LEIE, CMS NPPES API v2.1, primary-source license expiry, OFAC, SAM.gov; `backend/src/careScreening.js`, `createCareScreeningGate` in `backend/src/screeningGate.js`) | Pending sign-off |
| `care_terms_privacy_copy` | Final privacy and terms copy, the fixed clinician attestation text (no double billing, no related party), and the charity beneficiary-criteria template. Draft text: `CERTIFICATIONS` in `backend/src/careVouchers.js` | Pending sign-off |

## External sign-off packets

These documents prepare outside reviewers. None of them is a completed review, none of them is an engagement, and none of them closes a gate by itself. Live drill evidence from 1 December 2026 is in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md); that file also does not close a gate by itself.

**Step 2 outreach / RFP / selection templates (1 December 2026; no recipient selected, nothing sent):**

- [`LEGAL_COUNSEL_OUTREACH_PACKET.md`](LEGAL_COUNSEL_OUTREACH_PACKET.md): pre-engagement packet for tax/nonprofit and fintech/money-transmission counsel — executive brief, IRC §170 / FinCEN / solicitation / OFAC / Phase-2 questions, document index, and an inquiry email template with `[PLACEHOLDER]` fields only. Supports gates `non_custodial_legal_opinion`, `charity_verification_signoff`, counsel review of `sanctions_screening`, and `privacy_review`.
- [`SECURITY_AUDIT_RFP.md`](SECURITY_AUDIT_RFP.md): pre-engagement RFP for an independent security review and Testnet penetration test, including required deliverables and vendor screening questions. Supports gates `independent_security_audit` and `penetration_test`.
- [`ORACLE_PARTNER_SELECTION_RUBRIC.md`](ORACLE_PARTNER_SELECTION_RUBRIC.md): governance rules, weighted scorecard, and exploratory outreach template for the two independent oracle partners (neither may be VeriChar). Supports gates `oracle_partner_and_pod_pilot` and `key_ceremony_signer_custody`. No organization is named as a candidate or partner.

**Supporting technical packets:**

- [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md): file-by-file codebase map, non-custodial invariants, threat model, and penetration-test rules of engagement.
- [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md): witnessed hardware key ceremony for the two independent oracle signers, with a witness log template.
- [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md): every Postgres table, encryption at rest, the hash-only memo proof, sub-processors, proposed retention, and the data-request procedure.
- [`LEGAL_AND_AUDIT_BRIEFING.md`](LEGAL_AND_AUDIT_BRIEFING.md): longer counsel and auditor briefing with function-level citations.

## How vendor verification works (plain English)

Every gift is a conditional escrow that the donor creates from their own wallet and that pays the vendor directly. The XRP stays locked until the vendor proves delivery. If no proof arrives before the escrow's expiry, the XRP goes back to the donor.

- **Tier 1, large vendors (`oracle_integrated`).** The vendor's own order and delivery system and an independent delivery feed (for example, carrier tracking) each sign a short statement saying that this order for this escrow was delivered. VeriChar operates neither of them. Both statements are required. They contain only a hash of the order reference, never customer details.
- **Tier 2, small vendors (`proof_of_delivery`).** The vendor hashes its delivery evidence (receipt, photo, tracking number) on its own device and signs the list of hashes with its XRPL wallet. The receiving charity, or an independent verifier, countersigns to confirm the goods or services arrived. The raw files never leave the vendor, and only hashes are ever checked or recorded.

In both tiers, each statement is tied to one escrow (owner, sequence, and condition), expires within 24 hours, and cannot be reused for a different escrow. When every check passes, VeriChar's gate prepares an unsigned `EscrowFinish` template that carries a hash-only audit memo and no fulfillment. VeriChar never signs or submits it and never holds the fulfillment. Under Plan v8, after the charity confirms, its browser re-locks the charity's key half to the vendor's key. The vendor's own release engine (or "Release now" on the vendor page) then adds the fulfillment on the vendor's side and submits `EscrowFinish` from the vendor's own wallet.

Honest limit: a valid signature proves who signed what. It does not prove that the signer told the truth. That is why two independent parties are required in each tier, and why every confirmation is publicly recorded as a hash.

## References

- XRPL escrow: <https://xrpl.org/docs/concepts/payment-types/escrow>
- EscrowFinish: <https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish>
- Multi-signing: <https://xrpl.org/docs/concepts/accounts/multi-signing>
- Cryptographic keys: <https://xrpl.org/docs/concepts/accounts/cryptographic-keys>
- Transaction common fields (Memos): <https://xrpl.org/docs/references/protocol/transactions/common-fields>
- Whitepaper (current): [`verichar-whitepaper-v0.9.3.md`](verichar-whitepaper-v0.9.3.md) (formatted: [web page](https://verichar.net/verichar-whitepaper.html), [PDF](https://verichar.net/verichar-whitepaper-v0.9.3.pdf)). Previous: [`verichar-whitepaper-v0.9.2.md`](verichar-whitepaper-v0.9.2.md), [`verichar-whitepaper-v0.9.1.md`](verichar-whitepaper-v0.9.1.md).
- Hard questions and status labels: [`HURDLES_AND_ANSWERS.md`](HURDLES_AND_ANSWERS.md) ([verichar.net/hurdles](https://verichar.net/hurdles)). Earlier drafts: [`archive/whitepapers/`](archive/whitepapers/).
