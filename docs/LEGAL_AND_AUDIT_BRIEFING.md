<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar Legal, Security-Audit, and Pilot-Partner Briefing

**Prepared 30 November 2026 by Brianne Salato, solo founder of VeriChar.** For outside counsel, independent security auditors and penetration testers, and prospective oracle and pilot partners.

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper. **December 12, 2026 (Wave 5) update:** the network, release, and control wording in this file's body has been updated to Plan v8; the release account now appears only as an optional Testnet helper, not the release path.

**Candid status.** VeriChar runs on **XRPL Testnet only**. No real funds move, and no Mainnet transaction can be sent by this code. Of the 34 Mainnet gates (24 Core Goods gates, including the five Goods-scope legal gates added in Wave 5, plus ten Phase 2 Care Voucher counsel gates added in Wave 4; both December 2026) in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) (served live at `GET /v1/mainnet/readiness`), 7 technical gates are proven on live Testnet, 1 operational gate (`live_intake_database_turnstile`) is verified as live production configuration, and **26 are pending sign-off** (16 core gates, the original 11 plus the five Goods-scope legal gates, plus the ten Care Voucher counsel gates), including every legal, audit, and partner gate this briefing asks you about. **No legal opinion, security audit, penetration test, key ceremony, or partner agreement has been obtained or is claimed.** This briefing is not legal advice, and nothing in it is a legal conclusion. This briefing was first written against commit `8194524` (`main`, the merge of PR #12) plus the files added on branch `feat/mainnet-ops-runbook-screening`. Every `#L` line link below (80 links, 64 unique targets) was re-verified programmatically against branch `feature/wave5-pr-candidate` (on top of `6d583a3`) on December 12, 2026: each lands on the line that defines the named function.

Primary design source: [`verichar-whitepaper-v0.9.3.md`](verichar-whitepaper-v0.9.3.md). Ledger behavior follows xrpl.org; where the code and xrpl.org disagree, xrpl.org wins.

---

## Part A: For legal counsel

### A1. The architecture in one paragraph

A donor gives from **their own wallet** by creating a native XRPL **conditional escrow** (`EscrowCreate`) payable directly to the **vendor** that supplies a charity's itemized need. The escrow uses a PREIMAGE-SHA-256 condition and a mandatory `CancelAfter`. The XRP stays locked by the ledger itself. It releases to the vendor (`EscrowFinish`) only when two independent confirmations of delivery arrive, neither operated by VeriChar. If they never arrive, anyone can return 100% of the escrowed XRP to the donor after `CancelAfter` (`EscrowCancel`), and the ledger always pays the escrow owner, never the submitter. The charity never receives or holds the funds. VeriChar charges a 0% fee; only XRPL network fees apply.

### A2. Why VeriChar never holds donor funds or signing keys (what the code enforces)

| Claim | Where it is enforced | Proof |
| --- | --- | --- |
| Escrows are created by the donor's own wallet; VeriChar has no account in the money path | `createConditionalEscrow` ([`backend/src/escrow.js#L42`](../backend/src/escrow.js#L42)) | `backend/tests/escrow_test.js` (live Testnet) |
| Release (Plan v8) needs the vendor's delivery proof, the charity's confirmation, and both key halves: the donor's browser seals the fulfillment and splits its key 2-of-2 to the vendor's release key and the charity's device-bound key; the vendor's own engine or browser submits `EscrowFinish` from the vendor's wallet; VeriChar never submits it. The 2-of-2 signer list with the master key disabled (one signature rejected with `tefBAD_QUORUM`) remains an optional Testnet helper, not the release path | `createReleaseEngine` ([`backend/src/releaseEngine.js#L62`](../backend/src/releaseEngine.js#L62)); Testnet helper: `validateSignerList` ([`backend/src/multisig.js#L80`](../backend/src/multisig.js#L80)), `disableMasterKey` ([`backend/src/multisig.js#L244`](../backend/src/multisig.js#L244)) | `backend/tests/donor_testnet_test.js` (live Testnet), `backend/tests/releaseKit_test.js`, `backend/tests/releaseEngine_test.js`; helper: `backend/tests/multisig_custody_testnet_test.js` |
| VeriChar never holds the fulfillment, the control point on a conditional escrow: it is sealed (AES-256-GCM) and the key split 2-of-2 between two independent key-share holders (the code's function names still say custodians) | `sealAndSplitForCustodians` ([`backend/src/fulfillmentCustody.js#L245`](../backend/src/fulfillmentCustody.js#L245)), `recoverFulfillment` ([`backend/src/fulfillmentCustody.js#L259`](../backend/src/fulfillmentCustody.js#L259)) | `backend/tests/multisig_custody_testnet_test.js` |
| No API endpoint accepts or returns a seed; ledger writes are prepared unsigned or refused; `POST /v1/networks/testnet/credentials` answers `405` | `createApiServer` ([`backend/src/api.js#L380`](../backend/src/api.js#L380)) | `backend/tests/api_test.js`, `backend/tests/monitoring_test.js` |
| The four product doors (accept donation, mark charity verified, issue tax receipt, submit ledger transaction) are closed in source and answer `403 compliance_closed` | `assertClosed` ([`backend/src/compliance.js#L134`](../backend/src/compliance.js#L134)) | `backend/tests/compliance_test.js` |
| Testnet by default, Mainnet closed: one fail-closed `NETWORK` switch (defaults to `testnet`, rejects unknown values, refuses `NETWORK=mainnet` unless `MAINNET_ENABLED=true`); `XRPL_WS_URL` must be `wss:` on the active network's allowlist; the M2 startup readiness gate refuses Mainnet boot unless `ready_for_mainnet: true`; while `NETWORK` is `testnet`, Mainnet paths answer `404 network_unavailable` | `resolveNetwork` ([`backend/src/config.js#L58`](../backend/src/config.js#L58)), `assertNetworkUrl` ([`backend/src/config.js#L99`](../backend/src/config.js#L99)), `assertTestnetUrl` ([`backend/src/config.js#L128`](../backend/src/config.js#L128)), `assertMainnetStartAllowed` ([`backend/src/server.js#L24`](../backend/src/server.js#L24)) | `backend/tests/config_test.js`, `backend/tests/mainnetReadiness_test.js` |
| Unreleased escrows return to the donor through permissionless `EscrowCancel` | `findExpiredEscrows` ([`backend/src/escrowAutoCancel.js#L107`](../backend/src/escrowAutoCancel.js#L107)), `buildEscrowCancelTx` ([`backend/src/escrowAutoCancel.js#L157`](../backend/src/escrowAutoCancel.js#L157)) | `backend/tests/core_gating_testnet_test.js` |

Design posture stated in whitepaper v0.9.3, section 6, which counsel is asked to test: a software provider whose users keep total independent control of the value, consistent with the approach described in FinCEN FIN-2019-G001, and a software-only role under the Illinois Digital Assets and Consumer Protection Act (205 ILCS 731) when the provider does not control transactions.

### A3. Four questions for the money-transmitter opinion (gate `non_custodial_legal_opinion`)

1. **Federal (FinCEN).** Given that donors sign their own `EscrowCreate`, VeriChar never holds funds, keys, key shares, or fulfillments, and VeriChar prepares only unsigned transactions, is VeriChar a money transmitter under the Bank Secrecy Act as interpreted in FIN-2019-G001? Does that change if VeriChar runs the public API that prepares unsigned payloads (the donor's `EscrowCreate`, the refund `EscrowCancel`, and an `EscrowFinish` template with no fulfillment), serves the SRI-pinned release-kit script, stores the ciphertext key halves and public release keys, or runs the scheduled screening job described in A5?
2. **The key-share holders and the Tier 1 attestation signers.** Under Plan v8 the need's vendor and the charity's device hold the two encrypted key halves; the charity re-locks its half to the vendor key, and the vendor's own wallet submits `EscrowFinish`. Tier 1 attestation signers (none engaged) would only sign delivery attestations; they hold no key shares and sign no release. Does either role create money-transmitter or custodial exposure for them, and does VeriChar's role in registering public keys (the per-need vendor and charity release keys, and Tier 1 oracle keys in `VENDOR_ORACLE_REGISTRY_JSON`, read by `readVendorTrustConfig` ([`backend/src/vendorVerification.js#L828`](../backend/src/vendorVerification.js#L828))) create exposure for VeriChar?
3. **State money-transmitter licensing.** In Illinois (205 ILCS 731 and the state's money-transmission statute) and in the other states where donors, charities, and vendors are located, does this non-custodial escrow model need a license, qualify for an exemption, or need a no-action position? Which states should be analyzed first?
4. **Control edge cases.** Are any of these "control" for licensing purposes: (a) VeriChar serving the SRI-pinned release-kit script and storing the ciphertext key halves and public release keys (it never holds a key, a readable half, or the fulfillment); (b) VeriChar's ability to deny a release through the fail-closed vendor release gate (`evaluateVendorReleaseGate` ([`backend/src/vendorVerification.js#L733`](../backend/src/vendorVerification.js#L733))); (c) VeriChar's ability to revoke a credential (`CredentialDelete`) that gates deposits; (d) the permissionless `EscrowCancel` sweep, which can only return funds to the donor?

Related items for the same engagement, already listed in [`SECURITY.md`](../SECURITY.md) ("Illinois gates"): charitable solicitation registration (225 ILCS 460), the Charitable Trust Act (760 ILCS 55), consumer-protection review of words like "verified", "proof", and "tracked", and the tax treatment of the public "Support VeriChar" account link.

### A4. 501(c)(3) verification disclaimer (gate `charity_verification_signoff`)

- What VeriChar checks, published at `GET /v1/verification-standards` (`getVerificationStandards` ([`backend/src/verificationStandards.js#L322`](../backend/src/verificationStandards.js#L322))): IRS EO BMF (subsection `03`), IRS Publication 78, the IRS Automatic Revocation list (respecting reinstatements), OFAC SDN names and XRP addresses, plus domain and wallet-ownership proofs. The check is `evaluatePublicRegistries` ([`backend/src/publicRegistryCheck.js#L278`](../backend/src/publicRegistryCheck.js#L278)).
- **A VeriChar credential is VeriChar's dated attestation about public snapshots. It is not an IRS determination, a legal sanctions clearance, or a tax receipt.** Marking a charity verified as a product action is a closed door (`403 compliance_closed`).
- Whitepaper v0.9.3: the charity, not VeriChar, issues donor acknowledgments, and should do so only after fulfillment, because an unfulfilled escrow returns to the donor.
- Ask: is this process, the disclaimer wording, and the reviewer step adequate, and what must change before charities are described as "verified"?
- **IRC § 170 completed-gift & year-end timing (counsel question):** Because the donor retains a unilateral permissionless `EscrowCancel` refund right after `CancelAfter` until `EscrowFinish` settles, confirm whether a charitable contribution is complete for IRC § 170 purposes only at `EscrowFinish` rather than `EscrowCreate` — including year-end boundary gifts (for example, an escrow locked on December 30 and finished on January 3 falling into the following tax year) — and what acknowledgment wording charities must use.

### A5. OFAC screening cadence (gate `sanctions_screening`)

Built on this branch: a report-only re-screening runner, `runScheduledScreening` ([`backend/src/scheduledScreening.js#L173`](../backend/src/scheduledScreening.js#L173)), with the CLI `npm run screening:run` (`main` ([`backend/src/runScreeningCron.js#L115`](../backend/src/runScreeningCron.js#L115))). It re-screens charities (IRS and OFAC), vendors (OFAC on legal name, DBAs, officers, and payout wallet; SAM.gov Exclusions), and donor wallets (OFAC XRP addresses), fail-closed, and outputs **unsigned** `CredentialDelete` payloads for newly flagged organizations. It reuses the existing checks unchanged.

Not yet in place, and why the gate stays pending: automated downloads of the public files, a live Render Cron Job, a documented cadence, and counsel review. **Proposed** cadence for counsel to accept or change: OFAC SDN and SAM.gov Exclusions daily and before any release; IRS files after each monthly publication; credentials expire after at most 31 days (`DEFAULT_EXPIRATION_SECONDS` in `backend/src/credentialLifecycle.js`), so stale evidence lapses on its own.

Honest limits to review: name matching is exact on normalized tokens, so it can miss spelling variants and can flag namesakes. A hit is held for human review and is never published as a finding. OFAC XRP addresses come only from the "Digital Currency Address - XRP" remarks in OFAC's legacy files.

### A6. Privacy data map (gate `privacy_review`, GDPR and CCPA)

| Data | Where it lives | Protection | On-chain? |
| --- | --- | --- | --- |
| Intake: organization name, contact name, contact email, website, EIN (charities), XRPL account, summary, vendor tier (`validateApplication` ([`backend/src/applicationData.js#L116`](../backend/src/applicationData.js#L116)); explicit `privacyConsent: true` required) | Postgres `applications.private_data` (Render, Oregon) | AES-256-GCM with `APPLICATION_DATA_KEY` (`encryptPrivateData` ([`backend/src/applicationData.js#L60`](../backend/src/applicationData.js#L60))); the key is never in git or logs | **No** |
| Public directory fields (`public_name`, `public_summary`, `xrpl_account`) | Postgres, set only through reviewer status changes | Public by design, for verified charities that opt in | No |
| Bot protection | Cloudflare Turnstile token, checked server-side and not stored | Cloudflare's processing | No |
| Audit memos | XRPL | `MemoData` is `{ codeHash, dataHash, event, v }` only (`buildMemoPayload` ([`backend/src/auditMemo.js#L208`](../backend/src/auditMemo.js#L208))); secret field names rejected (`assertNoSecretKeys` ([`backend/src/auditMemo.js#L127`](../backend/src/auditMemo.js#L127))) | Hashes only |
| Credentials | XRPL `Credential` entry | Subject is a public XRPL address; generic `CredentialType`, never an EIN (`SECURITY.md`) | Address and type only |
| Screening reports | Operator's file or stdout | Ids, hashes, reason codes, and public credential-subject addresses; donor wallets are hashed | No |
| Monitoring status | `GET /v1/monitoring/status` | Configuration as booleans only, never values (`configPresence` ([`backend/src/monitoring.js#L56`](../backend/src/monitoring.js#L56))) | No |

Open questions for counsel: a retention schedule (not defined yet), deletion and access-request handling, notices and the consent wording, international transfer (Render, Cloudflare), and whether a hashed EIN inside a subject hash is personal data in any regime.

---

## Part B: For independent security auditors and penetration testers

### B1. Scope

- **Code:** `backend/src` at `8194524` plus this branch. Node.js, `xrpl` (xrpl.js), `five-bells-condition`, `pg`, `dotenv` (see `backend/package.json`).
- **Hosts:** `verichar.net` and `www.verichar.net` (static site) and `api.verichar.net` (Node API), both on Render. The API is public; tenant and reviewer routes need SHA-256-hashed bearer tokens with scopes (`authenticate` ([`backend/src/api.js#L107`](../backend/src/api.js#L107))).
- **Ledger:** XRPL Testnet only. Do not test against Mainnet; the code keeps it closed (fail-closed `NETWORK` switch, `MAINNET_ENABLED`, and the M2 startup readiness gate).
- **Out of scope unless agreed:** Render, Cloudflare, and GitHub platform infrastructure; denial-of-service volume tests.

### B2. Module map

| File | What to review | Anchors |
| --- | --- | --- |
| `backend/src/escrow.js` | Conditional escrow, mandatory `CancelAfter`, fulfillment-sized fee | `createConditionalEscrow` ([`backend/src/escrow.js#L42`](../backend/src/escrow.js#L42)), `escrowFinishFeeDrops` ([`backend/src/escrow.js#L129`](../backend/src/escrow.js#L129)), `finishEscrow` ([`backend/src/escrow.js#L193`](../backend/src/escrow.js#L193)), `cancelEscrow` ([`backend/src/escrow.js#L253`](../backend/src/escrow.js#L253)) |
| `backend/src/releaseEngine.js` | Plan v8 vendor-side auto-release engine (`npm run oracle:auto-release`): runs on the vendor's machine with the vendor's wallet, recovers the fulfillment from the vendor share plus the re-locked charity half, checks it against the on-ledger `Condition`, and submits `EscrowFinish`; the API server does not load it | `createHttpApi` ([`backend/src/releaseEngine.js#L44`](../backend/src/releaseEngine.js#L44)), `createReleaseEngine` ([`backend/src/releaseEngine.js#L62`](../backend/src/releaseEngine.js#L62)) |
| `backend/src/multisig.js` | Optional Testnet helper, not the Plan v8 release path: 2-of-2 signer list, excluded VeriChar addresses, master-key disable, multisig fees, combine checks | `validateSignerList` ([`backend/src/multisig.js#L80`](../backend/src/multisig.js#L80)), `buildSignerListSetTx` ([`backend/src/multisig.js#L126`](../backend/src/multisig.js#L126)), `disableMasterKey` ([`backend/src/multisig.js#L244`](../backend/src/multisig.js#L244)), `prepareMultisigTx` ([`backend/src/multisig.js#L292`](../backend/src/multisig.js#L292)), `combineMultisigTxs` ([`backend/src/multisig.js#L327`](../backend/src/multisig.js#L327)) |
| `backend/src/fulfillmentCustody.js` | AES-256-GCM sealing bound to one escrow (AAD), Shamir over GF(256), condition check on recovery | `splitSecret` ([`backend/src/fulfillmentCustody.js#L87`](../backend/src/fulfillmentCustody.js#L87)), `sealFulfillment` ([`backend/src/fulfillmentCustody.js#L174`](../backend/src/fulfillmentCustody.js#L174)), `unsealFulfillment` ([`backend/src/fulfillmentCustody.js#L207`](../backend/src/fulfillmentCustody.js#L207)), `sealAndSplitForCustodians` ([`backend/src/fulfillmentCustody.js#L245`](../backend/src/fulfillmentCustody.js#L245)), `recoverFulfillment` ([`backend/src/fulfillmentCustody.js#L259`](../backend/src/fulfillmentCustody.js#L259)) |
| `backend/src/depositGating.js` | `DepositAuth`, credential `DepositPreauth`, Permissioned Domain membership rule, expiry by close time | `buildDepositPreauthByCredentialTx` ([`backend/src/depositGating.js#L107`](../backend/src/depositGating.js#L107)), `isCredentialLive` ([`backend/src/depositGating.js#L259`](../backend/src/depositGating.js#L259)), `verifyDomainAndCredentialGate` ([`backend/src/depositGating.js#L277`](../backend/src/depositGating.js#L277)) |
| `backend/src/escrowAutoCancel.js` | Strict `closeTime > CancelAfter`, owner filtering, `OfferSequence` recovery | `isEscrowCancellable` ([`backend/src/escrowAutoCancel.js#L53`](../backend/src/escrowAutoCancel.js#L53)), `findExpiredEscrows` ([`backend/src/escrowAutoCancel.js#L107`](../backend/src/escrowAutoCancel.js#L107)), `sweepExpiredEscrows` ([`backend/src/escrowAutoCancel.js#L192`](../backend/src/escrowAutoCancel.js#L192)) |
| `backend/src/vendorVerification.js` | Tier 1 attestations (two roles, two keys), Tier 2 vendor-signed and charity-countersigned bundles, escrow binding, replay window, release gate | `verifyOracleAttestation` ([`backend/src/vendorVerification.js#L299`](../backend/src/vendorVerification.js#L299)), `verifyOracleTier` ([`backend/src/vendorVerification.js#L339`](../backend/src/vendorVerification.js#L339)), `verifyPodBundle` ([`backend/src/vendorVerification.js#L510`](../backend/src/vendorVerification.js#L510)), `evaluateVendorReleaseGate` ([`backend/src/vendorVerification.js#L733`](../backend/src/vendorVerification.js#L733)), `readVendorTrustConfig` ([`backend/src/vendorVerification.js#L828`](../backend/src/vendorVerification.js#L828)) |
| `backend/src/credentialLifecycle.js` | Credential read from one validated ledger, issue, revoke, reconcile decision | `readCredentialOnLedger` ([`backend/src/credentialLifecycle.js#L72`](../backend/src/credentialLifecycle.js#L72)), `buildCredentialDeleteTx` ([`backend/src/credentialLifecycle.js#L130`](../backend/src/credentialLifecycle.js#L130)), `decideCredentialAction` ([`backend/src/credentialLifecycle.js#L166`](../backend/src/credentialLifecycle.js#L166)), `reconcileOrganizationCredential` ([`backend/src/credentialLifecycle.js#L195`](../backend/src/credentialLifecycle.js#L195)) |
| `backend/src/publicRegistryCheck.js` | IRS and OFAC parsers (multi-line CSV, spillover remarks), fail-closed loading, name normalization | `parseOfacCsv` ([`backend/src/publicRegistryCheck.js#L91`](../backend/src/publicRegistryCheck.js#L91)), `buildOfacIndex` ([`backend/src/publicRegistryCheck.js#L117`](../backend/src/publicRegistryCheck.js#L117)), `loadPublicRegistries` ([`backend/src/publicRegistryCheck.js#L198`](../backend/src/publicRegistryCheck.js#L198)), `evaluatePublicRegistries` ([`backend/src/publicRegistryCheck.js#L278`](../backend/src/publicRegistryCheck.js#L278)) |
| `backend/src/vendorRegistryCheck.js` | SAM.gov extract parsed by header, `.gov`/`.us` state source and freshness, domain token, wallet proof bound to EIN | `parseSamExclusionsCsv` ([`backend/src/vendorRegistryCheck.js#L68`](../backend/src/vendorRegistryCheck.js#L68)), `evaluateVendorRegistries` ([`backend/src/vendorRegistryCheck.js#L144`](../backend/src/vendorRegistryCheck.js#L144)) |
| `backend/src/applicationData.js` | Intake validation, AES-256-GCM encryption at rest | `validateApplication` ([`backend/src/applicationData.js#L116`](../backend/src/applicationData.js#L116)), `encryptPrivateData` ([`backend/src/applicationData.js#L60`](../backend/src/applicationData.js#L60)), `decryptPrivateData` ([`backend/src/applicationData.js#L103`](../backend/src/applicationData.js#L103)) |
| `backend/src/api.js` | Routing, auth, CORS, body limit (16 KB), Turnstile, closed doors, Testnet-only paths, new `GET /v1/monitoring/status` | `authenticate` ([`backend/src/api.js#L107`](../backend/src/api.js#L107)), `verifyApplicationChallenge` ([`backend/src/api.js#L151`](../backend/src/api.js#L151)), `productDoor` ([`backend/src/api.js#L211`](../backend/src/api.js#L211)), `readBody` ([`backend/src/api.js#L232`](../backend/src/api.js#L232)), `createApiServer` ([`backend/src/api.js#L380`](../backend/src/api.js#L380)) |
| `backend/src/scheduledScreening.js` (new) | Fail-closed batch re-screen, unsigned revocations, no PII in report | `runScheduledScreening` ([`backend/src/scheduledScreening.js#L173`](../backend/src/scheduledScreening.js#L173)) |
| `backend/src/monitoring.js` (new) | Bounded probes, booleans-only config, XRPL probe cache | `configPresence` ([`backend/src/monitoring.js#L56`](../backend/src/monitoring.js#L56)), `createXrplProbe` ([`backend/src/monitoring.js#L176`](../backend/src/monitoring.js#L176)), `evaluateOperationalStatus` ([`backend/src/monitoring.js#L198`](../backend/src/monitoring.js#L198)) |

### B3. Invariants to attack (each one, broken, is a finding)

1. No code path signs with, stores, logs, or returns a seed, private key, key share, preimage, or fulfillment.
2. One oracle (one key, one share, one attestation role) can never release an escrow or recover a fulfillment.
3. An attestation or proof-of-delivery bundle for escrow A can never release escrow B (binding to owner, sequence, and condition) and cannot be replayed outside its time window.
4. An `XRPL_WS_URL` that is not `wss:` on the active network's allowlist stops startup; an unknown `NETWORK`, `NETWORK=mainnet` without `MAINNET_ENABLED=true`, or Mainnet with any readiness gate pending stops startup; and while `NETWORK` is `testnet`, every Mainnet path answers `404`.
5. The four product doors answer `403 compliance_closed` whatever the input or headers.
6. Missing, corrupt, or stale registry data never produces `eligible: true` (charity, vendor, or scheduled run).
7. Nothing personal reaches the ledger: memos are hash-only and under 1 KB, and credential types are generic.
8. Intake private data is unreadable without `APPLICATION_DATA_KEY`, and tenants cannot read each other's data.
9. `GET /v1/monitoring/status` never reveals a configuration value, a connection string, or an error message.
10. `EscrowCancel` can only ever return funds to the escrow owner.

Threat model starting points: stolen oracle key; colluding vendor and charity under Tier 2 (honest limit: a signature proves who signed, not that they told the truth); poisoned registry snapshot; compromised reviewer token; Render environment exposure; dependency compromise. The operational response for each is in [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md).

How to run everything: `cd backend && npm ci && npm test`; live Testnet: `RUN_LIVE_TESTNET=1 XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test`. CI runs the same suite on every push (`.github/workflows/backend-tests.yml`).

Requested deliverables: a written report with severity ratings, retests after fixes, and a statement of what was out of scope. Requested separately (gate `key_ceremony_signer_custody`): a witnessed key ceremony with each independent signer, with hardware or equivalent custody. VeriChar holds none of the keys.

---

## Part C: For oracle and pilot partners (gate `oracle_partner_and_pod_pilot`)

No vendor or oracle relationship exists or is claimed today. The integration is vendor-agnostic: any party that can sign with an Ed25519 or secp256k1 key can take part.

### C1. Tier 1: oracle-integrated vendors (2-of-2)

- **Two roles, both required, two different organizations and keys:** `vendor_fulfillment` (the vendor's own order and delivery system) and `delivery_confirmation` (signed delivery confirmation). Neither may be operated by VeriChar.
- **What you sign:** a domain-separated attestation bound to one escrow (`escrow_owner`, `escrow_sequence`, `condition`), with a SHA-256 hash of your order reference (never customer data), `issued_at` and `expires_at` (at most 24 hours), and a nonce. The reference helpers are `createOracleAttestation` ([`backend/src/vendorVerification.js#L241`](../backend/src/vendorVerification.js#L241)) and `signOracleAttestation` ([`backend/src/vendorVerification.js#L260`](../backend/src/vendorVerification.js#L260)). They run on your machine, with your key.
- **Registration:** you give VeriChar only your **public key**, your role, and `independent_of_verichar: true`. It goes into `VENDOR_ORACLE_REGISTRY_JSON`.
- **Release:** when both attestations verify, the gate prepares an unsigned `EscrowFinish` template with a hash-only memo and no fulfillment. Under Plan v8 the charity's browser then re-locks the charity's key half to the vendor's key, and the vendor's own release engine (or the vendor page's "Release now") recovers the fulfillment on the vendor's side and submits `EscrowFinish` from the vendor's own wallet. Oracles hold no key shares and do not sign the `EscrowFinish`; there is no release account in the release path, and VeriChar never signs or submits it.
- **Your operational duties:** key custody (ceremony), uptime, refusing to attest disputed deliveries, and following the runbook's key-compromise steps.

### C2. Tier 2: small-vendor proof of delivery (pilot)

- The vendor hashes its delivery evidence on its own device (receipt, photo, carrier tracking, invoice, signed delivery note) and signs the list of hashes with the wallet key of the escrow's `Destination` (`createPodBundle` ([`backend/src/vendorVerification.js#L452`](../backend/src/vendorVerification.js#L452)), `signPodBundleAsVendor` ([`backend/src/vendorVerification.js#L473`](../backend/src/vendorVerification.js#L473))).
- The receiving charity, or an independent verifier listed in `VENDOR_POD_TRUSTED_RECEIVERS_JSON`, countersigns (`countersignPodBundle` ([`backend/src/vendorVerification.js#L482`](../backend/src/vendorVerification.js#L482))).
- Raw files never leave the vendor. Only hashes are checked and recorded.
- **Pilot shape (proposed):** one charity, one small vendor, Testnet first, a handful of real needs with Testnet XRP, and a written review of what failed. Success criteria and sign-off are agreed in writing before any Mainnet discussion.

---

## Contact and next step

Brianne Salato, founder, VeriChar: through the contact on [verichar.net](https://verichar.net). Code: [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net). Please reply with scope, timeline, and fee, or with questions. Every open gate and its evidence is public at `GET https://api.verichar.net/v1/mainnet/readiness`.
