<p align="center"><img src="assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar Legal, Security-Audit, and Pilot-Partner Briefing

**Prepared 30 November 2026 by Brianne Salato, solo founder of VeriChar.** For outside counsel, independent security auditors and penetration testers, and prospective oracle and pilot partners.

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, the two oracles are now the need's vendor and its verified charity. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper.

**Candid status.** VeriChar runs on **XRPL Testnet only**. No real funds move, and no Mainnet transaction can be sent by this code. Of the 29 Mainnet gates (19 core plus ten Phase 2 care-voucher counsel gates, added December 2026; the counts below were taken at the 19-gate snapshot) in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) (served live at `GET /v1/mainnet/readiness`), 7 technical gates are proven on live Testnet, 1 operational gate (`live_intake_database_turnstile`) is verified as live production configuration, and **21 are pending sign-off** (11 core gates plus the ten care-voucher counsel gates), including every legal, audit, and partner gate this briefing asks you about. **No legal opinion, security audit, penetration test, key ceremony, or partner agreement has been obtained or is claimed.** This briefing is not legal advice, and nothing in it is a legal conclusion. Every file path, function, and line number below refers to commit `8194524` (`main`, the merge of PR #12) plus the files added on branch `feat/mainnet-ops-runbook-screening`.

Primary design source: [`verichar-whitepaper-v0.9.md`](archive/whitepapers/verichar-whitepaper-v0.9.md). Ledger behavior follows xrpl.org; where the code and xrpl.org disagree, xrpl.org wins.

---

## Part A: For legal counsel

### A1. The architecture in one paragraph

A donor gives from **their own wallet** by creating a native XRPL **conditional escrow** (`EscrowCreate`) payable directly to the **vendor** that supplies a charity's itemized need. The escrow uses a PREIMAGE-SHA-256 condition and a mandatory `CancelAfter`. The XRP stays locked by the ledger itself. It releases to the vendor (`EscrowFinish`) only when two independent confirmations of delivery arrive, neither operated by VeriChar. If they never arrive, anyone can return 100% of the escrowed XRP to the donor after `CancelAfter` (`EscrowCancel`), and the ledger always pays the escrow owner, never the submitter. The charity never receives or holds the funds. VeriChar charges a 0% fee; only XRPL network fees apply.

### A2. Why VeriChar never holds donor funds or signing keys (what the code enforces)

| Claim | Where it is enforced | Proof |
| --- | --- | --- |
| Escrows are created by the donor's own wallet; VeriChar has no account in the money path | `createConditionalEscrow` ([`backend/src/escrow.js#L38`](backend/src/escrow.js#L38)) | `backend/tests/escrow_test.js` (live Testnet) |
| Release requires both oracles: 2-of-2 signer list, master key disabled; one signature is rejected (`tefBAD_QUORUM`) | `validateSignerList` ([`backend/src/multisig.js#L80`](backend/src/multisig.js#L80)), `disableMasterKey` ([`backend/src/multisig.js#L166`](backend/src/multisig.js#L166)) | `backend/tests/multisig_custody_testnet_test.js` |
| VeriChar never holds the fulfillment, the control point on a conditional escrow: it is sealed (AES-256-GCM) and the key split 2-of-2 between two independent key-share holders (the code's function names still say custodians) | `sealAndSplitForCustodians` ([`backend/src/fulfillmentCustody.js#L235`](backend/src/fulfillmentCustody.js#L235)), `recoverFulfillment` ([`backend/src/fulfillmentCustody.js#L245`](backend/src/fulfillmentCustody.js#L245)) | `backend/tests/multisig_custody_testnet_test.js` |
| No API endpoint accepts or returns a seed; ledger writes are prepared unsigned or refused; `POST /v1/networks/testnet/credentials` answers `405` | `createApiServer` ([`backend/src/api.js#L211`](backend/src/api.js#L211)) | `backend/tests/api_test.js`, `backend/tests/monitoring_test.js` |
| The four product doors (accept donation, mark charity verified, issue tax receipt, submit ledger transaction) are closed in source and answer `403 compliance_closed` | `assertClosed` ([`backend/src/compliance.js#L27`](backend/src/compliance.js#L27)) | `backend/tests/compliance_test.js` |
| Testnet only: startup is refused unless `XRPL_WS_URL` is an official Testnet host; Mainnet paths answer `404 network_unavailable` | `assertTestnetUrl` ([`backend/src/config.js#L26`](backend/src/config.js#L26)) | `backend/tests/config_test.js`, `backend/tests/mainnetReadiness_test.js` |
| Unreleased escrows return to the donor through permissionless `EscrowCancel` | `findExpiredEscrows` ([`backend/src/escrowAutoCancel.js#L95`](backend/src/escrowAutoCancel.js#L95)), `buildEscrowCancelTx` ([`backend/src/escrowAutoCancel.js#L145`](backend/src/escrowAutoCancel.js#L145)) | `backend/tests/core_gating_testnet_test.js` |

Design posture stated in whitepaper v0.9, section 6, which counsel is asked to test: a software provider whose users keep total independent control of the value, consistent with the approach described in FinCEN FIN-2019-G001, and a software-only role under the Illinois Digital Assets and Consumer Protection Act (205 ILCS 731) when the provider does not control transactions.

### A3. Four questions for the money-transmitter opinion (gate `non_custodial_legal_opinion`)

1. **Federal (FinCEN).** Given that donors sign their own `EscrowCreate`, VeriChar never holds funds, keys, key shares, or fulfillments, and VeriChar prepares only unsigned transactions, is VeriChar a money transmitter under the Bank Secrecy Act as interpreted in FIN-2019-G001? Does that change if VeriChar runs the public API that prepares the unsigned `EscrowFinish` and `EscrowCancel` payloads, or the scheduled screening job described in A5?
2. **The independent oracles and key-share holders.** The two oracle operators hold the key shares that recover the fulfillment, and together they multi-sign the release. Does their role create money-transmitter or custodial exposure for them, and does VeriChar's role in registering their public keys (`VENDOR_ORACLE_REGISTRY_JSON`, read by `readVendorTrustConfig` ([`backend/src/vendorVerification.js#L746`](backend/src/vendorVerification.js#L746))) or excluding its own addresses from their signer list create exposure for VeriChar?
3. **State money-transmitter licensing.** In Illinois (205 ILCS 731 and the state's money-transmission statute) and in the other states where donors, charities, and vendors are located, does this non-custodial escrow model need a license, qualify for an exemption, or need a no-action position? Which states should be analyzed first?
4. **Control edge cases.** Are any of these "control" for licensing purposes: (a) the 2-of-2 release account with `asfDisableMaster`; (b) VeriChar's ability to deny a release through the fail-closed vendor release gate (`evaluateVendorReleaseGate` ([`backend/src/vendorVerification.js#L651`](backend/src/vendorVerification.js#L651))); (c) VeriChar's ability to revoke a credential (`CredentialDelete`) that gates deposits; (d) the permissionless `EscrowCancel` sweep, which can only return funds to the donor?

Related items for the same engagement, already listed in [`SECURITY.md`](SECURITY.md) ("Illinois gates"): charitable solicitation registration (225 ILCS 460), the Charitable Trust Act (760 ILCS 55), consumer-protection review of words like "verified", "proof", and "tracked", and the tax treatment of the public "Support VeriChar" account link.

### A4. 501(c)(3) verification disclaimer (gate `charity_verification_signoff`)

- What VeriChar checks, published at `GET /v1/verification-standards` (`getVerificationStandards` ([`backend/src/verificationStandards.js#L321`](backend/src/verificationStandards.js#L321))): IRS EO BMF (subsection `03`), IRS Publication 78, the IRS Automatic Revocation list (respecting reinstatements), OFAC SDN names and XRP addresses, plus domain and wallet-ownership proofs. The check is `evaluatePublicRegistries` ([`backend/src/publicRegistryCheck.js#L233`](backend/src/publicRegistryCheck.js#L233)).
- **A VeriChar credential is VeriChar's dated attestation about public snapshots. It is not an IRS determination, a legal sanctions clearance, or a tax receipt.** Marking a charity verified as a product action is a closed door (`403 compliance_closed`).
- Whitepaper v0.9: the charity, not VeriChar, issues donor acknowledgments, and should do so only after fulfillment, because an unfulfilled escrow returns to the donor.
- Ask: is this process, the disclaimer wording, and the reviewer step adequate, and what must change before charities are described as "verified"?

### A5. OFAC screening cadence (gate `sanctions_screening`)

Built on this branch: a report-only re-screening runner, `runScheduledScreening` ([`backend/src/scheduledScreening.js#L173`](backend/src/scheduledScreening.js#L173)), with the CLI `npm run screening:run` (`main` ([`backend/src/runScreeningCron.js#L105`](backend/src/runScreeningCron.js#L105))). It re-screens charities (IRS and OFAC), vendors (OFAC on legal name, DBAs, officers, and payout wallet; SAM.gov Exclusions), and donor wallets (OFAC XRP addresses), fail-closed, and outputs **unsigned** `CredentialDelete` payloads for newly flagged organizations. It reuses the existing checks unchanged.

Not yet in place, and why the gate stays pending: automated downloads of the public files, a live Render Cron Job, a documented cadence, and counsel review. **Proposed** cadence for counsel to accept or change: OFAC SDN and SAM.gov Exclusions daily and before any release; IRS files after each monthly publication; credentials expire after at most 31 days (`DEFAULT_EXPIRATION_SECONDS` in `backend/src/credentialLifecycle.js`), so stale evidence lapses on its own.

Honest limits to review: name matching is exact on normalized tokens, so it can miss spelling variants and can flag namesakes. A hit is held for human review and is never published as a finding. OFAC XRP addresses come only from the "Digital Currency Address - XRP" remarks in OFAC's legacy files.

### A6. Privacy data map (gate `privacy_review`, GDPR and CCPA)

| Data | Where it lives | Protection | On-chain? |
| --- | --- | --- | --- |
| Intake: organization name, contact name, contact email, website, EIN (charities), XRPL account, summary, vendor tier (`validateApplication` ([`backend/src/applicationData.js#L45`](backend/src/applicationData.js#L45)); explicit `privacyConsent: true` required) | Postgres `applications.private_data` (Render, Oregon) | AES-256-GCM with `APPLICATION_DATA_KEY` (`encryptPrivateData` ([`backend/src/applicationData.js#L16`](backend/src/applicationData.js#L16))); the key is never in git or logs | **No** |
| Public directory fields (`public_name`, `public_summary`, `xrpl_account`) | Postgres, set only through reviewer status changes | Public by design, for verified charities that opt in | No |
| Bot protection | Cloudflare Turnstile token, checked server-side and not stored | Cloudflare's processing | No |
| Audit memos | XRPL | `MemoData` is `{ codeHash, dataHash, event, v }` only (`buildMemoPayload` ([`backend/src/auditMemo.js#L208`](backend/src/auditMemo.js#L208))); secret field names rejected (`assertNoSecretKeys` ([`backend/src/auditMemo.js#L127`](backend/src/auditMemo.js#L127))) | Hashes only |
| Credentials | XRPL `Credential` entry | Subject is a public XRPL address; generic `CredentialType`, never an EIN (`SECURITY.md`) | Address and type only |
| Screening reports | Operator's file or stdout | Ids, hashes, reason codes, and public credential-subject addresses; donor wallets are hashed | No |
| Monitoring status | `GET /v1/monitoring/status` | Configuration as booleans only, never values (`configPresence` ([`backend/src/monitoring.js#L51`](backend/src/monitoring.js#L51))) | No |

Open questions for counsel: a retention schedule (not defined yet), deletion and access-request handling, notices and the consent wording, international transfer (Render, Cloudflare), and whether a hashed EIN inside a subject hash is personal data in any regime.

---

## Part B: For independent security auditors and penetration testers

### B1. Scope

- **Code:** `backend/src` at `8194524` plus this branch. Node.js, `xrpl` (xrpl.js), `five-bells-condition`, `pg`, `dotenv` (see `backend/package.json`).
- **Hosts:** `verichar.net` and `www.verichar.net` (static site) and `api.verichar.net` (Node API), both on Render. The API is public; tenant and reviewer routes need SHA-256-hashed bearer tokens with scopes (`authenticate` ([`backend/src/api.js#L54`](backend/src/api.js#L54))).
- **Ledger:** XRPL Testnet only. Do not test against Mainnet; the code refuses it.
- **Out of scope unless agreed:** Render, Cloudflare, and GitHub platform infrastructure; denial-of-service volume tests.

### B2. Module map

| File | What to review | Anchors |
| --- | --- | --- |
| `backend/src/escrow.js` | Conditional escrow, mandatory `CancelAfter`, fulfillment-sized fee | `createConditionalEscrow` ([`backend/src/escrow.js#L38`](backend/src/escrow.js#L38)), `escrowFinishFeeDrops` ([`backend/src/escrow.js#L119`](backend/src/escrow.js#L119)), `finishEscrow` ([`backend/src/escrow.js#L146`](backend/src/escrow.js#L146)), `cancelEscrow` ([`backend/src/escrow.js#L209`](backend/src/escrow.js#L209)) |
| `backend/src/multisig.js` | 2-of-2 signer list, excluded VeriChar addresses, master-key disable, multisig fees, combine checks | `validateSignerList` ([`backend/src/multisig.js#L80`](backend/src/multisig.js#L80)), `buildSignerListSetTx` ([`backend/src/multisig.js#L126`](backend/src/multisig.js#L126)), `disableMasterKey` ([`backend/src/multisig.js#L166`](backend/src/multisig.js#L166)), `prepareMultisigTx` ([`backend/src/multisig.js#L233`](backend/src/multisig.js#L233)), `combineMultisigTxs` ([`backend/src/multisig.js#L268`](backend/src/multisig.js#L268)) |
| `backend/src/fulfillmentCustody.js` | AES-256-GCM sealing bound to one escrow (AAD), Shamir over GF(256), condition check on recovery | `splitSecret` ([`backend/src/fulfillmentCustody.js#L78`](backend/src/fulfillmentCustody.js#L78)), `sealFulfillment` ([`backend/src/fulfillmentCustody.js#L165`](backend/src/fulfillmentCustody.js#L165)), `unsealFulfillment` ([`backend/src/fulfillmentCustody.js#L198`](backend/src/fulfillmentCustody.js#L198)), `sealAndSplitForCustodians` ([`backend/src/fulfillmentCustody.js#L235`](backend/src/fulfillmentCustody.js#L235)), `recoverFulfillment` ([`backend/src/fulfillmentCustody.js#L245`](backend/src/fulfillmentCustody.js#L245)) |
| `backend/src/depositGating.js` | `DepositAuth`, credential `DepositPreauth`, Permissioned Domain membership rule, expiry by close time | `buildDepositPreauthByCredentialTx` ([`backend/src/depositGating.js#L105`](backend/src/depositGating.js#L105)), `isCredentialLive` ([`backend/src/depositGating.js#L205`](backend/src/depositGating.js#L205)), `verifyDomainAndCredentialGate` ([`backend/src/depositGating.js#L223`](backend/src/depositGating.js#L223)) |
| `backend/src/escrowAutoCancel.js` | Strict `closeTime > CancelAfter`, owner filtering, `OfferSequence` recovery | `isEscrowCancellable` ([`backend/src/escrowAutoCancel.js#L52`](backend/src/escrowAutoCancel.js#L52)), `findExpiredEscrows` ([`backend/src/escrowAutoCancel.js#L95`](backend/src/escrowAutoCancel.js#L95)), `sweepExpiredEscrows` ([`backend/src/escrowAutoCancel.js#L180`](backend/src/escrowAutoCancel.js#L180)) |
| `backend/src/vendorVerification.js` | Tier 1 attestations (two roles, two keys), Tier 2 vendor-signed and charity-countersigned bundles, escrow binding, replay window, release gate | `verifyOracleAttestation` ([`backend/src/vendorVerification.js#L297`](backend/src/vendorVerification.js#L297)), `verifyOracleTier` ([`backend/src/vendorVerification.js#L337`](backend/src/vendorVerification.js#L337)), `verifyPodBundle` ([`backend/src/vendorVerification.js#L499`](backend/src/vendorVerification.js#L499)), `evaluateVendorReleaseGate` ([`backend/src/vendorVerification.js#L651`](backend/src/vendorVerification.js#L651)), `readVendorTrustConfig` ([`backend/src/vendorVerification.js#L746`](backend/src/vendorVerification.js#L746)) |
| `backend/src/credentialLifecycle.js` | Credential read from one validated ledger, issue, revoke, reconcile decision | `readCredentialOnLedger` ([`backend/src/credentialLifecycle.js#L72`](backend/src/credentialLifecycle.js#L72)), `buildCredentialDeleteTx` ([`backend/src/credentialLifecycle.js#L130`](backend/src/credentialLifecycle.js#L130)), `decideCredentialAction` ([`backend/src/credentialLifecycle.js#L166`](backend/src/credentialLifecycle.js#L166)), `reconcileOrganizationCredential` ([`backend/src/credentialLifecycle.js#L195`](backend/src/credentialLifecycle.js#L195)) |
| `backend/src/publicRegistryCheck.js` | IRS and OFAC parsers (multi-line CSV, spillover remarks), fail-closed loading, name normalization | `parseOfacCsv` ([`backend/src/publicRegistryCheck.js#L91`](backend/src/publicRegistryCheck.js#L91)), `buildOfacIndex` ([`backend/src/publicRegistryCheck.js#L117`](backend/src/publicRegistryCheck.js#L117)), `loadPublicRegistries` ([`backend/src/publicRegistryCheck.js#L198`](backend/src/publicRegistryCheck.js#L198)), `evaluatePublicRegistries` ([`backend/src/publicRegistryCheck.js#L233`](backend/src/publicRegistryCheck.js#L233)) |
| `backend/src/vendorRegistryCheck.js` | SAM.gov extract parsed by header, `.gov`/`.us` state source and freshness, domain token, wallet proof bound to EIN | `parseSamExclusionsCsv` ([`backend/src/vendorRegistryCheck.js#L68`](backend/src/vendorRegistryCheck.js#L68)), `evaluateVendorRegistries` ([`backend/src/vendorRegistryCheck.js#L144`](backend/src/vendorRegistryCheck.js#L144)) |
| `backend/src/applicationData.js` | Intake validation, AES-256-GCM encryption at rest | `validateApplication` ([`backend/src/applicationData.js#L45`](backend/src/applicationData.js#L45)), `encryptPrivateData` ([`backend/src/applicationData.js#L16`](backend/src/applicationData.js#L16)), `decryptPrivateData` ([`backend/src/applicationData.js#L26`](backend/src/applicationData.js#L26)) |
| `backend/src/api.js` | Routing, auth, CORS, body limit (16 KB), Turnstile, closed doors, Testnet-only paths, new `GET /v1/monitoring/status` | `authenticate` ([`backend/src/api.js#L54`](backend/src/api.js#L54)), `verifyApplicationChallenge` ([`backend/src/api.js#L85`](backend/src/api.js#L85)), `productDoor` ([`backend/src/api.js#L111`](backend/src/api.js#L111)), `readBody` ([`backend/src/api.js#L129`](backend/src/api.js#L129)), `createApiServer` ([`backend/src/api.js#L211`](backend/src/api.js#L211)) |
| `backend/src/scheduledScreening.js` (new) | Fail-closed batch re-screen, unsigned revocations, no PII in report | `runScheduledScreening` ([`backend/src/scheduledScreening.js#L173`](backend/src/scheduledScreening.js#L173)) |
| `backend/src/monitoring.js` (new) | Bounded probes, booleans-only config, XRPL probe cache | `configPresence` ([`backend/src/monitoring.js#L51`](backend/src/monitoring.js#L51)), `createXrplProbe` ([`backend/src/monitoring.js#L115`](backend/src/monitoring.js#L115)), `evaluateOperationalStatus` ([`backend/src/monitoring.js#L136`](backend/src/monitoring.js#L136)) |

### B3. Invariants to attack (each one, broken, is a finding)

1. No code path signs with, stores, logs, or returns a seed, private key, key share, preimage, or fulfillment.
2. One oracle (one key, one share, one attestation role) can never release an escrow or recover a fulfillment.
3. An attestation or proof-of-delivery bundle for escrow A can never release escrow B (binding to owner, sequence, and condition) and cannot be replayed outside its time window.
4. Any non-Testnet `XRPL_WS_URL` stops startup, and every Mainnet path answers `404`.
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

- **Two roles, both required, two different organizations and keys:** `vendor_fulfillment` (the vendor's own order and delivery system) and `delivery_confirmation` (an independent feed, for example carrier tracking). Neither may be operated by VeriChar.
- **What you sign:** a domain-separated attestation bound to one escrow (`escrow_owner`, `escrow_sequence`, `condition`), with a SHA-256 hash of your order reference (never customer data), `issued_at` and `expires_at` (at most 24 hours), and a nonce. The reference helpers are `createOracleAttestation` ([`backend/src/vendorVerification.js#L239`](backend/src/vendorVerification.js#L239)) and `signOracleAttestation` ([`backend/src/vendorVerification.js#L258`](backend/src/vendorVerification.js#L258)). They run on your machine, with your key.
- **Registration:** you give VeriChar only your **public key**, your role, and `independent_of_verichar: true`. It goes into `VENDOR_ORACLE_REGISTRY_JSON`.
- **Release:** when both attestations verify, the gate prepares an unsigned `EscrowFinish` with a hash-only memo. The key-share holders recover the fulfillment on their own machines, and the two release-account signers multi-sign it.
- **Your operational duties:** key custody (ceremony), uptime, refusing to attest disputed deliveries, and following the runbook's key-compromise steps.

### C2. Tier 2: small-vendor proof of delivery (pilot)

- The vendor hashes its delivery evidence on its own device (receipt, photo, carrier tracking, invoice, signed delivery note) and signs the list of hashes with the wallet key of the escrow's `Destination` (`createPodBundle` ([`backend/src/vendorVerification.js#L450`](backend/src/vendorVerification.js#L450)), `signPodBundleAsVendor` ([`backend/src/vendorVerification.js#L471`](backend/src/vendorVerification.js#L471))).
- The receiving charity, or an independent verifier listed in `VENDOR_POD_TRUSTED_RECEIVERS_JSON`, countersigns (`countersignPodBundle` ([`backend/src/vendorVerification.js#L480`](backend/src/vendorVerification.js#L480))).
- Raw files never leave the vendor. Only hashes are checked and recorded.
- **Pilot shape (proposed):** one charity, one small vendor, Testnet first, a handful of real needs with Testnet XRP, and a written review of what failed. Success criteria and sign-off are agreed in writing before any Mainnet discussion.

---

## Contact and next step

Brianne Salato, founder, VeriChar: through the contact on [verichar.net](https://verichar.net). Code: [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net). Please reply with scope, timeline, and fee, or with questions. Every open gate and its evidence is public at `GET https://api.verichar.net/v1/mainnet/readiness`.
