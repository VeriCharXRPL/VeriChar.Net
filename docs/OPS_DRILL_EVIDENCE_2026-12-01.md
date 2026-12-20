# VeriChar.Net Step 1 operational drill evidence

**Date:** 1 December 2026  
**Timezone:** America/Chicago (CST, UTC-6), with UTC recorded alongside  
**Branch:** `ops/step1-monitoring-sanctions-dryrun` (off `main` at `59177ca`)  
**Attribution:** Brianne Salato — Founder & Architect, VeriChar.Net (solo founder; never a group project)  
**Network:** XRPL Testnet only (`wss://testnet.xrpl-labs.com`). No Mainnet activity. No signing seeds, private keys, or personal data were written to disk, git, or the ledger.

This is a record of a live operational drill and a tabletop walkthrough. It is **not** a legal opinion, a security audit, a penetration-test report, an oracle-partner agreement, or founder sign-off. `ready_for_mainnet` stays `false`.

## 1. Readiness gate count

Evaluated from `backend/src/mainnetReadiness.js` / `GET /v1/mainnet/readiness`, before and after this drill:

| | Before (origin/main `59177ca`) | After this drill |
| --- | --- | --- |
| Total gates | 19 | 19 |
| Verified on Testnet | 8 | 8 |
| Pending sign-off | 11 | 11 |
| `ready_for_mainnet` | `false` | `false` |
| Product doors | `403 compliance_closed` | unchanged |
| Mainnet API | `404 network_unavailable` | unchanged |
| Signing-seed endpoints | none | none |

No gate was promoted. A gate is promoted only when it is 100% satisfied and does not still need counsel, an auditor, an outside delivery-verification partner, or founder sign-off. This drill closed none of those external requirements. Evidence strings for `sanctions_screening`, `production_monitoring`, and `incident_response_runbook` were updated to point here; their status stays `pending_signoff`.

## 2. Live OFAC SDN sync (official U.S. Treasury)

Source: U.S. Treasury OFAC Sanctions List Service, via `backend/src/ofacDatasetSync.js` (`fetchOfacSdnXrpDataset` and `syncOfacLegacyDatasets`). HTTPS, official Treasury hosts only. Report-only: no one was screened, blocked, or cleared as a legal finding.

The same official bytes were fetched twice (direct module call, then `npm run ops:cadence -- --sync-ofac-legacy`) and produced the same SHA-256 digests.

### 2.1 SDN Advanced XML (canonical official export)

| Field | Value |
| --- | --- |
| URL | `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_ADVANCED.XML` |
| Fetched at (UTC) | 2026-12-01T08:27:04.020Z |
| Fetched at (America/Chicago) | 1 December 2026, 2:27:04 AM CST |
| Format | `sdn_advanced_xml` |
| Bytes | 129,071,029 |
| SHA-256 | `0d217ae9abb92aacaebb7d7f721f8a6a1fb3b4e167d9096d1aa3890d5106f04a` |
| XRP entry count | 1 |
| Labeled XRP count | 1 |
| Labeled address | `rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66` (OFAC SDN entity 33854; already the published fixture in `backend/tests/mainnetHardening_test.js`) |

### 2.2 Legacy CSVs (the files `npm run screening:run -- --sync-ofac` uses)

| File | Official URL | Fetched at (UTC) | America/Chicago | Bytes | SHA-256 | Labeled XRP addresses |
| --- | --- | --- | --- | --- | --- | --- |
| `SDN.CSV` | `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV` | 2026-12-01T08:27:04.481Z | 2:27:04 AM CST | 5,855,269 | `89b2a6d6d825d3a0a5033c9d523ef8a5e05a0b766ccff1ad934aea7436da49b9` | 0 (XRP addresses live in comments) |
| `ALT.CSV` | `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV` | 2026-12-01T08:27:04.798Z | 2:27:04 AM CST | 1,066,818 | `2e342dc26cd1df3e11efba14d54d61d9290e255b502667b5eb2244e203b3ff5a` | 0 |
| `SDN_COMMENTS.CSV` | `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_COMMENTS.CSV` | 2026-12-01T08:27:05.071Z | 2:27:05 AM CST | 48,137 | `8255ce1eb2b85e08bac9e378eb8b28c59ca4926a3645f9421502cc11d48b86f1` | 1 (`rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66`) |

Advanced XML and `SDN_COMMENTS.CSV` independently named the same official SDN XRP address. The first direct fetch of `SDN_ADVANCED.XML` at 2026-12-01T08:22:47.963Z (2:22:47 AM CST) had the same SHA-256, byte length, and entry count.

Honest limits: this verifies download, HTTPS/host allowlisting, SHA-256 provenance, and XRP-address parsing against live Treasury files. It does not automate IRS EO BMF / Pub 78 / Auto-Revocation or SAM.gov downloads, it does not create the production Render Cron Job, and counsel has not reviewed the cadence. Gate `sanctions_screening` stays pending.

## 3. Live production monitoring status and Testnet watchdog

### 3.1 `GET https://api.verichar.net/v1/monitoring/status`

Probed twice. Both answers were HTTP 200, `status: "ok"`, with every required guardrail still in place.

| Field | First probe | Cadence probe |
| --- | --- | --- |
| Checked at (UTC) | 2026-12-01T08:22:11.609Z | 2026-12-01T08:27:05.453Z |
| Checked at (America/Chicago) | 2:22:11 AM CST | 2:27:05 AM CST |
| HTTP status | 200 | 200 |
| `status` | `ok` | `ok` |
| API | `ok` | `ok` |
| Active network | `testnet` | `testnet` |
| Database | `ok` (12 ms, then 11 ms) | `ok` |
| XRPL Testnet | `ok`, validated ledger 137341, `server_state: full` | `ok`, validated ledger 137422, `server_state: full` |
| `application_data_key_valid` | `true` | `true` |
| `turnstile_secret_key` | `true` | `true` |
| `ready_for_mainnet` | `false` | `false` |
| `mainnet_enabled` | `false` | `false` |
| Product doors | `403 compliance_closed` | unchanged |
| Mainnet API | `404 network_unavailable` | unchanged |
| Signing-seed endpoints | none | none |
| Pending gates (API warning) | 11 | 11 |
| API `code_version` | `821c0fe` | `821c0fe` |

`code_version: 821c0fe` is the merge of pull request #17 (Enterprise Analytics Portal). Later merges on `main` (`#18`–`#22`) were documentation and static-site changes, so the API service not showing `59177ca` is consistent with a backend that did not need to redeploy. Guardrails on the live API still match source.

Warnings (expected, fail-closed): vendor oracle registry empty, vendor proof-of-delivery trusted receivers empty, API tokens not configured, 11 readiness gates pending sign-off.

### 3.2 `npm run monitor:watch` on live XRPL Testnet

Single-pass CLI (`backend/src/runMonitoringWatch.js`) against `wss://testnet.xrpl-labs.com`, watching only the public donor address created for this drill (config lived in `/tmp`, never git; no seeds).

| Field | Value |
| --- | --- |
| Checked at (UTC) | 2026-12-01T08:26:59.160Z |
| Checked at (America/Chicago) | 2:26:59 AM CST |
| Watched escrow owner | `rGppzxDowSN6eaLru4svk2NzQdwz7PhQxn` (public Testnet address only) |
| Result | `severity: "ok"`, `alerts: []`, exit code 0 |
| Code version recorded | `59177ca` |

During the live escrow test, `evaluateEscrowExpiries` (the same watchdog function the CLI uses) flagged that escrow as `expired_ready_for_cancel` once the validated ledger close time passed `CancelAfter`, and then a third party cancelled it (section 4). After the cancel, a second watch of the same owner correctly found nothing left to alert on.

Honest limits: there is still no production oracle / release account to watch for signer-list drift, no external uptime monitor, no scheduled Render Cron Job, no alert router, and no on-call owner. Gate `production_monitoring` stays pending.

### 3.3 Combined cadence runner (`npm run ops:cadence`)

New single-shot runner: `backend/src/runOpsCadence.js`, script `ops:cadence`. Live command:

```bash
XRPL_WS_URL=wss://testnet.xrpl-labs.com npm run ops:cadence -- --sync-ofac-legacy --code-hash 59177ca
```

| Field | Value |
| --- | --- |
| Policy | `verichar/ops-cadence/v1` |
| Checked at (UTC) | 2026-12-01T08:26:59.142Z |
| Checked at (America/Chicago) | 2:26:59 AM CST |
| Severity | `ok` |
| Exit code | 0 |
| OFAC Advanced XML | ok (digest above) |
| OFAC legacy CSVs | ok (digests above) |
| Status probe | ok (HTTP 200, section 3.1) |
| Watch | skipped (`no_watch_config` — no production watch list yet) |

The runner is fail-closed and secret-free (unit-tested in `backend/tests/runOpsCadence_test.js`): OFAC or network failure exits 1, a degraded production status exits 2, a critical watchdog exits 3, and disallowed status URLs are refused. It is ready to be invoked by a Render Cron Job or a daily routine. **No Cron Job and no routine were created in this change** (a Render Cron Job is a billed dashboard service and is still a deliberate founder action; same policy as the existing screening and watch job docs).

## 4. Live XRPL Testnet operational verification

Suite: `backend/tests/ops_step1_testnet_test.js`, run as:

```bash
XRPL_WS_URL=wss://testnet.xrpl-labs.com RUN_LIVE_TESTNET=1 node --test tests/ops_step1_testnet_test.js
```

Result: 4/4 passed (3 offline unit tests + 1 live test). Ephemeral wallets came from the Testnet faucet into process memory only (`tests/helpers/testnetFaucet.js`); they were never written to disk or git. Evidence below is public addresses, transaction hashes, and validated ledger indices only. No seeds, private keys, or fulfillments are recorded.

**Public Testnet accounts used in this drill**

| Role | Classic address |
| --- | --- |
| Donor (escrow owner) | `rGppzxDowSN6eaLru4svk2NzQdwz7PhQxn` |
| Charity / vendor recipient | `raueoYUJwSp1j9YYZ9TZW9gQNCQ5QLgzdU` |
| Independent third-party sweeper | `rJW1RsDKiV22w2fzLZkF3tyKaNxwRj7eCU` |

Network: `wss://testnet.xrpl-labs.com`. Explorer: `https://testnet.xrpl.org/transactions/<hash>`.

### 4.1 Wallet-ownership proof

VeriChar's actual verifier (`backend/src/walletProof.js`: `createOwnershipChallenge`, `signOwnershipChallenge`, `verifyOwnershipProof`). Off-ledger, no fee. The proven address was then read back from the validated Testnet ledger.

| Field | Value |
| --- | --- |
| `valid` | `true` |
| Proven address | `raueoYUJwSp1j9YYZ9TZW9gQNCQ5QLgzdU` |
| Challenge hash (SHA-256 of the exact signed bytes) | `142584a80000b9d89c43a476bcf0f861d4712f06b729b3cb6dd54d4e344eac76` |
| Public-key hash | `793528acd997bb5e10a9d5904412809abba5e42ffdcbe147c21d97a6c6236043` |
| Validated ledger index | 137399 |

Wrong-key proofs are rejected (`address_mismatch`); expired proofs are rejected (`expired`). Hash-only audit data contains no EIN, address, or secret.

### 4.2 `DepositAuth` + classic `DepositPreauth` (Authorize)

| Step | Type | Result | Transaction hash | Validated ledger |
| --- | --- | --- | --- | --- |
| Enable `asfDepositAuth` on the charity account | `AccountSet` | `tesSUCCESS` | `CDFE8AD738533DBAA947BC23EF1E5FFCD480470CE4D58CEBCB27D7C1199931FF` | 137401 |
| Unauthorized Payment (donor → charity, no preauth) | `Payment` | `tecNO_PERMISSION` | `F993D165A6B974FA327738073C816C8D9ED1ADE87547A855CC66F146A325FD1E` | 137403 |
| Charity authorizes the donor | `DepositPreauth` (`Authorize`) | `tesSUCCESS` | `8B68679DE54B0FAE2C821C51490B4DD8F9B75DA8DEF316D398B4FB80024CA961` | 137405 |
| Authorized Payment (same donor → charity) | `Payment` | `tesSUCCESS` | `F67EA3D4157B037D10503ACFBEEE342D84559C57425FCF5E230C9942DEC2A107` | 137407 |

`deposit_authorized` was `false` before the preauth and `true` after. This is the classic address-based `DepositPreauth` path (complementing the already-verified credential-based path in `backend/tests/core_gating_testnet_test.js`).

### 4.3 Permissionless third-party `EscrowCancel`

| Step | Type | Result | Transaction hash | Validated ledger |
| --- | --- | --- | --- | --- |
| Donor creates a 5 XRP conditional escrow (`CancelAfter` required) | `EscrowCreate` | `tesSUCCESS` | `9DFA5C36B52B9E9179E9CBEAD5537404E77811C95204C3ADEEDC75054A604DFD` | 137409 |
| Validated ledger close time first exceeded `CancelAfter` (Ripple time 849428787 ≈ 2026-12-01 2:26:27 AM CST) | — | — | — | 137411 (close time 849428790, 2:26:30 AM CST) |
| Third-party sweeper submits `EscrowCancel` (neither donor nor recipient) | `EscrowCancel` | `tesSUCCESS` | `F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3` | 137413 |

Confirmed on the validated `tx` lookup: `Account` = `rJW1RsDKiV22w2fzLZkF3tyKaNxwRj7eCU` (sweeper), `Owner` = `rGppzxDowSN6eaLru4svk2NzQdwz7PhQxn` (donor). The donor's validated balance increased by exactly 5,000,000 drops. The sweeper's balance decreased (network fee only); the sweeper received none of the escrow. `OfferSequence` was 137399.

## 5. Tabletop: Incident Response Runbook

Document walked: [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md) (draft of 30 November 2026, sections 0–6). This was a tabletop plus the live proofs in section 4. It is **not** an independent review and does **not** close gate `incident_response_runbook`.

**Section 0 ground rules.** Still hold in source and on the live API: VeriChar never holds seeds or funds; builders emit unsigned transactions; memos are hash-only; fail closed; product doors stay closed (`403 compliance_closed`), config stays Testnet-only, Mainnet stays `404 network_unavailable`. No step in this drill asked anyone for a seed.

**Scenario A — oracle key copied.** Tabletop only. The written contain-and-rotate path is consistent with the code (`VENDOR_ORACLE_REGISTRY_JSON` fail-closed, 2-of-2 `SignerListSet` that must be multi-signed by the *current* list, master key disabled so one stolen key cannot rotate the list alone). Not executed on a production or long-lived Testnet release account, because no production signers or production signer keys exist, and VeriChar must not generate those keys itself. Prior live Testnet proof that a signature from only one signer is rejected (`tefBAD_QUORUM`) remains in `backend/tests/multisig_custody_testnet_test.js`. Cannot be completed until custody of the vendor and charity release keys used by VeriChar's own oracle is signed off.

**Scenario B — oracle key lost.** Partial live proof. If quorum can never be met, donor funds are not stuck: after `CancelAfter`, anyone may return the XRP to the donor. This drill proved that live (section 4.3, third-party `EscrowCancel`, `tesSUCCESS`, full 5 XRP refund). Retiring a production release account and standing up a replacement through the key-ceremony protocol cannot be done yet (no production release account).

**Scenario C — IRS auto-revocation and OFAC wallet hit.** Tabletop plus existing unit coverage in `backend/tests/scheduledScreening_test.js` (exit 2, `humanReview` rows, unsigned `CredentialDelete`). Not run as a production screening: there is no production manifest, no live issued credentials to revoke, and IRS / SAM.gov snapshots are not yet auto-downloaded. The live OFAC sync did confirm that the official SDN XRP address is parsed from Treasury's current files. Submitting a `CredentialDelete` would require an issuer key VeriChar does not (and must not) hold for this drill.

**Scenario D — corrupt OFAC file.** Confirmed in unit tests: a missing, empty, malformed, non-Treasury, or failed OFAC fetch fails closed (exit 1); nobody is cleared and nothing is revoked. The new cadence runner has the same fail-closed behavior (exit 1). A corrupt file was not injected against the live Treasury service.

**Scenario E — `GET /v1/monitoring/status` returns 503 and an external monitor alerts.** Not completed. The live endpoint was healthy (HTTP 200, `ok`) at both probes. The cadence runner maps a degraded / 503 probe to exit 2 (unit-tested). There is still **no external uptime monitor, no scheduled production job, and no on-call owner**, so "confirm the external monitor alerts and someone acknowledges" cannot be ticked.

**T+24 h public notice / individual notices.** A seed-free, PII-free outline was reviewed against section 5 (facts, tx hashes, ledger indices, what was and was not affected). No incident occurred on 1 December 2026, so no notice was published.

**Reviewer sign-off.** Not obtained. Independent review of this runbook is still required before the gate can be proposed for closure.

## 6. Tabletop: Key Ceremony Protocol

Document walked: [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md).

**Status is unchanged: no key ceremony has been performed. No production signer has been engaged, and no production signer key exists.** This tabletop reviewed the protocol; it was not a ceremony.

Findings:

- The non-negotiable rules (VeriChar never holds a signer key; each signer generates its key on its own hardware; two independent organizations; nothing secret in git or environment variables; quorum stays 2-of-2) are consistent with `backend/src/multisig.js` (`DOUBLE_ORACLE_POLICY`) and with the incident runbook's rotation path.
- Public-key verification (`xrpl.deriveAddress`) and the off-ledger wallet-ownership possession proof recommended in ceremony step 6 were re-exercised in this drill (section 4.1).
- Post-setup checks (`fetchOracleAccountState`, `evaluateOracleAccountHealth`, `npm run monitor:watch`) are built and were exercised on Testnet accounts in prior tests and, for the escrow watchdog, in this drill. They cannot be attached to a production release account until a real ceremony exists.
- Planned rotation, compromise, and lost-key paths correctly refuse to re-enable the master key or set a regular key as a shortcut.

Gate `key_ceremony_signer_custody` stays pending until a witnessed ceremony is actually carried out, logged (public values only), and signed by each independent signer and a witness.

## 7. What still requires external sign-off

All 11 pending gates remain pending, including:

- **Tax / legal counsel:** `non_custodial_legal_opinion`, `charity_verification_signoff`, counsel review of the sanctions cadence (`sanctions_screening`), and `privacy_review`.
- **External security audit / pentest:** `independent_security_audit`, `penetration_test`. Packets are ready (`SECURITY_AUDIT_SCOPE.md`); no auditor or tester has been engaged.
- **Outside partner selection for delivery verification, retired (never VeriChar):** `oracle_partner_and_pod_pilot`, and the actual witnessed ceremony in `key_ceremony_signer_custody`.
- **Operational owners still missing for code-complete-but-not-scheduled work:** a production Render Cron Job (and IRS / SAM.gov automation) for `sanctions_screening`; an external uptime monitor, scheduled watch/cadence job with alert routing, and an on-call owner for `production_monitoring`; independent review and reviewer sign-off for `incident_response_runbook`.
- **Founder sign-off:** `founder_signoff`, last, and only after every other gate is closed.

## 8. Tests run for this branch

| Command | Result |
| --- | --- |
| `XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test` | **392 / 392 passed**, 0 failed (380 existing + 12 new offline unit tests) |
| `XRPL_WS_URL=wss://testnet.xrpl-labs.com RUN_LIVE_TESTNET=1 node --test tests/ops_step1_testnet_test.js` | **4 / 4 passed** (3 unit + 1 live Testnet, real hashes in section 4) |
| Live `npm run ops:cadence -- --sync-ofac-legacy` | exit 0, severity `ok` |
| Live `npm run monitor:watch` (temporary public-address config in `/tmp`) | exit 0, severity `ok` |

`backend/src/config.js`, `backend/src/compliance.js`, `enterprise.html`, the Turnstile site key, and `#vc-core` were not modified. `git diff` contains no seeds, private keys, fulfillments, or environment secrets.

## 9. Recommended next scheduling step (not done here)

A daily Render Cron Job (Node, root directory `backend`) should be created deliberately in the Render dashboard, not auto-added to `render.yaml`:

```bash
node src/runOpsCadence.js --sync-ofac-legacy
```

Suggested schedule: `0 11 * * *` (11:00 UTC, 5:00 AM America/Chicago), matching the already-documented sanctions job window. Failed runs (exit 1 / 2 / 3) should page the on-call owner, once that owner exists. When production escrow owners or oracle release accounts exist, pass `--watch-config` / `MONITORING_WATCH_CONFIG` (public addresses only) so the same job also runs the watchdog. An external monitoring check can additionally watch OFAC digest freshness and the public `/v1/monitoring/status` body (especially `ready_for_mainnet: false` and `status: ok`) and alert if the SHA-256 goes stale or the probe degrades.

The existing documented jobs remain valid and are still not created: `screening:run --sync-ofac --read-ledger` (needs IRS / SAM.gov files and counsel review) and `monitor:watch` every 15 minutes (needs a production watch list and an on-call owner).
