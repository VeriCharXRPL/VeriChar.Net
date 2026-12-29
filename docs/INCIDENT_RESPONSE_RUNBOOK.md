<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar Incident Response and Revocation Runbook

**Status: DRAFT, 1 December 2026. A tabletop walkthrough was recorded in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md). Not yet independently reviewed.** The Mainnet gate `incident_response_runbook` in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) stays **Pending sign-off** until an independent reviewer has read this runbook and signed off. Scenario E (external monitor acknowledgment) still cannot be completed until an external uptime monitor and on-call owner exist.

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper.

VeriChar is a solo-founder project by Brianne Salato, who is the incident owner for every step below until an on-call rotation exists. VeriChar runs on XRPL Testnet only. This document is not legal advice. Where this runbook and xrpl.org disagree about ledger behavior, xrpl.org wins.

## 0. Ground rules that hold in every incident

1. **VeriChar never holds donor funds, seeds, private keys, release keys, key shares, or fulfillments** (whitepaper v0.9, section 3). No step below asks anyone to send VeriChar a seed. Anyone who asks for one "to fix the incident" is part of the incident.
2. **VeriChar code prepares transactions unsigned.** `buildCredentialDeleteTx` (`backend/src/credentialLifecycle.js`), `buildDepositPreauthByCredentialTx` (`backend/src/depositGating.js`), `buildEscrowCancelTx` (`backend/src/escrowAutoCancel.js`), `buildSignerListSetTx` and `prepareMultisigTx` (`backend/src/multisig.js`), and the scheduled screening report (`backend/src/scheduledScreening.js`) all return unsigned JSON. The key holders sign on their own machines.
3. **Only hashes go on-chain.** Every incident transaction carries at most one `verichar/*` memo built by `backend/src/auditMemo.js`, whose `MemoData` is `{ codeHash, dataHash, event, v }`. Names, EINs, emails, wallet seeds, delivery evidence, and incident narratives never go in a memo. `assertNoSecretKeys` rejects secret field names.
4. **Fail closed.** When in doubt, withhold release. A withheld escrow costs the donor only time: after `CancelAfter`, anyone can return 100% of the escrowed XRP to the donor with `EscrowCancel` (`backend/src/escrowAutoCancel.js`).
5. **Do not open any product door to respond to an incident.** `backend/src/compliance.js` stays closed (`403 compliance_closed`), `backend/src/config.js` stays Testnet-only, Mainnet paths stay `404 network_unavailable`, and `POST /v1/networks/testnet/credentials` stays `405`.

## 1. Severity, first hour, and roles

| Severity | Examples | Acknowledge | Public notice |
| --- | --- | --- | --- |
| SEV-1 | An oracle signing key or key share copied or stolen; a fulfillment exposed; a wrong `EscrowFinish` validated; a secret in git or logs | Immediately | Within 24 hours of confirmation (section 5) |
| SEV-2 | A credential must be revoked after an OFAC or SAM.gov hit or an IRS auto-revocation; an oracle feed is down or disagrees; `GET /v1/monitoring/status` is `degraded` | Same day | In the next status update |
| SEV-3 | A stale dataset; `npm run screening:run` exits `1` (`failed_closed`); a non-security bug | Next business day | Changelog only |

First hour, every severity:

1. Write the start time (America/Chicago and UTC) and what was observed in a private incident log. Facts only.
2. Freeze releases: the vendor and charity key-share holders **do not** recover fulfillments or co-sign any `EscrowFinish` until the incident owner clears it. Escrows simply wait; nothing is lost.
3. Capture evidence without copying secrets: transaction hashes, ledger indexes, `GET /v1/monitoring/status` output, the screening report and its `reportHash`, Render deploy IDs, and the commit (`RENDER_GIT_COMMIT`).
4. Decide the playbook below and start it.

Roles (today one person; listed so they can be handed off later): **incident owner** (Brianne Salato), **independent signers** (the two signers named in the release account's signer list, never VeriChar), **affected parties** (charity, vendor, donor), **counsel** (once engaged).

## 2. Oracle key compromise

**Why the damage is bounded.** Release needs both signers. The release account's signer list is 2-of-2 (`DOUBLE_ORACLE_POLICY = { signerCount: 2, signerQuorum: 2, signerWeight: 1 }` in `backend/src/multisig.js`) and its master key is disabled, so one key alone is rejected by the ledger (`tefBAD_QUORUM`, proven live in `backend/tests/multisig_custody_testnet_test.js`). The fulfillment's sealing key is split 2-of-2 (`sealAndSplitForCustodians` in `backend/src/fulfillmentCustody.js`), so one share reveals nothing. The Tier 1 release gate (`evaluateVendorReleaseGate` in `backend/src/vendorVerification.js`) requires both oracle roles from two different registered keys. A single stolen oracle key can still sign false attestations, so treat it as SEV-1.

**Contain (minutes).**

1. Freeze releases (section 1, step 2).
2. **Disable the oracle in the API trust anchors.** Remove its entry from `VENDOR_ORACLE_REGISTRY_JSON` on the `Api.VeriChar.Net` Render service, then save and redeploy. `readVendorTrustConfig` reads only public keys from that variable. With a role missing, `verifyOracleTier` fails closed and every Tier 1 release is denied. If the compromised party was a Tier 2 receiver or verifier, remove its address from `VENDOR_POD_TRUSTED_RECEIVERS_JSON` the same way.
3. Check `GET /v1/monitoring/status`: `config.vendor_oracle_registry` turns `false` if the list is now empty. That is expected, because releases fail closed.

**Rotate the signer list (hours).** Per xrpl.org [SignerListSet](https://xrpl.org/docs/references/protocol/transactions/types/signerlistset), a successful `SignerListSet` replaces the account's whole list, and it can be signed by "the current signer list". With the master key disabled and no regular key, the replacement must be multi-signed by the current quorum, which means both current signers.

1. The affected operator generates a new key pair on its own hardware (section 4), and both operators agree on the new list: the honest oracle plus the replacement, `SignerQuorum: 2`, weight 1 each. Pass VeriChar's operational addresses as `excludedAccounts` to `validateSignerList` so the builder refuses to list them.
2. Build the replacement with `buildSignerListSetTx` (it attaches a hash-only `verichar/signer-list-set` memo of addresses and weights) and fix every field with `prepareMultisigTx(client, tx, 2)`.
3. Each **current** signer signs on their own machine (`signMultisigTx` → `wallet.sign(tx, true)`), and the two signatures are combined with `combineMultisigTxs`. A stolen copy of a key does not stop the legitimate operator from signing this rotation.
4. Submit, then confirm with `getSigningSetup` that the validated ledger shows the new list and `disableMasterKey: true`.
5. Add the replacement oracle's **public** key to `VENDOR_ORACLE_REGISTRY_JSON` with `independent_of_verichar: true`.

**If the old key cannot sign at all** (lost, not just copied), the 2-of-2 quorum can never be met again. xrpl.org: with the master key disabled and no regular key, the signer list cannot be deleted (`tecNO_ALTERNATIVE_KEY`), and "there is no one who can restore access to your account" ([Disable Master Key Pair](https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/disable-master-key-pair)). Treat that release account as retired. Set up a new release account with a fresh 2-of-2 list and `asfDisableMaster` (`submitSignerListSet`, then `disableMasterKey`), and publish its address. No donor funds are stuck in the old account, because donor funds sit in the donors' own escrows, not in the release account.

**Pending conditional escrows.** Do not try to re-seal or re-split an existing fulfillment. Only the party that generated the condition can do that, and VeriChar never holds it. For every open escrow whose key shares were held by the compromised oracle:

1. Withhold release. The escrow cannot be finished without the fulfillment, and the fulfillment cannot be recovered from one share.
2. After `CancelAfter`, anyone can return it to the donor. Run `findExpiredEscrows(client, donorAddress)` (read-only) or `npm run screening:run -- --read-ledger` with the donor in `escrowOwners`, which lists the unsigned `EscrowCancel` payloads. Any account may sign and submit them, the donor included. Per xrpl.org [EscrowCancel](https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel), the XRP always returns to the escrow owner, never to the submitter. `GET /v1/networks/testnet/accounts/{address}/expired-escrows` (bearer token with `ledger:read`) exposes the same read-only list.
3. Tell affected donors they may create a new escrow for the same need once the new signer list is live (section 5).

## 3. Credential revocation

**Automated path (scheduled).** `npm run screening:run` (`backend/src/runScreeningCron.js` → `runScheduledScreening` in `backend/src/scheduledScreening.js`) re-screens every registered charity, vendor, and donor wallet against the latest IRS EO BMF, Pub 78, Auto-Revocation, OFAC SDN (with `SDN_COMMENTS.CSV`), and SAM.gov Exclusions snapshots. It reuses `evaluatePublicRegistries`, `evaluateVendorRegistries`, `screenOfac`, and `decideCredentialAction` unchanged. For each newly flagged organization it outputs an **unsigned** `CredentialDelete` (`buildCredentialDeleteTx`) with a hash-only `verichar/credential-delete` memo. The memo's data hash covers the issuer, subject, credential type, the registry `auditData` (dataset SHA-256s, reason codes, subject hash), and the run's policy and time. Exit codes: `0` clean, `2` flagged, `1` failed closed (a missing or corrupt dataset; nobody is cleared and nothing is revoked until the data is fixed).

Steps on exit code `2`:

1. Read the report's `results`. Rows with `humanReview: true` (OFAC or SAM.gov hits) are screens, not legal findings. A person checks the hit against the source record before anything is published about it.
2. The issuer's signers review each `revocations[].tx`, sign it on their own machines (multi-signed issuer: `prepareMultisigTx` → `signMultisigTx` → `combineMultisigTxs`), and submit it.
3. Confirm with `readCredentialOnLedger` (or `GET /v1/networks/testnet/credentials?issuer=…&subject=…` with a `ledger:read` token) that `exists: false`.
4. Keep the report file and its `reportHash`. Anyone holding the same public snapshots can recompute every dataset hash and the memo's data hash (`verifyAuditMemo`).

**Emergency manual path** (for example, a charity reports its own wallet compromised, or counsel instructs it):

1. Build the deletion with `buildCredentialDeleteTx({ account: issuer, issuer, subject, credentialType, audit: { codeHash, data } })`. Keep `data` to hashes and codes, for example `{ event: 'credential-delete', issuer, subject, credentialType, reason: 'emergency_manual', incidentRef: '<sha256 of the private incident log entry>' }`. The memo carries only the hash of that object.
2. Sign and submit as in step 2 above. xrpl.org [CredentialDelete](https://xrpl.org/docs/references/protocol/transactions/types/credentialdelete): the issuer or the subject can delete at any time, and anyone can delete an expired credential. So a charity that wants out can delete its own credential without VeriChar.

**DepositPreauth.** Deleting a subject's `Credential` entry removes that subject's access everywhere its credential was required: `DepositPreauth` by credential checks that the sender holds an accepted, unexpired credential, and `verifyDomainAndCredentialGate` (`backend/src/depositGating.js`) then reports the subject outside the Permissioned Domain. VeriChar cannot edit anyone else's `DepositPreauth` entries. If the **issuer or the credential type itself** is compromised (not just one subject), publish an instruction for every gated recipient to submit `DepositPreauth` with `UnauthorizeCredentials` for `{ Issuer, CredentialType }`. `buildDepositPreauthByCredentialTx({ account, credentials, unauthorize: true })` prepares it unsigned for them. Proven live in `backend/tests/core_gating_testnet_test.js`.

**Effect on active escrows.** A revocation does not move, freeze, or redirect any escrow. An existing escrow keeps its `Destination` and `Condition`, and the ledger lets it finish only with the fulfillment before `CancelAfter`, or be cancelled back to the donor after. Therefore:

- If the revoked party is a **vendor** (escrow `Destination`), key-share holders withhold release for every open escrow to that vendor. The escrows expire and return to donors through `EscrowCancel`.
- If the revoked party is a **charity**, its open needs stop accepting new escrows, and existing escrows are withheld and returned the same way.
- Honest limit from xrpl.org [Deposit Authorization](https://xrpl.org/docs/concepts/accounts/depositauth): a destination can always finish an escrow to itself. Withholding the fulfillment, which VeriChar never holds, is the real control point.

### Scheduled jobs: OFAC sync and the monitoring watch (Render Cron Jobs)

None of these jobs is created yet; they are documented here so they can be set up exactly as written. They are report-only and read-only: they never sign, submit, or read a seed. None of them is in `render.yaml`, because a Render Cron Job is a separate (billed) service and should be created deliberately in the Render dashboard.

**1. Sanctions re-screening with automated OFAC download.** `--sync-ofac` makes `backend/src/runScreeningCron.js` download `SDN.CSV`, `ALT.CSV`, and `SDN_COMMENTS.CSV` from the official U.S. Treasury OFAC Sanctions List Service (`https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/`) through `backend/src/ofacDatasetSync.js` right before screening. Each file's source URL, fetch time, SHA-256, and XRP-address count go into the report as `ofacSync`. A non-200 response, an empty or malformed file, a timeout, or a non-Treasury URL or redirect fails the whole run closed (exit `1`); nobody is cleared on bad data. `OFAC_SDN_SYNC_URL` may point at another official Treasury exports directory (https and Treasury / OFAC hosts only) and also turns the sync on.

| Setting | Value |
| --- | --- |
| Service type | Cron Job, runtime Node, root directory `backend` |
| Build command | `npm install` |
| Command | `node src/runScreeningCron.js --manifest /etc/secrets/screening-manifest.json --sync-ofac --read-ledger --out /tmp/screening-report.json` |
| Schedule | `0 11 * * *` (daily, 11:00 UTC, which is 5:00 AM CST); OFAC publishes updates on business days, so daily keeps the lag under one day |
| Environment | `XRPL_WS_URL` (a Testnet host), `RENDER_GIT_COMMIT` is set by Render automatically |
| Secret file | `screening-manifest.json` (Render Secret File, not git: it can contain organization identifiers) plus the IRS and SAM.gov snapshot files it references, until the scheduled job that refreshes those downloads is created |
| Alerting | Render "failed run" notifications: exit `2` (flagged for review) and exit `1` (failed closed) both page the on-call owner |

Honest limit: the IRS (EO BMF, Pub 78, Auto-Revocation) and SAM.gov downloads are automated (`npm run registry:sync`, `npm run sam:sync`), but until the scheduled job that refreshes them is created and running, the run fails closed (exit `1`) whenever those files are missing, by design. Counsel still has to review the cadence (gate `sanctions_screening`).

**2. Escrow-expiry watchdog and oracle signer-list drift monitor.** `npm run monitor:watch` (`backend/src/runMonitoringWatch.js`) reads every watched donor's escrows (`account_objects`) and every release account (`account_info` with `signer_lists`) from the validated ledger and prints one secret-free JSON alert payload (`buildAlertPayload`). It flags escrows within 24 hours of `CancelAfter` (`warning`), within 1 hour (`critical`), and past it (`expired_ready_for_cancel`: run the permissionless cancel in section 2), and flags a release account as `critical` if its master key is enabled, a regular key is set, its quorum is not 2, or its signer set differs from the expected two signers.

| Setting | Value |
| --- | --- |
| Service type | Cron Job, runtime Node, root directory `backend` |
| Build command | `npm install` |
| Command | `node src/runMonitoringWatch.js --config /etc/secrets/monitoring-watch.json` |
| Schedule | `*/15 * * * *` (every 15 minutes) |
| Secret file | `monitoring-watch.json`: `{ "escrowOwners": ["r..."], "oracleAccounts": [{ "account": "r...", "expectedQuorum": 2, "expectedSigners": ["r...", "r..."] }] }` (public addresses only) |
| Exit codes | `0` ok, `2` warning, `3` critical, `1` error (fails closed) |

**3. Combined daily cadence (OFAC freshness + production status, optional watch).** `npm run ops:cadence` (`backend/src/runOpsCadence.js`) is a single-shot runner that refreshes and verifies the official U.S. Treasury OFAC SDN export (SHA-256, byte length, XRP-address count), probes `GET https://api.verichar.net/v1/monitoring/status`, and optionally runs the watchdog when `MONITORING_WATCH_CONFIG` or `--watch-config` is set. It prints one secret-free JSON summary (`verichar/ops-cadence/v1`). A live run on 1 December 2026 is recorded in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md).

| Setting | Value |
| --- | --- |
| Service type | Cron Job, runtime Node, root directory `backend` |
| Build command | `npm install` |
| Command | `node src/runOpsCadence.js --sync-ofac-legacy` |
| Schedule | `0 11 * * *` (daily, 11:00 UTC, 5:00 AM America/Chicago) |
| Optional | `--watch-config /etc/secrets/monitoring-watch.json` once production escrow owners or oracle accounts exist (public addresses only) |
| Exit codes | `0` ok, `2` warning (degraded status or watch warning), `3` critical (watch), `1` error / fail-closed |

A `critical` signer-list alert is a SEV-1: go to section 2 at once.

## 4. Signer-list rotation and key ceremony recovery

Rules that do not change:

- **Quorum.** Release accounts use 2-of-2 (weight 1 each, `SignerQuorum: 2`). `validateSignerList` rejects a quorum above total weight (`temBAD_QUORUM`), duplicate signers, the account itself, and any excluded VeriChar address. Never lower the quorum to 1 "temporarily".
- **Master key disabled.** `disableMasterKey` (`AccountSet` `asfDisableMaster`) must be signed by the master key and only after the signer list exists (otherwise `tecNO_ALTERNATIVE_KEY`). After that, xrpl.org says the master key can be re-enabled only with an `AccountSet` `ClearFlag` signed by the remaining method, which here means both signers. Re-enabling it would recreate a single key that could act alone. Do not do it. Rotate the list instead.
- **No seeds on VeriChar servers.** Render environment variables hold only public keys and addresses (`VENDOR_ORACLE_REGISTRY_JSON`, `VENDOR_POD_TRUSTED_RECEIVERS_JSON`). No seed, key share, or fulfillment is ever set as an environment variable, committed, logged, or pasted into chat. `.gitignore` and `assertNoSecretKeys` are backstops, not permission.

Planned rotation (yearly, when an operator changes, or after any SEV-1):

1. **Key ceremony.** Each new signer generates its key on its own hardware (an HSM or equivalent; the target custody standard is the open gate `key_ceremony_signer_custody`), with a witness and a written log recording the date, the participants, the device serial hash, and the resulting **address and public key only**.
2. Build, multi-sign with the **current** list, and submit the replacement `SignerListSet` (section 2, "Rotate the signer list").
3. Confirm with `getSigningSetup`, update `VENDOR_ORACLE_REGISTRY_JSON`, and record the transaction hash in the public changelog.
4. Old keys are retired by their holders. VeriChar never receives them.

Recovery when quorum is lost: section 2, "If the old key cannot sign at all". The safe failure mode is by design: no release happens, and donors get their XRP back after `CancelAfter`.

## 5. Public transparency and disclosure protocol

Commitment: never waver from transparency, integrity, and honesty. Disclose what happened, what it touched, and what was done, without leaking personal data.

**Timeline.**

| When | What |
| --- | --- |
| T+0 | Incident logged privately; releases frozen |
| T+24 h (SEV-1) | Short public notice on verichar.net and the GitHub repo: what is affected (for example, "Tier 1 releases paused"), what is not (for example, "no donor funds can move without both signers; expired escrows return to donors"), and the next update time |
| As each fix lands | Transaction hashes of every incident transaction (`SignerListSet`, `CredentialDelete`, `EscrowCancel`), each with its `verichar/*` memo |
| T+7 days | Post-mortem (template below) |

**Hash-only on-chain disclosure.** The ledger record is the incident transactions themselves and their `verichar/*` memos (`codeHash`, `dataHash`). If a separate on-chain marker is ever needed, it uses an existing `verichar/*` event and carries only the SHA-256 of the published post-mortem. The full text lives on verichar.net and GitHub, where anyone can hash it and compare.

**Notifying affected parties without leaking PII.**

- Contact each affected charity, vendor, and donor **individually** through the contact they gave at intake, which is decrypted only for this purpose (`decryptPrivateData` in `backend/src/applicationData.js`). Never contact them in a public thread and never use a group email with visible addresses.
- Public notices name no person, EIN, email, or delivery detail. Use counts and transaction hashes. A public XRPL address is named only when the account holder agrees, or when it is already public as a credential subject or escrow party and naming it is necessary.
- An OFAC or SAM.gov hit is described publicly only as "a credential was revoked after a screening hit is under review", never as a sanctions finding.
- Any message sent on Brianne Salato's behalf is reviewed and approved by her before it goes out.

**Post-mortem template.**

```
Title / incident id / severity
Timeline (America/Chicago and UTC): detected, contained, resolved
What happened (facts only)
What was affected (counts, tx hashes) and what was not
Root cause
What worked / what did not (including this runbook)
Actions, with owner and due date
Ledger record: tx hashes and memo dataHashes
Post-mortem SHA-256 (as published)
```

## 6. Tabletop exercise checklist

Run on XRPL Testnet before the gate can be signed off, then yearly. Record it with the post-mortem template. A first tabletop walkthrough was recorded on 1 December 2026 in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md). That write-up does not tick the reviewer sign-off box below, and Scenario E remains open until an external uptime monitor and on-call owner exist.

- [ ] Scenario A: oracle key copied. Remove it from `VENDOR_ORACLE_REGISTRY_JSON` on a Testnet deploy, confirm Tier 1 releases are denied, rotate the signer list with a multi-signed `SignerListSet`, and confirm with `getSigningSetup`.
- [ ] Scenario B: oracle key lost. Confirm a single signature fails (`tefBAD_QUORUM`), retire the release account, stand up a new one, and let a test escrow expire and be returned with a third-party `EscrowCancel`.
- [ ] Scenario C: IRS auto-revocation and OFAC wallet hit in a screening snapshot. Run `npm run screening:run`, check exit code `2`, review `humanReview` rows, sign and submit the `CredentialDelete`, and confirm `exists: false` and a closed deposit gate.
- [ ] Scenario D: corrupt OFAC file. Confirm `failed_closed` (exit `1`), that nobody is cleared, and that nothing is revoked.
- [ ] Scenario E: `GET /v1/monitoring/status` returns `503` (database down). Confirm the external monitor alerts and someone acknowledges.
- [ ] Draft the T+24 h public notice and the individual notices. Check them for PII.
- [ ] Verify that no step asked anyone for a seed, and that every transaction was unsigned until its key holder signed it.
- [ ] Reviewer sign-off: name, date, and findings. Only then can `incident_response_runbook` be proposed for closure.

## 7. Client-vault, verifier-pepper, and passkey security incidents

VeriChar's zero-knowledge key vault (`backend/src/keyVault.js`) is encrypted client-side in the browser with AES-256-GCM. The server stores only the opaque ciphertext record and a server-side peppered verifier (`scrypt-peppered$v1` under `VAULT_VERIFIER_PEPPER`, required on Mainnet by the `compliance.js` boot check; migration `027` widens the Postgres `CHECK` to accept the peppered format). VeriChar never holds a user's passcode, vault DEK, release private keys, or offline Recovery Kit (`VC-RK1-`).

1. **Compromised user device or stolen passkey (single account):**
   - The account holder revokes the lost WebAuthn credential (`POST /v1/account/security/webauthn/credentials/revoke`), rotates their sign-in passcode (`POST /v1/account/passcode`, which revokes other active sessions and does not re-wrap the vault DEK; an older vault with a passcode slot must first be migrated once to a PRF passkey and a Vault Recovery Kit), and rotates their release key (`POST /v1/account/vault/rotate`, incrementing `keyVersion` by `+1`).
   - Logout (`POST /v1/account/session/logout`) and deletion (`POST /v1/account/delete`) return `Clear-Site-Data: "cookies", "storage"` to clear browser state; portal and API responses enforce `Cross-Origin-Opener-Policy: same-origin`.
2. **Suspected `VAULT_VERIFIER_PEPPER` exposure (SEV-1):**
   - Freeze state-changing API traffic if active compromise is suspected and rotate `VAULT_VERIFIER_PEPPER` through a controlled deployment.
   - Because the vault DEK is wrapped client-side under PRF passkey and `VC-RK1-` Vault Recovery Kit slots, exposure of `VAULT_VERIFIER_PEPPER` alone does not decrypt any user vault or expose any XRPL escrow fulfillment.
   - If both the database and `VAULT_VERIFIER_PEPPER` are suspected exposed, revoke all active `account_sessions`, notify affected accounts to rotate their sign-in passcodes (which no longer re-wrap the vault DEK; any older vault with a passcode slot must first be migrated once), and follow section 5 for public disclosure.
3. **Lost account credentials (passcode, passkeys, and Recovery Kit all lost):**
   - VeriChar cannot recover or decrypt a user's vault. The account holder uses their XRPL wallet (root of trust) via `POST /v1/account/reset/challenge` and `POST /v1/account/reset/finish` to erase the old vault and enroll fresh keys for future needs.
   - Any open escrows funded under an unrecoverable release key remain protected on-ledger by `CancelAfter` and return 100% to donors via permissionless `EscrowCancel`.

## 8. Application data-key and database compromise response

`APPLICATION_DATA_KEY` encrypts organization intake PII (`applications.private_data`), reviewer notes, encrypted contact/2FA secrets, private delivery-location evidence (migration `014`), and HKDF-derived carrier tracking-number encryption and blind-index keys (migration `018`).

1. **Immediate containment (SEV-1):**
   - Suspend or restrict the API service to halt further unauthorized reads or writes, and capture immutable audit evidence (deploy commit hash, timestamps, affected table scope) without copying secrets or plaintext PII into logs.
   - Confirm zero-custody invariants remain intact: database or API compromise cannot move, redirect, or release on-ledger XRPL escrows because VeriChar servers hold no seeds, key shares, or fulfillments.
2. **Key rotation (`APPLICATION_DATA_KEY` / `APPLICATION_DATA_KEY_PREVIOUS`):**
   - `backend/src/applicationData.js` and `backend/src/shippingTracking.js` support zero-downtime dual-key reads via `APPLICATION_DATA_KEY_PREVIOUS` (read-only fallback) while all new writes seal under the new `APPLICATION_DATA_KEY`.
   - Generate a fresh 32-byte (64-hex) `APPLICATION_DATA_KEY`, rotate `API_TOKENS_JSON`, `CARRIER_WEBHOOK_SECRET`, and third-party API secrets, re-seal existing rows under the new key, and retire `APPLICATION_DATA_KEY_PREVIOUS` only after verifying every encrypted table decrypts cleanly without it.
3. **Clean rebuild and restore:**
   - Provision fresh compute from a verified GitHub commit rather than reusing a compromised host.
   - If database integrity is in doubt, restore from a verified, checksum-checked pre-compromise backup snapshot, re-run idempotent migrations (`001`–`027`), and verify constraint integrity (including migration `018` zero-plaintext tracking checks and migration `027` vault constraints) before reopening traffic.
4. **Notification:** Follow section 5 for public transparency and PII-safe notification of affected organizations and counsel.

## 9. Degraded-mode and fail-closed operational states

VeriChar is designed to fail closed whenever a dependency, dataset, or security invariant is unhealthy:

| Condition | Expected fail-closed behavior | Operator response |
| --- | --- | --- |
| Database unavailable or migration failure | `GET /v1/monitoring/status` returns `503` (`degraded`); `server.js` refuses boot on migration failure; nonce and replay guards fail closed (`503`) | Restore DB connectivity or clean snapshot; verify `GET /v1/monitoring/status` returns `200` with `status: "ok"` and `degraded_by: []` |
| Missing, stale, or malformed sanctions/registry dataset (OFAC, IRS EO BMF/Pub 78/auto-revocation, SAM.gov) | `backend/src/screeningGate.js` blocks gift start and charity-half steps; `npm run screening:run` exits `1` (`failed_closed`) and revokes nothing automatically | Inspect upstream source checksum/TLS, re-run `npm run registry:sync` / `npm run screening:run`, verify clean exit before resuming |
| XRPL RPC endpoint unavailable or misconfigured | Read probes degrade (`monitoring.js`); `config.js` and `server.js` refuse boot on disallowed hosts or mismatched Mainnet env vars; product doors remain `403 compliance_closed` | Verify `XRPL_WS_URL` / dedicated RPC health and TLS; never relax host allowlists or network gates to bypass an outage |
| Emergency API suspension / maintenance | API writes pause; no new gift preparations or portal mutations occur | On-ledger XRPL escrows remain unaffected; after `CancelAfter`, any account can permissionlessly submit `EscrowCancel` to return 100% of escrowed XRP to the donor |

## References

- Whitepaper v0.9: [`verichar-whitepaper-v0.9.md`](../archive/whitepapers/verichar-whitepaper-v0.9.md) (sections 3, 6, 7)
- [SignerListSet](https://xrpl.org/docs/references/protocol/transactions/types/signerlistset), [Multi-Signing](https://xrpl.org/docs/concepts/accounts/multi-signing), [Disable Master Key Pair](https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/disable-master-key-pair)
- [CredentialDelete](https://xrpl.org/docs/references/protocol/transactions/types/credentialdelete), [Credentials](https://xrpl.org/docs/concepts/decentralized-storage/credentials), [DepositPreauth](https://xrpl.org/docs/references/protocol/transactions/types/depositpreauth), [Deposit Authorization](https://xrpl.org/docs/concepts/accounts/depositauth)
- [EscrowCancel](https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel), [Escrow](https://xrpl.org/docs/concepts/payment-types/escrow)
- [Transaction common fields (Memos)](https://xrpl.org/docs/references/protocol/transactions/common-fields)
