# VeriChar Security Audit and Penetration Test Scope

**Status on 30 November 2026: no independent security audit and no penetration test has been started, performed, or completed. No auditor or testing firm has been engaged.** This packet exists so that an auditor or tester can scope the work quickly and accurately. It is not an audit report, it is not a security certification, and nothing in it is a claim that the system is secure.

VeriChar is a solo-founder project by Brianne Salato. It runs on **XRP Ledger Testnet only**. Testnet XRP has no value. The design is described in [`verichar-whitepaper-v0.9.3.md`](verichar-whitepaper-v0.9.3.md); the gate list is in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) and served live at `GET https://api.verichar.net/v1/mainnet/readiness` (`ready_for_mainnet: false`).

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper. **December 12, 2026 (Wave 5) update:** the network, release, and control wording in this file's body has been updated to Plan v8; the release account now appears only as an optional Testnet helper, not the release path.

Related packets: [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md), [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md), [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md), [`LEGAL_AND_AUDIT_BRIEFING.md`](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_AND_AUDIT_BRIEFING.md), [`SECURITY.md`](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/SECURITY.md).

## 1. What is in scope

| Target | What it is | Hosting |
| --- | --- | --- |
| `https://verichar.net` (and `www`) | Static site: `index.html`, `how-it-works.html`, whitepapers, `DONATION_RAILS.md`. Application form with Cloudflare Turnstile (site key `0x4AAAAAAGaifTetgq1SppMC`) | Render static site behind Cloudflare |
| `https://api.verichar.net` | Node.js HTTP API (`backend/src/api.js`), no framework | Render web service behind Cloudflare, Render Postgres |
| This repository | All of `backend/src`, `backend/migrations`, `scripts/`, `render.yaml`, `.github/workflows` | GitHub `VeriCharXRPL/VeriChar.Net` |
| XRPL Testnet behavior | Escrow, multisig, credentials, DepositAuth, Permissioned Domains, memos | Public Testnet (hosts allowlisted in `backend/src/config.js`) |

Out of scope: Render, Cloudflare, GitHub, and XRPL infrastructure themselves; Xaman, MoonPay, and Coinbase (VeriChar builds unsigned payloads and adapter descriptions only and calls none of them); social engineering; physical attacks; Mainnet (disabled in source).

## 2. File-by-file codebase map (`backend/src` & `backend/migrations`)

| File(s) | Responsibility | Security notes |
| --- | --- | --- |
| `server.js`, `index.js` | Boot: runs idempotent migrations when `DATABASE_URL` is set, logs limiter status, listens | Fails closed on a failed migration; M2 Mainnet startup readiness gate |
| `api.js` | Every HTTP route, auth (`Bearer` token hashed with SHA-256 and compared with `timingSafeEqual`), CORS allowlist, body reader (16 KiB cap) | Wraps all routes with `securityHeaders.js`; unexpected errors answer a generic `500 internal_error` |
| `securityHeaders.js`, `publicHttpsUrl.js` | Security headers (including `Cross-Origin-Opener-Policy: same-origin`), sliding-window per-IP rate limiter (read + mutation budgets), JSON depth cap, public `https://` URL validation | See section 5; keys on edge client IP, never `X-Forwarded-For` |
| `config.js`, `xrplEndpoint.js` | Fail-closed `NETWORK` switch (defaults to `testnet`; `mainnet` only with `MAINNET_ENABLED=true`), XRPL WebSocket URL (`wss:` only, allowlisted; dedicated Mainnet WSS validation), API tokens, CORS origins | Refuses unknown `NETWORK`, `NETWORK=mainnet` without `MAINNET_ENABLED=true`, or disallowed hosts |
| `compliance.js` | Four closed product doors (`acceptDonation`, `issueTaxReceipt`, `markCharityVerified`, `submitLedgerTransaction`), `mainnet: false`, `careVouchers: false`, and Mainnet boot env checks (including `VAULT_VERIFIER_PEPPER`) | Opening any door is a source change, never an env var |
| `mainnetReadiness.js`, `backend/scripts/mainnetPreflight.js` | 34-gate checklist (24 Core Goods gates + 10 Phase 2 Care Voucher counsel gates) and standalone preflight checker | Read-only; `ready_for_mainnet` requires all 24 core gates verified |
| `monitoring.js`, `runMonitoringWatch.js`, `runOpsCadence.js` | `GET /v1/monitoring/status` probes (booleans only), escrow-expiry watchdog, oracle-liveness / signer-list drift monitor, combined cadence runner | Never reads a secret value into a response; read-only XRPL commands |
| `client.js`, `escrow.js`, `condition.js`, `escrowAutoCancel.js`, `monitor.js`, `reserves.js`, `seedWallet.js` | XRPL client, conditional `EscrowCreate`/`EscrowFinish`/`EscrowCancel`, PREIMAGE-SHA-256 conditions, permissionless `EscrowCancel`, ledger monitor, reserve math | `CancelAfter` required (max 365 days); signing helpers are Testnet-test/CLI only, never exposed via HTTP |
| `releaseKit.js`, `releaseEngine.js`, `releaseEscrow.js`, `partyKeys.js`, `fulfillmentCustody.js`, `vendor/verichar-pq.js` | Plan v8 donor-device fulfillment sealing (v3 envelope, AES-256-GCM + AAD), 2-of-2 Shamir over GF(256), hybrid ML-KEM-768 + P-256 share wrapping, wallet-signed release key verification, vendor-side auto-release engine | VeriChar never holds a share or fulfillment; hybrid keys required on Mainnet; `releaseKit.js`, `keyVault.js`, and `vendor/verichar-pq.js` are Apache-2.0 client crypto |
| `keyVault.js`, `accountSecurity.js`, `accountSecurityApi.js`, `accountSecurityStore.js`, `webauthn.js` | Zero-knowledge browser key vault (AES-256-GCM), Argon2id client KDF + `scrypt-peppered$v1` server verifiers (`VAULT_VERIFIER_PEPPER`), WebAuthn/PRF passkey slots & server-verified step-up, offline Recovery Kit (`VC-RK1-`) slot, TOTP/email/SMS 2FA, `POST /v1/account/vault/rotate`, `Clear-Site-Data` on logout/delete | Server stores opaque vault record only; rejects secret/biometric/recovery field names at API (`400 forbidden_field`) and DB `CHECK` (migrations `012`, `027`) |
| `walletProof.js`, `walletProofNonces.js`, `xamanSignIn.js`, `emailLogin.js`, `signWalletProof.js`, `signStatement.js` | Single-use wallet-ownership challenges, server-verified Xaman `SignIn`, HMAC-stored email/contact one-time codes, local signing CLIs | Nonces consumed once (`003`); Xaman signed blobs re-verified server-side with `xrpl.js` |
| `auditMemo.js`, `needMemo.js`, `multisig.js`, `credentialLifecycle.js`, `organizationCredential.js`, `depositGating.js` | Hash-only `verichar/*` audit memos (`assertNoSecretKeys`), optional Testnet 2-of-2 multisig helper, XLS-70 credential issue/accept/revoke/reconcile, `DepositAuth` / `DepositPreauth` / Permissioned Domain checks | Memos carry hashes and commit hash only; no PII on-chain |
| `oracle.js`, `oracleKeys.js`, `oracleRules.js`, `oracleRuleBook.js`, `oracleMemo.js`, `oracleBundle.js` | Oracle rulebook checks, key/bundle/memo helpers; `oracle.js` stub fails closed | Unsigned / fail-closed |
| `charityPortal.js`, `charityPortalApi.js`, `charityPortalStore.js`, `charityBio.js`, `charityRescreen.js` | Charity Portal sessions, need publishing/withdrawal, public bio, periodic re-screening | Email sessions read-only for publishing; wallet signature required for mutations |
| `donorApi.js`, `donorGifts.js`, `donorStore.js`, `donationRails.js` | Donor gift preparation, per-need `DestinationTag` & hold, unsigned Xaman `EscrowCreate` payloads, on-ramp adapter catalog | Rejects secret-named fields; verifies validated ledger state |
| `deliveryApi.js`, `deliveryConfirmation.js`, `deliveryLedger.js`, `deliveryLocation.js`, `deliveryStatements.js`, `deliveryStore.js` | Vendor delivery proofs, charity confirmation/dispute with fresh step-up, AES-256-GCM private location/photo-metadata evidence (`014`), public need timeline (`GET /v1/deliveries/needs/{id}`) | Files stay on device (SHA-256 fingerprints only); location evidence never exposed on public/donor endpoints |
| `vendorPortalApi.js`, `vendorProfile.js`, `vendorStore.js`, `vendorAnalytics.js`, `vendorVerification.js`, `shippingTracking.js` | Vendor Portal v2, Tier 1/Tier 2 release gate, HMAC-SHA256 carrier webhook with timestamp + replay guard (`016`), AES-256-GCM + HKDF blind-index encrypted tracking numbers (`018`) | Carrier "delivered" scan never releases funds; tenant-scoped to escrow `Destination` |
| `enterprisePortal.js`, `enterpriseCore.js`, `enterpriseTrail.js`, `enterpriseAnalytics.js` | Enterprise portal, universal audit-trail search & exports (`GET /v1/enterprise/trail/search`, `/export?format=json\|csv\|irs_csv`), `export_hash` / `X-VeriChar-Export-Hash`, CSV formula neutralization, stateless `buildProofBundle` | Always requires full enterprise 2FA session; tenant-isolated by `escrow_owner`; no PII/secrets in exports |
| `applicationData.js`, `applicationStore.js`, `migrate.js`, `reviewerApi.js`, `reviewerChecklist.js`, `reviewStore.js`, `createReviewerToken.js` | Organization intake validation, AES-256-GCM PII encryption with `APPLICATION_DATA_KEY_PREVIOUS` dual-key read support, idempotent SQL migrations, reviewer checklist & transactional audit log (`application_review_events`) | See `PRIVACY_DATA_MAP.md`; parameterized SQL only |
| `publicRegistryCheck.js`, `vendorRegistryCheck.js`, `irsRegistry.js`, `syncIrsRegistry.js`, `ofacDatasetSync.js`, `samExclusionsSync.js`, `registryDatasets.js`, `runRegistrySync.js`, `runLeieSync.js`, `scheduledScreening.js`, `runScreeningCron.js`, `screeningGate.js`, `zipEntry.js`, `testnetSandboxEin.js` | IRS EO BMF / Pub 78 / Auto-Revocation, OFAC SDN, SAM.gov Exclusions, HHS-OIG LEIE sync & parsers, fail-closed screening gate, report-only re-screening | Fail closed on missing, stale, or malformed datasets; HTTPS allowlisted hosts only |
| `mobilePushApi.js`, `mobilePushContract.js`, `mobilePushStore.js`, `mobilePushWorker.js`, `mobileReturn.js` | Mobile Companion push device registration, delivery worker, return-link validation | Token/session scoped; revoked on logout/delete/reset |
| `careApi.js`, `careGuard.js`, `careScreening.js`, `careStore.js`, `careVouchers.js`, `signCareMessage.js` | Phase 2 Care Vouchers (Testnet only, closed by default behind `CARE_VOUCHERS_TESTNET=enabled`; `CLOSED.careVouchers === false`) | Zero-PHI schema with three-layer PHI rejection; behavioral health closed in source; 10 counsel gates pending |
| `waitlistUpdates.js`, `verificationStandards.js` | Public read-only milestone updates and machine-readable verification standards (`GET /v1/verification-standards`) | No personal data |

**Database migrations (`backend/migrations/`, 29 SQL files, `001`–`029`):** applied idempotently at boot by `backend/src/migrate.js`. Covers applications and review events (`001`, `002_waitlist_applicant_kinds`, `005`), IRS/OFAC/SAM/LEIE registry tables and sync counts (`002_irs_eo_bmf_registry`, `013`, `026`), wallet nonces and challenges (`003`, `022`), charity portal, needs, tags, delivery confirmation, location consent, and donor-side release conditions (`004`, `006`–`011`, `014`, `023`), account security, zero-knowledge vault, WebAuthn credentials, contact-first accounts, mobile push, and account deletion (`012`, `019`–`021`, `024`, `027`), vendor v2, carrier replay guard, and encrypted tracking numbers (`015`, `016`, `018`), Phase 2 care vouchers (`017`), shipping tiers and the vendor `delayed_in_transit` flag (`028`), and the rollover supersede lock plus global delivery-evidence SHA-256 uniqueness (`029`). Migration `025` is explicitly reserved for the shelved ML-DSA-65 work (separate from active ML-KEM-768 hybrid release-key wrapping).

Tests: `backend/tests/*.js` (`npm test`; live Testnet suites run with `RUN_LIVE_TESTNET=1`, as in `.github/workflows/backend-tests.yml`).

## 3. Non-custodial security invariants

These are the properties an auditor should try to break. Each is enforced in code and covered by tests.

**The 7 XRPL gates (all `verified_testnet` in `mainnetReadiness.js`):**

1. `testnet_e2e_escrow`: every donation is a donor-created conditional escrow with a required `CancelAfter`; finish, cancel, and hash-only memos proven on live Testnet.
2. `multisig_2of2_disable_master` (gate id kept for history): own-oracle release under Plan v8, with no release account and no multisig. The donor's device seals the fulfillment; its key is split 2-of-2 to the need's vendor key and the charity's device-bound key; one half alone opens nothing; the vendor submits `EscrowFinish` only after delivery proof and charity confirmation. Evidence: `releaseKit.js`, `releaseEngine.js`, `donor_testnet_test.js`, `releaseKit_test.js`, `releaseEngine_test.js`. The earlier 2-of-2 `SignerListSet` + `asfDisableMaster` release account (single signature rejected with `tefBAD_QUORUM`) is still tested in `multisig.js` but is not the release path. Likewise, `backend/src/oracle.js` is a fail-closed structured stub outside the live Plan v8 zero-custody release path.
3. `zero_custody_fulfillment`: the fulfillment is sealed and its key split 2-of-2; VeriChar holds neither share nor the plaintext.
4. `deposit_auth_preauth`: charity accounts accept deposits only from credentialed parties.
5. `permissionless_escrow_cancel`: after `CancelAfter` anyone can return the escrow to the donor; the submitter cannot redirect it.
6. `two_tier_vendor_verification`: release requires two independent confirmations (Tier 1 or Tier 2) bound to one escrow, expiring within 24 hours, not reusable.
7. `zero_signing_seed_endpoints`: no endpoint accepts or returns a seed, private key, preimage, or fulfillment.

**API guardrails:**

- While `NETWORK` is `testnet`, Mainnet paths answer `404 network_unavailable`. `config.js` refuses `NETWORK=mainnet` without `MAINNET_ENABLED=true` and any host off the active network's allowlist, and `server.js` (M2) refuses Mainnet boot unless `ready_for_mainnet: true`.
- The four product doors answer `403 compliance_closed`.
- `POST /v1/networks/testnet/credentials` answers `405`.
- Request bodies over 16 KiB, invalid JSON, or JSON nested deeper than 12 levels are refused (`400`).
- Every response carries the security headers in section 5; JSON responses are `Cache-Control: no-store`.
- Per-IP rate limits (default 120 requests and 20 POSTs per 60 s) answer `429 rate_limited` with `Retry-After`.
- Secrets are only ever read as booleans in `/v1/monitoring/status`; tokens are stored as SHA-256 hashes.
- No personal data is written on-chain; memos are hash-only (`PRIVACY_DATA_MAP.md`, section 4).

**Account security, zero-knowledge vault, and database invariants:**

- **Argon2id + server-side verifier pepper:** New passcodes derive a client-side verifier via Argon2id (RFC 9106, `m >= 19456` KiB, `t` 2–10, or `m >= 47104` KiB with `t` 1–10, `p` in `1..4`, 16-byte CSPRNG salt + HKDF-SHA-256 domain separation; legacy PBKDF2 `>= 600,000` remains accepted for existing accounts). The server stores only `scrypt-peppered$v1$...` when `VAULT_VERIFIER_PEPPER` (32-byte hex secret outside Postgres) is configured, and Mainnet boot refuses to start without `VAULT_VERIFIER_PEPPER` (`compliance.js`).
- **Zero-knowledge vault and DB `CHECK` enforcement (migrations `012` & `027`):** The vault is AES-256-GCM encrypted in the browser; its DEK is wrapped under WebAuthn PRF passkey slots (`webauthn.js`, migration `024`) and a required offline Vault Recovery Kit (`VC-RK1-`) slot. The passcode is for sign-in only. An older vault that still has a passcode slot is migrated once, on its next successful unlock: a PRF passkey and a Vault Recovery Kit are added if missing, and the passcode slot is removed. Secret, biometric, and recovery-key field names are rejected both in the API (`400 forbidden_field`) and by Postgres `CHECK` constraints (`account_security_passcode_verifier_check`, `account_security_passcode_kdf_check`, `account_key_vaults_record_check`).
- **Release-key rotation:** `POST /v1/account/vault/rotate` enforces a monotonic `keyVersion` increment (`+1`) and optimistic concurrency (`expectedVersion`); older release keys remain sealed inside the client vault so previously funded gifts remain openable.
- **Browser isolation:** `Cross-Origin-Opener-Policy: same-origin` is set on API responses (`securityHeaders.js`), static pages (`render.yaml`), and the edge redirect worker (`cloudflare/trim-trailing-whitespace-worker.mjs`). Account logout (`POST /v1/account/session/logout`) and account deletion (`POST /v1/account/delete`) return `Clear-Site-Data: "cookies", "storage"`.

## 4. Threat model

| Threat | What an attacker could try | Designed bound | What to test |
| --- | --- | --- | --- |
| **Compromised VeriChar server** (Render env, code, or DB) | Redirect funds, sign releases, read applicant data | Server holds no seed, key share, or fulfillment, so it cannot move or release funds. Escrows pay the vendor named by the donor. An attacker with the DB and `APPLICATION_DATA_KEY` could read encrypted applicant contact data | Look for any path where a secret reaches the server; confirm `assertNoSecretKeys` coverage; review key handling in `applicationData.js` |
| **Compromised single attestation key** | Sign false attestations | Off-ledger 2-of-2 key split of the sealed fulfillment between the need's vendor key and the charity key; both attestation roles from different registered keys in `vendorVerification.js`; the drift monitor flags a changed signer list; runbook section 2 | Try to release with one key half; try to reuse an attestation on another escrow |
| **Malicious vendor** | Fake delivery proof, reuse proof, claim another escrow | Tier 2 needs a charity or independent countersignature; proofs are bound to owner, sequence, and condition and expire in 24 h; an evidence SHA-256 already recorded for a different escrow is refused (`409 duplicate_evidence_hash`, migration `029`); an escrow superseded by a linked rollover replacement cannot take a new proof (`409 escrow_superseded_by_rollover`) | Replay and cross-escrow binding tests |
| **Malicious donor or third party** | Cancel early, redirect a refund | `EscrowCancel` only after `CancelAfter`, XRP returns only to the owner (ledger rule) | Ledger-level, confirm helper code matches |
| **Replay** | Reuse wallet-proof challenges, attestations, or tokens | One-time nonces, TTLs, escrow binding, hashed bearer tokens | Replay each signed artifact |
| **DoS / resource exhaustion** | Flood endpoints, open many XRPL connections, send huge or deeply nested JSON | Per-IP rate limiter, 16 KiB body cap, JSON depth 12, XRPL probe cached 30 s, Render and Cloudflare edge | Measure limiter behavior; note it is per instance and in memory |
| **Header / browser attacks** | Clickjacking, MIME sniffing, referrer leaks, framing | `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS | Verify on every status code, including 4xx, 429, 500, and 204 |
| **Spoofed client IP** | Evade the rate limiter with `X-Forwarded-For` | Limiter keys on `CF-Connecting-IP` (set by Cloudflare in front of Render), never on the leftmost `X-Forwarded-For` | Send forged `X-Forwarded-For` and `CF-Connecting-IP` headers |
| **Poisoned sanctions data** | Serve a fake OFAC file | https only, Treasury hosts only; redirects only to Treasury hosts or Treasury's published-exports AWS GovCloud bucket; SHA-256 recorded, fail closed on non-200, empty, or malformed data | Point `OFAC_SDN_SYNC_URL` at a non-Treasury host |

Known limits stated honestly: the rate limiter is in memory and per instance, so it is a first line, not a DDoS defense; anyone who holds a fulfillment can submit `EscrowFinish` (the multisig is a public approval record, not a ledger lock on the escrow); a valid signature proves who signed, not that they told the truth.

## 5. HTTP hardening implemented (`backend/src/securityHeaders.js`)

| Header | Value |
| --- | --- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=(), payment=()` |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'` |
| `Cross-Origin-Resource-Policy` | `same-site` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cache-Control` | `no-store` |

Rate limiter settings (environment, all optional): `RATE_LIMIT_WINDOW_MS` (60000), `RATE_LIMIT_GENERAL_PER_WINDOW` (120), `RATE_LIMIT_POST_PER_WINDOW` (20), `RATE_LIMIT_CLIENT_IP_HEADER` (`cf-connecting-ip`), `RATE_LIMIT_DISABLED` (`true` only for local tests). `/healthz` is exempt so Render health checks never trip it. Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset`.

## 6. Penetration test rules of engagement

These are proposed rules for a future engagement. They take effect only when a written engagement letter, signed by the tester and by Brianne Salato, adopts them.

1. **Authorization.** Testing starts only after a signed engagement letter naming the testers, source IP ranges, and window. Without it, no testing is authorized.
2. **Targets.** `verichar.net`, `www.verichar.net`, `api.verichar.net`, and this repository. No other domains, no Render or Cloudflare account surfaces, no third-party services.
3. **Network.** XRPL Testnet only. Never send transactions to Mainnet. Testnet accounts used for testing must be the tester's own.
4. **Volume.** Keep sustained load under 10 requests per second per source IP unless a load-test window is agreed in writing; rate-limit verification bursts are fine. No volumetric DDoS.
5. **Data.** Do not submit real personal data through `POST /v1/applications`; use obviously fake test values. Do not try to read, change, or delete other applicants' records beyond proving access, and stop and report at once if personal data becomes visible.
6. **Secrets.** If any credential, token, or key is found, stop, do not use it beyond proof, and report it within 24 hours.
7. **Window and contact.** Testing happens in the agreed window. Critical findings are reported to Brianne Salato as soon as found, through the private contact channel named in the engagement letter (published at `/.well-known/security.txt` per RFC 9116, canonical `https://verichar.net/.well-known/security.txt`, expires `2027-12-01T06:00:00.000Z`).
8. **Disclosure.** Findings stay confidential until fixed or until 90 days after the report, whichever comes first, unless both sides agree otherwise.
9. **Deliverables.** A written report with severity ratings, reproduction steps, and a retest after fixes. The `penetration_test` gate stays `pending_signoff` until that report and the fixes exist.

## 7. How to reproduce the test suite

```sh
cd backend
npm ci
XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test                       # offline suites (live suites skip)
RUN_LIVE_TESTNET=1 XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test    # plus live XRPL Testnet suites
```

The hardening suite is `backend/tests/mainnetHardening_test.js`.
