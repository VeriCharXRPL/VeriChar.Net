# VeriChar Security Audit and Penetration Test Scope

**Status on 30 November 2026: no independent security audit and no penetration test has been started, performed, or completed. No auditor or testing firm has been engaged.** This packet exists so that an auditor or tester can scope the work quickly and accurately. It is not an audit report, it is not a security certification, and nothing in it is a claim that the system is secure.

VeriChar is a solo-founder project by Brianne Salato. It runs on **XRP Ledger Testnet only**. Testnet XRP has no value. The design is described in [`verichar-whitepaper-v0.9.md`](archive/whitepapers/verichar-whitepaper-v0.9.md); the gate list is in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) and served live at `GET https://api.verichar.net/v1/mainnet/readiness` (`ready_for_mainnet: false`).

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper. **December 12, 2026 (Wave 5) update:** the network, release, and control wording in this file's body has been updated to Plan v8; the release account now appears only as an optional Testnet helper, not the release path.

Related packets: [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md), [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md), [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md), [`LEGAL_AND_AUDIT_BRIEFING.md`](LEGAL_AND_AUDIT_BRIEFING.md), [`SECURITY.md`](SECURITY.md).

## 1. What is in scope

| Target | What it is | Hosting |
| --- | --- | --- |
| `https://verichar.net` (and `www`) | Static site: `index.html`, `demo.html`, whitepapers, `DONATION_RAILS.md`. Application form with Cloudflare Turnstile (site key `0x4AAAAAAGaifTetgq1SppMC`) | Render static site behind Cloudflare |
| `https://api.verichar.net` | Node.js HTTP API (`backend/src/api.js`), no framework | Render web service behind Cloudflare, Render Postgres |
| This repository | All of `backend/src`, `backend/migrations`, `scripts/`, `render.yaml`, `.github/workflows` | GitHub `VeriCharXRPL/VeriChar.Net` |
| XRPL Testnet behavior | Escrow, multisig, credentials, DepositAuth, Permissioned Domains, memos | Public Testnet (hosts allowlisted in `backend/src/config.js`) |

Out of scope: Render, Cloudflare, GitHub, and XRPL infrastructure themselves; Xaman, MoonPay, and Coinbase (VeriChar builds unsigned payloads and adapter descriptions only and calls none of them); social engineering; physical attacks; Mainnet (disabled in source).

## 2. File-by-file codebase map (`backend/src`)

| File | Responsibility | Security notes |
| --- | --- | --- |
| `server.js` | Boot: runs idempotent migrations when `DATABASE_URL` is set, logs limiter status, listens | Fails closed on a failed migration |
| `api.js` | Every HTTP route, auth (`Bearer` token hashed with SHA-256 and compared with `timingSafeEqual`), CORS allowlist, body reader (16 KiB cap) | Wraps all routes with `securityHeaders.js`; unexpected errors answer a generic `500 internal_error` |
| `securityHeaders.js` | Security headers, sliding-window per-IP rate limiter, JSON depth cap | See section 5 |
| `config.js` | One fail-closed `NETWORK` switch (defaults to `testnet`; `mainnet` only with `MAINNET_ENABLED=true`), XRPL WebSocket URL (`wss:` only, on the active network's allowlist), API tokens, CORS origins | Refuses to start on an unknown `NETWORK`, on `NETWORK=mainnet` without `MAINNET_ENABLED=true`, or on a host off the active allowlist; `server.js` adds the M2 startup readiness gate |
| `compliance.js` | The four product doors (accept donation, issue tax receipt, mark charity verified, submit ledger transaction), all closed, plus `mainnet: false` | Opening a door is a source change, never an env var |
| `mainnetReadiness.js` | The 34-gate checklist (24 Core Goods gates plus ten Phase 2 Care Voucher counsel gates); `ready_for_mainnet` only if every core gate is verified (the care gates block Care Vouchers only) | Read-only; opens nothing |
| `monitoring.js` | `GET /v1/monitoring/status` probes (booleans only), escrow-expiry watchdog, oracle-liveness and signer-list drift monitor, alert payload | Never reads a secret value into a response |
| `runMonitoringWatch.js` | CLI for the watchdog and drift monitor (exit 0/2/3, 1 on error) | Read-only XRPL commands only |
| `client.js` | XRPL client (Testnet), faucet helper for tests | |
| `escrow.js`, `condition.js` | Conditional `EscrowCreate`/`EscrowFinish`/`EscrowCancel`, PREIMAGE-SHA-256 conditions | `CancelAfter` required |
| `escrowAutoCancel.js` | Finds expired escrows, builds permissionless `EscrowCancel` | XRP can only return to the escrow owner |
| `multisig.js` | 2-of-2 `SignerListSet`, `AccountSet asfDisableMaster`, multisign helpers | Rejects quorum above total weight, duplicates, excluded VeriChar addresses |
| `fulfillmentCustody.js` | Seals the fulfillment (AES-256-GCM, AAD bound to the escrow) and splits the key 2-of-2 over GF(256) | VeriChar never holds a share |
| `auditMemo.js` | Hash-only `verichar/*` memos, `assertNoSecretKeys` | Memo carries hashes and a commit hash only |
| `credentialLifecycle.js`, `organizationCredential.js` | XLS-70 credential issue / accept / revoke helpers | Unsigned or Testnet-test-only |
| `depositGating.js` | `DepositAuth`, credential `DepositPreauth`, Permissioned Domain checks | |
| `walletProof.js` | Off-ledger wallet-ownership challenge and verification | One-time nonce, short TTL, domain-bound |
| `vendorVerification.js` | Tier 1 oracle attestations and Tier 2 proof of delivery; fail-closed release gate; prepares an unsigned `EscrowFinish` | Rejects secret fields |
| `donationRails.js` | Unsigned Xaman `EscrowCreate` payloads, path-find quotes, on-ramp adapter catalog | Rejects VeriChar-controlled destinations and secret fields |
| `publicRegistryCheck.js`, `vendorRegistryCheck.js`, `irsRegistry.js`, `syncIrsRegistry.js` | IRS EO BMF / Pub 78 / Auto-Revocation, OFAC SDN, SAM.gov checks | Fail closed on any missing or malformed dataset |
| `ofacDatasetSync.js` | Downloads official OFAC SDN files, extracts XRP addresses, SHA-256 provenance | https + Treasury hosts only; fails closed |
| `scheduledScreening.js`, `runScreeningCron.js` | Report-only re-screening; outputs unsigned `CredentialDelete` for review | Never signs or submits |
| `applicationData.js`, `applicationStore.js`, `migrate.js` | Intake validation, AES-256-GCM encryption of private fields, Postgres access | See `PRIVACY_DATA_MAP.md` |
| `waitlistUpdates.js`, `verificationStandards.js`, `enterpriseAnalytics.js` | Public read-only specs and templates | No personal data |
| `monitor.js`, `oracle.js`, `reserves.js`, `index.js` | Ledger monitor, oracle helpers, reserve math, module index | |

Tests: `backend/tests/*.js` (`npm test`; live Testnet suites run with `RUN_LIVE_TESTNET=1`, as in `.github/workflows/backend-tests.yml`).

## 3. Non-custodial security invariants

These are the properties an auditor should try to break. Each is enforced in code and covered by tests.

**The 7 XRPL gates (all `verified_testnet` in `mainnetReadiness.js`):**

1. `testnet_e2e_escrow`: every donation is a donor-created conditional escrow with a required `CancelAfter`; finish, cancel, and hash-only memos proven on live Testnet.
2. `multisig_2of2_disable_master` (gate id kept for history): own-oracle release under Plan v8, with no release account and no multisig. The donor's device seals the fulfillment; its key is split 2-of-2 to the need's vendor key and the charity's device-bound key; one half alone opens nothing; the vendor submits `EscrowFinish` only after delivery proof and charity confirmation. Evidence: `releaseKit.js`, `releaseEngine.js`, `donor_testnet_test.js`, `releaseKit_test.js`, `releaseEngine_test.js`. The earlier 2-of-2 `SignerListSet` + `asfDisableMaster` release account (single signature rejected with `tefBAD_QUORUM`) is still tested in `multisig.js` but is not the release path.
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

## 4. Threat model

| Threat | What an attacker could try | Designed bound | What to test |
| --- | --- | --- | --- |
| **Compromised VeriChar server** (Render env, code, or DB) | Redirect funds, sign releases, read applicant data | Server holds no seed, key share, or fulfillment, so it cannot move or release funds. Escrows pay the vendor named by the donor. An attacker with the DB and `APPLICATION_DATA_KEY` could read encrypted applicant contact data | Look for any path where a secret reaches the server; confirm `assertNoSecretKeys` coverage; review key handling in `applicationData.js` |
| **Compromised single attestation key** | Sign false attestations | 2-of-2 quorum on-ledger, both roles from different registered keys in `vendorVerification.js`; the drift monitor flags a changed signer list; runbook section 2 | Try to release with one oracle; try to reuse an attestation on another escrow |
| **Malicious vendor** | Fake delivery proof, reuse proof, claim another escrow | Tier 2 needs a charity or independent countersignature; proofs are bound to owner, sequence, and condition and expire in 24 h | Replay and cross-escrow binding tests |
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
7. **Window and contact.** Testing happens in the agreed window. Critical findings are reported to Brianne Salato as soon as found, through the private contact channel named in the engagement letter (the repository does not yet publish a `security.txt` contact; adding one is a recommended pre-test step).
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
