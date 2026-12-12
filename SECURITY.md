<p align="center"><img src="assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# Security Policy

**Brianne Salato — Founder & Architect**

VeriChar is an **XRPL Testnet prototype**. No real funds move, and Mainnet is disabled in source. We still treat security reports seriously, because the design is meant to carry real charitable funds after independent review.

**Not legal advice. Not a claim of legal immunity.** These controls reduce custody and fraud surface. They do not cancel statutes, contracts, or liability.

---

## Reporting a vulnerability

**Primary email: [VeriChar@proton.me](mailto:VeriChar@proton.me)**. Secondary: [vericharonchain@outlook.com](mailto:vericharonchain@outlook.com). Please use the subject line `SECURITY: <short summary>`.

Please include:
- the affected component (file path, route, or URL) and commit hash if known;
- steps to reproduce or a proof of concept;
- the impact you believe it has;
- whether you would like public credit.

**Please do not** open a public GitHub issue, post details publicly, or test against other users' data.

| What to expect | Target |
|---|---|
| Acknowledgement of your report | within 3 business days |
| Initial assessment and severity | within 10 business days |
| Fix or mitigation for Critical / High issues | as fast as practical; status updates at least every 14 days |
| Coordinated public disclosure | after a fix is released, or 90 days after the report, whichever comes first, unless we agree otherwise |

### Safe harbor

We will not pursue legal action against good-faith research that:
- stays within the scope below;
- uses only XRPL **Testnet** accounts you control, and test data;
- does not access, modify, or keep other people's personal data (stop and report as soon as you encounter it);
- does not degrade service for others: no volumetric DoS, no spam to the intake form, no automated scanning above the published rate limits;
- gives us reasonable time to fix the issue before disclosure.

### Scope

| In scope | Out of scope |
|---|---|
| `https://api.verichar.net` | Render, Cloudflare, GitHub, and XRPL infrastructure themselves |
| `https://verichar.net` (and `www`), including `/enterprise` | Third-party wallets and on-ramps (Xaman, MoonPay, Coinbase) |
| This repository: `backend/src`, `backend/migrations`, `scripts/`, `render.yaml`, `.github/workflows`, static site files | Social engineering, phishing, physical attacks |
| XRPL Testnet behavior of VeriChar transactions (escrow, multisig, credentials, DepositAuth, Permissioned Domains, memos) | XRPL Mainnet (disabled in source) |
| | Findings that need a compromised end-user device or browser |
| | Missing best-practice headers on non-sensitive static assets, without a demonstrated impact |

Engaged auditors and penetration testers should also read [SECURITY_AUDIT_SCOPE.md](./SECURITY_AUDIT_SCOPE.md) for rules of engagement.

---

## System overview

```
 Donor wallet ──(signs EscrowCreate)──▶ XRPL escrow ──EscrowFinish + Fulfillment──▶ Vendor
                                            │        (Plan v8: vendor + charity open the vault)
                                            └──EscrowCancel after CancelAfter──▶ Donor

 verichar.net (static) ──HTTPS──▶ api.verichar.net (Node.js) ──TLS──▶ PostgreSQL (encrypted PII)
                                        │
                                        └── read-only XRPL Testnet queries; builds UNSIGNED transactions only
```

- **API** (`backend/src/api.js`): a single Node.js `http` server with no framework. It never signs, never submits, and never stores ledger transactions. It returns unsigned templates (`EscrowCancel`, `EscrowFinish`, Xaman `EscrowCreate` payloads) and read-only ledger data.
- **Ledger helpers** that do sign (`escrow.js`, `multisig.js`, `credentialLifecycle.js`, `depositGating.js`, `escrowAutoCancel.js`, `organizationCredential.js`, `reserves.js`) take a **caller-supplied wallet**. Only tests and local scripts call them, with Testnet faucet wallets. They are not reachable from any HTTP route.
- **Database** (`backend/src/applicationStore.js`): organization and waitlist applications. Contact details, organization name, EIN, website, and unpublished profile text are encrypted with AES-256-GCM (`backend/src/applicationData.js`) before insert.

---

## Non-custodial trust boundaries

| # | Boundary | Guarantee | Enforced by |
|---|---|---|---|
| B1 | Donor wallet → XRPL | Only the donor signs `EscrowCreate`. VeriChar supplies an unsigned payload and refuses any secret-named field. | `backend/src/donationRails.js`, `api.js` (Xaman route) |
| B2 | Escrow → vendor | `Destination` is fixed at creation. Funds can only go to the vendor (finish) or back to the donor (cancel). | XRPL protocol; `backend/src/escrow.js` requires `CancelAfter` |
| B3 | Fulfillment sealing (the vault) | Whoever holds the fulfillment can finish the escrow. Under Plan v8 it is generated in the donor's browser and sealed automatically into the vault: an off-ledger AES-256-GCM envelope plus 2-of-2 encrypted key halves, never a fund-holding wallet and not an XRPL `SingleAssetVault` (XLS-65). The vendor holds one half; the other is bound to the charity's verified device. VeriChar never needs the key, the halves, or the fulfillment. **The condition must be generated on the donor's side, never on VeriChar infrastructure. No release-condition pool, ever.** (The Testnet helper also supports the older envelope bound to `owner`, `offerSequence`, `condition`; `escrow.js` returns the fulfillment to its caller.) | `backend/src/fulfillmentCustody.js`, `backend/src/condition.js` |
| B4 | Release authority | The release account's signer list requires both oracles (`SignerQuorum` 2) and its master key is disabled. The builder refuses listed VeriChar addresses as signers. Note that XRPL lets anyone holding the fulfillment submit `EscrowFinish`; B3 (the sealed fulfillment) is the primary release control and the multi-signed release account is an additional, auditable Testnet helper. Under Plan v8 the release authority is the vendor's half plus the charity's device-bound half. | `backend/src/multisig.js` |
| B5 | Refund | After `CancelAfter`, anyone may submit `EscrowCancel`, and XRP can only return to the escrow owner. The refund happens only when that transaction is submitted, so an operator sweeper is needed. | XRPL protocol; `backend/src/escrowAutoCancel.js` |
| B6 | Network | The API refuses to start unless `XRPL_WS_URL` is `wss:` on an allowlisted Testnet host. | `backend/src/config.js` |
| B7 | Product doors | Donations, tax receipts, charity verification, and general transaction submission always return `403 compliance_closed`. Opening one is a source change, never a config flag. | `backend/src/compliance.js`, `api.js` |
| B8 | Browser → API | The public site never embeds an API token. The only browser that holds one is the reviewer's, after the reviewer pastes it into `/review` (kept in that tab's `sessionStorage`, cleared on sign-out or after 30 minutes idle). Charity Portal session tokens are short-lived (2 hours) and kept in that tab's `sessionStorage`. The Xaman API secret and the email provider token stay on the API server; the browser only ever sees the Xaman sign link, QR image, and status websocket. CORS is an exact HTTPS origin list (never `*`, no credentials). | `backend/src/config.js`, `index.html`, `charity.html` |
| B10 | Charity wallet → VeriChar | The charity's wallet is a signing key only: VeriChar never asks for its secret, never sends it funds, and does not need it to exist on the ledger. A Xaman `SignIn` is accepted only after the API itself re-reads the payload from Xaman and verifies the signed blob (master key, exact one-time memo bound to `verichar.net`, single-use request and nonce). Email sessions cannot publish or change a public need. | `backend/src/xamanSignIn.js`, `backend/src/charityPortalApi.js` |
| B11 | Delivery confirmation | Escrow terms, payouts, and refunds are read from the validated ledger, never typed in; an escrow created before the need was published is refused. Vendor proof must be signed by the escrow `Destination`'s key and holds only SHA-256 fingerprints (files never leave the vendor's device). Confirm or dispute needs a signature from the charity's linked wallet; an email session can only view. A confirmation yields an unsigned `EscrowFinish` without a fulfillment. On `main` today, release is a manual `npm run escrow:release` step on the releasing party's own machine; under Plan v8 it is automatic after vendor proof and charity confirmation. The server signs and submits nothing. | `backend/src/deliveryConfirmation.js`, `deliveryStatements.js`, `deliveryApi.js`, `releaseEscrow.js` |
| B12 | Donor giving and gift tags | Each need has a unique, permanent `DestinationTag`; a gift is linked only when its validated `EscrowCreate` carries that tag, the need's vendor and exact amount, and the release condition assigned to that donor request (what Xaman reports is never trusted alone). Under Plan v8 the condition is created in the donor's browser and sealed into the vault; no release-condition pool, ever. The retired Stage 5 code on `main` that makes conditions in advance (`custodyConditions.js`, `/v1/custody/conditions`, the `release_conditions` table) is not part of the design and is being removed. A per-need hold stops two donors locking gifts at once. The server prepares unsigned transactions only. | `backend/src/donorApi.js`, `donorGifts.js`, `donorStore.js`, `fulfillmentCustody.js`, migration 008 |
| B9 | API → database | Parameterized SQL only, TLS with certificate verification, PII encrypted at the application layer with a key kept outside the database. | `applicationStore.js`, `applicationData.js` |

---

## Security controls in this repository

| Control | Where |
|---|---|
| Testnet-only, fail-closed XRPL endpoint | `backend/src/config.js` |
| Bearer tokens stored only as SHA-256 hashes; constant-time comparison; per-route scopes (`tenant:read`, `ledger:read`, `applications:review`) | `backend/src/config.js`, `backend/src/api.js` |
| Security headers on every response, errors included (HSTS, `nosniff`, `X-Frame-Options: DENY`, `default-src 'none'` CSP, `no-referrer`, CORP) | `backend/src/securityHeaders.js` |
| Static site (`verichar.net`) headers: CSP (`frame-ancestors 'none'`, `object-src 'none'`, allowlisted script, style, font, frame and API hosts), HSTS, `X-Frame-Options: DENY`, `nosniff`, `strict-origin-when-cross-origin`, `Permissions-Policy`; RFC 9116 `/.well-known/security.txt` | `render.yaml`, `.well-known/security.txt`, `backend/tests/staticSiteHeaders_test.js` |
| Reproducible API build: `npm ci --omit=dev` from the committed lockfile on a pinned Node 22 | `render.yaml`, `backend/package.json` |
| Wallet-ownership proofs are single use: `/challenge` records each nonce, `/verify` consumes it once and rejects replays and self-built challenges | `backend/src/walletProofNonces.js`, `backend/migrations/003_wallet_proof_nonces.sql` |
| Per-client-IP sliding-window rate limiting (general and stricter POST budgets), keyed on the edge-supplied client IP, never on `X-Forwarded-For` | `backend/src/securityHeaders.js` |
| 16 KiB request-body cap; JSON nesting-depth limit checked before parsing; generic error bodies | `backend/src/api.js`, `backend/src/securityHeaders.js` |
| Cloudflare Turnstile on application intake and on Charity Portal email codes (action and hostname checked) | `backend/src/api.js` |
| Charity Portal sign-in: Xaman `SignIn` verified server-side with xrpl.js (never trusting a client or websocket "signed" message); email codes are 6 digits, HMAC-stored, 10-minute, single-use, 5 tries, 3 per email per 15 minutes, with identical answers for unknown emails; Xaman payload creation capped per instance | `backend/src/xamanSignIn.js`, `backend/src/emailLogin.js`, `backend/src/charityPortalApi.js` |
| AES-256-GCM encryption of applicant PII | `backend/src/applicationData.js` |
| Reviewer status changes are transactional and audit-logged | `backend/src/applicationStore.js`, `backend/migrations/001_applications.sql` |
| PREIMAGE-SHA-256 only; canonical encoding enforced | `backend/src/condition.js` |
| Every escrow sets `CancelAfter`, at most 365 days out; `FinishAfter`, when set, must be in the future | `backend/src/escrow.js`, `backend/src/donationRails.js` |
| A transaction counts only if `validated: true` and `tesSUCCESS` | `backend/src/monitor.js` |
| On-chain audit memos carry hashes only, never personal data; a memo lookup is valid only from a validated ledger | `backend/src/auditMemo.js` |
| Seeds, private keys, preimages, and fulfillments are refused in request bodies | `backend/src/auditMemo.js`, `backend/src/donationRails.js` |
| Full suite, including live Testnet escrow and multisig tests, on every push to `main` | `.github/workflows/backend-tests.yml` |

---

## Threat model

| Threat | Example | Mitigation | Residual risk |
|---|---|---|---|
| Theft of donor funds | Attacker redirects an escrow | Donor signs; `Destination` is immutable; no VeriChar signing path | Donor signs a malicious payload from a phishing site |
| Premature or fraudulent release | Fulfillment leaks, or one key-half holder acts alone | Sealed fulfillment in the vault, 2-of-2 key split (vendor + charity device), on-chain condition check | Vendor and charity collude, or a charity device is compromised together with the vendor's half; Plan v8 code is not merged; the oracle verification module on `main` is a stub (fails closed) |
| Funds stuck forever | Vendor or charity never acts | Mandatory `CancelAfter`; permissionless `EscrowCancel` | Donor waits until `CancelAfter` |
| Ineligible recipient | Revoked or sanctioned organization | Public-registry screening, XLS-70 credential lifecycle, `DepositAuth` gating | Data freshness; exact-token name matching |
| Applicant PII exposure | Database dump; leaked reviewer token | AES-256-GCM with key outside DB; hashed, scoped tokens | Any `applications:review` token can read all applications |
| API abuse | Credential stuffing, scraping, oversized or deeply nested JSON | Rate limits, body and depth caps, Turnstile, generic errors | In-memory limiter is per instance |
| Mainnet misconfiguration | Pointing the API at Mainnet | Host allowlist refuses boot; product doors closed in source | Requires a source change plus review |
| Supply chain | Malicious dependency update | Four runtime dependencies; lockfile committed | Transitive dependencies of `xrpl` and `pg` |
| Web front end | XSS via directory content | API data rendered with `textContent`; HTML escaping in the enterprise portal | Inline scripts on static pages |

### Known limitations (tracked)

Listed openly so reviewers do not need to rediscover them.

**Fixed (December 2026, covered by offline tests):**

- **Wallet-ownership proof replay.** `POST /v1/wallet-proof/challenge` now records each nonce with the SHA-256 of its challenge until the challenge expires (Postgres `wallet_proof_nonces` when `DATABASE_URL` is set, otherwise in-memory). `POST /v1/wallet-proof/verify` accepts only a server-issued nonce, for that exact challenge, once; replays return `nonce_already_used` and self-built challenges `unknown_nonce`. A bad signature never consumes a nonce. If the nonce store is unavailable, both routes fail closed with `503`.
- **`EscrowFinish` fee under load.** `finishEscrow` no longer sets `Fee` before autofill, so xrpl.js applies its load-aware fee; the result is then raised to at least the [transaction cost](https://xrpl.org/docs/concepts/transactions/transaction-cost) fulfillment minimum (reference fee × (33 + fulfillment bytes ÷ 16)), and an optional `maxFeeDrops` ceiling refuses to sign above it.
- **Destination account settings.** When `verify_on_ledger: true` and `prepare_escrow_finish: true`, the vendor release gate reads the escrow destination's flags from the validated ledger and, if [DepositAuth](https://xrpl.org/docs/concepts/accounts/depositauth) is on, requires a validated `deposit_authorized` for the finisher; otherwise it fails closed (`destination_deposit_auth_blocks_finisher`) and hands out no `EscrowFinish`. The Xaman `EscrowCreate` builder accepts `check_destination: true` to refuse a missing `DestinationTag` when the destination requires one (`destination_tag_required`). Responses state whether `destination_checks` ran on-ledger.
- **`CancelAfter` upper bound.** `CancelAfter` may be at most 365 days in the future (`MAX_CANCEL_AFTER_SECONDS`), and `FinishAfter`, when set, must be in the future and before `CancelAfter`.
- **Disable-master pre-flight.** `disableMasterKey` now always runs `assertAlternativeSigningReady` first: from the validated ledger it requires a regular key or a signer list whose weights can reach the quorum, refuses if the master key is already disabled, and, when `expectedSignerList` / `expectedRegularKey` are given, requires an exact match. Nothing is signed if a check fails.
- **Audit-memo finality.** `fetchAndVerifyAuditMemo` reports `valid: true` only when the transaction is from a validated ledger (`transaction_not_validated` otherwise).
- **Seed key type.** xrpl.js 4 `Wallet.fromSeed` defaults to ed25519 unless told otherwise, so a secp256k1 seed (Xaman's default) derived the wrong account in `wallet-proof:sign`. `backend/src/seedWallet.js` now takes the algorithm from the seed's own encoding for every local signing tool.
- **Migration constraint lookups.** `006` and `007` now scope `pg_constraint` lookups to their own table (`conrelid`), so a same-named constraint in another schema can no longer skip or break a migration (covered by a two-schema Postgres test).
- **Static site headers and build.** See the controls table above. The four live-Testnet test files are also gated behind `RUN_LIVE_TESTNET=1`, so `npm test` passes offline.

**Still open (must be closed or explicitly accepted before Mainnet):**

1. **Transaction lifecycle records.** The ledger helpers wait for validated results and check the final result code, but do not yet persist a transaction hash and `LastLedgerSequence` before submitting, and they report every non-`tesSUCCESS` result as one error. A crash between submit and validation therefore needs manual reconciliation. See [reliable transaction submission](https://xrpl.org/docs/concepts/transactions/reliable-transaction-submission).
2. **Multi-signed releases.** The transaction is prepared with a fixed `Sequence` and the library's default `LastLedgerSequence` window (about 20 ledgers). Both oracles must sign inside that window, and any other transaction from the release account invalidates the collected signatures. Tickets are not used yet ([Tickets](https://xrpl.org/docs/concepts/accounts/tickets)).
3. **XRPL endpoints.** The API uses one configured Testnet endpoint and opens a connection per request. Ripple's public servers are documented as not intended for sustained or business use ([public servers](https://xrpl.org/docs/tutorials/public-servers)); Mainnet needs an operated or contracted `rippled`/Clio setup with failover. Public clusters such as `xrplcluster.com` are rate-limited (a Mainnet read on December 11, 2026 returned `rate limit: units quota (10000 per 60s) exhausted`), so Mainnet must use a dedicated or paid RPC node.
4. **Vendor release gate replay store.** `POST /v1/networks/testnet/vendor-verification/verify` does not yet keep a replay store for attestations and delivery bundles, and it evaluates caller-supplied escrow facts unless `verify_on_ledger: true` is set (destination checks run only on-ledger). Its output is advisory: an `EscrowFinish` still needs the real fulfillment.
5. **Signing proof before disabling the master key.** The pre-flight proves the alternative signers are configured as expected, not that their holders can sign. A signed test transaction from the alternative signers remains an operator step in the key ceremony ([disable master key pair](https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/disable-master-key-pair)).
6. **Destination checks under credential-based preauthorization.** `deposit_authorized` is queried without `credentials`, so a finisher authorized only through XLS-70 credentials is refused (fail closed) until credential IDs are passed through.
7. **Static site CSP** still needs `'unsafe-inline'` for inline `<script>` and `<style>` blocks, and allows the Tailwind Play CDN for `demo.html`. Moving inline scripts to files (or hashes) and replacing the CDN with a pre-built stylesheet would tighten it.
8. **Oracle verification** (`backend/src/oracle.js`) is a stub that always refuses release.
9. **Reviewer tokens** are global (not tenant-scoped) bearer tokens without expiry; rotate by replacing the hash in `API_TOKENS_JSON`. Every reviewer change (screens, checks, status changes, flags) is audit-logged, but reads of decrypted applications are not yet. While pasted into `/review`, the token is readable by script on that page, so the page builds its DOM without `innerHTML` and loads no third-party script.
10. **Fulfillment sealing** includes an in-repo GF(2^8) Shamir secret-sharing implementation. We ask reviewers to examine it specifically.
11. **Charity Portal sign-in.** The Xaman flow trusts Xaman's API (TLS to `xumm.app`) for which payload a request maps to, but checks the signature, signer, and memo itself. The email form loads Cloudflare's Turnstile script on `/charity`; while a session is open in that tab, any script on the page could read the session token, so the portal renders API data with HTML escaping and loads no other third-party script. The per-instance Xaman cap and the in-memory rate limiter are per instance. An email session proves control of the contact inbox, not of the wallet, which is why it cannot publish.

12. **Delivery confirmation.** (a) Anyone can link a matching escrow to a need. Since stage 5 every need has its own `DestinationTag`, so needs with the same vendor and amount are unambiguous; escrows made before tags existed are linked only when no other need shares the vendor and amount (`legacy_pre_tag`, labeled in every view). (b) A dispute freezes the gift in VeriChar only; anyone already holding a release package and the recovered fulfillment could still finish, so keeping the fulfillment sealed remains the control. (c) On `main`, moving key shares between their holders happens outside VeriChar. (d) The Xaman flow for statements is tested against a stub of Xaman's API, not a physical device. (e) A disputed gift stays locked until `CancelAfter`; someone must submit `EscrowCancel` (B5).
13. **Donor giving.** (a) Xaman sign requests are created with VeriChar's Xaman API key; after the donor signs, Xaman (not VeriChar) submits from the donor's app. Counsel should confirm this description. (b) On `main`, the Testnet donor page still depends on the retired Stage 5 conditions made in advance and pauses with `503 no_release_conditions` when none are available; Plan v8 removes this dependency (no release-condition pool, ever). (c) Holds live in Postgres; with the memory store (no `DATABASE_URL`, local use only) they last only as long as one process. (d) A donor's wallet may shorten `CancelAfter` (never lengthen it beyond the need's terms); that only brings the refund window forward. (e) "My gifts" is a public lookup by address, the same data a ledger explorer shows. (f) The live donor test simulates the donor's wallet by signing locally; the Xaman path is tested against a stub of Xaman's API, not a phone.
---

## Reviewer checklist (in scope)

**Non-custody and release**
- [ ] No HTTP route can sign, submit, or receive a seed, private key, preimage, or fulfillment (`backend/src/api.js` imports only unsigned builders and read-only helpers).
- [ ] `fulfillmentCustody.js`: envelope AAD binding, share-splitting correctness, threshold enforcement, and condition re-check before release.
- [ ] `multisig.js`: signer-list validation, `excludedAccounts`, master-key disable, fee calculation; single-oracle signature rejected (`tefBAD_QUORUM`).
- [ ] `escrow.js` / `escrowAutoCancel.js`: `CancelAfter` always set (Ripple epoch); cancel only after the validated close time; refund only to the owner.
- [ ] `condition.js`: PREIMAGE-SHA-256 only; non-canonical encodings rejected.

**API and authentication**
- [ ] Token hashing, constant-time comparison, and scope enforcement on every authenticated route.
- [ ] CORS: exact origins only; no credentialed wildcard.
- [ ] Rate limiter client-IP source and bypass attempts (`X-Forwarded-For`, header injection).
- [ ] Body-size and JSON-depth limits; error responses leak no internals.
- [ ] Wallet-proof single-use nonces (`walletProofNonces.js`) and vendor-gate replay behavior (open limitation 4).
- [ ] Testnet-only enforcement (`config.js`) and closed product doors (`compliance.js`).

**Data protection**
- [ ] AES-256-GCM usage (nonce generation, tag verification, key handling) in `applicationData.js`.
- [ ] SQL injection: all queries in `applicationStore.js`, `irsRegistry.js`, and `migrate.js`.
- [ ] Reviewer access to decrypted PII.

**Front end**
- [ ] DOM injection in `index.html` (public directory, waitlist) and `enterprise.html` (dataset import, CSV export).
- [ ] Turnstile integration and intake-form abuse.

**Build and deploy**
- [ ] `render.yaml`: secrets declared `sync: false`; build reproducibility.
- [ ] `.github/workflows`: token permissions and third-party actions.
- [ ] `npm audit` on `backend/package-lock.json`.

Reproduce the test suite:

```sh
cd backend && npm ci && npm test
RUN_LIVE_TESTNET=1 npm test   # adds live XRPL Testnet suites
```

---

## Required before real funds

Not done. Do not market these as live. The live gate list is served at `GET https://api.verichar.net/v1/mainnet/readiness` and documented in [MAINNET_READINESS.md](./MAINNET_READINESS.md).

1. Independent security audit of release authority and fulfillment sealing, with findings resolved.
2. Real invoice and delivery verification by independent oracles, or the product states clearly that review is manual.
3. Key ceremony for oracle and release accounts ([KEY_CEREMONY_PROTOCOL.md](./KEY_CEREMONY_PROTOCOL.md)).
4. Incident response tested ([INCIDENT_RESPONSE_RUNBOOK.md](./INCIDENT_RESPONSE_RUNBOOK.md)).
5. Counsel sign-off on the regulatory gates below.
6. Close the remaining XRPL operational items in the open Known limitations 1 to 5: persisted transaction lifecycle records, Tickets and a longer signing window for multi-signed releases, redundant XRPL servers you operate or contract, a vendor-gate replay store, and a witnessed signing test before disabling a master key. (Load-aware `EscrowFinish` fees, destination-account pre-checks, a `CancelAfter` upper bound, and the master-key configuration pre-flight are done.)

## Regulatory gates (Illinois)

The application does not process charitable contributions or hold charitable property today. Before that changes, Illinois counsel should confirm at least:

| Topic | Why it is on the list | Official starting point |
|---|---|---|
| Charitable solicitation | Listing needs and inviting gifts can be solicitation; registration comes **before** soliciting unless an exemption applies. | Solicitation for Charity Act, 225 ILCS 460; [Illinois Attorney General charities](https://www.illinoisattorneygeneral.gov/Consumer-Protection/Charities/) |
| Charitable trusts | Holding charitable property above the statutory threshold requires registration. | Charitable Trust Act, 760 ILCS 55 |
| Money movement | Non-custody and XRPL escrow reduce pooled-balance risk, but do not by themselves decide a money-transmission question. | Counsel, with the Illinois money-transmission regulator |
| Consumer claims | "Verified," "proof," and "tracked" must match what is actually live. | Illinois consumer-protection review with counsel |
| Tax characterization | A donation **to VeriChar** supports the company and is not advertised as a deductible charitable gift. | Tax counsel |

## Explicit non-claims

- XRPL escrow does not eliminate registration, licensing, privacy, or tax duties.
- A passed Testnet CI run is not Mainnet certification, a security audit, or a legal opinion.
- Cryptographic proof shows a record was not altered. It does not prove a photographed delivery was honest.

---

**Brianne Salato — Founder & Architect** · Contact: **VeriChar@proton.me** · **vericharonchain@outlook.com** · X: [@VeriCharOnChain](https://x.com/VeriCharOnChain) · Site: [verichar.net](https://verichar.net) · Repository: `github.com/VeriCharXRPL/VeriChar.Net`
