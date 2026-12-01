<p align="center"><img src="assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar.Net

**Verifiable charity on chain.**  
Charity infrastructure built for transparency and proof.

We built the code to eliminate unverifiable charity flows.  
Proof before payment. Encoded integrity.

**Core principle:** Funds lock until an itemized invoice and proof of delivery both check out. Then they release straight to the vendor. The charity never freely controls the cash.

No opacity. No ambiguity. No unverifiable release.

## Current status

Working prototype. The public site is a simulation. Backend escrow helpers pass live **XRP Ledger Testnet** CI. No real donations or Mainnet funds.

**Draft documents**  
[verichar-whitepaper-v0.9.1.md](./verichar-whitepaper-v0.9.1.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [verichar-whitepaper-v0.9.md](./verichar-whitepaper-v0.9.md) · [verichar-whitepaper-v0.8.md](./verichar-whitepaper-v0.8.md) · [verichar-whitepaper-v0.7.md](./verichar-whitepaper-v0.7.md) · [PUBLIC-IDENTITY.md](./PUBLIC-IDENTITY.md) · [SECURITY.md](./SECURITY.md)

## Architecture direction

Whitepaper [v0.9.1](./verichar-whitepaper-v0.9.1.md) (draft) is fully non-custodial: the donor creates a native XRPL conditional escrow from their own wallet, payable to the vendor for a listed need. Two independent oracles, neither operated by VeriChar, must both confirm before EscrowFinish releases funds. `CancelAfter` returns unfulfilled gifts to the donor. VeriChar never holds funds, keys, or fulfillments, and never co-signs.

See [ARCHITECTURE.md](./ARCHITECTURE.md) and [verichar-whitepaper-v0.8.md](./verichar-whitepaper-v0.8.md) (previous dedicated-account model).

## Giving network (free)

Donors, charities, and vendors — no settlement take-rate on core giving flows.

## Enterprise SaaS (paid)

Corporate & Enterprise Analytics: verifiable ESG / CSR reporting tied to escrow transactions, credential audit trails, board- and auditor-ready JSON / CSV proof bundles, and (roadmap) employee matching. Not legal or tax advice. VeriChar does not file returns. Schema: `GET /v1/enterprise/analytics-schema`.

## Charities, vendors, and donors

The site's Charities, Vendors, and Donors tabs explain the Open model and the **VeriChar Verified** tier, built on public government records with no paid KYC vendor. `GET /v1/verification-standards` returns the same standard in machine-readable form, with every source, check, reason code, and a status (`implemented_testnet`, `reviewer_manual`, `design_rule`, or `roadmap`). `backend/src/vendorRegistryCheck.js` runs the VeriChar Verified vendor check (OFAC SDN, SAM.gov exclusions, Secretary of State good standing, domain token, and wallet proof). From Dust to Dreams and Yield for Good are roadmap items; Yield for Good activates only after the XRPL Lending Protocol has a safety track record and audit and legal sign-off.

## XRPL Testnet verification

Backend integration tests run on every push to `main` (GitHub Actions). Live **XRP Ledger Testnet** checks include faucet wallets, conditional EscrowCreate / EscrowFinish / EscrowCancel, fee formula per xrpl.org, vendor balance change, and reserve reads.

Optional **audit memos** can be attached to those Testnet helper transactions. Each memo is a common XRPL `Memos` field (hex-encoded `MemoType` / `MemoFormat` / `MemoData`, 1 KB serialized limit per [xrpl.org common fields](https://xrpl.org/docs/references/protocol/transactions/common-fields)). MemoData is compact JSON with a schema version, event name, a SHA-256 hash of off-chain canonical data, and the code commit hash. Personal data is never written on-chain, only hashes. Product doors in `backend/src/compliance.js` remain closed; this is a Testnet helper, not a live donation trail.

**Double-oracle release (whitepaper v0.9, Testnet).** A release account whose master key is disabled can only act when both oracle keys sign (`SignerListSet`, quorum 2). The escrow fulfillment is sealed with AES-256-GCM, bound to one escrow, and its key is split so neither oracle can recover it alone. A live Testnet test runs SignerListSet, a donor EscrowCreate, and a multi-signed EscrowFinish, and checks that one oracle alone is rejected. VeriChar holds no funds, keys, or fulfillments. See [ARCHITECTURE.md](./ARCHITECTURE.md#double-oracle-release-and-fulfillment-custody-whitepaper-v09).

**Public-registry checks and credentials (whitepaper v0.9, Testnet).** `backend/src/publicRegistryCheck.js` checks an organization against official snapshots of the IRS EO BMF, Publication 78, the IRS automatic revocation list, and OFAC's SDN list (names, aliases, and listed XRP addresses). It fails closed: a missing dataset, a revocation, or a sanctions hit means ineligible. Every snapshot is SHA-256 hashed so the decision can be reproduced, and only hashes reach the ledger. `backend/src/credentialLifecycle.js` then issues, keeps, or revokes the XLS-70 credential (`CredentialCreate` / `CredentialDelete`, with audit memos), and does nothing when the ledger already matches. A live Testnet test runs issue, accept, no-op, and automatic revocation. The credential is VeriChar's attestation about a dated snapshot, not an IRS determination or a legal sanctions clearance. See [ARCHITECTURE.md](./ARCHITECTURE.md#public-registry-checks-and-credential-lifecycle-whitepaper-v09-testnet).

**Deposit gating, donor refunds, and wallet proof (whitepaper v0.9, Testnet).** `backend/src/walletProof.js` checks that an applicant controls an XRPL address: the wallet signs a short-lived challenge bound to the address, EIN, domain, and a one-time nonce, and the verifier checks the key derives to that address and the signature is valid. Only hashes are kept. `backend/src/depositGating.js` turns on `DepositAuth` and preauthorizes XLS-70 credentials with `DepositPreauth`, so only credentialed senders can pay in, and checks a Permissioned Domain gate on the validated ledger. `backend/src/escrowAutoCancel.js` finds escrows past `CancelAfter` and cancels them with `EscrowCancel`. Anyone can run it, and the XRP always returns to the donor. A live Testnet test runs all three, including a Payment rejected without credentials (`tecNO_PERMISSION`) and a third-party refund that returns the exact escrowed amount. See [ARCHITECTURE.md](./ARCHITECTURE.md#deposit-gating-automatic-donor-refund-and-wallet-ownership-proof-whitepaper-v09-testnet).

**Donate in any currency, zero custody (Testnet, partner keys pending).** `backend/src/donationRails.js` builds unsigned Xaman sign requests for a donor's own conditional `EscrowCreate`, `ripple_path_find` requests and slippage-bounded `SendMax` / `DeliverMin` Payment templates that convert XRPL tokens (RLUSD, USD, EUR...) into XRP in the donor's wallet through XRP order books, and MoonPay / Coinbase Onramp adapters that may deliver only to the donor's own address. No partnership is claimed; Ripple Payments (ODL) is not integrated. See [DONATION_RAILS.md](./DONATION_RAILS.md).

## Hosting

The public site and the API both deploy on Render from [`render.yaml`](./render.yaml). The production site is [verichar.net](https://verichar.net). The public page calls the API at `https://api.verichar.net`. Map those custom domains in the Render dashboard; do not add placeholder `onrender.com` origins to CORS.

## Backend

```sh
cd backend && npm ci && npm test && npm start
```

See [backend/.env.example](./backend/.env.example) and [API-DESIGN.md](./API-DESIGN.md). The public page uses health, early-access waitlist intake, waitlist milestone, and public-directory routes; reviewer credentials are never embedded in the site. Authenticated Testnet routes can also read deposit gating, expired escrows (as unsigned `EscrowCancel` templates), and XLS-70 credentials, and the API can issue and check wallet-ownership proofs. These routes do not submit transactions or accept signing seeds. Product doors in `backend/src/compliance.js` remain closed.

## Operations: monitoring, scheduled screening, and incident response

These are Mainnet-readiness tools. They are built and tested, but the gates they serve (`production_monitoring`, `sanctions_screening`, `incident_response_runbook`) stay **Pending sign-off** until they are live, reviewed, and exercised. See [MAINNET_READINESS.md](./MAINNET_READINESS.md).

**Health probes.** `GET /healthz` answers `200 {"status":"ok"}` whenever the process is up. Keep it as the Render health check (`healthCheckPath` in `render.yaml`), so a database blip does not make Render restart the service. `GET /v1/monitoring/status` (`backend/src/monitoring.js`) is for alerting. It checks the active network (Testnet), the database (`SELECT 1` when `DATABASE_URL` is set), and XRPL Testnet reachability (`server_info`, 2.5 s timeout, cached for 30 s). It reports production settings as booleans only, never values. It answers `200` when healthy and `503` when degraded. Add `?xrpl=skip` to leave out the ledger probe.

**Attach an external uptime monitor** (for example UptimeRobot or Better Stack):

1. An HTTP monitor on `https://api.verichar.net/healthz`, alerting on any non-200 response.
2. An HTTP monitor on `https://api.verichar.net/v1/monitoring/status?xrpl=skip`, alerting on any non-200 response (`503` means degraded: read `degraded_by`).
3. Optionally, a slower monitor (every 15 minutes or so) on `https://api.verichar.net/v1/monitoring/status`, which includes the XRPL Testnet probe.
4. Route alerts to the on-call owner (today, the founder) by email or SMS. The `production_monitoring` gate stays open until this routing exists, along with escrow-expiry and oracle-liveness alerts.

On Render's free plan the API spins down when idle, so the first check after a quiet period can be slow. Monitor requests also count as traffic and keep a free instance awake, which uses free instance hours.

**Scheduled re-screening.** `npm run screening:run` (`backend/src/runScreeningCron.js` → `backend/src/scheduledScreening.js`) re-screens registered charities, vendors, and donor wallets against the latest IRS EO BMF, Pub 78, Auto-Revocation, OFAC SDN (`SDN.CSV`, `ALT.CSV`, `SDN_COMMENTS.CSV`), and SAM.gov Exclusions snapshots. It reuses the existing checks unchanged. It is report-only: it prints or writes JSON with dataset SHA-256 hashes, counts, reason codes, and **unsigned** `CredentialDelete` payloads for newly flagged organizations. It never signs or reads a seed. Exit codes: `0` clean, `2` flagged for review, `1` failed closed (a missing or corrupt dataset; nobody is cleared).

```sh
cd backend
npm run screening:run -- --manifest /path/to/manifest.json --out /tmp/screening-report.json
# add --read-ledger to read each credential and the expired escrows of listed owners from XRPL Testnet (read-only)
```

The manifest format is documented at the top of `backend/src/runScreeningCron.js`. The code hash for audit memos comes from `RENDER_GIT_COMMIT` or `--code-hash`.

**Wiring a Render Cron Job (not yet done).** Render Cron Jobs are a separate, paid service type, so this would be a new service, not a change to `render.yaml`. Create it from this repo with root directory `backend`, build command `npm ci`, a schedule such as `0 12 * * *` (Render cron schedules are in UTC), and the command `npm run screening:run -- --manifest <manifest path>`. Set `XRPL_WS_URL` to a Testnet host. The job's filesystem is temporary, so the command must first download the public files named in the manifest. That download step and a non-personal source for the subject list are not automated yet, which is one reason `sanctions_screening` stays pending. A non-zero exit marks the run failed in Render, which can notify you.

**Incident response.** [INCIDENT_RESPONSE_RUNBOOK.md](./INCIDENT_RESPONSE_RUNBOOK.md) covers oracle key compromise, credential revocation, signer-list rotation, and disclosure (a draft, not yet reviewed or tabletop-tested). [LEGAL_AND_AUDIT_BRIEFING.md](./LEGAL_AND_AUDIT_BRIEFING.md) is the packet for counsel, security auditors, and oracle and pilot partners.

## Early-access waitlist and directory

The public Early-Access Waitlist extends the existing intake form for charities, vendors, corporations (`enterprise`), and donors. Vendors may optionally choose an `oracle_integrated` or `proof_of_delivery` track. Donors need a contact name, email, and privacy consent only. Authorized reviewers can move submissions through `submitted`, `in_review`, `verified`, and `rejected`; only charities explicitly opting into publication and marked `verified` appear in the public directory. Review status is an internal decision, not an IRS certification or XRPL account-verification claim. Wallet-based giving is not live.

`GET /v1/waitlist/milestones` is a public, read-only snapshot of the current honest stage (`testnet_verified`) and the milestone tracks for charities, vendors, corporations, and donors. `GET /v1/reviewer/applications/{id}/update-preview` returns a customized milestone email subject and body for that applicant’s track. It is preview/draft only and does not send mail.

The initial IRS data pipeline imports the official IRS Exempt Organizations Business Master File (EO BMF) regional CSVs. After applying migrations, run `cd backend && npm run irs:sync` to refresh the snapshot. Reviewers can query a charity application with `GET /v1/reviewer/applications/{id}/irs-status`. A subsection `03` match is only a candidate. This route does not perform representative KYC or approve applications automatically, and a missing match is not a rejection.

Application records use PostgreSQL. Contact details, organization name, EIN, website, and any unpublished profile content are encrypted with AES-256-GCM before storage. The intake endpoint also requires Cloudflare Turnstile. To enable it, create a Render PostgreSQL database in the service region and use its internal connection URL; configure `DATABASE_URL`, `APPLICATION_DATA_KEY` (`openssl rand -hex 32`), and `TURNSTILE_SECRET_KEY`; set the public Turnstile site key in the `turnstile-site-key` meta tag in `index.html`, then run `cd backend && npm run db:migrate`. Keep the encryption key in deployment secrets and maintain a protected backup; losing it makes private application data unreadable. Do not rotate the key without first re-encrypting stored records.

Reviewer API tokens must include only the `applications:review` scope where possible. Create a high-entropy token with `openssl rand -hex 32`, store only its SHA-256 hash in `API_TOKENS_JSON`, and deliver the token to the invited reviewer through a separate secure channel. The current workflow does not accept donations or create Xaman signing requests; those remain closed while the Testnet custody and escrow lifecycle is built and verified.

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).

## Links

- Site: [verichar.net](https://verichar.net)
- XRPL docs: [xrpl.org](https://xrpl.org)
- Ripple: [ripple.com](https://ripple.com)
- X: [@VeriCharOnChain](https://x.com/VeriCharOnChain)
