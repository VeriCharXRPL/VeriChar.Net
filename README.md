<p align="center"><img src="assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar — Verifiable Charity On-Chain

**Proof Over Promises**

**Brianne Salato — Founder & Architect**

[verichar.net](https://verichar.net) · [Enterprise](https://verichar.net/enterprise) · [Charity](https://verichar.net/charity) · [Vendor](https://verichar.net/vendor) · [Donors · Give an item](https://verichar.net/donate) · [Whitepaper](https://verichar.net/verichar-whitepaper.html)

VeriChar is non-custodial charitable-giving infrastructure on the XRP Ledger (XRPL). A donor's gift is locked in a native XRPL conditional escrow that pays a vendor for a specific listed need. Funds release only after the invoice and proof of delivery check out, and they are refundable to the donor if that never happens. Charities never receive or hold the funds, and VeriChar never touches funds or holds keys or fulfillments.

**Status:** In development on XRPL Testnet (mainnet release gated on final readiness checks). Details: [MAINNET_READINESS.md](./MAINNET_READINESS.md) · Audit scope: [SECURITY_AUDIT_SCOPE.md](./SECURITY_AUDIT_SCOPE.md).

### Verify on XRPL Testnet

A full donor-locked escrow and vendor release was recorded on XRPL Testnet on December 18, 2026. Anyone can inspect both transactions:

- `EscrowCreate` (donor wallet locks the gift): [`CA82AB16545311A2ECAD43A2ACA3D9336868E4D14D8EFF3BC0ABCB5F1FF92448`](https://testnet.xrpl.org/transactions/CA82AB16545311A2ECAD43A2ACA3D9336868E4D14D8EFF3BC0ABCB5F1FF92448), ledger 604841, `tesSUCCESS`
- `EscrowFinish` (vendor submits the fulfillment; funds settle to the vendor): [`9A2C3911B5A5FD9EE10C5B49B8C4E673C8AA3BECFF4F0B5DC2B14948F9AE1D87`](https://testnet.xrpl.org/transactions/9A2C3911B5A5FD9EE10C5B49B8C4E673C8AA3BECFF4F0B5DC2B14948F9AE1D87), ledger 604947, `tesSUCCESS`

The test suite passes 1,777 tests, including Postgres 17 migration checks and live XRPL Testnet integration. Testnet XRP has no value, and these are not real donations.

**Official links:** [verichar.net](https://verichar.net) · [GitHub: VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net) · [X: @VeriCharOnChain](https://x.com/VeriCharOnChain) · [Hard questions, straight answers](https://verichar.net/hurdles) · [Whitepaper](https://verichar.net/verichar-whitepaper.html)

---

## Contents

- [How it works](#how-it-works)
- [System architecture](#system-architecture)
- [VeriChar Services: one shared core](#verichar-services-one-shared-core)
- [Trust boundaries](#trust-boundaries)
- [Repository layout](#repository-layout)
- [API surface](#api-surface)
- [Running locally](#running-locally)
- [Configuration](#configuration)
- [Security and vulnerability disclosure](#security-and-vulnerability-disclosure)
- [Documentation index](#documentation-index)
- [Explicit non-claims](#explicit-non-claims)
- [License](#license)

---

## How it works

1. **A charity lists a need** (for example, a specific purchase from a specific vendor). Charities and vendors are screened against official public records: IRS EO BMF, Publication 78, IRS auto-revocation list, OFAC SDN, SAM.gov exclusions. Passing organizations can receive an XLS-70 on-ledger credential.
2. **The donor's browser makes the condition and seals the vault (Plan v8).** It creates a random 32-byte preimage and its PREIMAGE-SHA-256 `Condition` and seals the fulfillment automatically into the vault. The vault is an off-ledger cryptographic fulfillment vault: the sealed AES-256-GCM envelope plus two encrypted halves of its key (2-of-2), published as the gift's **release kit**. It holds data, never funds, and is not an XRPL `SingleAssetVault` (XLS-65). One half is encrypted to the vendor's release key; the other to the charity's release key, kept encrypted in its account vault and unlocked with biometrics (Face ID / fingerprint) or the vault passcode, so charities never handle crypto or raw keys.
3. **The donor locks funds from their own wallet.** The donor signs an `EscrowCreate` in their own wallet (for example, Xaman) with the vendor as `Destination`, the need's own unique, non-zero `DestinationTag`, the vault's `Condition`, and a mandatory `CancelAfter`. VeriChar only builds the *unsigned* request. Each need keeps its own escrow, tag, and expiry.
4. **Vendor delivers, charity confirms.** The vendor submits signed delivery proof and metadata (SHA-256 fingerprints only; files never leave the vendor), and the charity confirms receipt on its verified device. Neither is VeriChar.
5. **Release from the vendor's account vault.** After the charity confirms, its browser re-locks the charity half to the vendor's key and posts only ciphertext. The vendor confirms the release on the vendor page with "Release now" and one unlock of their account vault with a passkey (fingerprint or Face ID) or the vault passcode, and signs and submits `EscrowFinish` from their own wallet. The vendor page recovers the fulfillment, checks it against the on-ledger `Condition`, and submits `EscrowFinish` from the vendor's wallet (the vendor pays the network fee), so funds settle directly to the vendor. VeriChar's server never sees the fulfillment and never submits. (An XRPL escrow never finishes by itself; some account must submit `EscrowFinish`. "Automatic" means no manual release step, not that VeriChar can release or redirect funds.)
6. **Refund.** If release never happens, anyone can submit `EscrowCancel` once `CancelAfter` has passed, and the XRP can only return to the donor. An expired escrow stays in the ledger, and the donor's funds and owner reserve stay locked, until someone actually submits that `EscrowCancel` ([XRPL escrow documentation](https://xrpl.org/docs/concepts/payment-types/escrow)). `backend/src/escrowAutoCancel.js` provides the sweeper that submits it.

**Network fees.** Every XRPL transaction destroys a small amount of XRP (10 drops for most transactions; for an `EscrowFinish` with a fulfillment, 10 × (33 + floor(fulfillment bytes / 16)) drops, condition bytes not counted, so 350 drops for a 36-byte fulfillment). xrpl.org: "The transaction cost is not paid to any party: the XRP is irrevocably destroyed" ([Transaction Cost](https://xrpl.org/docs/concepts/transactions/transaction-cost)). None of it goes to VeriChar, which charges no platform fee. Each open escrow also locks 0.2 XRP of the donor's owner reserve (on top of the 1 XRP base reserve) until it is finished or canceled ([Reserves](https://xrpl.org/docs/concepts/accounts/reserves)).

**Status.** Testnet only. The donor's own `EscrowCreate`, per-need gift tags, the donor-device release kit, vendor proof and charity confirmation, the charity re-lock, the vendor's release from the vendor page, and the refund sweep are implemented and tested on XRPL Testnet. **No release-condition pool, ever** (migration 009 drops the Stage 5 table; its routes and scope are gone). The rule book in `oracle-rules/` is a draft and is not in force. The separate oracle verification module (`backend/src/oracle.js`) is a fail-closed stub that never approves a release.

## System architecture

### VeriChar Services: one shared core

VeriChar is the umbrella brand for a family of Services verticals that plug into one reusable platform engine: the single shared zero-custody XRPL Escrow & Proof-of-Delivery Core. Each vertical reuses the same core without moving any repository folders. VeriChar (charitable giving) runs on XRPL Testnet; VeriNow (emergency and disaster relief, including skilled trades such as linemen, debris removal, and emergency construction, plus emergency/temporary housing) and VeriCare (care and medical) are in development.

```mermaid
flowchart TB
  subgraph VERTICALS["VeriChar Services"]
    direction LR
    VC["<b>VeriChar</b><br/>Charitable Giving<br/>Testnet live"]
    VN["<b>VeriNow</b><br/>Emergency and Disaster Relief<br/>Skilled trades: linemen, debris removal,<br/>emergency construction<br/>Emergency/temporary housing<br/>in development"]
    VR["<b>VeriCare</b><br/>Care & Medical<br/>in development"]
  end

  CORE["<b>Single shared zero-custody XRPL Escrow & Proof-of-Delivery Core</b><br/>PREIMAGE-SHA-256 conditional escrow<br/>Per-need DestinationTag & CancelAfter<br/>Off-ledger 2-of-2 ZK key vault<br/>Xaman signing<br/>Hash-only delivery proof"]

  VC --> CORE
  VN --> CORE
  VR --> CORE

  classDef core fill:#0a2540,stroke:#19c37d,stroke-width:2px,color:#ffffff
  classDef live fill:#0b3a2a,stroke:#19c37d,color:#ffffff
  classDef dev fill:#0a2540,stroke:#4f8ef7,color:#ffffff
  class CORE core
  class VC live
  class VN,VR dev
```

Every vertical keeps the same rules: no one holds funds and VeriChar never touches funds, each need keeps its own escrow, gift tag (`DestinationTag`), and refund date (`CancelAfter`), and there is no release-condition pool, ever.


```
                         ┌─────────────────────────────────────────────┐
                         │                XRPL (Testnet)               │
                         │                                             │
 Donor wallet ──signs──▶ │  EscrowCreate  (Destination = vendor,       │
 (e.g. Xaman)            │                 Condition, CancelAfter)     │
                         │       │                                     │
                         │       ├── EscrowFinish + Fulfillment ──▶ Vendor
                         │       │     (vendor engine, after relock)   │
                         │       └── EscrowCancel after CancelAfter ─▶ Donor
                         │                                             │
                         │  XLS-70 Credentials · DepositAuth ·         │
                         │  Permissioned Domains · audit Memos (hashes)│
                         └───────────▲───────────────────▲─────────────┘
                                     │ read-only          │ sign & submit
                                     │                    │
 ┌───────────────────────┐   ┌───────┴────────────┐   ┌───┴──────────────────────┐
 │ verichar.net          │──▶│ api.verichar.net   │   │ Plan v8 key halves       │
 │ static site (Render)  │   │ Node.js API        │   │ - vendor: 1 encrypted    │
 │ - waitlist form       │   │ (Render)           │   │   half                   │
 │   + Turnstile         │   │ - unsigned tx      │   │ - charity vault: 1 half  │
 │ - public directory    │   │   builders only    │   │ - open only together,    │
 │ - enterprise portal   │   │ - reviewer API     │   │   then auto EscrowFinish │
 └───────────────────────┘   │ - never signs,     │   └──────────────────────────┘
                             │   never submits    │
                             └───────┬────────────┘
                                     │ TLS (verified)
                             ┌───────┴────────────┐
                             │ PostgreSQL (Render)│
                             │ applications: PII  │
                             │ AES-256-GCM        │
                             │ encrypted at app   │
                             │ layer              │
                             └────────────────────┘
```

| Component | Technology | Path |
|---|---|---|
| Public site | Static HTML/JS, Cloudflare Turnstile | `index.html`, `enterprise.html`, `demo.html`, `scripts/publish-static-site.sh` |
| API | Node.js `node:http` (no framework), CommonJS | `backend/src/server.js`, `backend/src/api.js` |
| Ledger access | `xrpl` (xrpl.js), Testnet host allowlist | `backend/src/config.js`, `backend/src/client.js` |
| Escrow and conditions | PREIMAGE-SHA-256 conditional escrow | `backend/src/escrow.js`, `backend/src/condition.js`, `backend/src/escrowAutoCancel.js` |
| Release sealing (Testnet) | Donor-device release kit (envelope v3, 2-of-2 shares to the vendor key and the charity's account-vault key); vendor release from the vendor page (legacy auto-release engine for earlier keys); 2-of-2 multisig release account helper | `backend/src/releaseKit.js`, `releaseEngine.js`, `partyKeys.js`, `oracleKeys.js`, `multisig.js`, `fulfillmentCustody.js` |
| Verification | Public-registry screening, XLS-70 credentials, wallet-ownership proof, vendor release gate | `backend/src/publicRegistryCheck.js`, `credentialLifecycle.js`, `walletProof.js`, `vendorVerification.js`, `vendorRegistryCheck.js` |
| Storage | PostgreSQL, parameterized SQL, idempotent migrations | `backend/src/applicationStore.js`, `backend/migrations/` |
| Hosting | Render Blueprint (static site and web service) | `render.yaml` |
| CI | GitHub Actions: full suite, including live Testnet tests | `.github/workflows/backend-tests.yml` |

## Trust boundaries

| Asset | Who controls it | VeriChar's role |
|---|---|---|
| Donor funds | Donor's wallet, then the XRPL escrow object | None. VeriChar builds an unsigned `EscrowCreate` only. |
| Donor and oracle private keys / seeds | Their owners | None. No API route accepts, stores, or returns a seed or private key. Secret-named fields are rejected. |
| Escrow fulfillment (the release secret) | Plan v8: generated in the donor's browser and sealed into the vault; one encrypted key half held by the vendor, the other bound to the charity's verified device | None. VeriChar never generates, receives, or stores the fulfillment, the sealing key, or a readable key half. |
| Release authorization | Plan v8: the vendor's verified delivery proof plus the charity's confirmation and re-locked half; the vendor's engine then submits `EscrowFinish` from the vendor's wallet (Testnet helper: a 2-of-2 multisig release account, `SignerQuorum` 2, master key disabled) | Not a signer. The signer-list builder refuses any address passed in `excludedAccounts`, which is meant for VeriChar's own addresses. |
| Refund | XRPL protocol (`CancelAfter`) | None needed. Anyone can trigger the cancel after `CancelAfter`, and funds can only go back to the donor. |
| Network fees | XRPL protocol | None. Each transaction's cost is destroyed by the ledger and paid to no one, including VeriChar. |
| Account passcode, second factor, and release-key vault (charity, vendor, enterprise accounts; optional for donors) | The user's own device. The server keeps only `scrypt(authVerifier)`, an encrypted TOTP secret, encrypted contact details for codes, HMACs of one-time codes, and the opaque AES-256-GCM vault record (migration `012`) | Never receives the passcode, the vault key, the vault's data key, a WebAuthn PRF output, a private key, or any biometric data. Secret-named fields are refused (`400 forbidden_field`). |
| Applicant PII (contact details, EIN) | VeriChar database | Stores it. Encrypted with AES-256-GCM before storage; decrypted only for `applications:review` tokens. |
| Credentials (XLS-70) | VeriChar as issuer | An attestation about a dated public-records snapshot, not an IRS determination. |

On XRPL, anyone who holds the fulfillment can submit `EscrowFinish`, so under Plan v8 the release control is the fulfillment itself: its sealing key is split 2-of-2 (the vendor's release key and the charity's account-vault release key), and only the vendor's side can recover it after the charity re-locks its half. The 2-of-2 `SignerListSet` release account in `multisig.js` is an optional Testnet governance helper, not the Plan v8 release control. Escrows are XRP-only: XRPL token escrow (amendment enabled 2026-02-12) is not implemented.

The full threat model and auditor checklist are in [SECURITY.md](./SECURITY.md). Alignment with the official XRP Ledger documentation (reliable transaction submission, escrow, multi-signing, account settings) and the open gaps are tracked in SECURITY.md under "Known limitations".

## Repository layout

```
.
├── index.html, enterprise.html, demo.html   Public site (static)
├── .well-known/xrp-ledger.toml              XRPL domain association
├── backend/
│   ├── src/                                 API and XRPL modules (CommonJS)
│   ├── migrations/                          Idempotent PostgreSQL schema
│   ├── tests/                               node:test suites (unit + live Testnet)
│   └── .env.example                         Configuration template (no secrets)
├── scripts/                                 Static-site publish and sync helpers
├── render.yaml                              Render Blueprint (site + API)
├── SECURITY.md, SECURITY_AUDIT_SCOPE.md     Security policy and audit scope
├── ARCHITECTURE.md, API-DESIGN.md           Design references
├── verichar-whitepaper-v0.9.3.md            Current whitepaper draft
├── HURDLES_AND_ANSWERS.md                   Hard questions, straight answers (also verichar.net/hurdles)
└── archive/whitepapers/                    Historical whitepaper drafts
```

## API surface

Base URL: `https://api.verichar.net`. All responses are JSON and carry strict security headers. Requests are rate-limited per client IP. Full details: [API-DESIGN.md](./API-DESIGN.md).

| Access | Routes |
|---|---|
| Public, read-only | `GET /healthz`, `/v1/public/charities`, `/v1/waitlist/milestones`, `/v1/mainnet/readiness`, `/v1/monitoring/status`, `/v1/verification-standards`, `/v1/donation-rails`, `/v1/enterprise/analytics-schema`, `/v1/enterprise/portal-config` |
| Public, stateless (nothing stored or signed) | `POST /v1/enterprise/policy/validate`, `/v1/enterprise/charity-matcher`, `/v1/networks/testnet/xaman/escrow-payload` (unsigned payload, never posted), `/v1/networks/testnet/vendor-verification/verify` |
| Public, single-use nonce (only the nonce and challenge hash are stored, until expiry) | `POST /v1/wallet-proof/challenge`, `/v1/wallet-proof/verify` |
| Public, bot-protected (Turnstile) | `POST /v1/applications` |
| Public, read-only (Charity Portal) | `GET /v1/public/needs[?charity={id}]` (open needs of verified, publicly listed charities), `/v1/charity/portal-config`, `/v1/charity/signin-options` |
| Charity sign-in (each fails closed with `403 wallet_not_linked` or `401`; 2-hour bearer session, only its SHA-256 is stored) | `POST /v1/charity/session` (manual signature), `POST /v1/charity/xaman/start` + `/v1/charity/xaman/finalize` (one-tap Xaman SignIn), `POST /v1/charity/email/start` (Turnstile) + `/v1/charity/email/verify` (email code), `GET /v1/charity/session`, `POST /v1/charity/session/logout` |
| Charity session, application `verified` | `GET`/`POST /v1/charity/needs` (`draft: true` saves a private draft), `POST /v1/charity/needs/{id}` (edit), `/v1/charity/needs/{id}/withdraw`, `/v1/charity/needs/{id}/publish`. Email sessions can view, draft, and withdraw only; publishing or changing a public need returns `403 wallet_signature_required` |
| Public, delivery confirmation (vendor page `/vendor`; read-only or signature-gated, rate-limited) | `GET /v1/deliveries/needs/{id}` (timeline and proof), `/v1/deliveries/needs/{id}/candidates`; `POST /v1/deliveries/needs/{id}/escrows` (link a donor's escrow, read from the validated ledger), `/v1/deliveries/escrows/{id}/check` (record a payout or refund from the ledger), `/v1/deliveries/escrows/{id}/proofs` + `/v1/deliveries/signatures/{id}/finish` (vendor proof, signed by the escrow `Destination`'s key) |
| Public, donor giving (donor page `/donate`; rate-limited; nothing signed) | `GET /v1/donor/needs`, `/v1/donor/gifts?account=r…`, `/v1/custody/release-kits/{condition}` (public, sealed); `POST /v1/donor/needs/{id}/gifts` (public condition, sealed envelope, encrypted shares only), `/v1/donor/gifts/{id}/finish`, `/v1/donor/escrows/{id}/refund-xaman` |
| Charity session, delivery decisions | `GET /v1/charity/deliveries`; `POST /v1/charity/deliveries/{proofId}/decision` + `/v1/charity/deliveries/signatures/{id}/finish` (confirm or report a problem with a wallet signature; email sessions get `403 wallet_signature_required`); carrier-delivered notices (Wave 2) `GET /v1/charity/delivery-notifications`, `POST /v1/charity/delivery-notifications/{id}/seen` (a notice never releases anything) |
| Vendor account session, always full (passcode + second factor; Vendor Portal v2, Wave 2) | `GET`/`PUT`/`PATCH /v1/vendor/profile` (catalog, 0–5000 mile travel radius, website, payout preference defaulting to `bank_offramp`), `GET /v1/vendor/analytics`, `/v1/vendor/shipments`; `POST /v1/vendor/shipments/{escrowId}` (UPS / USPS / FedEx tracking number), `/v1/vendor/shipments/{escrowId}/verify` |
| Enterprise account session, always full (Wave 2) | `GET /v1/enterprise/trail/search`, `/v1/enterprise/trail/export?format=json\|csv\|irs_csv` (the company's own gifts only; read-only) |
| Carrier adapter, HMAC-SHA256 (`CARRIER_WEBHOOK_SECRET`; closed without it) | `POST /v1/shipping/carrier-events` (queues a charity notice on "delivered"; never releases funds) |
| Account & Privacy Settings (`/account`; charity, vendor, and enterprise accounts, optional for donors; XRPL wallet sign-in, or email / phone one-time code with the XRPL account linked later when funds or a release need it, then passcode, then second factor; 30-minute bearer session, only its SHA-256 is stored) | `POST /v1/account/contact/start`, `/v1/account/contact/finish`, `/v1/account/wallet/link/challenge`, `/v1/account/wallet/link/finish`, `/v1/account/reset/contact`, `/v1/account/signin/challenge`, `/v1/account/signin/finish`; `GET /v1/account/security`, `/v1/account/passcode/kdf`; `POST /v1/account/passcode`, `/v1/account/passcode/verify`, `/v1/account/2fa/totp/enroll`, `/v1/account/2fa/totp/confirm`, `/v1/account/2fa/email/enroll`, `/v1/account/2fa/sms/enroll`, `/v1/account/2fa/confirm`, `/v1/account/2fa/send`, `/v1/account/2fa/verify`; `GET`/`POST /v1/account/vault`, `POST /v1/account/vault/rotate`, `/v1/account/session/logout` |
| Bearer token, `ledger:read` / `tenant:read` | `GET /v1/tenant`, `/v1/networks/testnet/accounts/{address}[/gating\|/expired-escrows]`, `/v1/networks/testnet/credentials` |
| Bearer token, `applications:review` (reviewer workspace `/review`) | `GET /v1/reviewer/whoami`, `/v1/reviewer/registry/status`, `/v1/reviewer/applications[/{id}[/review\|/irs-status\|/update-preview]]`; `POST /v1/reviewer/registry/sync`, `/v1/reviewer/rescreen`, `/v1/reviewer/applications/{id}/screen\|checks\|status\|flag/clear` |
| Always refused (`403 compliance_closed`) | `POST /v1/donations`, `/v1/receipts`, `/v1/charities/{id}/verify`, `/v1/networks/{network}/transactions` |

## Running locally

Requirements: Node.js 22 and, for the application workflow, PostgreSQL.

```sh
cd backend
npm ci
cp .env.example .env          # local only; .env is git-ignored
npm test                      # unit and integration tests
RUN_LIVE_TESTNET=1 npm test   # also runs live XRPL Testnet suites (uses the public faucet)
npm start                     # API on http://localhost:3000
```

Database migrations run automatically at boot when `DATABASE_URL` is set, or manually with `npm run db:migrate`. Other scripts: `npm run irs:sync`, `npm run screening:run`, `npm run monitor:watch`, `npm run ops:cadence`.

Charity Portal (`/charity`, Testnet): a charity signs in with its wallet. The page walks a charity with no wallet through creating a free Xaman wallet step by step. The wallet is only a signing key: it never receives donations and can hold 0 XRP, because signing in is an off-ledger signature that needs only the key pair (an XRPL account exists on the ledger only after it is funded; nothing here needs it to exist). Three ways in:

- **One tap with Xaman** (when `XAMAN_API_KEY` and `XAMAN_API_SECRET` are set): the API creates a Xaman `SignIn` request whose memo is VeriChar's one-time sign-in text (domain, nonce, times; no EIN or personal data), the page shows a QR code on desktop or an Open Xaman button on a phone, and the API verifies the signed result itself with xrpl.js before opening a session.
- **Email code** (when `EMAIL_PROVIDER` is set; off by default): a 6-digit code to the application's contact email opens a session that can view the dashboard, save drafts, and withdraw. Publishing still needs a wallet session.
- **Advanced (manual signature):** sign a one-time challenge with the account's master key pair. For Testnet wallets, `WALLET_SEED=<testnet seed> npm run wallet-proof:sign -- '<challenge JSON>'` signs locally (no network request; the seed is never printed or sent) and prints the public key and signature to paste into the portal.

Setup steps, env vars, and costs: [Charity Portal sign-in setup](#charity-portal-sign-in-setup). Postgres integration tests for the portal run with `CHARITY_PORTAL_TEST_DATABASE_URL=<postgres URL> npm test`; they create and drop their own schema.

### Charity Portal sign-in setup

Both options below are off until their env vars are set on the `verichar-api` service in Render. Without them, the portal offers the manual signature flow and says so.

**One-tap Xaman sign-in**

1. Open [apps.xaman.dev](https://apps.xaman.dev) (the Xaman Developer Console) and sign in with the Xaman app.
2. Create an application. Required: an app name (3–60 characters), a description (10–450 characters), a homepage URL (`https://verichar.net`), a support URL (for example `https://verichar.net/charity`), and a developer email (`VeriChar@proton.me`). Optional: terms (`https://verichar.net/terms`) and privacy (`https://verichar.net/privacy`) URLs, and an app icon. Xaman may ask the developer to complete identity verification inside the Xaman app before an app can be created or changed; Xaman shows any one-time fee before you confirm. Check the console for Xaman's current terms and limits.
3. Leave **Origin/Redirect URIs** and **Webhook URL** empty. They are for browser OAuth2 sign-in and webhooks, which this flow does not use: the API creates the request server-side and checks the result itself.
4. On the app's **Permissions** page, allow **Sign in only** (Xaman always allows `SignIn`), so the app key can never be used to ask for a payment. Confirm the change in Xaman.
5. Copy the **API Key** and **API Secret** (the secret is shown once; it can be regenerated) into Render → `verichar-api` → Environment as `XAMAN_API_KEY` and `XAMAN_API_SECRET`. Never put the secret in a page, a commit, or a chat.
6. Optional: `CHARITY_PORTAL_URL` (default `https://verichar.net/charity`) is where Xaman sends the phone back after signing.

The static site's CSP allows `https://xumm.app` images (the QR code) and `wss://xumm.app` (sign-in status messages). No Xaman script runs on verichar.net.

**Email sign-in codes (optional)**

The built-in provider is the [Cloudflare Email Sending](https://developers.cloudflare.com/email-service/) REST API (beta). Needed: the sending domain (for example `verichar.net`) onboarded to Email Sending in Cloudflare; an API token with the **Email Sending Write** permission; and a Workers Paid plan to send to any recipient (Workers Free sends only to verified addresses). Cloudflare lists Workers Paid at $5/month with 3,000 emails/month included, then $0.35 per 1,000; confirm current pricing before subscribing. Then set `EMAIL_PROVIDER=cloudflare`, `EMAIL_FROM` (for example `signin@verichar.net`), `CLOUDFLARE_EMAIL_ACCOUNT_ID`, and `CLOUDFLARE_EMAIL_API_TOKEN`. The email form uses the existing Turnstile site key with the action `charity_email_signin`. `EMAIL_PROVIDER=log` prints codes to the console for local development only and refuses to start on Render or with `NODE_ENV=production`.

Reviewer workspace (`/review`, not indexed, not in the sitemap): the reviewer pastes a token with the `applications:review` scope. The page keeps it only in that tab's `sessionStorage` and signs out after 30 minutes idle; the API checks it against the SHA-256 hash in `API_TOKENS_JSON` (no token is `401`, a token without the scope is `403`). Create one with `npm run reviewer:token -- <reviewer-id>`: it prints the token once and the matching `API_TOKENS_JSON` entry (hash only) and writes nothing to disk. A charity can be marked `verified` only after every VeriChar Verified checklist item is complete (fresh IRS EO BMF, Publication 78, automatic revocation, and OFAC SDN screen; Charity Portal wallet proof; and six recorded reviewer checks with https evidence links), and every decision is kept in an audit trail with encrypted notes.

Public datasets: `npm run registry:sync [-- --datasets ofac_sdn,pub78,auto_revocation,eo_bmf,sam_exclusions] [--no-rescreen]` downloads the official IRS, OFAC, and SAM.gov Exclusions files into Postgres (streamed; peak memory about 270 MB across all five), records source URLs, last-modified values, and SHA-256 checksums, keeps the previous snapshot if any file fails, and then re-screens every verified charity. The same refresh runs from the Datasets tab in `/review`. A re-screen never deletes or un-verifies anything: a new adverse result flags the charity, which hides it and its needs from the public and pauses need listing until a reviewer clears the flag with a note.

### Delivery confirmation (Testnet)

The last step of a listed need. Open in the charity portal's **Deliveries** tab and on the vendor page (`/vendor`, not indexed).

1. **Funded.** A donor locks the gift with their own conditional `EscrowCreate` (vendor as `Destination`, the need's **gift tag** as `DestinationTag`, the need's exact amount, a `Condition`, and `CancelAfter`). Donors can do this from the donor page (below) or with any wallet. Anyone can link it to the need; the API reads it from the validated ledger and accepts it only if every term matches, including the gift tag and that the escrow was created after the need was published (60 seconds of clock skew allowed; unknown creation time fails closed).
2. **Delivered.** The vendor picks the itemized invoice and delivery records (receipt, photo, carrier tracking, or signed delivery note). The files are hashed in the browser and never uploaded; only their SHA-256 fingerprints are shared. The vendor signs a statement naming that bundle with the escrow `Destination`'s key: one tap in Xaman, or `WALLET_SEED=<testnet seed> npm run statement:sign -- '<statement>'` and paste the JSON. A proof is valid for 24 hours and is refused within 15 minutes of `CancelAfter`.
3. **Confirmed or disputed.** The charity reviews the fingerprints (and can check a file it received against them on its own device), then confirms or reports a problem with its linked wallet. An email session can follow deliveries but cannot decide. A confirmation runs the Tier 2 proof-of-delivery gate against validated-ledger facts and returns a **release package**: an unsigned `EscrowFinish` with a hash-only `verichar/vendor-pod-verified` memo and no fulfillment. A dispute pauses the gift: no release is prepared and no new proof is accepted. VeriChar does not decide disputes; if the gift is not paid out, the donor can be refunded once `CancelAfter` passes.
4. **Released or refunded.** After the charity confirms and unlocks its device, its browser re-locks the charity half to the vendor key, and the vendor releases the gift from the vendor page with "Release now" after one unlock of their account vault (below). Anyone can then record the payout or the refund with **Check the ledger**; the API reads the result from the validated ledger.

Every step is written to the need's audit trail and shown on a timeline with Testnet explorer links. Confirmations need the deployed commit hash (`RENDER_GIT_COMMIT`, set by Render); without it the API returns `503 release_preparation_unavailable` before using the signature. Migration `007_delivery_confirmation.sql` adds the tables and runs at boot (or `npm run db:migrate`).

**Release a confirmed gift** (on the vendor page, "Release now"; no seed, key, share, or fulfillment is sent to VeriChar). The vendor confirms the release on the vendor page with "Release now" and one unlock of their account vault with a passkey (fingerprint or Face ID) or the vault passcode, and signs and submits `EscrowFinish` from their own wallet. The legacy `oracle:auto-release` engine (`releaseEngine.js`) reads a key file and is kept only for vendor keys registered earlier.

```sh
VENDOR_SEED=<testnet seed> VENDOR_RELEASE_KEY_FILE=./my-release-key/private-key.jwk.json \
  VERICHAR_API=https://api.verichar.net npm run oracle:auto-release   # add -- --once for a single pass
```

After the vendor proves delivery and the charity confirms, the charity unlocks its device (passcode, fingerprint or Face ID) and its browser re-locks the charity half to the vendor key (R35). The gift is then `ready` in `GET /v1/custody/release-queue?vendor=r…`. For vendor keys registered earlier, the legacy engine (`backend/src/releaseEngine.js`) recovers the fulfillment from its own share and the charity half, checks that it derives the escrow's `Condition` (R36), re-reads the escrow from the validated ledger, refuses within 5 minutes of `CancelAfter`, signs `EscrowFinish` locally with the fulfillment fee (R37), submits, and asks the API to record the result. It never submits the same escrow twice. `npm run escrow:release` remains a manual fallback for a fulfillment the vendor already has. VeriChar's server stores only ciphertext and never sees a share or the fulfillment.

**Locked delivery-to-release flow (Plan v8, Brianne, December 2026) and what this release candidate (Plan v8 post-quantum branches merged) implements on Testnet.**

| Step | Locked design | Implemented in this release candidate (Testnet) |
|---|---|---|
| Consent | Vendors and charities explicitly consent to capture of GPS / location and photo metadata for delivery verification. That data stays strictly private and is never exposed publicly, to protect sensitive locations such as domestic violence shelters. | **Built (Testnet).** The vendor page (`/vendor`) and the charity page (`/charity`) each show a required consent checkbox (consent version `verichar/location-photo-consent/v1`) before any location is read. The API refuses a proof or confirmation without consent, a GPS fix, and the photo-metadata fingerprint (`400 location_consent_required`, `gps_required`, `photo_metadata_required`). The GPS fix and photo-metadata fingerprint are sealed with AES-256-GCM in a private table (migration 014), never placed in the proof bundle, a statement, a memo, or the ledger, and never shown on public, donor, or shelter pages. |
| Vendor drop-off | The vendor drops off the goods, takes a photo, and captures the photo with GPS, timestamp, and metadata. | **Built (Testnet).** At drop-off the vendor takes a live photo with the device camera (`capture="environment"`) and the page reads the live browser location (coordinates, accuracy, time). The photo and files stay on the vendor's device: the signed proof carries SHA-256 fingerprints, and the API receives the consent, the GPS fix, and a SHA-256 fingerprint of the photo's metadata (file fingerprint, type, size, last-modified time, image size), sealed in the private record. Only `/vendor` and `/charity` are allowed camera and geolocation by `Permissions-Policy`, and only while the page is in use. |
| Charity notification and review | The charity receives a notification and reviews the delivery. | **Partly built.** The charity reviews pending proofs in the Charity Portal (`GET /v1/charity/deliveries`). No push, email, or SMS notification is sent. |
| Confirm and authenticate | The charity slides a green confirmation bar, then authenticates with fingerprint / Face ID or its account passcode right before signing. | **Built (Testnet), offline-tested.** After consent, its own live location check, and a live photo of what arrived (only its metadata fingerprint is sent), the charity drags a green confirmation slider on the charity page (`role="slider"`, usable by touch, mouse, or keyboard). Reaching the end always asks for Face ID / fingerprint (passkey) or the account passcode right before signing. The API refuses the confirmation and the charity-half hand-off with `403 step_up_required` unless the passcode or a 2-step code was checked within the last 5 minutes (when `ACCOUNT_SECURITY_ENFORCED=true`, always on Mainnet). The charity still signs with its linked wallet in Xaman. A live browser pass still needs to confirm real passkeys and wallets. |
| Unlock share and release | Confirming unlocks the charity's zero-knowledge vault share and triggers the automatic `EscrowFinish` release. | **Built (Testnet), offline-tested.** The charity and vendor pages register hybrid ML-KEM-768 + P-256 keys held in the account-bound zero-knowledge vault (`mlKemPublicKey`, `keyProtection: 'zk_vault'`, wallet-signed through Xaman). After the step-up, the charity's browser opens its vault share and re-locks the charity half to the vendor's key (R35), and the vendor page ("Release now", after one account-vault unlock) or, for keys registered earlier, the legacy engine (`npm run oracle:auto-release`) submits `EscrowFinish` from the vendor's wallet. Gifts locked earlier to a legacy device key can still be released on that device. VeriChar never submits `EscrowFinish`. |

Settled for storage and consent: the GPS fix and photo-metadata fingerprint live only in a private AES-256-GCM record on VeriChar's server, and the consent version and time are kept as the consent record. Still open: how long the private location records are kept (no retention or deletion period is set yet), and counsel review of the consent, privacy, and terms wording, which is still a draft.

### Gift tags and giving from the donor's wallet (Testnet)

**Gift tags.** Every need gets its own random, permanent gift tag (an XRPL destination tag, 1 to 4294967295) when it is created. Charities cannot choose or change it. A gift counts for a need only if its `EscrowCreate` carries that tag, so two needs with the same vendor and amount can always be told apart. Gifts also carry a `verichar/need` memo (`application/json`, `{"needId":"…","v":1}`); a memo that names another need is refused, and a missing memo is allowed. The charity portal, the vendor page, and the donor page show the tag. On the vendor page, vendors can turn on the ledger's "require destination tag" setting (`AccountSet` with `SetFlag: 1`, `asfRequireDest`), signed in their own wallet. After that, the ledger itself refuses untagged gifts with `tecDST_TAG_NEEDED`.

*Older gifts.* Migration `008_need_destination_tags.sql` gives every existing need a tag. If a need already listed a vendor destination tag, it keeps it when that tag is unique. An escrow made before its need had a tag can still be linked, but only under all of these conditions: the escrow predates the tag, it carries the old vendor tag (or none), and no other need pays the same vendor the same amount. Such gifts are labeled "locked before gift tags" everywhere they appear. Anything else fails closed with `legacy_escrow_ambiguous`.

**Donor page** (`/donate`, not indexed). Donors browse open needs, then give from their own wallet:

- **Xaman:** the API creates a Xaman sign request (Testnet only, expires in 10 minutes). The donor signs on their phone and Xaman submits it from the donor's app.
- **Another wallet:** the page shows the unsigned `EscrowCreate` (with `LastLedgerSequence` set to the validated ledger + 250, about 12 to 21 minutes). The donor signs and submits it, then pastes the transaction hash.

In both cases the API links the gift only after it reads a matching `EscrowCreate` on the validated ledger, with the gift tag and the release condition made on the donor's device for this request. While a donor is signing, the need is held for them (about 15 minutes for Xaman, 25 for another wallet); a second donor gets `need_reserved`. **My gifts** lists a donor's gifts by address (remembered only in that browser), with the timeline and explorer links. Once the refund window opens, it also offers an unsigned `EscrowCancel` refund file and a Xaman refund request.

**The release lock is made on the donor's device (whitepaper v0.9).** When a donor taps "Prepare my gift", the page itself (`/assets/verichar-release-kit.js`, pinned with Subresource Integrity; source `backend/src/releaseKit.js`) uses the browser's Web Crypto API to:

1. make a random 32-byte preimage and its PREIMAGE-SHA-256 condition. That is the only crypto-condition type the XRP Ledger accepts for escrow: Condition = `A0258020` ‖ SHA-256(preimage) ‖ `810120`, Fulfillment = `A0228020` ‖ preimage ([EscrowCreate](https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate), [EscrowFinish](https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish)). The tests check byte-for-byte against the five-bells-condition library and xrpl.org's published example;
2. seal the fulfillment with AES-256-GCM under a fresh random key, with the gift's terms (need, vendor, gift tag, amount, condition) as authenticated data, so the envelope cannot be moved to another gift (envelope version 3);
3. split the sealing key 2-of-2 (Shamir over GF(256)) and encrypt one share to the need's registered **vendor** release key and one to its registered **charity** release key (P-256, ephemeral ECDH, HKDF-SHA256, AES-256-GCM, share v2 `ECDH-ES-P256+HKDF-SHA256+A256GCM`; rule book R10). When a party's registered key also carries an ML-KEM-768 public key (`mlKemPublicKey`), that share is wrapped with hybrid ML-KEM-768 + P-256 ECDH instead (share v3 `ECDH-ES-P256+ML-KEM-768+HKDF-SHA256+A256GCM`). There is no release condition pool and no global oracle list: the two release keys used by VeriChar's own oracle are the vendor key and the charity key of that need;
4. send VeriChar only the public condition, the sealed envelope, and the two encrypted shares, and drop the preimage, the key, and the shares.

The server checks that the kit is well formed, bound to this need, and encrypted to that need's registered vendor and charity keys (`release_kit_wrong_key` otherwise), then returns the unsigned `EscrowCreate` with that `Condition`. The page checks the returned transaction (`Condition`, `Destination`, gift tag, `Amount`) before the donor signs. A gift is linked only when the validated ledger shows an `EscrowCreate` carrying exactly the registered condition. A condition can lock one gift, ever: Postgres enforces it with a unique index and a trigger that also refuses conditions already on a linked escrow.

Who can see what:

| | Donor's browser | VeriChar server | Charity's machine | Vendor's machine | Public |
|---|---|---|---|---|---|
| Preimage (fulfillment) | Only while making the kit | Never | Never | Only after delivery is proven, the charity confirmed, and the charity half arrived; only to submit `EscrowFinish` | On the ledger, once the `EscrowFinish` is validated |
| Sealing key | Only while making the kit | Never | Never | Only by combining its share with the charity half | No |
| Vendor share | Only while making the kit | Encrypted; cannot open it | Encrypted | Opens it with its own key | Encrypted |
| Charity share / charity half | Only while making the kit | Encrypted; cannot open it | Opens its share, re-locks it to the vendor key | Opens the re-locked half | Encrypted |
| Condition, sealed envelope, encrypted shares | Yes | Stored | Yes | Yes | Yes: `GET /v1/custody/release-kits/{condition}` |

**Release keys (one per need and role).** The vault key is split 2-of-2: one half is encrypted to the vendor's key, the other to the verified charity's release key, kept encrypted in its **account vault** (Account & Privacy Settings).

- **Charity (no crypto handling).** When the charity publishes a need in the Charity Portal, the charity's release key is made and kept encrypted in its account's zero-knowledge key vault (Account & Privacy Settings) and unlocked with a passkey (Face ID, fingerprint or device PIN) or the vault passcode, so it works on any device or the web. The portal registers only the public key for each open need. Since the December 2026 hardening pass (H2) the key statement must also be signed by the charity's linked wallet: the portal asks Xaman to sign it as an off-ledger `SignIn` memo (`via: "xaman"`, stored as `attestation: xaman_signin_memo`), or a manual wallet signature is sent (`attestation: wallet_signature`). A wallet sign-in session alone is no longer accepted for a key. `keyProtection` is `zk_vault` for a key held in the account's zero-knowledge vault. Older keys registered on a session alone (`charity_wallet_session`) stay readable, but giving to their needs pauses (`givingPausedReason: "release_key_unsigned"`). The charity never sees, copies or pastes a key.
- **Vendor.** On the vendor page (`/vendor`) the vendor's release key is kept encrypted in the vendor's account vault the same way, and the page sends only the public key. The vendor confirms it once in Xaman as an off-ledger `SignIn` memo: nothing is submitted and no fee is paid (`attestation: xaman_signin_memo`). The retired command-line key tool (`oracle:keys -- keygen` / `register`) now refuses: no release key is kept in a file, and every new registration on every route must be `keyProtection: 'zk_vault'`.

Registration is write-once and the two keys must differ (R16). Until both keys of a need are registered, giving to that need is paused (`givingPausedReason: "release_keys_not_registered"`; a start returns `409 release_keys_not_registered`). Giving also pauses with `release_key_unsigned` when either key lacks a wallet signature, and, on Mainnet only, with `release_key_not_post_quantum` unless both keys are hybrid (P-256 plus an `mlKemPublicKey`, ML-KEM-768). Before encrypting, the donor's browser re-verifies both wallet signatures itself (`createVerifiedReleaseKit`, H2), with the vendor key pinned to the need's vendor address and the charity signer required to differ from the vendor. `GET /v1/custody/needs/{id}/release-keys` shows both public keys, fingerprints and how each is protected.

**Release from the vendor page (vendor delivers, charity confirms).** The charity and the vendor each confirm delivery with their fingerprint or passcode. The vendor submits its delivery proof. The charity confirms it in the portal with its wallet, then unlocks its account vault (passkey biometrics or the vault passcode): the browser opens the charity half with the vault release key and re-locks it to the vendor's key (R35), and posts only that ciphertext under the wallet sign-in. (A command-line fallback, `npm run oracle:keys -- relock`, exists for software keys; charities are never asked to use it.)

**Legacy auto-release engine (keys registered earlier only).** The vendor confirms the release on the vendor page with "Release now" and one unlock of their account vault with a passkey (fingerprint or Face ID) or the vault passcode, and signs and submits `EscrowFinish` from their own wallet. For vendor keys registered earlier, the legacy auto-release engine runs on the vendor's own machine. It polls `GET /v1/custody/release-queue?vendor=r…`, and for each gift in state `ready` it opens its share and the charity half, checks that the recovered fulfillment matches the escrow's condition and terms (R36), and submits `EscrowFinish` signed by the vendor's own wallet with the fulfillment fee (R37). It is idempotent (the validated ledger is the source of truth; an already closed escrow is never resubmitted) and backs off on errors (30 s doubling to 30 minutes, at most 8 attempts):

```sh
VENDOR_SEED=<testnet seed> VENDOR_RELEASE_KEY_FILE=./my-release-key/private-key.jwk.json \
  VERICHAR_API=https://api.verichar.net npm run oracle:auto-release   # add -- --once for a single pass
```

The vendor taps "Release now" on the vendor page: its browser recovers the fulfillment locally and shows an unsigned `EscrowFinish` that the vendor signs and submits with its own wallet (the page submits nothing). VeriChar's server never runs this step: it stores only ciphertext and could not submit `EscrowFinish` without seeing the fulfillment, which would break zero custody. `npm run escrow:release` remains as a manual fallback.

**Another wallet.** The lock is made in this browser for this path too. The page shows the unsigned `EscrowCreate` with the `Condition` already in it and tells the donor to sign it exactly as shown. If a wallet changes the `Condition`, the escrow is not linked to the need and nobody holds its fulfillment: it can only go back to the donor after `CancelAfter`.

**No release condition pool.** The stage 5 server-side pool and its replacement batches are permanently removed (migration `009_donor_side_release_conditions.sql` drops the table; the `/v1/custody/conditions` routes, the `custody:conditions` scope, and `ORACLE_PUBLIC_KEYS_JSON` are gone). Gift requests made before migration 009 are labeled `legacy_stage5`; they have no donor-device kit and can only go back to the donor after `CancelAfter`.

**Not built yet, stated plainly.**
- The vendor confirms the release on the vendor page with "Release now" and one unlock of their account vault with a passkey (fingerprint or Face ID) or the vault passcode, and signs and submits `EscrowFinish` from their own wallet. The legacy vendor auto-release engine is a command-line daemon kept only for keys registered earlier; the charity re-lock runs in the Charity Portal. A command-line fallback exists for a software charity key. The live Testnet test makes both parties' keys in a temporary folder and runs the engine.
- A lost release key cannot be replaced (keys are write-once per need); that gift can only be refunded after `CancelAfter`.
- Automatic delivery checking in `backend/src/oracle.js` is still a stub that refuses every release. VeriChar's own oracle decides by reviewing the confirmed proof.
- Shares and the charity half go through VeriChar's server, encrypted to the vendor and charity keys.
- The server also serves the page code and the registered release keys. Subresource Integrity pins the kit file to the page, but a compromised server could change both the page and its pinned hash. Since the December 2026 hardening pass the donor's browser refuses a release key that the party's own XRPL wallet did not sign (H2), so a swapped key alone is caught; swapped page code is not, which is why key fingerprints should still be published independently.
- The vendor's machine sees the fulfillment a moment before the ledger makes it public.
- JavaScript cannot guarantee that memory is wiped.
- A donor who makes their own lock can only lock a gift that pays the listed vendor or comes back to them.
- Xaman mobile signing has been tested end to end on XRPL Testnet on a phone (December 18, 2026: live `EscrowCreate` and `EscrowFinish`, and linking a signing account).

**What VeriChar does and does not do.** VeriChar's server never signs or submits a ledger transaction and never holds funds, keys, or fulfillments. With Xaman, the transaction is submitted by Xaman from the donor's app after the donor signs; the sign request itself is created with VeriChar's Xaman API key. The `compliance_closed` doors in `compliance.js` (accepting donations, submitting transactions) remain closed.

Seeds: `statement:sign`, `wallet-proof:sign`, `care:sign` (the clinician's attestation or the charity's countersignature, Testnet care vouchers), and `escrow:release` derive the key type from the seed itself (secp256k1 seeds, such as Xaman's, and ed25519 `sEd` seeds both work).

### Account & Privacy Settings and the December 2026 security hardening (Testnet)

Built in commit `ec4c935` (merged as `c904805`, branch `feature/pq-security-zk-vault-2fa`) and covered by offline tests. Testnet only. The privacy and terms copy it added is a draft pending counsel review.

- **Account & Privacy Settings (`/account`).** Users sign in with their own XRPL wallet (a signed statement, or Xaman), set a passcode, and turn on a second factor: an authenticator app (TOTP), an email code, or an SMS code, plus 10 single-use recovery codes. The page (`account.html`, `assets/verichar-account.js`) runs no inline script. Session levels go wallet, then passcode, then full. A session lasts 30 minutes, the browser keeps its token in that tab's `sessionStorage` (`verichar.accountSession.v1`), and the server stores only its SHA-256. Routes: see [API-DESIGN.md](./API-DESIGN.md#account--privacy-settings-testnet).
- **Who must turn it on.** Brianne's policy (December 2026): the passcode and a second factor are **mandatory for charity, vendor, and enterprise accounts**. **Donor giving stays frictionless:** a donor never needs an account, a passcode, or 2-step verification to give, and no donor route checks an account session (a donor may still turn them on voluntarily; the `account_security` table accepts the `donor` role). What the code enforces at `c904805`: with `ACCOUNT_SECURITY_ENFORCED=true` (set in `render.yaml`; always on for Mainnet), charity and vendor release-key registration and the Charity Portal's charity-half step require a full session for that role and wallet. Since then, the enterprise policy and charity-matcher actions check it when `ACCOUNT_SECURITY_ENFORCED=true`, and since Wave 2 (`6f23756`) the enterprise audit trail and every Vendor Portal v2 route always require a full session for that role, whatever the flag says.
- **Passcode, zero knowledge.** The passcode (at least 8 characters, not one repeated character or a simple run) never leaves the device. The browser runs PBKDF2-SHA-256 (600,000 iterations, 16-byte random salt) and then HKDF-SHA-256 to derive two separate values: `vaultKey` (info `verichar/vault-key/v1`, a non-extractable AES-256-GCM key that never leaves the device) and `authVerifier` (info `verichar/auth-verifier/v1`). VeriChar stores only `scrypt(authVerifier)` (N 16384, r 8, p 1). Five wrong passcodes lock the account for 15 minutes.
- **Second factor.** TOTP follows RFC 6238 (HMAC-SHA-1, 6 digits, 30-second step, plus or minus 1 step, each step accepted once). Its secret is encrypted at rest with AES-256-GCM under an HKDF sub-key of `APPLICATION_DATA_KEY`. Email and SMS codes are 6 digits from the CSPRNG, expire after 10 minutes, are stored only as HMAC-SHA-256, allow 5 tries each, and are limited to 3 sends per 10 minutes per account. SMS is offered only when `SMS_PROVIDER=twilio` is configured; otherwise it fails closed (`503 sms_unavailable`). Enrolled email addresses and phone numbers are stored encrypted, with keyed hashes.
- **Zero-knowledge key vault.** A party's release key (P-256 + ML-KEM-768) can be kept in an account-bound vault made in the browser (`backend/src/keyVault.js`, served as `/assets/verichar-key-vault.js` under SRI). A random 32-byte data key encrypts the vault with AES-256-GCM (the authenticated data binds the account id, purpose, and versions), and that data key is wrapped once per unlock slot: a passcode slot under `vaultKey`, and up to 5 passkey slots under HKDF(WebAuthn PRF output, PRF salt, info `verichar/vault-prf-kek/v1`). Passkeys use user verification `required` and attestation `none`; Face ID, fingerprint, or device PIN runs only inside the user's own authenticator. The server stores the opaque record (`account_key_vaults`, migration `012`) and refuses secret field names in the API (`400 forbidden_field`) and in a database `CHECK`. It never receives the passcode, `vaultKey`, the data key, the PRF output, a private key, or biometric data, which is how the design aims to stay clear of the Illinois Biometric Information Privacy Act (740 ILCS 14); counsel has not reviewed this yet. This account key vault is separate from a gift's off-ledger fulfillment vault (release kit), and neither is an XRPL `SingleAssetVault` (XLS-65, not enabled on Mainnet).
- **Post-quantum hybrid share wrapping (NIST FIPS 203).** A release key may carry `mlKemPublicKey` (ML-KEM-768, 1,184 bytes, base64url) next to its P-256 JWK. Then the donor's browser wraps that party's share with hybrid ML-KEM-768 + P-256 ECDH (share v3, `ECDH-ES-P256+ML-KEM-768+HKDF-SHA256+A256GCM`): the AES-256-GCM key is HKDF-SHA-256 over both shared secrets, with the transcript (ephemeral P-256 key, SHA-256 of the ML-KEM ciphertext, key id, condition, role, recipient, purpose) as HKDF info and authenticated data. A hybrid key's `keyId` commits to both public keys, so the wallet signature covers the ML-KEM key too. No downgrade: a hybrid key accepts only hybrid shares and a classical key only classical ones. The account vault makes hybrid keys. ML-KEM comes from a pinned, vendored `@noble/post-quantum` bundle (`backend/src/vendor/verichar-pq.js`, built by `backend/scripts/build-pq-vendor.js`). Nothing on the ledger changes: XRPL account signatures stay secp256k1 or Ed25519. On Mainnet, giving requires hybrid keys for both parties (`release_key_not_post_quantum`).
- **Wallet-signed release keys (H2).** Both parties' release keys must be signed by their XRPL wallets (a wallet signature or a Xaman-signed `SignIn` memo). The donor's browser re-verifies those signatures before it encrypts anything (`createVerifiedReleaseKit`), with the vendor key pinned to the need's vendor address and the charity signer different from the vendor, so a compromised API cannot silently swap in its own key.
- **Per-page CSP and SRI (H3).** `render.yaml` sets a Content-Security-Policy for each page with SHA-256 hashes for its inline scripts (no `'unsafe-inline'` scripts, `script-src-attr 'none'`), and first-party script files are pinned with Subresource Integrity. `backend/scripts/update-page-security.js` regenerates them, and `backend/tests/staticSiteHeaders_test.js` fails on drift. Styles still allow `'unsafe-inline'`.
- **Mainnet startup gate (M2).** On top of `NETWORK` and `MAINNET_ENABLED`, `backend/src/server.js` (`assertMainnetStartAllowed`) refuses to start on Mainnet, before any migration or listener, unless `evaluateMainnetReadiness()` reports `ready_for_mainnet: true`, `ACCOUNT_SECURITY_ENFORCED` is not `false`, and `RATE_LIMIT_DISABLED` is not `true`. Any error evaluating readiness also stops boot. `render.yaml` pins `NETWORK=testnet`.
- **Fail-closed screening (M4).** Gift start and the charity-half step check that all five screening datasets (OFAC SDN, IRS EO BMF, Publication 78, auto-revocation, and SAM.gov Exclusions) are loaded and fresh (`503 screening_unavailable` or `503 screening_stale`), and re-screen the vendor address and the donor's account (if given) against the OFAC SDN list's XRP addresses (`403 vendor_screening_hit` or `403 donor_screening_hit`). Any error fails closed. A hit is a screen for human review, not a legal finding. SAM.gov exclusions are an automated dataset too (`backend/src/samExclusionsSync.js`, `npm run sam:sync`, from the public SAM.gov download, no API key needed): the gate also screens the vendor's name and SAM.gov Unique Entity ID, returns `403 vendor_screening_hit` on a match, and fails closed (`503 screening_unavailable`) when the SAM data is missing or stale. The scheduled job that refreshes these datasets is not created yet. On Testnet without a database the gate is off; on Mainnet without one it refuses every request.

**Honest limits of the hardening pass.** In this release candidate the Charity Portal and the vendor page register hybrid ML-KEM-768 + P-256 keys held in the account-bound zero-knowledge vault (`mlKemPublicKey`, `keyProtection: 'zk_vault'`), wallet-signed through Xaman; gifts locked earlier to a legacy device-bound key can still be released on that device (a non-extractable key cannot be copied into the vault), but the API now accepts only `zk_vault` for new keys (`400 invalid_key_protection` otherwise). Enterprise actions (`POST /v1/enterprise/policy/validate`, `/charity-matcher`) require a full enterprise account session when `ACCOUNT_SECURITY_ENFORCED=true` (always on Mainnet). A database leak would expose vault ciphertext and the passcode verifier, which allows offline passcode guessing at the cost of PBKDF2-SHA-256 (600,000 iterations) per guess, so passcode strength matters. Email and SMS codes are weaker than an authenticator app (SIM swap, inbox takeover). JavaScript cannot guarantee memory wiping, and a script running on the page while the vault is unlocked could use the key; the per-page CSP is the defense.

## Configuration

All settings are environment variables. See [`backend/.env.example`](./backend/.env.example). Secrets are set in the hosting dashboard (`sync: false` in `render.yaml`) and are never committed.

| Variable | Purpose | Secret |
|---|---|---|
| `NETWORK` | `testnet` (default when unset) or `mainnet`; any other value refuses to start. | No |
| `MAINNET_ENABLED` | Must be `true` for `NETWORK=mainnet` to start; otherwise Mainnet is refused. Leave unset. | No |
| `XRPL_WS_URL` | XRPL WebSocket endpoint. Must be `wss:` and on the active network's allowlist (`assertNetworkUrl`; Testnet by default), or the API refuses to start. For Mainnet, use a dedicated or paid RPC node: Ripple's public servers are "not for sustained or business use" ([public servers](https://xrpl.org/docs/tutorials/public-servers)), and public clusters such as `xrplcluster.com` are rate-limited (a Mainnet read on December 11, 2026 returned `rate limit: units quota (10000 per 60s) exhausted`). The Mainnet allowlist in `config.js` currently lists only public hosts, so using a dedicated node needs a reviewed source change. | No |
| `API_TOKENS_JSON` | Array of `{ keyHash, tenantId, scopes }`. Only SHA-256 hashes of tokens are stored. Set in the dashboard (`sync: false`); generate reviewer entries with `npm run reviewer:token -- <id>`. | Hashes only |
| `API_CORS_ORIGINS` | Exact HTTPS origins allowed to call the API from a browser. | No |
| `DATABASE_URL`, `DATABASE_SSL` | PostgreSQL connection (TLS with certificate verification by default). | Yes |
| `APPLICATION_DATA_KEY` | 32-byte hex key for AES-256-GCM encryption of applicant data. Account security derives its own HKDF sub-keys from it (TOTP secrets, enrolled email and phone, one-time-code HMACs); without it those routes answer `503 account_security_key_missing`. | Yes |
| `TURNSTILE_SECRET_KEY` | Cloudflare Turnstile server secret for the intake form and the Charity Portal email-code form. | Yes |
| `XAMAN_API_KEY`, `XAMAN_API_SECRET` | Optional. Xaman Developer Console app credentials for one-tap sign-in and signing (charities, vendors, and donors). Both or neither; unset = manual signature flow only (donors then use "Another wallet"). | Yes |
| `CHARITY_PORTAL_URL` | Optional. Where Xaman returns the phone after signing (default `https://verichar.net/charity`). | No |
| `EMAIL_PROVIDER`, `EMAIL_FROM`, `CLOUDFLARE_EMAIL_ACCOUNT_ID`, `CLOUDFLARE_EMAIL_API_TOKEN` | Optional. Charity Portal email sign-in codes and account 2-step email codes. Off unless `EMAIL_PROVIDER=cloudflare`; `log` is for local development only. | Token: yes |
| `VENDOR_POD_TRUSTED_RECEIVERS_JSON` | Optional. Extra receiving organizations or independent verifiers allowed to countersign proof of delivery. The charity that listed a need is always allowed for its own deliveries. | No |
| `RENDER_GIT_COMMIT` | Set by Render. Recorded as `codeHash` in release memos; delivery confirmations are refused without it. | No |
| `RATE_LIMIT_*` | Optional rate-limit tuning. | No |
| `ACCOUNT_SECURITY_ENFORCED` | `true` requires a full Account & Privacy Settings session (passcode + second factor) for charity and vendor release-key registration and the portal charity half. `render.yaml` sets `true`. On Mainnet it is always on, and `server.js` refuses to start with `false`. Donor giving is never gated. | No |
| `CARRIER_WEBHOOK_SECRET` | Optional (Wave 2). HMAC-SHA256 secret, at least 32 characters, for the carrier adapter webhook `POST /v1/shipping/carrier-events`. Unset or shorter = the webhook is closed (`503 carrier_webhook_closed`). Not set in `render.yaml`. A carrier "delivered" scan only queues a charity notice and never releases funds. | Yes |
| `SMS_PROVIDER`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM` | Optional SMS one-time codes for 2-step verification (`SMS_PROVIDER=twilio`; the SID must be `AC` + 32 hex and `TWILIO_FROM` E.164). Unset or `disabled` = SMS is not offered (`503 sms_unavailable`); `log` is refused in production. | Token: yes |

## Security and vulnerability disclosure

Please report suspected vulnerabilities privately to **VeriChar@proton.me**, or to **vericharonchain@outlook.com**. Do not open a public issue. Our disclosure policy, threat model, trust boundaries, and in-scope checklist for reviewers are in **[SECURITY.md](./SECURITY.md)**.

## Documentation index

| Document | Purpose |
|---|---|
| [SECURITY.md](./SECURITY.md) | Security policy, disclosure, threat model, reviewer checklist |
| [SECURITY_AUDIT_SCOPE.md](./SECURITY_AUDIT_SCOPE.md) | Audit and penetration-test scope packet |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | Plan v8 control model, escrow, multisig release helper, fulfillment sealing, credentials, deposit gating |
| [API-DESIGN.md](./API-DESIGN.md) | HTTP API design |
| [MAINNET_READINESS.md](./MAINNET_READINESS.md) | Gate checklist (`ready_for_mainnet: false`), with [how VeriChar's own oracle and key vault work](./MAINNET_READINESS.md#how-verichars-own-oracle-works-plan-v8) |
| [KEY_CEREMONY_PROTOCOL.md](./KEY_CEREMONY_PROTOCOL.md) | Key ceremony: Plan v8 vendor and charity release keys, plus the optional Testnet release-account helper |
| [INCIDENT_RESPONSE_RUNBOOK.md](./INCIDENT_RESPONSE_RUNBOOK.md) | Incident response (draft) |
| [PRIVACY_DATA_MAP.md](./PRIVACY_DATA_MAP.md) | Personal data inventory |
| [DONATION_RAILS.md](./DONATION_RAILS.md) | Wallet and on-ramp adapters (unsigned, zero custody) |
| [LEGAL_AND_AUDIT_BRIEFING.md](./LEGAL_AND_AUDIT_BRIEFING.md) | Packet for counsel, auditors, and partners |
| [HURDLES_AND_ANSWERS.md](./HURDLES_AND_ANSWERS.md) | Hard questions, straight answers: known hurdles (delivery verification, crypto friction, tax records, custody, oracles, price risk) with a status label on each. Web page: [verichar.net/hurdles](https://verichar.net/hurdles) |
| [verichar-whitepaper-v0.9.3.md](./verichar-whitepaper-v0.9.3.md) | Current whitepaper draft (formatted: [web page](https://verichar.net/verichar-whitepaper.html), [PDF](https://verichar.net/verichar-whitepaper-v0.9.3.pdf)). Previous: [v0.9.2 Markdown](./verichar-whitepaper-v0.9.2.md), [v0.9.2 PDF](https://verichar.net/verichar-whitepaper-v0.9.2.pdf), [v0.9.1 Markdown](./verichar-whitepaper-v0.9.1.md), [v0.9.1 PDF](https://verichar.net/verichar-whitepaper-v0.9.1.pdf). Earlier drafts: [archive/whitepapers/](./archive/whitepapers/) |

## Explicit non-claims

- Testnet CI passing is not Mainnet certification, a security audit, or a legal opinion.
- The oracle verification logic is a fail-closed stub. Invoice and delivery verification is not live.
- A VeriChar credential attests that public records matched on a dated snapshot. It is not an IRS determination or a sanctions clearance.
- Cryptographic proof shows a record was not altered. It does not prove a photographed delivery was honest.
- XRPL escrow does not remove charitable-solicitation, money-transmission, privacy, or tax obligations. See [SECURITY.md](./SECURITY.md#regulatory-gates-illinois) and [LEGAL_AND_AUDIT_BRIEFING.md](./LEGAL_AND_AUDIT_BRIEFING.md).
- A donation to VeriChar itself supports the company. It is not advertised as a tax-deductible charitable gift.

## License

VeriChar is open-core. The backend (the `backend/` directory) is licensed under the [Business Source License 1.1](./backend/LICENSE) (`BUSL-1.1`), which converts to the Apache License 2.0 on 2029-12-13. The client-side crypto files `backend/src/releaseKit.js`, `backend/src/keyVault.js`, and `backend/src/vendor/verichar-pq.js` are excluded and stay under Apache-2.0, as does everything outside `backend/`, including the frontend and documentation, under the [Apache License 2.0](./LICENSE). Versions published before the split remain available under Apache-2.0. See [LICENSING.md](./LICENSING.md) for the directory-by-directory map.

## Links

- Founder: Brianne Salato — Founder & Architect
- Site: [verichar.net](https://verichar.net) · [Enterprise](https://verichar.net/enterprise) · [Charity](https://verichar.net/charity) · [Vendor](https://verichar.net/vendor) · [Donors](https://verichar.net/donate) · [Whitepaper](https://verichar.net/verichar-whitepaper.html)
- X: [@VeriCharOnChain](https://x.com/VeriCharOnChain)
- Contact: VeriChar@proton.me · vericharonchain@outlook.com
- XRPL documentation: [xrpl.org](https://xrpl.org)
