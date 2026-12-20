<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# Multi-Tenant XRPL API Design

## Purpose and protocol boundary

This document recommends an API-layer design for a multi-tenant SaaS that interacts with the XRP Ledger (XRPL) Testnet and Mainnet.

XRPL defines ledger networks, accounts, cryptographic transaction signing, consensus, and APIs for querying the ledger and submitting transactions. It does **not** define SaaS tenants, company authentication, tenant-level permissions, or isolation of an application's off-ledger data. Those responsibilities belong to this service.

The current backend is Testnet-only. It provides public health, token-bound tenant context, authenticated Testnet account reads, and a separate PostgreSQL-backed organization application/review workflow. The public site can submit applications and read the verified-charity directory; reviewer credentials are never embedded in the site. The donation demo uses sample data only and moves no funds. No transaction-signing endpoint, persistent tenant-owned enterprise data, OAuth, or Mainnet access is enabled.

`backend/src/organizationCredential.js` is a Testnet-only integration-test helper, not an API route. It exercises XRPL credential transactions using ephemeral faucet wallets and a generic public credential type. No EIN is written to the ledger. An accepted credential proves only that its issuer made an assertion; it does not establish IRS status or that the issuer is authoritative.

## Recommended API shape

Use one service API origin and represent the XRPL network explicitly in XRPL-facing routes:

```http
POST /v1/networks/testnet/payments
Authorization: Bearer <access-token>
Idempotency-Key: <unique-request-key>
Content-Type: application/json
```

The corresponding Mainnet route is `/v1/networks/mainnet/payments`. The route's network is an application-level selection. The API maps it to a configured XRPL endpoint and never accepts an arbitrary XRPL server URL from a normal API request.

Do not use an XRPL `api_version` value to indicate a tenant or network. That field selects the version of the XRPL server API, not an application environment.

## Company authentication and authorization

1. For a production service, authenticate integrations using OAuth 2.0 client credentials and short-lived bearer access tokens. Use OIDC authorization code with PKCE for interactive user sign-in where needed. The initial backend foundation instead uses statically configured, high-entropy bearer tokens stored as SHA-256 hashes; this is a bootstrap mechanism, not a replacement for a managed identity provider, credential lifecycle, or OAuth.
2. Bind each identity to a tenant using a trusted token claim such as `tid`. Include narrowly scoped permissions, for example `payments:read`, `payments:write`, and `network:mainnet`.
3. Derive tenant context only from a verified identity. Do not accept `X-Tenant-ID` or a request-body tenant field as an authorization source.
4. Grant Mainnet access separately and explicitly. A tenant authorized for Testnet must not implicitly be authorized for Mainnet.
5. Apply role and scope checks to sensitive operations, including transaction submission, user administration, and credential management. Current API tokens have read-only ledger scope; transaction-signing scopes are not enabled.

If an administrative route includes a tenant ID in its path, verify that the authenticated identity is authorized for that tenant. For ordinary tenant-owned resources, prefer deriving the tenant from the token rather than requiring a caller-supplied tenant path.

XRPL transaction signatures authorize XRPL accounts according to ledger rules. They do not authenticate a SaaS company or prove that the caller owns a tenant. The service must separately authorize the caller and verify that submitted transaction contents are permitted for that caller.

## Tenant data isolation

Enforce tenant ownership across every service boundary:

- Carry validated tenant context explicitly from the API boundary through application services and data-access code.
- Store a tenant ID on every tenant-owned record. Include tenant ID in database reads, updates, deletes, and uniqueness constraints. Where supported, use composite foreign keys and database row-level security as defense in depth.
- Scope cache keys, object-storage paths, queued work, audit events, idempotency keys, and rate limits by tenant. Background jobs must use validated tenant context and must not trust a tenant ID supplied only in an untrusted message.
- Check authorization whenever a resource is accessed, including when the resource ID is known. Never treat an unguessable ID as sufficient authorization.
- Deny access by default. Use consistent error behavior that does not reveal whether another tenant's resource exists.
- Test cross-tenant read, update, delete, transaction submission, cache, and background-job cases.

XRPL ledger data itself is shared and public on each network; tenant isolation applies to this service's private application data, credentials, and authorization—not to private copies of public ledger state.

## Testnet and Mainnet handling

Use an explicit network selector for each XRPL operation. Configure the allowed XRPL endpoints server-side, and route Testnet and Mainnet through separate client configuration. Never silently default a transaction request to Mainnet.

Treat Mainnet operations as higher risk:

- Require a distinct Mainnet permission and, where appropriate, stronger approval or transaction limits.
- Keep Mainnet signing credentials separate from Testnet credentials.
- Do not expose secret keys in API responses or logs. If the service signs transactions, protect keys with an appropriate managed secure signing system. If clients sign, verify the transaction's signer, account, contents, and intended network before submission.
- Track the selected network alongside every transaction, submission result, idempotency record, and audit event.

Separate API hostnames may be added as an operational safeguard, but they do not replace tenant or network authorization checks. Separate service credentials can reduce blast radius only when they represent genuinely distinct identities and permissions.

## Transaction lifecycle and operational behavior

Treat transaction submission as asynchronous. A successful submit response does not necessarily mean the transaction is included in a validated ledger. Return a service-level submission resource and report status transitions such as `pending`, `validated`, or `failed`, with the network and XRPL transaction hash.

Support idempotency for transaction-creating operations. Scope idempotency keys by tenant and network, and store enough request/result state to return a consistent response for retries without submitting an unintended duplicate.

Record security-sensitive actions and transaction submission attempts with tenant, actor, network, and transaction identifiers. Never log bearer tokens, seed phrases, private keys, or signing secrets. Apply per-tenant quotas and rate limits, with stricter controls available for Mainnet.

## Decisions to confirm

These are product and architecture choices that cannot be settled by the XRPL protocol:

| Decision | Recommended starting point | Trade-off |
|---|---|---|
| Who signs transactions? | Prefer client-held signing keys if the product can support it; if the service signs, use managed secure key custody and keep network credentials separate. | Client-side signing reduces service custody risk but adds client integration complexity. Service-side signing simplifies workflows but creates significant key-management, security, and compliance responsibilities. |
| Can one user belong to multiple tenants? | Model users, tenant memberships, and service clients separately; authorize each request against an active membership or client-to-tenant binding. | Supports agencies and shared operators but requires explicit tenant selection for interactive sessions and careful membership checks. |
| Which networks are supported? | Enable Testnet first; make Mainnet opt-in per tenant after explicit authorization and operational readiness. | Mainnet access provides production capability but increases financial and support risk. Testnet availability and state may be less stable than Mainnet. |
| Can tenants configure their own XRPL endpoints? | Not in ordinary transaction requests. If required, offer a privileged, validated administrative setting. | Custom endpoints offer provider choice but add SSRF, availability, correctness, and support risks. |

## XRPL references

- [HTTP / WebSocket APIs](https://xrpl.org/docs/references/http-websocket-apis)
- [Request formatting](https://xrpl.org/docs/references/http-websocket-apis/api-conventions/request-formatting)
- [Parallel networks](https://xrpl.org/docs/concepts/networks-and-servers/parallel-networks)
- [Transactions](https://xrpl.org/docs/concepts/transactions)
- [Secure signing](https://xrpl.org/docs/concepts/transactions/secure-signing)

## Organization application and review workflow

The early-access waitlist extends the existing intake workflow for charity, vendor, enterprise (corporation), and donor submissions. Vendors may optionally include a `vendorTier` of `oracle_integrated` or `proof_of_delivery`. Donors require a contact name, email, and privacy consent, and do not need an EIN or legal organization name. Public endpoints are:

```http
POST /v1/applications
GET  /v1/public/charities
GET  /v1/waitlist/milestones
```

Applications begin as `submitted`. An API token with the `applications:review` scope can list and inspect applications and move them through `in_review`, `verified`, and `rejected` using:

```http
GET  /v1/reviewer/applications
GET  /v1/reviewer/applications/{id}
POST /v1/reviewer/applications/{id}/status
GET  /v1/reviewer/applications/{id}/irs-status
GET  /v1/reviewer/applications/{id}/update-preview
```

`GET /v1/waitlist/milestones` returns the current public stage (`testnet_verified`) and honest milestone copy for each waitlist track. `GET /v1/reviewer/applications/{id}/update-preview` (`applications:review`, optional `?stage=`) returns a customized subject and body for that applicant and does not send email.

Allowed transitions are `submitted → in_review`, `in_review → verified|rejected`, and `rejected|verified → in_review`. Every transition records the reviewer token's tenant identity. Only charities marked `verified` with explicit public-listing consent appear in the directory. The reviewer-only IRS endpoint compares an application EIN with the cached IRS EO BMF snapshot and returns a candidate match with its sync timestamp; it does not cross-check Publication 78 or automatic revocations, establish final 501(c)(3) status, or prove control of an XRPL account. Reviewers must check official qualification records and organization identity before approving a charity. A missing dataset match is not a rejection.

Contact information and charity EINs are encrypted with AES-256-GCM before insertion. The encryption key is supplied as `APPLICATION_DATA_KEY` and must be kept separate from the database and backed up securely. The API limits request bodies, rejects non-HTTPS organization websites, and requires Cloudflare Turnstile for application intake. PostgreSQL schema setup is explicit: `cd backend && npm run db:migrate`. Refresh the public IRS EO BMF snapshot with `cd backend && npm run irs:sync`; the import records source URLs, HTTP last-modified values, retrieval time, and SHA-256 checksums, and replaces the previous snapshot only after every region imports successfully.

### Reviewer workspace and VeriChar Verified checklist (Testnet)

```http
GET  /v1/reviewer/whoami
GET  /v1/reviewer/registry/status            # dataset freshness + last re-screen
POST /v1/reviewer/registry/sync              # { datasets?: [...] } -> 202, 409 sync_in_progress
POST /v1/reviewer/rescreen                   # re-screen every verified charity now
GET  /v1/reviewer/applications/{id}/review   # decrypted details, screen, checklist, audit trail
POST /v1/reviewer/applications/{id}/screen   # IRS EO BMF + Pub 78 + auto-revocation + OFAC SDN
POST /v1/reviewer/applications/{id}/checks   # { item, result, evidenceUrl, note }
POST /v1/reviewer/applications/{id}/status   # { status, note? }  (note required to reject)
POST /v1/reviewer/applications/{id}/flag/clear  # { note }
```

All routes need the `applications:review` scope (`401` without a token, `403` without the scope). `POST .../status` to `verified` for a charity returns `409 verification_checklist_incomplete` with the `missing` item keys until every item of the VeriChar Verified checklist (`backend/src/reviewerChecklist.js`, from `verificationStandards.js` `charity.verichar_verified`) is complete:

| Key | Requirement | How it is met |
| --- | --- | --- |
| `eo_bmf`, `pub78`, `auto_revocation`, `ofac` | IRS EO BMF 501(c)(3) listing, Publication 78 listing, not on the automatic revocation list (or reinstated), no OFAC SDN name or XRPL address match | Latest automated screen, at most 7 days old, with every dataset loaded |
| `wallet` | Proof of control of the XRPL account | A Charity Portal wallet-proof sign-in whose account matches the application |
| `legal_name`, `website_domain`, `state_ag_registration` (`pass` or `exempt`), `sos_good_standing`, `form_990`, `officer_contact` | Reviewer checks of official records | A recorded result, an https evidence link, a note, the reviewer id, and a timestamp; the latest record per item counts |

Notes are encrypted with the application key. Every screen, check, status change, flag, and flag clearance is an `application_review_events` row. Re-screening (`npm run registry:sync`, the Datasets refresh, or `POST /v1/reviewer/rescreen`) records a screen for each verified charity and flags only results the reviewer has not already accepted; it never changes status or deletes data. If any dataset is missing it records `failed_closed` and raises or clears nothing. A flagged charity is hidden from `/v1/public/charities` and `/v1/public/needs`, and `POST /v1/charity/needs` and edits return `403 charity_under_review` (listing and withdrawing still work). `verified` is an application status that unlocks the Testnet Charity Portal; it is not an IRS determination, a legal sanctions clearance, or an on-chain credential, and `POST /v1/charities/{id}/verify` stays `403 compliance_closed`.

Donor giving is documented under [Donors (Testnet)](#donors-testnet): VeriChar prepares unsigned transactions only, Xaman sign requests are Testnet only, and the donor's own wallet signs. Charities never receive funds; gifts go into the donor's own escrow payable to the vendor. `POST /v1/donations` stays `403 compliance_closed`.

## Charity Portal (Testnet)

The Charity Portal (`/charity`) lets a charity sign in and, once verified, list itemized needs. It stores listings only. It never receives, holds, or moves funds, and a listing is not a donation, a receipt, or a ledger transaction.

**Sign-in.** The charity requests `POST /v1/wallet-proof/challenge` with its EIN and classic XRPL address, signs the exact challenge bytes with its account's master key pair, and posts `{ challenge, publicKey, signature }` to `POST /v1/charity/session`. The server checks the signature, requires the `verichar.net` domain, consumes the single-use nonce, and then looks for a charity application whose encrypted EIN and XRPL account match the proven pair. The lookup uses `applications.wallet_link_hash = HMAC-SHA256(k, "charity:<ein>:<address>")`, with `k` derived from `APPLICATION_DATA_KEY` by HKDF-SHA256; older rows are decrypted once and backfilled. No match returns `403 wallet_not_linked` and no session. A match returns a random `vcs_…` bearer token valid for two hours; only its SHA-256 is stored (`charity_sessions`). Seeds and keys in a request body are refused with `400 secret_fields_not_accepted`.

**One-tap Xaman sign-in.** Enabled when `XAMAN_API_KEY` and `XAMAN_API_SECRET` are set (`GET /v1/charity/signin-options` reports `xaman: true`); otherwise both routes answer `503 xaman_unavailable` and the portal shows the manual flow.

- `POST /v1/charity/xaman/start { ein }` issues a single-use nonce, builds the sign-in text (`VeriChar Charity Portal sign-in v1`, `domain: verichar.net`, the nonce, `issuedAt`, `expiresAt` ten minutes later), and creates a Xaman payload (`POST https://xumm.app/api/v1/platform/payload`, `x-api-key` / `x-api-secret` headers, server-side only) with `txjson: { TransactionType: "SignIn", Memos: [text] }`, `options.submit: false`, `options.expire: 5` (minutes to open it), and `return_url` back to `/charity?xaman={requestId}`. Xaman receives no EIN, name, or email. The EIN is stored encrypted (AES-256-GCM) in `charity_xaman_requests` with the SHA-256 of a random `requestSecret`. Response `201 { requestId, requestSecret, signUrl, qrUrl, websocketUrl, expiresAt, openWithinSeconds }`; links are accepted only on `xumm.app` / `xaman.app`. At most 20 payloads a minute per instance (`429 xaman_busy`), under Xaman's own limits.
- The page shows the QR code (desktop) or the Open Xaman link (phone) and listens on Xaman's status websocket. A websocket `signed` message only triggers the next call.
- `POST /v1/charity/xaman/finalize { requestId, requestSecret }` reads the payload with `GET /api/v1/platform/payload/{uuid}` and checks it: the payload exists, its uuid matches, `tx_type` is `SignIn`, and it is resolved and signed (`202 { status: "pending" }` before that; `401 xaman_rejected`; `410 xaman_expired`). The signed blob (`response.hex`) is decoded with xrpl.js, must not be a ledger transaction type, must verify (`verifySignature`), must be signed by the account's master key (`deriveAddress(SigningPubKey) === Account`, and equal to `response.account`), and must carry exactly one memo equal to the stored sign-in text. Then the request row and the nonce are each consumed once (replays get `409 xaman_request_used`), and the decrypted EIN plus the proven account go through the same application lookup as the manual flow (`403 wallet_not_linked` if they do not match one charity application). Rejections return `401 wallet_proof_failed` with a `reason` (`challenge_mismatch`, `not_master_key`, `bad_signature`, `account_mismatch`, `not_signin`, `multisign_not_supported`).
- No ledger lookup is made, so a wallet that holds no XRP (not yet on the ledger) can sign in. Honest limit: Xaman has an open report (issue #446) about `SignIn` from accounts that are not yet activated; Xaman could not reproduce it, and VeriChar has not yet confirmed the behavior on a device.

**Email sign-in codes.** Off unless `EMAIL_PROVIDER` is `cloudflare` (or `log`, local only); otherwise `503 email_signin_unavailable`.

- `POST /v1/charity/email/start { email, challengeToken }` requires Turnstile (action `charity_email_signin`) and always answers `202` with the same body, whether or not the email belongs to a charity, and also when the per-email limit is reached. Applications are matched by `applications.contact_email_hash = HMAC-SHA256(k, "email:<normalized email>")` (key from `APPLICATION_DATA_KEY` by HKDF; older rows are backfilled). A match gets a 6-digit code, stored only as an HMAC bound to the code's row id, valid for 10 minutes, single use, at most 5 tries, at most 3 codes per email per 15 minutes; a new code replaces the previous one. The email is sent without blocking the response, so timing does not reveal a match.
- `POST /v1/charity/email/verify { email, code }` counts a try atomically, compares in constant time, consumes the code, re-checks that the contact email still matches the application, and opens a session with `authMethod: "email"`. Wrong, used, expired, or locked codes all return `401 email_code_invalid`.

**Session kinds.** `charity_sessions.auth_method` is `wallet` (manual signature or Xaman) or `email`. `GET /v1/charity/session` returns `authMethod`, and the profile carries `canPublish`. Email sessions can read, create and edit drafts, and withdraw; creating an open need, editing an open need, and publishing return `403 wallet_signature_required`. Only wallet sign-ins count as wallet-proof evidence for the reviewer checklist.

**Status.** The application's review status is re-read on every request. Any charity can read its own profile and status with `GET /v1/charity/session` (EIN masked; contact details are not returned). Only `verified` applications can use the need routes; others receive `403 charity_not_verified`.

**Needs.** `POST /v1/charity/needs` creates an open need, or a private draft with `draft: true`; `POST /v1/charity/needs/{id}` replaces a need; `POST /v1/charity/needs/{id}/publish` turns a draft into an open need (wallet session, open-need limit applies, `409 need_not_draft` otherwise, `409 { status: "expired" }` if its listing date has passed); `POST /v1/charity/needs/{id}/withdraw` withdraws an open need or discards a draft; `GET /v1/charity/needs` lists the charity's own needs. Drafts are never in `GET /v1/public/needs` and have no `escrowTerms`; at most 50 drafts per charity. Each change is recorded in `charity_need_events` with the signed-in account and `actor_method` (`wallet` or `email`). Validation, checked against xrpl.org:

**Charity bio (Testnet).** `POST /v1/charity/bio { bio }` saves the public "About this charity" card shown at `/donate?charity=<id>`. It needs a wallet session (an email session gets `403 wallet_signature_required`), like publishing a need. `bio` is plain text: `about` (up to 1000 characters), `website` (`https:` only), `street`, `city` and `region` (both required), `postalCode`, `country` (two letters, default `US`), and `areaOnly` (boolean). Unknown fields return `400 invalid_bio_field`; other refusals are `invalid_bio_<field>`, `bio_<field>_required`, and `bio_<field>_too_long`. With `areaOnly: true` (for example a domestic violence shelter) the street and postal code are dropped before anything is stored, and the map link searches the area, not a building. The response is `{ network, bio, preview, listed }`; the portal's own view also carries `bio` and `bioPagePath`. `GET /v1/public/charities/{id}` (public, no token) returns `{ network, charity }` (name, summary, about, website, location, a Google Maps search link, page path) only for a verified, publicly listed, unflagged charity (`404 charity_not_found` otherwise; `405` for other methods). A bio holds no keys and no wallet details.

| Field | Rule |
|---|---|
| `item`, `vendorName` | Plain text, 1–120 characters |
| `description` | Plain text, 1–1,000 characters |
| `quantity` | Integer, 1–1,000,000 |
| `unitPriceXrp` | Positive XRP decimal, at most 6 decimal places, converted to integer drops (1 XRP = 1,000,000 drops); `quantity × price` at most 10^17 drops (the entire XRP supply) |
| `amountUsd` / `amountUsdCents` | Optional (M6): the vendor invoice total in US dollars, as dollars (`"250"`, `"250.5"`, `250.5`; at most 2 decimals) or whole cents (`25050`), never both; more than $0 and at most $100,000,000.00, else `400 invalid_amount_usd`. Stored as `charity_needs.amount_usd_cents` (migration 023); omitted, `null` or `""` stores none (an edit replaces it). Needs return `amountUsd` (`"250.50"` or `null`) and `amountUsdCents`, next to the XRP total. VeriChar never converts between dollars and XRP or sets a rate: both are what the charity entered, and the escrow `Amount` is always the XRP total |
| `currency` | `XRP`. `RLUSD` returns `422 currency_unavailable`: token escrow requires the issuer's Allow Trust Line Locking flag, which the RLUSD issuer has not enabled |
| `vendorAddress` | Classic address (EscrowCreate `Destination` is an AccountID; X-addresses are refused), different from the charity's account, never a VeriChar-controlled address |
| `vendorDestinationTag` | Retired. Each need gets its own gift tag (below); a value returns `422 vendor_destination_tag_retired` (`null` or `""` is ignored) |
| `cancelAfterDays` | Integer, 1–365: the window after a donor's EscrowCreate before `EscrowCancel` may return the gift |
| `listingExpiresAt` | ISO date, more than 1 hour and at most 365 days ahead |

At most 50 open needs per charity. Every need carries a `destinationTag` (its gift tag): random, unique across all needs, in 1–4294967295, assigned at creation and never editable, with `destinationTagSource` (`assigned`, `backfilled`, or `legacy_vendor_tag`). Open needs include informational `escrowTerms` (destination, `destinationTag` with `destinationTagRequired: true`, amount in drops, and `CancelAfter` in seconds since the Ripple Epoch, 2000-01-01T00:00:00Z) for a donor's own conditional escrow; VeriChar's server signs and submits nothing. `GET /v1/public/needs` returns open, unexpired needs only for charities that are `verified` with an approved public listing. Each need's `charity` object is `{ id, name, account, walletAddress }`: `walletAddress` is the verified charity's linked XRPL account in classic form (or `null`), so the donor's browser can check that the need's charity release key was signed by exactly that account (H2 follow-up). It is a public ledger address used for identity only; the escrow `Destination` is still the vendor's wallet.

The `403 compliance_closed` product doors are unchanged.

## Delivery confirmation (Testnet)

Builds on the Charity Portal and the Tier 2 proof-of-delivery model below. The server reads the validated ledger and verifies signatures; it never signs or submits a transaction and never holds a fulfillment, key, or funds.

| Route | Who | What |
|---|---|---|
| `GET /v1/deliveries/needs/{id}` | Public | The need, its linked gifts, a timeline (`listed`, `funded`, `delivered`, `confirmed` or `disputed`, `released` or `refunded`, refund window) with Testnet explorer links, the proof (fingerprints, signatures, and a `verification` object for independent re-checking), and the audit trail |
| `GET /v1/deliveries/needs/{id}/candidates` | Public | Escrows on the validated ledger whose terms match the need |
| `POST /v1/deliveries/needs/{id}/escrows` | Public | `{ owner, sequence }`: link a donor's escrow after every term is checked against the validated ledger |
| `POST /v1/deliveries/escrows/{id}/check` | Public | Optional `{ txHash }`: re-read the ledger and record a payout (`EscrowFinish`) or refund (`EscrowCancel`) |
| `POST /v1/deliveries/escrows/{id}/proofs` | Vendor | Start a proof: the evidence list (kind and SHA-256; file names are not sent), delivery time, and the required `location` block (below); returns the statement to sign and, when configured, a Xaman request |
| `POST /v1/deliveries/signatures/{id}/finish` | Vendor | Finish with the Xaman result or a manual `verichar_statement_v1` signature from the escrow `Destination`'s key |
| `GET /v1/charity/deliveries` | Charity session | The charity's gifts with timelines and proofs |
| `POST /v1/charity/deliveries/{proofId}/decision` | Charity wallet session | `{ decision: "confirm", location }` or `{ decision: "dispute", reason }`; a confirmation also needs the required `location` block and, when `ACCOUNT_SECURITY_ENFORCED=true` (always on Mainnet), a recent step-up (`403 step_up_required`); a dispute needs neither. Email sessions get `403 wallet_signature_required` |
| `POST /v1/charity/deliveries/signatures/{id}/finish` | Charity wallet session | Finish with a signature from the charity's linked wallet; a confirmation returns the release package |

Rules:

- **Funding match.** Amount (XRP drops), `Destination`, the need's `DestinationTag` (`escrow_missing_destination_tag`, `escrow_wrong_destination_tag`), a `Condition`, `CancelAfter` within the need's refund terms, owner not the vendor, and the escrow created no earlier than 60 seconds before the need was published (`escrow_predates_need`; `escrow_created_time_unknown` fails closed). An optional `verichar/need` memo (`application/json`, `{"needId","v":1}`) must name this need (`escrow_memo_names_other_need`, `escrow_need_memo_invalid`). Linked escrows record `matchMethod`: `destination_tag`, or `legacy_pre_tag` for an escrow created before its need had a tag. The legacy method requires all of the following: the tag was backfilled by migration 008; the escrow predates the tag; the escrow carries the old vendor tag or none; and no other non-draft need has the same vendor and amount. Otherwise the result is `legacy_escrow_ambiguous`. Release packages name the escrow's `destination_tag` and `match_method`, and `escrow:release` checks the tag against the ledger.
- **Vendor account.** `GET /v1/deliveries/needs/{id}/vendor-account` reads the vendor's AccountRoot (`exists`, `requireDestTag` from `lsfRequireDestTag` 0x00020000, `depositAuth`) and, when the tag is not required, returns an unsigned `AccountSet { SetFlag: 1 }` (`asfRequireDest`) for the vendor's own wallet. With it on, the ledger refuses untagged gifts (`tecDST_TAG_NEEDED`, confirmed on Testnet).
- **Location block (mandatory GPS / photo-metadata consent, built on Testnet).** `location: { consent: { granted: true, version: "verichar/location-photo-consent/v1", acceptedAt }, gps: { latitude, longitude, accuracyMeters, capturedAt }, photoMetadataSha256 }` is required on the vendor's proof and on a charity confirmation. `acceptedAt` and `capturedAt` are ISO times (UTC, `Z`), not more than 5 minutes in the future or 30 days old; latitude is -90 to 90, longitude -180 to 180, and `accuracyMeters` is above 0 and at most 10,000; `photoMetadataSha256` is 64 hex characters. Missing or refused consent is `400 location_consent_required`, a missing or invalid GPS fix is `400 gps_required`, a missing or invalid photo-metadata fingerprint is `400 photo_metadata_required`, and extra or wrong-shaped fields are `400 location_invalid`. The GPS fix and photo-metadata fingerprint are sealed with AES-256-GCM in the private table `delivery_location_evidence` (migration 014) in the same transaction; without the encryption key the request fails closed with `503 location_privacy_unavailable`. No response, public page, donor view, or shelter view returns them.
- **Evidence.** At least one itemized invoice and at least one delivery record (`receipt`, `photo`, `carrier_tracking`, `signed_delivery_note`); files are hashed on the vendor's device and never uploaded. Proofs last 24 hours and are refused within 15 minutes of `CancelAfter`.
- **Statements.** Plain text bound to the need, escrow, condition, bundle hash, and (for decisions) the Tier 2 countersignature hash. Signed either as the only memo of a Xaman `SignIn` (`MemoType` `verichar/statement`) or as a raw `verichar_statement_v1` signature. One-time requests expire after 10 minutes.
- **Release package.** `{ version: 1, network: "testnet", unsigned_escrow_finish }`: `Owner`, `OfferSequence`, `Condition`, and one hash-only `verichar/vendor-pod-verified` memo bound to `RENDER_GIT_COMMIT`; no `Fulfillment` and no signature. Without a valid commit hash the decision returns `503 release_preparation_unavailable` before the signature request is used.
- **Dispute.** Freezes the gift in VeriChar (no release package, no new proof: `409 gift_disputed`). It does not by itself erase a release package already downloaded, but a disputed gift never gets the charity half, so the vendor cannot recover the fulfillment: the sealed fulfillment is the real control. No arbitration is offered; `CancelAfter` is the refund backstop.
- **Audit.** Each step (`escrow_linked`, `proof_submitted`, `delivery_confirmed`, `delivery_disputed`, `released`, `refunded`) is an append-only `charity_need_events` row with the actor's public account and method (`wallet` or `ledger`).

## Donors (Testnet)

Donors give from their own wallet. The server prepares unsigned transactions, reads the validated ledger, and stores public data only. It never signs or submits, and never holds funds, keys, or fulfillments.

**Plan v8 (Testnet):** the donor's browser creates the condition and seals the fulfillment automatically into the vault, an off-ledger fulfillment vault published as the gift's **release kit** (AES-256-GCM envelope plus 2-of-2 encrypted shares, one to the vendor's key and one to the charity's device-bound key; not an XRPL `SingleAssetVault`, XLS-65). Release is automatic once vendor proof, charity confirmation, and the re-locked charity half are in: the vendor's own engine submits `EscrowFinish` from the vendor's wallet. Each need keeps its own escrow, unique non-zero `DestinationTag`, and `CancelAfter`. No release-condition pool, ever. The routes below implement it.

| Route | Who | What |
|---|---|---|
| `GET /v1/donor/needs` | Public | Open needs of verified, listed charities with `destinationTag`, vendor, amount, refund window, a `funded` flag, and `giving: { xaman, manual, available, releaseLock: "made_on_donor_device", oracleModel: "vendor_and_charity_keys" }`; each need carries `releaseKeys: { vendor, charity }` (public JWK + `keyId`, or `null`) and `givingPausedReason` (`release_keys_not_registered` until both are registered; `release_key_unsigned` if either key lacks a wallet signature; on Mainnet `release_key_not_post_quantum` unless both keys carry `mlKemPublicKey`). `giving` also reports `keyVerification: "donor_browser_verifies_wallet_signatures"`, `shareWrapping: "hybrid_ml_kem_768_p256_when_both_keys_are_hybrid"`, and `postQuantumRequired` (true on Mainnet). Each need's `charity` object carries `charity.walletAddress` (the verified charity's linked wallet, a public XRPL address, or `null`), which the donor's browser uses to pin the charity key's signer; `givingPausedReason` is also `charity_wallet_unavailable` or `charity_wallet_mismatch` when that check fails |
| `POST /v1/donor/needs/{id}/gifts` | Public | `{ method: "xaman" \| "manual", account?, condition, sealedEnvelope, oracleShares }` (the release kit made on the donor's device): check the kit, hold the need, register the condition, and return the unsigned `EscrowCreate` (`Destination`, `DestinationTag`, `Amount`, `Condition`, `CancelAfter` = now + `cancelAfterDays`, need memo). `manual` also sets `Account` (if given) and `LastLedgerSequence` = validated ledger + 250. `xaman` returns a sign request (`submit: true`, `force_network: "TESTNET"`, expires in 10 minutes) with no `Account`, so the signer is whoever opens it. The response also carries `gift.condition` and `releaseKit: { url, keys: { vendor, charity } }` (keyIds). `409 release_keys_not_registered` until the need has both keys |
| `POST /v1/donor/gifts/{id}/finish` | Public | `{ txHash? }` (`manual` needs it; for `xaman` the txid comes from the signed payload). `202 { state }` while `waiting_for_signature`, `waiting_for_ledger`, `declined`, or `expired`; `201` once linked |
| `GET /v1/donor/gifts?account=r…` | Public | "My gifts": the account's linked gifts (need, escrow, timeline, refund package) and pending requests |
| `POST /v1/donor/escrows/{id}/refund-xaman` | Public | After `CancelAfter`, a Xaman sign request for the refund `EscrowCancel` |
| `GET /v1/custody/needs/{id}/release-keys` | Public | The need's registered release keys: `{ vendor, charity }` (public JWK, `keyId`, signer address, registered at) |
| `POST /v1/custody/needs/{id}/release-keys` | Charity portal (wallet session) or signed by the party's XRPL wallet | From the charity portal (Bearer wallet session, not email): `{ role: "charity", publicKeyJwk, mlKemPublicKey?, keyProtection: "device_webauthn" | "zk_vault", publicKey, signature }`, the charity's device-bound or vault-held key. Since H2 the key statement must also be signed by the charity's linked wallet (`400 key_statement_invalid` with `reason: "wallet_signature_required"` and the statement to sign otherwise), or the portal sends `{ role: "charity", publicKeyJwk, keyProtection, via: "xaman" }` to have Xaman sign it; the session must be the need's charity and its linked wallet (`403 wrong_wallet` / `not_your_need` / `wallet_signature_required`). From the vendor page (`vendor.html`, no command line): `{ role: "vendor", publicKeyJwk, keyProtection?, via: "xaman" }` (`keyProtection` is `software`, `device_webauthn`, or `zk_vault`; optional `mlKemPublicKey`; no bearer token) starts a Xaman `SignIn` request whose only memo (`MemoType` `verichar/release-key`) is the canonical key statement, and returns `201 { requestId, requestSecret, statement, expiresAt, xaman: { signUrl, qrUrl, websocketUrl } }` (`200 alreadyRegistered` for the identical key; `409 release_key_already_registered` for another; `503 xaman_not_configured` / `xaman_unavailable`). The key is recorded by the `finish` route below. Otherwise (the command-line fallback): `{ role: "vendor" \| "charity", publicKeyJwk, publicKey, signature }`. The signature is over the canonical key statement `{ address, keyId, kind: "verichar/release-key", needId, network: "testnet", role, v: 1 }` (for a hybrid key, `keyId` is the SHA-256 of the canonical public JWK plus `mlkem768`, so the signature also covers the ML-KEM-768 key; an invalid `mlKemPublicKey` is `400 invalid_release_key`). With `ACCOUNT_SECURITY_ENFORCED=true` (always on Mainnet), the portal and Xaman registration paths also need a full Account & Privacy Settings session for that role and wallet in the `X-VeriChar-Account-Session` header (`403 account_security_required`, `second_factor_required`, or `account_mismatch`); the signer must be the need's vendor address (vendor) or the charity's linked wallet (charity). Write-once (`409 release_key_already_registered`); the two roles must use different keys (`409 release_key_reused`, R16); a private key is refused (`400 public_key_only`). `201`, or `200` for the identical key again |
| `POST /v1/custody/release-key-requests/{id}/finish` | Public, with the one-time `requestSecret` | `{ requestSecret }`: records the vendor key started with `via: "xaman"`. The server re-reads the Xaman payload and checks that it is a signed `SignIn` whose only memo is exactly the key statement, signed by the need's vendor address (`403 wrong_wallet` otherwise; `400 key_statement_invalid`). `202 { state: "waiting_for_signature" }` until signed; `409 signature_declined` or `409 signature_request_expired`; `410 signature_request_expired` if the request is unknown or older than 10 minutes (pending requests are kept in memory only, so a restart means "start again"); `403 invalid_request_secret`. Stored with `attestation: "xaman_signin_memo"` and the signed blob (anyone can re-check it); `201`, or `200` for the identical key again. Nothing is submitted to the ledger and no fee is paid |
| `GET /v1/custody/release-kits/{condition}` | Public | The sealed release kit for one gift: `{ network, version, made_on: "donor_device", gift, condition, sealedEnvelope, oracleShares, charityHalf, release: { state, releasePackage? } }`. `state` is `not_linked`, `waiting_for_delivery_proof`, `waiting_for_charity_confirmation`, `waiting_for_charity_half`, `ready`, `released`, `disputed`, or `refunded`. Only ciphertext and public data |
| `POST /v1/custody/release-kits/{condition}/charity-half` | Charity portal (wallet session) or signed by the charity wallet | From the portal: `{ half }` with the Bearer wallet session (stored with `attestation: "charity_wallet_session"`); otherwise `{ half, publicKey, signature }`. The half is the charity share re-locked to the vendor key (R35), after the charity confirmed delivery. The signer must be the wallet that registered the charity key and confirmed the proof. Write-once (`409 charity_half_already_set`; the identical half again is `200`). `409 gift_not_confirmed` before confirmation. With `ACCOUNT_SECURITY_ENFORCED=true`, the portal path also needs a full account session. The vendor is re-screened first (fail-closed screening gate) |
| `GET /v1/custody/release-queue?vendor=r…` | Public | The vendor's linked gifts and their release state; what the vendor's auto-release engine polls. Ciphertext only |

Rules:

- **Verified on the ledger, never trusted.** A gift is linked only when `tx` shows a validated, successful `EscrowCreate`. The escrow must pass the funding match above and carry the exact condition this request was given (`escrow_condition_mismatch`). What Xaman reports (`dispatched_result`) is never trusted on its own.
- **One donor at a time.** A started request holds the need: about 15 minutes for Xaman, 25 for manual (LastLedgerSequence + 250 is about 12–21 minutes at 3–5 seconds per ledger). A second donor gets `409 need_reserved`. A funded need returns `409 need_already_funded`, a need that is not open returns `409 need_not_open`, and a need without both registered release keys returns `409 release_keys_not_registered`.
- **The release kit is made on the donor's device.** `condition` must be a PREIMAGE-SHA-256 condition (`A0258020` + 64 hex + `810120`; `400 invalid_condition`). `sealedEnvelope` is version 3 (AES-256-GCM, AAD = canonical JSON of `{ amountDrops, condition, destination, destinationTag, needId, purpose: "verichar-donor-gift", v: 3 }`). `oracleShares` holds exactly two shares, `role: "vendor"` then `role: "charity"`, each `ECDH-ES-P256+HKDF-SHA256+A256GCM` to that need's registered key for the role (share v2; or, when that party's key carries `mlKemPublicKey`, `ECDH-ES-P256+ML-KEM-768+HKDF-SHA256+A256GCM`, share v3, with no downgrade either way; `keyId` = SHA-256 of its canonical public JWK, plus `mlkem768` for a hybrid key; rule book R10). The server checks the shape and binding only (`release_kit_missing`, `release_kit_envelope_invalid`, `release_kit_wrong_gift`, `release_kit_shares_invalid`, `release_kit_wrong_key`). It cannot decrypt anything. A fulfillment, preimage, key, or readable share in the body is refused.
- **Conditions are single-use.** A condition can be registered once, ever, even if the request lapses (`409 condition_already_used`). Postgres enforces this with a unique `donor_gift_requests.condition` and a trigger that also refuses conditions found on any linked escrow. The kit cannot be changed after it is stored.
- **No release condition pool, ever.** Migration 009 drops the stage 5 pool table; the `/v1/custody/conditions` routes and the `custody:conditions` scope are removed. Requests made before 009 are labeled `condition_source = 'legacy_stage5'` and have no kit; they can only be refunded after `CancelAfter`.
- **Automatic release (vendor delivers, charity confirms).** Once the charity half is stored the gift is `ready`. The vendor's auto-release engine (`npm run oracle:auto-release`, on the vendor's machine) recovers the fulfillment, checks it against the condition and the gift's terms (R36), and submits `EscrowFinish` with the vendor's wallet and the fulfillment fee (R37). The server never sees the fulfillment and never submits.
- **Release from the vendor page (no engine).** For a `ready` gift, `vendor.html` lists the vendor's gifts from `GET /v1/custody/release-queue` and offers "Release now". The vendor's browser unlocks its device key (WebAuthn), recovers the fulfillment locally (`recoverFulfillmentAsVendor`), and shows the unsigned `EscrowFinish` with the `Fulfillment` and a fee of at least `10 × (33 + floor(bytes / 16))` drops. The vendor signs and submits it with its own wallet; the page does not submit it, and the fulfillment never leaves the page. It is refused within 10 minutes of `CancelAfter` and when the gift's key is registered on another device.
- **Refund package.** `{ available, refund_window_opens_at, unsigned_escrow_cancel: { Account, Owner, OfferSequence } }`. It is offered only after `CancelAfter` for a still-funded gift, and it is never signed by VeriChar.
- **Errors and limits.** Unknown body fields return `400 unknown_field`. Secret-looking fields (`fulfillment`, `seed`, …) return `400 secret_fields_not_accepted`. Starts share a limit of 20 per minute (`429 donor_busy`), and ledger reads share the delivery routes' 60 per minute (`429 ledger_busy`).
- **Fail-closed screening (M4).** When a screening gate is configured (a database is set), gift start and the charity half return `503 screening_unavailable` or `503 screening_stale` (with `datasets`) if OFAC SDN, IRS EO BMF, Publication 78, or auto-revocation data are missing or stale, and `403 vendor_screening_hit` or `403 donor_screening_hit` on an OFAC SDN XRP-address match (a screen for human review, not a legal finding). On Mainnet without a database the gate refuses every request. Donors need no account, passcode, or 2-step verification to give.
- **Audit.** Each start writes a `gift_requested` row to `charity_need_events` (`actor_method` `donor`); key registration writes `release_key_registered` and the charity half writes `charity_half_relocked` (`actor_method` `wallet`).

## Account & Privacy Settings (Testnet)

`backend/src/accountSecurityApi.js`, mounted under `/v1/account/` (page: `account.html`). By policy, a passcode and a second factor (TOTP, email, or SMS) are mandatory for charity, vendor, and enterprise accounts. Donor giving stays frictionless: no donor route checks an account session, though a donor may enroll voluntarily. The code enforces a full session on charity and vendor key registration and the portal charity half when `ACCOUNT_SECURITY_ENFORCED=true` (always on for Mainnet); enterprise routes are not gated yet. Every body is checked for forbidden secret field names (passcodes, private keys, seeds, vault keys, PRF outputs, biometric or WebAuthn attestation data) and refused with `400 forbidden_field` before anything else.

| Route | Session level | What |
|---|---|---|
| `POST /v1/account/signin/challenge` | None | `{ role, address, via? }`: a statement to sign with the account's XRPL wallet (or a Xaman `SignIn`) |
| `POST /v1/account/signin/finish` | None | `{ challengeId, publicKey, signature }` or `{ challengeId, requestSecret }` (Xaman); starts a wallet-level session |
| `GET /v1/account/security` | Wallet | Enrollment status: passcode, 2FA methods (`smsAvailable`, `emailAvailable`), vault metadata, session levels, and step-up freshness (`session.steppedUpAt`, `session.stepUpFresh`) |
| `GET /v1/account/passcode/kdf` | Wallet | The public KDF parameters (salt, iterations) to derive locally |
| `POST /v1/account/passcode` | Wallet (a change needs `currentAuthVerifier`) | `{ authVerifier, kdf, currentAuthVerifier? }`; default client KDF is Argon2id (RFC 9106, `v: 19`, `hkdf: "HKDF-SHA-256"`, `m` 19456–262144 KiB, `t` 2–10 or `m>=47104` with `t` 1–10, `p` 1–4, 16-byte base64url salt), with legacy PBKDF2 `>= 600,000` iterations still accepted (`kdf_too_weak`); server stores `scrypt-peppered$v1` when `VAULT_VERIFIER_PEPPER` is set (required on Mainnet by the `compliance.js` boot check; migration `027` widens the Postgres `CHECK` to accept the peppered format). Once a vault exists, a change returns `409 vault_rewrap_required`: use `/passcode/rotate` |
| `POST /v1/account/passcode/rotate` | Full | `{ currentAuthVerifier, authVerifier, kdf, record, expectedVersion }`: changes the passcode and stores the vault re-wrapped under it (output of `keyVault.changePasscode`) in one atomic step, so the verifier and the vault's passcode slot never disagree. The attempt is counted before the current-passcode check (5 failures lock for 15 minutes, `429 passcode_locked`). `kdf` must match the record's KDF (`409 vault_kdf_mismatch`) and use a fresh salt (`400 kdf_salt_must_change`); the same verifier again is `400 passcode_unchanged`. Conflicts: `409 vault_version_conflict` (with `currentVersion`), `vault_version_must_increase`, `passcode_rotation_keeps_key`, `passcode_changed_elsewhere`; `404 vault_not_found`; `409 passcode_not_set`. Success: `200 { passcodeRotated: true, vaultVersion, keyVersion, updatedAt, keyId, otherSessionsSignedOut }`; the account's other sessions are signed out |
| `POST /v1/account/passcode/verify` | Wallet | `{ authVerifier }`; 5 failures lock for 15 minutes (`429 passcode_locked`) |
| `POST /v1/account/2fa/totp/enroll`, `/v1/account/2fa/totp/confirm` | Passcode | Returns `{ secret, otpauthUri }`; confirm with `{ code }` (may return `recoveryCodes`) |
| `POST /v1/account/2fa/email/enroll`, `/v1/account/2fa/sms/enroll`, `/v1/account/2fa/confirm` | Passcode | `{ email }` or `{ phone }` returns `{ challengeId }`; confirm with `{ challengeId, code }` |
| `POST /v1/account/2fa/send` | Passcode | `{ method: "email" \| "sms" }` sends a sign-in code |
| `POST /v1/account/2fa/verify` | Passcode | `{ method: "totp" \| "email" \| "sms" \| "recovery", code, challengeId? }`; makes the session full |
| `GET /v1/account/vault`, `POST /v1/account/vault`, `POST /v1/account/vault/rotate` | Full | The opaque encrypted vault record; `{ record, expectedVersion }`; rotation must raise `keyVersion` by exactly 1 |
| `POST /v1/account/2fa/recovery-codes` | Full | Empty body. Replaces every recovery code with 10 fresh ones: `200 { recoveryCodes, note }`. `409 second_factor_not_enrolled` if no second factor is enrolled |
| `POST /v1/account/reset/challenge` | None | `{ role, address, via? }`: a wallet-signed recovery statement (`kind: "verichar/account-reset"`, with an `effect` line saying what is erased), to sign with the account's XRPL wallet or, with `via: "xaman"`, a Xaman `SignIn`. Expires in 5 minutes; 5 per address per minute (`429 rate_limited`) |
| `POST /v1/account/reset/finish` | None (wallet signature) | `{ challengeId, confirm: "ERASE", publicKey, signature }` or `{ challengeId, confirm: "ERASE", requestSecret }` (Xaman). Erases the vault, passcode, 2FA, and recovery codes and revokes every session, then returns `200 { reset: true, token, expiresAt, ... }` with a new wallet-level session. `400 confirmation_required` without `confirm: "ERASE"`; `410 challenge_expired` if unknown, used, or expired. Keys held only in the erased vault are gone (VeriChar never had them), so gifts locked to them can only be refunded after `CancelAfter`. There is no cooldown before a reset takes effect |
| `POST /v1/account/session/logout` | Any | Revokes the session |
| `POST /v1/account/contact/start` | None | `{ role: "vendor" \| "charity" \| "enterprise" \| "donor", method: "email" \| "sms", email? \| phone? }` (phone in E.164). Email / phone-first sign-up **and** sign-in in one step: always `202 { challengeId, method, sentTo (masked), expiresAt, note }`, whether or not an account exists (no enumeration). 3 codes per contact per 10 minutes (`429 too_many_codes`); `503 email_unavailable` / `sms_unavailable` when the channel is not configured (nothing is faked). The contact is held only as a keyed hash (HMAC-SHA-256) and sealed (AES-256-GCM); clinicians stay wallet-first (`400 invalid_role`) |
| `POST /v1/account/contact/finish` | None (one-time code) | `{ challengeId, code }`: 5 tries per code, 10 minutes, single use (`403 invalid_code`, `429 too_many_attempts`, `410 code_expired`). Opens the account for that role and contact (creates it the first time) and returns `201 { token, expiresAt, ... }` with a first-level session; the passcode and 2-step verification are still required for a full session. No XRPL wallet is needed |
| `POST /v1/account/wallet/link/challenge` | Full + fresh | `{ address, via?, client? }`: deferred linking. A statement (`kind: "verichar/account-link"`, bound to this `account` id, with an `effect` line) to sign with that XRPL account (or a Xaman `SignIn`; `client: "mobile"` returns to the app with the pinned `verichar://xaman/return?k=link&r=<id>`). `409 already_linked`, `409 address_unavailable` (another account of this role holds it), `403 step_up_required` |
| `POST /v1/account/wallet/link/finish` | Full | `{ challengeId, publicKey, signature }` or `{ challengeId, requestSecret }` (Xaman). Links the address once (atomic; `UNIQUE (role, address)`); `200 { linked: true, ... }`. Until an account is linked, every funds or release route (the full-session gate in other modules) answers `403 wallet_link_required` |
| `POST /v1/account/reset/contact` | Any (contact account, not linked) | `{ confirm: "ERASE", recoveryCode? }`: recovery for an email / phone account that has no linked address yet; a recovery code is required once 2-step verification is on (`403 recovery_code_required`). Erases the vault, passcode, 2-step and recovery codes, keeps the sign-in contact, revokes every session and returns a new first-level session. A linked account answers `409 use_wallet_reset` (its wallet stays the root of trust) |

Sessions are 30-minute bearer tokens (only their SHA-256 is stored). Other route modules take the same token in `X-VeriChar-Account-Session`. Exact per-route session checks are in `accountSecurityApi.js`; the levels above summarize them.

**Error codes** (account security, introduced in the December 2026 hardening pass): `400 forbidden_field`, `signin_statement_invalid`, `invalid_kdf`, `kdf_too_weak`, `invalid_auth_verifier`, `invalid_method`, `invalid_email`, `invalid_phone`, `invalid_expected_version`; `401 account_session_required`; `403 passcode_verification_required`, `second_factor_required`, `account_security_required`, `account_mismatch`, `passcode_incorrect`, `invalid_code`, `invalid_request_secret`; `404 passcode_not_set`, `code_not_found`, `vault_not_found`; `409 method_not_enrolled`, `second_factor_not_enrolled`, `totp_not_started`, `code_already_used`, `vault_kdf_mismatch`, `use_rotate_for_new_key`, `rotation_requires_new_key`, `signature_declined`; `410 challenge_expired`, `code_expired`; `429 passcode_locked`, `too_many_codes`, `too_many_attempts`; `503 sms_unavailable`, `email_unavailable`, `sms_send_failed`, `email_send_failed`, `account_security_key_missing`, `account_security_unavailable`, `xaman_not_configured`, `xaman_unavailable`. Release-key and gift errors added in the same commit: `release_key_unsigned`, `release_key_not_post_quantum`, `invalid_key_protection`, `screening_unavailable`, `screening_stale`, `vendor_screening_hit`, `donor_screening_hit`.

**Error codes added in this release candidate:** `409 vault_rewrap_required` (passcode change while a vault exists); from rotation, `400 kdf_salt_must_change`, `400 passcode_unchanged`, `409 vault_version_conflict`, `vault_version_must_increase`, `passcode_rotation_keeps_key`, `passcode_changed_elsewhere`; from reset, `400 confirmation_required`; `429 rate_limited`. Step-up: `403 step_up_required` (with `maxAgeSeconds: 300`) when the charity's confirmation or charity-half step runs on a session whose last passcode or second-factor check is older than 5 minutes. Charity wallet (H2 follow-up): `409 charity_wallet_unavailable` when the charity's linked wallet cannot be read, and `charity_wallet_mismatch` when the charity key was not signed by the charity's current linked wallet (reported as `givingPausedReason` on needs listings; gift start refuses with `409`). Private location evidence: `400 location_consent_required`, `gps_required`, `photo_metadata_required`, `location_invalid`, and `503 location_privacy_unavailable` when the encryption key is missing (nothing is stored in plaintext).

**Environment variables** (introduced in the December 2026 hardening pass): `ACCOUNT_SECURITY_ENFORCED`, `SMS_PROVIDER`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM` (see README "Configuration"). `APPLICATION_DATA_KEY` also keys the account secrets.

## Two-tier vendor verification and Mainnet readiness

Two stateless, non-custodial endpoints sit on top of the whitepaper v0.9 release path. Neither one stores data, signs, or accepts a seed, key, preimage, or fulfillment (a body containing any of those fields gets `400 secret_fields_not_accepted`).

```http
GET  /v1/mainnet/readiness
POST /v1/networks/testnet/vendor-verification/verify
```

`GET /v1/mainnet/readiness` is public and read-only. It returns every Mainnet gate (`id`, `category`, `status` of `verified_testnet` or `pending_signoff`, `blocker_for_mainnet: true`, `evidence`), with `ready_for_mainnet: false` and `active_network: "testnet"` while any gate is pending. A readiness result never turns Mainnet on. See [MAINNET_READINESS.md](MAINNET_READINESS.md).

`POST /v1/networks/testnet/vendor-verification/verify` checks one proof against one conditional escrow and the fail-closed release gate in `backend/src/vendorVerification.js`:

- `tier: "oracle_integrated"` with `proof.attestations`: signed attestations from oracle public keys registered in `VENDOR_ORACLE_REGISTRY_JSON`. Both roles are required by default (`vendor_fulfillment` and `delivery_confirmation`), from two different registered oracle keys, and every oracle key must be registered as independent of VeriChar.
- `tier: "proof_of_delivery"` with `proof.bundle`, `proof.vendor_signature`, and `proof.receiver_signature`: SHA-256 evidence hashes signed by the vendor's wallet key (which must be the escrow `Destination`) and countersigned by a receiving charity or independent verifier listed in `VENDOR_POD_TRUSTED_RECEIVERS_JSON`.
- `escrow`: `{ owner, sequence, condition, destination, cancel_after, finish_after? }` as on the Escrow ledger entry, or `verify_on_ledger: true` with a `ledger:read` token to read it from validated Testnet with `ledger_entry`.
- `prepare_escrow_finish: true` with a `finisher` address returns an unsigned `EscrowFinish` (no `Fulfillment`) with a single hash-only `verichar/vendor-oracle-attestation` or `verichar/vendor-pod-verified` memo. In the own-oracle flow the vendor's engine adds the fulfillment on the vendor's machine and submits `EscrowFinish` with the vendor's wallet, only after delivery proof, charity confirmation, and the charity half.

Both trust lists default to empty, so every release fails closed until they are configured with public keys and addresses only. Replay protection across calls is the caller's job (keep the returned `attestation_hash` / `bundle_hash`); on the ledger, each proof is bound to one escrow, and an escrow can be finished only once. `POST /v1/networks/mainnet/vendor-verification/verify` returns `404 network_unavailable`.

## Verification standards and enterprise analytics schema

Two more public, read-only specs. Both answer `405` (with `Allow: GET`) to anything but `GET`, store nothing, and contain no metrics or personal data.

```http
GET /v1/verification-standards
GET /v1/enterprise/analytics-schema
```

`GET /v1/verification-standards` (`backend/src/verificationStandards.js`) is the machine-readable version of the Charities, Vendors, and Donors sections of verichar.net. It lists, for charities (Open model and VeriChar Verified) and vendors (Open model, VeriChar Verified, Tier 1 `oracle_integrated`, Tier 2 `proof_of_delivery`), exactly what is requested, which public source each check uses (IRS EO BMF / TEOS, Publication 78, Automatic Revocation list, Form 990 series, OFAC SDN, state attorney general and Secretary of State records, SAM.gov entity and exclusions, xrpl.org references), every reason code the automated checks can return, and a `status` for each item: `implemented_testnet`, `reviewer_manual`, `design_rule`, or `roadmap`. Donor programs (conditional escrow, From Dust to Dreams, Yield for Good) are listed with honest limits; Yield for Good is `roadmap` and activates only after the XRPL Lending Protocol has a safety track record and audit and legal sign-off. Fees: 0% VeriChar fee; XRPL network fees only.

`backend/src/vendorRegistryCheck.js` is the executable VeriChar Verified vendor check: OFAC SDN (business name, DBAs, officers and aliases, payout wallet, using the single OFAC parser in `publicRegistryCheck.js`), the SAM.gov Exclusions public extract (read by header, matched on name, alias, and UEI), optional SAM.gov registration, Secretary of State good standing from an https `.gov` / `.us` source no older than 31 days, a domain-control token, a `walletProof.js` signature bound to the payout address and EIN, and optional licenses. It is fail-closed and returns only hashes and reason codes. It is a library, not an API route.

`GET /v1/enterprise/analytics-schema` (`backend/src/enterpriseAnalytics.js`) describes Corporate & Enterprise Analytics: capabilities with status, the report-line schema (escrow owner and sequence, `EscrowCreate` / `EscrowFinish` / `EscrowCancel` hashes, vendor tier, `verichar/*` memo hashes, salted employee reference hashes), and `live_metrics: null`. `buildProofBundle()` turns a company's own escrow references into a deterministic JSON + CSV proof bundle with per-asset totals (locked, released to vendors, returned to giver) and a bundle hash; it rejects personal-data and secret fields.

## Corporate audit trail (Testnet)

Universal search and audit-ready exports over a company's **own** gifts (`backend/src/enterpriseTrail.js`, mounted in `api.js`; added in Wave 2, `6f23756`). Read-only: nothing is signed, submitted, stored, or moved.

```http
GET /v1/enterprise/trail/search?q=&from=&to=&created_from=&created_to=&uploaded_from=&uploaded_to=&status=&sort=&limit=&offset=
GET /v1/enterprise/trail/export?format=json|csv|irs_csv   (same filters)
X-VeriChar-Account-Session: <full enterprise account session>
```

- **Mandatory 2FA session.** Both routes always need a full enterprise Account & Privacy Settings session (passcode and second factor), whatever `ACCOUNT_SECURITY_ENFORCED` says: `403 account_security_required` (no or expired session), `403 second_factor_required`, or `403 account_mismatch` (with `expectedRole: "enterprise"`). Any method but `GET` is `405 method_not_allowed` (`Allow: GET`).
- **Tenant isolation.** The tenant comes only from the session: records are the `charity_need_escrows` rows whose `escrow_owner` (the account that signed `EscrowCreate`) is the signed-in enterprise account's address, at most 5,000, newest first (`truncated: true` when the cap is reached). No parameter selects another organization, and no cross-tenant data is returned.
- **Query parameters.** Any other parameter is `400 unknown_parameter` and a repeated one `400 repeated_parameter`; errors return `{ error, param }`.

| Parameter | Rule |
|---|---|
| `q` | Up to 200 characters and 8 space-separated terms (`query_too_long`, `too_many_terms`). Every term must match, case-insensitively, inside the charity name, legal name, or EIN, the vendor name, need item, statuses, or amount, or inside the vendor address, need id, record id, or transaction hashes. A digits-only term matches the escrow sequence, amount, or gift tag exactly, or inside the text fields and EIN |
| `from` / `created_from`, `to` / `created_to` | Gift-created date range: `YYYY-MM-DD` (UTC; a `to` date covers the whole day) or an ISO date-time with `Z` or an offset (`invalid_date`). Each pair is an alias; different values are `400 conflicting_parameters`; from after to is `invalid_date_range`. The created date is the `EscrowCreate` ledger close time when known (`giftCreatedAtSource: "ledger_close_time"`), otherwise when VeriChar recorded the gift (`"recorded_by_verichar"`) |
| `uploaded_from`, `uploaded_to` | Records with any upload time in the range: gift recorded, vendor proof uploaded or signed, charity decision, or carrier tracking attached |
| `status` | An escrow status (`funded`, `released`, `refunded`) or a delivery status (`awaiting_vendor_proof`, `awaiting_charity_confirmation`, `charity_confirmed_awaiting_release`, `disputed`, `released_after_charity_confirmation`, `released_without_recorded_confirmation`, `refunded_to_donor`) (`invalid_status`) |
| `sort` | `created_desc` (default), `created_asc`, `uploaded_desc`, `uploaded_asc`, `amount_desc`, `amount_asc` (`invalid_sort`) |
| `limit`, `offset` | `limit` 1–200 (default 50), `offset` up to 6 digits (`invalid_limit`, `invalid_offset`). Search pages with them; exports accept them but always include every matching record |
| `format` | Export only: `json` (default), `csv`, `irs_csv` (`invalid_format`); on `search` it is `unknown_parameter` |

- **Search response.** `200 { network, organizationAccount, filters, total, limit, offset, truncated, results }`. Each record has `recordId`, `giftCreatedAt` and `giftCreatedAtSource`, `completedAt`, `uploadedAt`, `uploads`, `charity` (`id`, `name`, `legalName`, `ein`, `verificationStatus`, `flaggedAt`), `need`, `vendor` (`name`, `address`), `amount` (XRP, drops), `escrow` (owner, sequence, destination, `destinationTag`, `cancelAfter` and `cancelAfterAt`, status, create and close transaction hashes, `closeTxType`, create and close ledger indexes, `releasedWithConfirmedProof`), `delivery` (status, proof status, proof bundle hash, and a carrier summary with only the last 4 characters of the tracking number), `compliance` (the charity's latest IRS EO BMF / Pub 78 / Auto-Revocation / OFAC SDN screen, the vendor's current OFAC + SAM.gov screen, and dataset freshness), and `proofLinks` (explorer links built from the deployment's `NETWORK_CONFIG`, never a hardcoded network). Records never include GPS or photo metadata, full tracking numbers, contact details, keys, preimages, or fulfillments.
- **JSON export.** `200 { policy: "verichar/enterprise-audit-trail/v1", v: 1, network, organization_account, generated_at, filters, record_count, records, export_hash, stored: false, signed_by_verichar: false, custody, note, truncated }`. `export_hash` is the SHA-256 of the canonical JSON (sorted keys) of the fields `policy` through `records`, so anyone can recompute it. It is not a VeriChar signature.
- **CSV exports.** `csv` (42 columns, `record_id` through `close_tx_url`) and `irs_csv` (11 columns: Charity Legal Name, Verified EIN, IRS EO BMF Subsection/Deductibility Status, Gift Created Date, Release/Completion Date, Upload/Ingest Date, Amount, Delivery Verification Status, OFAC/IRS/SAM Screening Timestamp & Status, XRPL EscrowCreate/EscrowFinish Tx Hashes & Ledger Indexes, Substantiation Notice) download as `text/csv; charset=utf-8` attachments named `verichar-audit-trail-<network>-<YYYYMMDD>.csv` and `verichar-irs-substantiation-<network>-<YYYYMMDD>.csv`, with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. They follow RFC 4180 (CRLF line ends, quoted fields, doubled quotes) and neutralize spreadsheet formulas (OWASP CSV injection): a cell that starts with `=`, `+`, `-`, or `@` (even after leading spaces), or with a tab, CR, or LF, is prefixed with an apostrophe. In `irs_csv`, an EIN of a charity whose application is not `verified` is marked `(not verified)`. CSV bodies do not embed an `export_hash` field; instead every export response (`json`, `csv`, and `irs_csv`) carries the `X-VeriChar-Export-Hash` header (below).
- **Substantiation notice.** Every `irs_csv` row carries: "Substantiation record prepared for the taxpayer's tax advisor (IRC §170(f)(8) / Form 990 review). It indexes facts anyone can re-check on the XRP Ledger and in the IRS EO BMF. It is not a tax receipt, not tax advice, not an appraisal, and not the charity's contemporaneous written acknowledgment. Donors and corporations must obtain the contemporaneous written acknowledgment from the 501(c)(3) charity and consult their CPA or tax advisor. VeriChar never held these funds and charged no fee." The `json` and `csv` exports do not repeat this notice; the JSON export carries `custody` and `note` instead. An `irs_csv` export that matches no gifts (hardening N5) still carries the notice: after the header line it has one RFC 4180 row whose first cell is `No gifts matched this export` and whose last cell (Substantiation Notice) is the full notice above, with the other cells empty.
- **Export hash header (hardening N5).** Every export response, empty or not, sends `X-VeriChar-Export-Hash`. For `format=json` it equals the body's `export_hash`; for `format=csv` and `format=irs_csv` it is the SHA-256 of the exact CSV bytes downloaded, so `sha256sum` of the saved file matches. Browsers on an allowed origin can read it because CORS sends `Access-Control-Expose-Headers: x-verichar-export-hash, content-disposition`. It is a content fingerprint, not a VeriChar signature.

## Vendor Portal v2 and carrier shipping (Testnet)

`backend/src/vendorPortalApi.js`, with `vendorProfile.js`, `vendorAnalytics.js`, `shippingTracking.js`, and `vendorStore.js` (migration 015; added in Wave 2, `6f23756`). VeriChar holds no funds, fiat, keys, or release secret, and charges no fee.

| Route | Who | What |
|---|---|---|
| `GET /v1/vendor/profile` | Vendor session | `{ network, profile, payoutMethods, labels }`: `catalog`, `serviceRadiusMiles`, `websiteUrl`, `preferredPayoutMethod`, `preferredPayoutLabel`, `cryptoRequired`, `saved`, timestamps (defaults until saved) |
| `PUT /v1/vendor/profile` | Vendor session | Replace the profile: fields not sent reset to their defaults |
| `PATCH /v1/vendor/profile` | Vendor session | Update only the fields sent |
| `GET /v1/vendor/analytics` | Vendor session | Plain-English numbers for this vendor only: `totalGifts`, `totalDeliveries`, `pendingConfirmations`, `awaitingDelivery`, `disputed`, `refundedToDonors`, `releasedPayouts` (`count`, `totalDrops`, `totalXrp`), `averageReleaseTime` (`seconds`, `hours`, `label`, `basedOn`), a `summary` sentence, and `feeNote` (0% fee) |
| `GET /v1/vendor/shipments` | Vendor session | This vendor's shipments (full tracking number and the carrier's public tracking link) and the carrier list |
| `POST /v1/vendor/shipments/{escrowId}` | Vendor session | `{ carrier: "ups" \| "usps" \| "fedex", trackingNumber }`: attach a tracking number to a funded gift paying this vendor; `201 { shipment }` |
| `POST /v1/vendor/shipments/{escrowId}/verify` | Vendor session | Ask the carrier through the injected carrier verifier; `503 carrier_verification_unavailable` when none is configured (the default at `6f23756`) |
| `POST /v1/shipping/carrier-events` | Carrier adapter (HMAC-SHA256) | `{ carrier, trackingNumber, status, deliveredAt?, events? }`; answers with counts only |
| `GET /v1/charity/delivery-notifications` | Charity session | Carrier-delivered notices for the charity's own non-draft needs (newest first, at most 500): item, carrier summary (last 4 characters only), times, `state`, and the next step (slide to confirm, or report a problem, in Deliveries) |
| `POST /v1/charity/delivery-notifications/{id}/seen` | Charity session | Mark one notice seen (`404 notification_not_found` for anyone else's) |

Rules:

- **Vendor session.** Every `/v1/vendor/*` route always needs a full vendor Account & Privacy Settings session (passcode and second factor) in `X-VeriChar-Account-Session`, whatever `ACCOUNT_SECURITY_ENFORCED` says (`403 account_security_required`, `second_factor_required`, `account_mismatch`). The vendor is the session's address and sees only gifts whose escrow `Destination` is that address; anyone else's gift is `404 gift_not_found` (nothing is revealed). A wrong method is `405 method_not_allowed` with `Allow`.
- **Profile fields.** Unknown fields: `400 unknown_field`. `catalog`: an array of at most 200 `{ name, kind, description?, unit? }` (`name` 1–120 characters, `kind` `goods` or `services`, `description` up to 500, `unit` up to 40; no duplicate kind and name): `invalid_catalog`, `invalid_catalog_item`, `invalid_catalog_kind`, `duplicate_catalog_item`, `invalid_text`, `required`. `serviceRadiusMiles`: an integer 0–5000 or `null` (`invalid_service_radius`). `websiteUrl`: a public `https://` URL only (hardening N4, `backend/src/publicHttpsUrl.js`), at most 2,048 characters, or `null` (`invalid_website_url`). It must be a public domain name with an alphabetic top-level domain; `http:`, `javascript:`, `data:` and other schemes, user names or passwords, an explicit port, spaces or control characters, IPv4 or IPv6 literals (including loopback, private, and link-local addresses), and `localhost` or names under `.localhost`, `.local`, `.internal`, `.localdomain`, `.lan`, `.home`, `.arpa`, `.corp`, or `.intranet` are refused. The check is syntactic (no DNS lookup), and VeriChar never fetches vendor websites. Migration `016_shipping_hardening.sql` adds the `NOT VALID` constraint `vendor_profiles_website_https_only` (`website_url` null or starting `https://`) for new writes; older rows are left as they are. `preferredPayoutMethod`: `bank_offramp` (default), `paypal`, or `xrp_wallet` (`invalid_payout_method`). Field errors return `{ error, field }`. A body with secret-looking fields is `400 secret_fields_not_accepted`; a non-object body `400 invalid_json_or_body_too_large`.
- **Payout preference never forces crypto.** `bank_offramp` (the default) and `paypal` mean a payout to a bank account or PayPal through the vendor's own licensed off-ramp provider; `xrp_wallet` is an explicit opt-in, and only it reports `cryptoRequired: true`. The preference changes nothing on the ledger: each gift is still one donor escrow (its own `DestinationTag` and `CancelAfter`) payable only to the vendor's XRPL account, and VeriChar never holds funds or fiat. Honest limit: no off-ramp integration ships at `6f23756`, so the preference is only recorded. In the current Plan v8 flow the vendor still has an XRPL account (the escrow `Destination`), signs its release key with its wallet, and its release engine submits `EscrowFinish` from its wallet.
- **Tracking numbers.** **Encrypted at rest since migration `018` (Wave 4): Postgres stores no plaintext tracking number** (`tracking_number` is AES-256-GCM sealed with AAD bound to the gift and carrier, `tracking_blind_index` is a keyed HMAC-SHA-256 that keeps the one-parcel-per-gift rule, `409 tracking_number_in_use`, and `tracking_last4` drives the masked display; see `PRIVACY_DATA_MAP.md`). The API fails closed if `APPLICATION_DATA_KEY` is missing. Normalized (spaces and hyphens removed, upper case) and checked against each carrier's formats: UPS `1Z` plus 16 letters or digits; USPS 20–22 digits or an international S10 number (two letters, nine digits, `US`); FedEx 12, 15, 20, or 22 digits (`400 invalid_carrier`, `invalid_tracking_number`; extra body fields `unknown_field`). Attaching needs a `funded` gift (`409 gift_closed`); there is one shipment per gift, and attaching again before delivery replaces the number and resets the status to `pending` (`409 shipment_already_delivered` after delivery). One carrier tracking number belongs to one gift (hardening N3): migration `016_shipping_hardening.sql` adds the unique index `delivery_shipping_tracking_carrier_tracking_uidx` on `(lower(carrier), upper(tracking_number))`, and attaching a carrier and tracking number that another gift already holds returns `409 tracking_number_in_use` without saying who holds it (the memory store checks directly; Postgres catches unique violation `23505` on that index). Re-attaching the same gift stays idempotent. Verify answers `404 shipment_not_found`, `502 carrier_unavailable`, or `502 carrier_response_invalid` (with `reason`), and otherwise returns `charityNotified`, `notificationQueuedNow`, and `releasedAutomatically: false`.
- **Carrier statuses.** `pending`, `in_transit`, `out_for_delivery`, `delivered`, `exception` (`invalid_carrier_status`, `invalid_carrier_update`). `delivered` needs the carrier's delivery time (`carrier_delivery_time_required`, `invalid_carrier_delivery_time`, `carrier_delivery_time_in_future` if more than 5 minutes ahead); a delivery time with any other status is `delivery_time_only_when_delivered`. Delivered is final: a later non-delivered update is refused (`409 shipment_already_delivered`). Events are sanitized to `{ status, at }`, oldest first, keeping the newest 20 (more than 200 sent, or a malformed event, is `invalid_carrier_events`; an event more than 5 minutes in the future is `carrier_event_in_future`).
- **Carrier webhook.** `POST /v1/shipping/carrier-events` is closed (`503 carrier_webhook_closed`) unless `CARRIER_WEBHOOK_SECRET` is set to at least 32 characters. The adapter sends `X-VeriChar-Timestamp` (10-digit Unix seconds, or an ISO-8601 date-time with `Z` or a `±HH:MM` zone) and computes HMAC-SHA256 with that secret over `"<timestamp>.<canonical JSON body>"`, where `<timestamp>` is the exact header value and the body is canonicalized with sorted keys (the same canonicalization as the audit memos). It sends the result as `X-VeriChar-Carrier-Signature: sha256=<64 hex>`; the server recomputes it and compares in constant time. A missing or malformed signature or timestamp, or a changed timestamp or body, returns `401 invalid_signature` (hardening N2). The signed timestamp must be within ±300 seconds of the server clock: older is `401 timestamp_expired`, more than 300 seconds ahead is `401 timestamp_in_future`. Allowed fields: `carrier`, `trackingNumber`, `status`, `deliveredAt`, `events` (`400 unknown_field`). The shipment with that carrier and tracking number is updated (the lookup reads at most 50 rows; since hardening N3 a carrier and tracking number belongs to one gift, so at most one matches) with `last_source: "carrier_webhook"`. Response: `200 { received: true, matched, updated, conflicts, notificationsQueued }`; the adapter learns nothing about gifts, needs, charities, or vendors. Replay protection (hardening N2): each accepted signed request is recorded once by the SHA-256 of its signature header for 660 seconds (2 × 300 + 60), in `carrier_webhook_replays` (migration `016_shipping_hardening.sql`) when Postgres is used, otherwise in a bounded in-memory map (10,000 keys). Sending the same signed request again returns `409 webhook_replay`; to retry, the adapter sends a new timestamp and signature. If the in-memory guard is full the route fails closed with `503 webhook_replay_guard_full`. Requests that fail the secret, signature, timestamp, or field checks never use a replay slot. Older wording said no timestamp or nonce was signed; that limit is closed. As before, a carrier event never releases funds.
- **Delivery notices never release.** A `delivered` update (from verify or the webhook) queues one `charity_delivery_notifications` row per gift (`UNIQUE escrow_id`). Nothing is released by it: payout still needs the charity's own confirmation in Deliveries (green slider and a step-up within the last 5 minutes, `POST /v1/charity/deliveries/{proofId}/decision`, above) and the vendor's own release engine submitting `EscrowFinish` from the vendor's wallet. Tracking data never appears on public, need, donor, or shelter endpoints; charities and enterprise funders see only the last 4 characters.
- **Charity routes.** A Charity Portal bearer session (wallet or email; `401 unauthorized` or `session_expired_or_invalid`) for a `verified` application (`403 charity_not_verified`); a charity flagged for re-review can still read its notices.
- **CORS (Wave 2).** For an origin on `API_CORS_ORIGINS`, the API sends `Access-Control-Allow-Methods: GET, POST, PUT, PATCH, OPTIONS` (`PUT` and `PATCH` were added for the vendor profile), `Access-Control-Allow-Headers: authorization, content-type, x-verichar-account-session`, `Access-Control-Expose-Headers: x-verichar-export-hash, content-disposition` (hardening N5), `Access-Control-Max-Age: 600`, and `Vary: Origin`; a preflight `OPTIONS` answers `204`. There is no wildcard origin and no `Access-Control-Allow-Credentials`. The stricter per-IP POST rate-limit budget applies to `POST` only; `PUT` and `PATCH` count against the general budget.
- **Environment variable (Wave 2):** `CARRIER_WEBHOOK_SECRET` (optional; see README "Configuration").

## Care vouchers and clinicians (Phase 2, Testnet)

`backend/src/careApi.js`, with `careVouchers.js`, `careGuard.js`, `careStore.js`, `careScreening.js` and migration `017` (Wave 4). The Licensed Medical Professionals portal: a charity funds a block of care vouchers before anyone is chosen, a clinician redeems opaque voucher codes, and the charity confirms completion. **Closed by default and Testnet only:** `compliance.js` keeps `CLOSED.careVouchers` false, so every route except `GET /v1/care/config` answers `403 compliance_closed` on any network but Testnet and `503 care_vouchers_disabled` on Testnet unless the operator sets `CARE_VOUCHERS_TESTNET=enabled`. Behavioral health is closed in source. VeriChar holds no funds, fiat or keys, takes 0%, and stores no patient information.

| Route | Who | What |
|---|---|---|
| `GET /v1/care/config` | Public | Door state (`open`, `closedReason`), service categories with ceilings, vouchers per block (1–10), the fixed certifications, dispute reasons, the commitment encoding, `feePercent: 0` |
| `POST /v1/care/voucher-ids` | Charity session | Server-made random UUIDv4 voucher ids (the charity's browser makes the codes and commitments) |
| `POST /v1/care/blocks` | Charity session | Create and publish a capacity block (a charity need with a care category) |
| `GET /v1/care/blocks`, `GET /v1/care/blocks/{needId}` | Charity session | Redeemed count of total only: never voucher ids, codes or weeks |
| `POST /v1/care/blocks/{needId}/decision` | Charity session (fresh step-up) | Confirm completion (re-screens the clinician first) or dispute from a closed list |
| `GET /v1/clinician/profile`, `PUT /v1/clinician/profile` | Clinician session (`PUT` needs a fresh step-up) | The clinician's provider profile (NPI, practice name, state, taxonomy codes, payout preference, two certifications). Never patient data |
| `PATCH /v1/clinician/payout-preference` | Clinician session (fresh step-up) | `{ preferredPayoutMethod: "bank_offramp" \| "paypal" \| "xrp_wallet" }` and nothing else: changes only the off-ramp rail. The sealed legal name, NPI and certifications are not re-sent or touched; unknown fields (including `legalName`) are refused. The money itself always goes escrow to the clinician's own payee wallet; the rail is only a preference, and no bank or PayPal detail is collected or stored |
| `POST /v1/clinician/npi/verify` | Clinician session (fresh) | CMS NPPES API v2.1 check against the profile |
| `GET /v1/clinician/screening`, `GET /v1/clinician/blocks` | Clinician session | Screening outcomes and licenses; this clinician's care blocks |
| `GET /v1/clinician/payouts` | Clinician session | This clinician's own settlements, one row per funded care block: `needId`, category, `amountDrops` / `amountXrp` / `currency: "XRP"`, `status` (`awaiting_service`, `ready_to_attest`, `awaiting_signature`, `awaiting_charity_confirmation`, `release_pending`, `released`, `refunded`, `disputed`), ISO `week` label, `escrowStatus`, `fundedAt`, `closedAt`, the escrow-create and (once released) EscrowFinish transaction hashes with explorer links, the current `rail`, and `totals`. Never voucher ids, codes, redemption weeks, patient data or another clinician's rows |
| `POST /v1/clinician/blocks/{needId}/redemptions` | Clinician session | `{ vouchers: [{ voucherId, code }] }`: one-time redemption, ISO week only; five wrong codes lock it for 15 minutes (`429 too_many_bad_codes`) |
| `POST /v1/clinician/blocks/{needId}/attestation` | Clinician session (fresh) | `{ certifications: { noOtherPayerBilling, noRelatedParty, noPatientInformation } }` (all `true`): builds the fixed-template attestation and the proof bundle to sign (`signMessageHex`) |
| `GET /v1/clinician/blocks/{needId}/attestation` | Clinician session | Re-fetch after a page reload: `{ attestation: null }` when none is live; while the attestation awaits its wallet signature, the same `attestation`, `bundle`, `signMessage`, `signMessageHex`, `signer` and `signingExpiresAt` the `POST` returned; once signed, only its status. Own block only (`404 care_block_not_found` otherwise); no voucher data |
| `POST /v1/clinician/attestations/{id}/finish` | Clinician session (fresh) | `{ signature: { public_key, signature } }`: the clinician's raw wallet signature; the charity then confirms and the clinician's own release engine submits `EscrowFinish` |
| `POST /v1/reviewer/clinicians/{id}/licenses`, `POST /v1/reviewer/clinicians/{id}/leie-review`, `GET /v1/reviewer/clinicians/{id}` | Reviewer token (`applications:review`) | Primary-source license record; clear or confirm a LEIE name match; read |

**Signing without custody (`npm run care:sign`).** The attestation's `signMessageHex` is signed on the clinician's own computer: `cd backend && npm ci`, then `npm run care:sign -- '<signMessageHex>'` (the seed is asked for with hidden input; or `WALLET_SEED=<Testnet seed> npm run care:sign -- '<hex>'`; or pipe the hex on stdin). It prints exactly `{ "public_key": "...", "signature": "..." }`, the `signature` object for `POST /v1/clinician/attestations/{id}/finish`. For a charity, the same command signs the `countersignMessage` of its care block (the `signature` for `POST /v1/care/blocks/{needId}/decision`). It accepts the hex, the whole attestation JSON, or the message text; refuses anything that is not a VeriChar proof-of-delivery bundle or countersignature; refuses a key that does not own the `vendor_address` / `receiver_address` the message names; keeps the seed in memory only (never printed, logged or saved); and makes no network request. Source: `backend/src/signCareMessage.js`, verified against the API's own check in `backend/tests/careSign_test.js`.

Rules:

- **Zero PHI, three layers.** Layer 1 refuses uploads, photos, multipart, location, PHI-like keys and PHI-like display text (dates, SSNs, emails, phones, ICD/CPT) in any body or query string (`400`, `careGuard.js`). Layer 2 is database CHECKs and triggers in migration `017`. Layer 3 keeps voucher ids, codes and weeks out of API output. The clinician hub page (`clinician.html`) has no file input, camera, location or free-text patient field.
- **Commitment.** `SHA-256("verichar/care-voucher/v1" || 0x00 || voucher_id || 0x00 || code)`, with the 128-bit code as 16 bytes (32 hex characters, dashes and spaces ignored). The server stores only the commitment.
- **Fail-closed screening.** Before redemption and again before the charity's confirmation: OFAC address and name, SAM.gov, HHS-OIG LEIE (stale after 45 days), CMS NPPES (stale after 24 hours), and the primary-source state license (stale after 90 days). Missing or stale data: `503 screening_unavailable` or `screening_stale`; a hit or an expired license: `403 clinician_screening_hit`, `clinician_license_expired` or `clinician_license_inactive`.
- **Sessions.** Clinician accounts are gated roles: passcode and 2-step verification are mandatory, and a hybrid ML-KEM-768 vault key is required. A fresh step-up lasts 5 minutes; the session lasts 30.
- **Release.** A care gift is a normal Tier 2 gift: one `EscrowCreate` signed by the donor's own wallet (Destination is the clinician's payee account, with the need's DestinationTag and a `CancelAfter`), the clinician's wallet-signed attestation, the charity's confirmation, and the existing own-oracle `EscrowFinish`. On-ledger memos stay hash-only. Goods-delivery routes answer `409` for care needs.
- **Mutation rate limit.** `PUT`, `PATCH` and `DELETE` share the stricter per-IP mutation budget with `POST` (see the rate-limiting row of the security controls table in `SECURITY.md`).

## Operational monitoring and scheduled screening

```http
GET /healthz
GET /v1/monitoring/status
GET /v1/monitoring/status?xrpl=skip
```

`GET /v1/monitoring/status` (`backend/src/monitoring.js`, `evaluateOperationalStatus`) is public and read-only. Anything but `GET` answers `405` (with `Allow: GET`). It answers `200` with `status: "ok"`, or `503` with `status: "degraded"` and a `degraded_by` list. Checks:

- `api`: the process is answering.
- `network`: the configured XRPL host is on the Testnet allowlist (the `mainnetReadiness.js` guardrails).
- `database`: `SELECT 1` through the application store when `DATABASE_URL` is set; otherwise `not_configured`, which counts as degraded in production.
- `xrpl_testnet`: one `server_info` round trip on a fresh Testnet connection, bounded by a 2.5 s timeout and cached for 30 s, so the public endpoint cannot open many ledger connections. `?xrpl=skip` reports it as `skipped`.
- `config`: booleans only (`database_url`, `application_data_key`, `application_data_key_valid`, `turnstile_secret_key`, `api_tokens`, `vendor_oracle_registry`, `vendor_pod_trusted_receivers`). A JSON list setting counts as configured only when it is a non-empty array. No value, length, or prefix of any setting is ever returned, and probe errors are never echoed.
- `guardrails`: the same block as `GET /v1/mainnet/readiness`, plus `ready_for_mainnet: false` and `mainnet_enabled: false`.

Use `/healthz` for Render's health check and point an external uptime monitor at both URLs. Setup steps are in the README under "Operations".

`npm run screening:run` (`backend/src/runScreeningCron.js`, `backend/src/scheduledScreening.js`) is a CLI, not an API route. It re-screens charities, vendors, and donor wallets with `evaluatePublicRegistries`, `evaluateVendorRegistries`, and `screenOfac`; decides credential actions with `decideCredentialAction`; and prepares unsigned `CredentialDelete` (`verichar/credential-delete` memo) and `EscrowCancel` (`verichar/escrow-cancel` memo) payloads. It never signs or submits. It is ready to run as a Render Cron Job (exit `0` clean, `2` flagged, `1` failed closed), but it is not scheduled in production yet.

## Non-custodial donation rails

Two stateless routes for multi-currency giving (`backend/src/donationRails.js`; plain-English design in [DONATION_RAILS.md](DONATION_RAILS.md)). Neither stores data, signs, submits, or calls a partner.

```http
GET  /v1/donation-rails
POST /v1/networks/testnet/xaman/escrow-payload
```

`GET /v1/donation-rails` is a public, read-only catalog, and anything but `GET` gets `405` with `Allow: GET`. It contains:

- the donor flow (self-custody wallet, then on-ramp to the donor's own address, then XRPL path finding through XRP, then a donor-signed conditional `EscrowCreate`, then `EscrowFinish` or `EscrowCancel`)
- each rail's `status`: Xaman, MoonPay, and Coinbase Onramp show `adapter_ready_unconfigured` until `XAMAN_API_KEY`, `MOONPAY_PUBLISHABLE_KEY`, or `COINBASE_ONRAMP_APP_ID` is set, then `adapter_configured_pending_launch`. None is ever reported live, and `partnership` is `none_claimed`.
- the xrpl.org auto-bridging rule (automatic on `OfferCreate`; Payments get the same effect only through path-finding `Paths`)
- XRP vs. XLS-85 token escrow status
- an honest Ripple Payments / ODL section (`verichar_status: "not_integrated"`)
- the guardrails

Only boolean presence of partner keys affects the output. No key value is ever returned.

`POST /v1/networks/testnet/xaman/escrow-payload` takes `{ account, destination, amount_drops, condition, cancel_after, finish_after?, destination_tag, identifier?, instruction?, return_url?, expire_minutes?, audit_memo? }` and returns `{ network, xaman_payload: { txjson, options, custom_meta }, xaman_endpoint, xaman_api_status, posted_to_xaman: false, signed_by_verichar: false, submitted_by_verichar: false, stored: false, fulfillment_included: false }`.

- The `txjson` is an unsigned conditional `EscrowCreate` in XRP drops, checked with `xrpl.validate`. Addresses must be classic, the condition must be a canonical PREIMAGE-SHA-256 condition, and `CancelAfter` is mandatory and in the future. `FinishAfter`, if given, must come before `CancelAfter`. `destination_tag` is mandatory: an integer from 1 to 4,294,967,295 (missing or `0` returns `400 invalid_destination_tag`). Listed needs should still use `POST /v1/donor/needs/{id}/gifts`, which fills in each need's own tag and the donor-made release kit. `NetworkID` is omitted, because Testnet's network ID is 1, which is 1024 or less.
- `options` sets `submit: true` and `force_network: "TESTNET"`, so Xaman, not VeriChar, submits after the donor signs.
- `audit_memo: true` attaches one hash-only `verichar/escrow-create` memo bound to `RENDER_GIT_COMMIT`. If that commit hash is unavailable, the response is `503 code_hash_unavailable`.

Error responses:

- `400 secret_fields_not_accepted`: any seed, secret, private key, mnemonic, secret numbers, preimage, fulfillment, or API secret field, at any depth.
- `400 unknown_field`: unknown fields.
- `400 custodial_address_rejected`: an address listed in `VERICHAR_CONTROLLED_ADDRESSES_JSON`. A malformed list stops the server at boot.
- `404 network_unavailable`: `mainnet` or any other network.

The library also exports `buildPathFindRequest` / `summarizeBridgeQuote` / `fetchTestnetPathQuote` (`ripple_path_find` and slippage-bounded `SendMax` / `DeliverMin` Payment templates) and `buildOnRampIntent` (destination must be the donor's own wallet). These are not API routes.
