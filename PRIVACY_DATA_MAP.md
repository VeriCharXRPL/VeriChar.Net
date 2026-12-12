# VeriChar Privacy Data Map (GDPR / CCPA)

**Status on 30 November 2026: no privacy review by counsel has been started or completed.** This data map was prepared by the founder for counsel to review. It is not legal advice, not a privacy notice, and not a statement that VeriChar complies with GDPR, CCPA/CPRA, or any other law. The `privacy_review` gate in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) stays **Pending sign-off** until counsel reviews it.

VeriChar is a solo-founder project by Brianne Salato, the data controller contact for this prototype. VeriChar runs on XRPL Testnet only; no real donations are accepted.

## 1. Where personal data can exist

| Place | Personal data? | Notes |
| --- | --- | --- |
| Render Postgres (`api.verichar.net`) | **Yes**, encrypted fields only (section 2) | The only store of applicant contact data |
| XRP Ledger (Testnet today) | **No personal data written by VeriChar** (section 4) | Hash-only `verichar/*` memos |
| Git repository | **No** | No PII, seeds, or secrets are committed; `.gitignore` and `assertNoSecretKeys` are backstops |
| Render environment variables | No personal data | Secrets only (`DATABASE_URL`, `APPLICATION_DATA_KEY`, `TURNSTILE_SECRET_KEY`, and when enabled `XAMAN_API_KEY`, `XAMAN_API_SECRET`, `CLOUDFLARE_EMAIL_API_TOKEN`), plus public oracle keys and addresses and the sender address `EMAIL_FROM` |
| Application logs (Render) | Not by design | API error logs are fixed strings (for example `Application persistence failed.`) with no request bodies. Render's platform request logs may include client IP addresses and paths |
| In-memory rate limiter | Client IP addresses, transient | Kept in process memory for at most one window (60 s default), never written to disk or the database |
| Static site (`verichar.net`) | No server-side storage | The form posts to the API; the browser loads Cloudflare Turnstile. On `/charity`, the browser keeps the session token in that tab's `sessionStorage`, and a pending Xaman sign-in (request id and one-time secret only, removed when used or expired) in `localStorage`; when a Xaman sign-in is shown, the browser loads the QR image from `xumm.app` and opens Xaman's status websocket, so Xaman sees the visitor's IP address |

## 2. Postgres inventory (every table in `backend/migrations`)

The schema's tables are listed below. (There are no separate `charity_applications` or `waitlist_signups` tables: charity, vendor, enterprise, and donor waitlist submissions all live in `applications`, distinguished by `kind`.)

| Table | Columns | Personal data | Protection |
| --- | --- | --- | --- |
| `applications` | `id`, `kind` (`charity`, `vendor`, `enterprise`, `donor`), `public_name`, `public_summary`, `xrpl_account`, `public_listing`, `status`, `private_data`, `private_nonce`, `private_auth_tag`, `created_at`, `updated_at` | **`private_data`** holds the encrypted JSON `{ organizationName, contactName, contactEmail, website, taxId, xrplAccount, publicSummary, vendorTier? }`. At intake, `public_name`, `public_summary`, and `xrpl_account` are stored empty or null; a reviewer can later publish an organization's public profile for a verified charity that opted into `public_listing` | AES-256-GCM, 12-byte random nonce per record, 16-byte auth tag (`backend/src/applicationData.js`) |
| `application_status_events` | `id`, `application_id`, `from_status`, `to_status`, `reviewer_id`, `created_at` | `reviewer_id` is an internal reviewer identifier (tenant/principal), not applicant data | Plain; no applicant contact data |
| `applications.wallet_link_hash` | HMAC-SHA256 of the charity's EIN and XRPL account, keyed from `APPLICATION_DATA_KEY` (HKDF) | Not reversible without the deployment key; used only to find the application at Charity Portal sign-in | Keyed hash; no plaintext EIN or address |
| `applications.contact_email_hash` | HMAC-SHA256 of the normalized contact email, keyed from `APPLICATION_DATA_KEY` (HKDF) | A keyed hash of a personal email address; not reversible without the deployment key; used only to find the application for an email sign-in code | Keyed hash; the address itself stays in the encrypted `private_data` |
| `charity_sessions` | `token_hash`, `application_id`, `xrpl_account`, `auth_method` (`wallet` or `email`), `created_at`, `expires_at`, `revoked_at` | The signed-in charity's public XRPL account; organization data, not personal data | Only the SHA-256 of the bearer token is stored; sessions expire after 2 hours |
| `charity_xaman_requests` | `id`, `secret_hash`, `payload_uuid`, `nonce`, `message_hash`, `issued_at`, `ein_data`/`ein_nonce`/`ein_auth_tag`, `expires_at`, `consumed_at`, `outcome` | The EIN typed at sign-in (organization data), encrypted | AES-256-GCM for the EIN; only the SHA-256 of the browser's one-time secret; rows pruned one day after expiry |
| `charity_email_codes` | `id`, `email_hash`, `application_id`, `code_hash`, `created_at`, `expires_at`, `attempts`, `consumed_at` | A keyed hash of the email address | The code is stored only as an HMAC bound to the row id; codes expire after 10 minutes; rows pruned one day after expiry |
| `charity_needs` | `id`, `application_id`, `status`, `item`, `quantity`, `unit_price_drops`, `total_drops`, `currency`, `vendor_name`, `vendor_address`, `vendor_destination_tag` (retired; kept for older needs), `destination_tag`, `destination_tag_source`, `destination_tag_assigned_at`, `description`, `listing_expires_at`, `cancel_after_days`, timestamps | None by design: listings describe items and a vendor business. Charities are told not to include personal data in descriptions | Public once the charity is verified and listed (`GET /v1/public/needs`) |
| `charity_need_events` | `id`, `need_id`, `action`, `actor_account`, `actor_method` (`wallet`, `email`, `ledger`, or `donor`), `details`, `created_at` | `actor_account` is a public XRPL account (the charity's, the vendor's, the donor's if they gave one, or the account that submitted a ledger transaction), or the word `donor`; `details` holds ids, the bundle hash, a transaction hash, or a dispute reason code | Append-only listing and delivery history (listed, gift linked, proof submitted, confirmed or disputed, paid out or refunded) |
| `charity_need_escrows` | `id`, `need_id`, `escrow_owner`, `escrow_sequence`, `condition`, `destination`, `destination_tag`, `amount_drops`, `cancel_after`, `finish_after`, `create_tx_hash`, `status`, `close_tx_hash`, `released_with_confirmed_proof`, `match_method`, timestamps | The donor's public XRPL account and escrow terms, copied from the validated ledger (already public there) | Read from the ledger, never typed in; no names or contact data |
| `donor_gift_requests` | `id`, `need_id`, `condition`, `destination`, `destination_tag`, `amount_drops`, `cancel_after`, `method` (`xaman` or `manual`), `condition_source` (`donor_device` or `legacy_stage5`), `sealed_envelope`, `oracle_shares`, `charity_half`, `charity_half_statement`, `charity_half_at`, `donor_account` (optional), `payload_uuid`, `status`, `create_tx_hash`, `escrow_id`, `last_ledger_sequence`, `created_at`, `expires_at`, `linked_at` | The donor's public XRPL account, only if they typed it or once the gift is on the ledger; no names, emails, or contact data | Unsigned terms VeriChar prepared. `sealed_envelope` and `oracle_shares` are ciphertext made on the donor's device (one share to the need's vendor key, one to its charity key); `charity_half` is the charity share re-locked to the vendor key on the charity's machine. VeriChar has no key that opens them, and they are public at `GET /v1/custody/release-kits/{condition}`. They cannot be changed once stored (trigger). The API refuses secret-looking fields |
| `need_release_keys` | `need_id`, `role` (`vendor` or `charity`), `key_id`, `public_key_jwk`, `signer_address`, `signer_public_key`, `signature`, `signed_blob`, `attestation` (`wallet_signature`, `charity_wallet_session`, or `xaman_signin_memo`), `key_protection`, `registered_at` | Public XRPL accounts and public keys only | Each party's public release key for one need (vendor: signed by its wallet, or from the vendor page as a Xaman `SignIn` memo whose signed blob is kept in `signed_blob` so anyone can re-check it, migration 011; charity: its device-bound key, registered under its wallet sign-in). A private key (`d`) is refused (check constraint). Write-once (trigger) |
| `applications.public_bio` | JSON (migration 010): `about`, `website`, `street`, `city`, `region`, `postalCode`, `country`, `areaOnly`, `updatedAt` | Public text the charity chose to publish. Not encrypted. With `areaOnly` the street and postal code are dropped before saving, so they are never stored or served | Served at `GET /v1/public/charities/{id}` only for a verified, publicly listed, unflagged charity. The QR code on the page is drawn in the donor's browser from a bundled library (no QR service is called) |
| Charity browser storage | IndexedDB `verichar-charity-device`: the WebAuthn credential id, the charity's non-extractable release key (a CryptoKey; cannot be read or exported), its public key and fingerprint | None | Only on the charity's device; never sent anywhere except the public key. The WebAuthn unlock is checked in the browser; the assertion is not sent to VeriChar, and no biometric data reaches VeriChar |
| Vendor browser storage | IndexedDB `verichar-vendor-device` (separate from the charity's database): the WebAuthn credential id, the vendor's non-extractable release key (a CryptoKey; cannot be read or exported), its public key and fingerprint. `localStorage` key `verichar.vendorKeySign.v1`: the pending Xaman key-signing request (need id, request id, one-time request secret, Xaman sign links, expiry), removed once the key is recorded or the request fails or expires | None | Only on the vendor's device; the private key is never sent anywhere. The WebAuthn unlock is checked in the browser, and no biometric data reaches VeriChar. Clearing browser data destroys the key (write-once: that gift is then refund-only after `CancelAfter`) |
| Donor browser storage | `localStorage` keys `verichar.donorAccount.v1` (the address used for "My gifts") and `verichar.donorGift.v1` (the gift being signed: request id, need id, unsigned transaction, and the public lock details: condition, vendor and charity key fingerprints, kit link) | A public XRPL address | Only in the donor's browser; never sent anywhere except as the `account` query to `GET /v1/donor/gifts` |
| `charity_delivery_proofs` | `id`, `escrow_id`, `need_id`, `status`, `bundle` (JSON), `bundle_hash`, `receiver_address`, `vendor_statement`, `vendor_signature`, `decision_statement`, `decision_signature`, `decided_by`, `dispute_reason`, `release_package`, timestamps | None by design: the bundle holds SHA-256 fingerprints of the vendor's files (never the files), public addresses, and the delivery time; signatures are public-key signatures; the release package is an unsigned transaction | Files never reach VeriChar. No column can hold a fulfillment, seed, or key (checked in `deliveryStore_pg_test.js`), and the API refuses those fields (`assertNoSecretKeys`; tested in `tests/helpers/deliveryApiSuite.js`) |
| `charity_signature_requests` | `id`, `purpose`, `proof_id`, `application_id`, `signer_address`, `secret_hash`, `statement`, `dispute_reason`, `payload_uuid`, `expires_at`, `consumed_at`, `outcome` | A public XRPL account and the statement text (hashes, addresses, ids) | Only the SHA-256 of the browser's one-time secret; requests expire after 10 minutes |
| `applications` (review columns) | `flagged_at`, `flag_reasons`, `accepted_screening_reasons`, `wallet_proof_at`, `wallet_proof_account` | Reason codes and the charity's public XRPL account; no personal data | Plain |
| `application_review_events` | `id`, `application_id`, `event_type`, `item_key`, `result`, `from_status`, `to_status`, `evidence_url`, `details`, `note_data`, `note_nonce`, `note_auth_tag`, `reviewer_id`, `created_at` | Reviewer notes may mention organization officers; `evidence_url` links to public records; `details` holds screening reason codes and dataset hashes; the EIN appears only inside an unsalted SHA-256 subject hash of EIN, legal name, and XRPL account (EINs are public organization identifiers) | Notes AES-256-GCM encrypted with `APPLICATION_DATA_KEY`; evidence links must be https |
| `registry_sync_runs`, `registry_rescreen_runs` | Dataset, trigger, status, counts, source URLs, last-modified values, checksums, error code | None | Public-data provenance |
| `irs_pub78_records`, `irs_auto_revocation_records`, `ofac_snapshot_files` | EIN and deductibility code; EIN with revocation and reinstatement dates; raw OFAC CSV bytes with SHA-256 | Public IRS and Treasury data (the OFAC list names sanctioned individuals as published by Treasury); organization names from the IRS files are not stored | Public datasets |
| `irs_eo_bmf_sync_runs` | `id`, `fetched_at`, `source_urls`, `last_modified`, `checksums`, `record_count` | None | Public-data provenance |
| `irs_eo_bmf_records` | `ein`, `organization_name`, `state`, `subsection_code`, `deductibility_code`, `source_region`, `sync_id` | Organization data from the public IRS Exempt Organizations Business Master File, not personal data | Public dataset |

**Encryption at rest.** `APPLICATION_DATA_KEY` is a 32-byte key (64 hex characters) set only as a Render secret. `getApplicationDataKey` refuses anything else, and `GET /v1/monitoring/status` reports only the booleans `application_data_key` and `application_data_key_valid`, never the value. Decryption happens only inside reviewer routes that require a bearer token with the `applications:review` scope, and inside Charity Portal routes for the charity's own application after a valid wallet-ownership proof for its EIN and XRPL account (the portal shows the organization name, masked EIN, website, and public summary; contact details are never returned). Render Postgres also encrypts its storage at the platform level. Honest limit: anyone holding both the database and `APPLICATION_DATA_KEY` (for example, a compromised Render account) could decrypt applicant data.

**Collected only with consent.** `validateApplication` rejects a submission unless `privacyConsent === true`, and only the fields above are kept; unknown fields are dropped.

## 3. Sub-processors

| Sub-processor | Purpose | Data it sees |
| --- | --- | --- |
| Render (Render Services, Inc.) | Hosts the static site, the API, and Postgres | Encrypted application records, request metadata (IP, path, time) in platform logs |
| Cloudflare (in front of Render, and Turnstile) | CDN/proxy for Render services; Turnstile bot check on the application form | Client IP and request metadata; the Turnstile token and the browser signals Turnstile collects. The API sends Cloudflare only the token and the secret (`siteverify`) |
| U.S. Treasury OFAC, IRS, SAM.gov | Public datasets VeriChar **downloads** | None: VeriChar sends no personal data to them |
| XRPL Testnet servers (allowlisted in `backend/src/config.js`) | Ledger reads and Testnet writes | Public ledger data only |
| XRPL Labs (Xaman), **only when `XAMAN_API_KEY` is set** | One-tap Charity Portal sign-in, and one-tap delivery statements (vendor proof, charity confirm or dispute) | From VeriChar's API: the `SignIn` request (a memo with the domain, a random nonce, and two timestamps; no EIN, name, or email; for a delivery statement, the statement text: need id, escrow owner and sequence, hashes, public addresses, a dispute reason code) and the return URL. From the charity's browser: its IP address when it loads the QR image or status websocket. Inside the Xaman app, the charity's own account and device data under Xaman's terms. VeriChar reads back only the signed blob, the signing account, and the payload status |
| Cloudflare Email Sending, **only when `EMAIL_PROVIDER=cloudflare`** | Email sign-in codes | The charity's contact email address and the message (code, organization name) |

MoonPay and Coinbase are **not** sub-processors, and neither is Xaman for the donor escrow builder: VeriChar builds unsigned payloads and adapter descriptions only and sends them no data.

## 4. Proof that VeriChar writes no personal data to the XRPL

1. **Memo format is hash-only by construction.** `buildAuditMemo` in `backend/src/auditMemo.js` emits `MemoType` `verichar/<event>` (from a fixed allowlist), `MemoFormat` `application/json`, and `MemoData` = canonical JSON `{ v: 1, event, codeHash, dataHash }`. `dataHash` is the SHA-256 of canonical off-chain JSON; the off-chain JSON itself is never put on-chain. A 40/64-hex commit hash and a 64-hex digest are the only variable content.
2. **Secret and personal fields are refused before hashing.** `assertNoSecretKeys` throws on `fulfillment`, `preimage`, `seed`, `secret`, `privateKey`, and similar keys, and an unsupported event name is refused. When a memo is read back, `parseAuditMemo` rejects any payload that is not exactly this hash-only shape.
3. **Size limit.** The serialized `Memos` field is checked against the 1 KB XRPL limit.
4. **Tested on live Testnet.** `backend/tests/audit_memo_testnet_test.js` re-reads each memo from the ledger with the `tx` method and checks it decodes to exactly the hash-only payload.
5. **Credentials.** XLS-70 `CredentialType` is a generic public type; `SECURITY.md` forbids putting EINs or other identifiers in it.

Honest limits for counsel: (a) a donor's own wallet address, escrow amounts, and destinations are public on the XRPL because the donor's own transactions put them there; VeriChar adds no name or contact data to them, but blockchain analysis could link an address to a person; (b) a SHA-256 of a low-entropy value (for example a single EIN) can be guessed by hashing candidates, so the helpers in this repository hash composite records (for example escrow amount, `CancelAfter`, condition, and destination; or dataset hashes, reason codes, and run time) rather than a bare identifier; counsel should confirm this treatment; (c) ledger data cannot be erased.

## 5. Retention windows (proposed, for counsel to confirm)

Automated retention jobs are **not implemented yet**. Proposed windows:

| Data | Proposed retention |
| --- | --- |
| `applications` rejected or withdrawn | Delete 12 months after the last status change |
| `applications` verified (active charity or vendor) | While the organization is active, plus 7 years for audit trail of verification decisions, unless counsel advises otherwise |
| Donor waitlist (`kind = 'donor'`) | Until the person unsubscribes or asks for deletion, or 24 months after the last update, whichever is first |
| `application_status_events` | Same as the application it belongs to |
| `charity_sessions` | Expired rows are pruned one day after expiry |
| `charity_xaman_requests`, `charity_email_codes` | Pruned one day after expiry (on the next sign-in request) |
| `charity_needs` and `charity_need_events` | Same as the charity application they belong to |
| `charity_need_escrows`, `charity_delivery_proofs` | Same as the need they belong to (they are the audit trail of each gift) |
| `charity_signature_requests` | Proposed: 30 days after expiry (not pruned automatically yet) |
| `donor_gift_requests` | Same as the need they belong to; proposed: requests that never reached the ledger are deleted 30 days after `expires_at` (not pruned automatically yet) |
| `application_review_events` | Same as the application it belongs to |
| IRS EO BMF, Publication 78, revocation, and OFAC snapshot tables | Replaced on each sync; public data |
| `registry_sync_runs`, `registry_rescreen_runs` | Proposed: 24 months |
| Rate-limiter IP entries | 60 seconds, in memory only |
| Render platform logs and Postgres backups | Per Render's plan retention; deleted rows can persist in managed backups until they age out |

## 6. Data subject requests (access, export, deletion)

Until a self-service route exists, requests are handled manually by Brianne Salato:

1. **Receive and verify.** Confirm the requester controls the `contactEmail` on file (reply-to-verify). Log the request date.
2. **Locate.** A reviewer with `applications:review` lists records with `GET /v1/reviewer/applications` and opens one with `GET /v1/reviewer/applications/{id}` (decrypted in memory only).
3. **Export (access / portability).** Provide the decrypted `private_data` fields, `kind`, `status`, and timestamps as JSON, sent only to the verified email.
4. **Delete.** In a Render Postgres shell, inside one transaction:
   ```sql
   BEGIN;
   DELETE FROM application_status_events WHERE application_id = '<uuid>';
   DELETE FROM application_review_events WHERE application_id = '<uuid>';
   DELETE FROM charity_email_codes WHERE application_id = '<uuid>';
   DELETE FROM charity_sessions WHERE application_id = '<uuid>';
   DELETE FROM charity_signature_requests WHERE application_id = '<uuid>'
      OR proof_id IN (SELECT id FROM charity_delivery_proofs WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = '<uuid>'));
   DELETE FROM donor_gift_requests WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = '<uuid>');
   DELETE FROM charity_delivery_proofs WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = '<uuid>');
   DELETE FROM charity_need_escrows WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = '<uuid>');
   DELETE FROM charity_need_events WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = '<uuid>');
   DELETE FROM charity_needs WHERE application_id = '<uuid>';
   DELETE FROM applications WHERE id = '<uuid>';
   COMMIT;
   ```
   Then confirm the record no longer appears in the reviewer list. Note that Render backups may hold the row until they expire, and that public ledger data (section 4) cannot be deleted.
5. **Respond** within the legal deadline (GDPR: one month; CCPA: 45 days), and record the completion date.
6. **Correction** follows the same verification and is done by a reviewer update.
7. **Donors.** VeriChar stores no donor names or contact details, only public XRPL addresses. If a donor asks, remove the address from prepared requests with `UPDATE donor_gift_requests SET donor_account = NULL WHERE donor_account = 'r…' AND status = 'started';`. Linked gifts in `charity_need_escrows` are copies of public ledger data and form each charity's audit trail; whether to keep them is listed for counsel below. The donor can clear their browser's saved address at any time.

## 7. Open items for counsel

- Privacy notice text on `verichar.net` and the consent wording behind `privacyConsent`.
- Lawful basis (consent vs. legitimate interest) for each `kind`.
- International transfers (Render region `oregon`, Cloudflare global network).
- Confirm the retention windows in section 5 and approve automating them.
- Confirm the hash-only memo treatment in section 4.
- Donor gifts: whether a donor's request to be forgotten should remove linked gift rows (public ledger copies that are also the charity's audit trail), and whether showing gifts by address (`GET /v1/donor/gifts`, public ledger data) needs any further notice.
- Donor Xaman sign requests are created with VeriChar's Xaman API key, and Xaman submits the signed transaction from the donor's app. VeriChar's server never signs or submits. Confirm how this is described to donors.
