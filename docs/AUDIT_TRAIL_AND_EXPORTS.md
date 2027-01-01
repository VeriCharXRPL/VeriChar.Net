# VeriChar Audit Trail, Exports & On-Chain Reconciliation Guide

**Audience:** Enterprise CSR/ESG reviewers, 501(c)(3) compliance teams, tax advisors, and independent security auditors.
**Status:** In development on **XRPL Testnet only**; Mainnet is closed in source (`CLOSED.mainnet === false`).
**License:** Open-core: backend BUSL-1.1, docs and client Apache-2.0 (see [`LICENSING.md`](../LICENSING.md)).

VeriChar is non-custodial (0% platform fee): donor funds move directly from the donor's XRPL wallet into a native XRPL conditional escrow (`EscrowCreate`) and settle directly to the vendor (`EscrowFinish`) or return to the donor after `CancelAfter` (`EscrowCancel`). Every export and timeline record indexes verifiable ledger and registry facts without writing personal data to the XRP Ledger.

---

## 1. Enterprise Audit-Trail Search & Export Endpoints

Implemented in `backend/src/enterpriseTrail.js` and mounted in `backend/src/api.js` (full route reference in [`API-DESIGN.md`](API-DESIGN.md), "Corporate audit trail"):

```http
GET /v1/enterprise/trail/search?q=&from=&to=&created_from=&created_to=&uploaded_from=&uploaded_to=&status=&sort=&limit=&offset=
GET /v1/enterprise/trail/export?format=json|csv|irs_csv
X-VeriChar-Account-Session: <full enterprise account session>
```

### Access control, tenant isolation, and privacy bounds
- **Mandatory full 2FA session:** Both routes always require a full enterprise Account & Privacy Settings session (passcode + second factor), regardless of `ACCOUNT_SECURITY_ENFORCED` (`403 account_security_required`, `403 second_factor_required`, or `403 account_mismatch`).
- **Strict tenant isolation:** No tenant query parameter exists. Records are scoped strictly to `charity_need_escrows` rows whose `escrow_owner` equals the signed-in enterprise session's XRPL address (capped at 5,000 rows, newest first, with `truncated: true` if reached).
- **Strict query parsing:** Unknown parameters return `400 unknown_parameter`; repeated parameters return `400 repeated_parameter`.
- **Privacy & secret exclusion:** Exports never include GPS coordinates, photo metadata (kept private in `delivery_location_evidence`), full carrier tracking numbers (encrypted at rest per migration `018`), contact details, or secrets. See [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md).

---

## 2. Export Formats & Integrity Verification

### 2.1 `format=json` (`verichar/enterprise-audit-trail/v1`)
- Returns `{ policy, v, network, organization_account, generated_at, filters, record_count, records, export_hash, stored: false, signed_by_verichar: false, custody, note, truncated }`.
- Exports are generated on demand and are **not** stored on VeriChar servers.
- **How to verify `export_hash`:**
  1. Confirm the HTTP response header `X-VeriChar-Export-Hash` equals the JSON body's `export_hash`.
  2. Independently recompute the SHA-256 hex digest of the canonical JSON (sorted keys) of the fields `policy` through `records` (using `hashCanonical` in `backend/src/auditMemo.js`) and verify it matches `export_hash`.

### 2.2 `format=csv` (42 columns) & `format=irs_csv` (11 columns)
- **RFC 4180 + CSV injection protection:** Every cell is formatted per RFC 4180 and neutralized against spreadsheet-formula injection (OWASP CSV injection: cells starting with formula trigger characters are safely prefixed).
- **Exact-byte integrity verification (`X-VeriChar-Export-Hash`):**
  1. Save the raw HTTP response body directly to disk (e.g. `export.csv`) without opening or re-saving in a spreadsheet editor.
  2. Record the `X-VeriChar-Export-Hash` HTTP response header (exposed to allowed browser origins via CORS).
  3. Run:
     ```sh
     sha256sum export.csv
     ```
  4. Confirm the resulting 64-character hex SHA-256 matches `X-VeriChar-Export-Hash` byte for byte.
- **`irs_csv` non-tax-receipt substantiation notice:**
  - Columns cover: Charity Legal Name, Verified EIN, IRS EO BMF Subsection/Deductibility Status, Gift Created Date, Release/Completion Date, Upload/Ingest Date, Amount, Delivery Verification Status, OFAC/IRS/SAM Screening Timestamp & Status, XRPL EscrowCreate/EscrowFinish Tx Hashes & Ledger Indexes, and Substantiation Notice.
  - Every `irs_csv` row — including a 0-row export — carries the IRC §170(f)(8) / Form 990 notice stating that the export is a factual substantiation record prepared for the taxpayer's tax advisor and is **not** a tax receipt, not tax advice, not an appraisal, and not the charity's contemporaneous written acknowledgment.

---

## 3. Stateless Proof Bundles & Public Need Timelines

- **Enterprise analytics schema & proof bundles (`backend/src/enterpriseAnalytics.js`):**
  - `GET /v1/enterprise/analytics-schema` returns the public, read-only field schema mapping each report line to its on-ledger XRPL verification method (contains zero metrics and zero personal data).
  - `buildProofBundle()` deterministically turns a caller's own list of escrow references into a JSON + CSV bundle (`verichar/enterprise-proof-bundle/v1`) with zero network calls, zero server storage, and strict PII/secret rejection.
- **Delivery timeline (`GET /v1/deliveries/needs/{id}`), for the need's participants (assigned vendor, charity, donor); anyone else gets the public summary with no gifts:**
  - Returns the need, linked gifts, and chronological state transitions (`listed`, `funded`, `delivered`, `confirmed` or `disputed`, `released` or `refunded`) with XRPL explorer links and SHA-256 proof fingerprints only (original photos never leave the vendor's device).

---

## 4. Independent On-Chain Reconciliation Procedure

Any auditor or enterprise reviewer can verify an export row independently against a validated XRP Ledger node (no trust in VeriChar's API required):

1. **Verify funding (`EscrowCreate`):**
   - Query the XRPL `tx` method with the row's funding transaction hash.
   - Confirm `validated === true` and `meta.TransactionResult === "tesSUCCESS"`.
   - Confirm `Account` equals the enterprise/donor `escrow_owner`, `Destination` equals the verified vendor's XRPL address, `DestinationTag` is present and non-zero and equals the need's unique gift tag, `Amount` matches the exported gift amount, `Condition` is a canonical `PREIMAGE-SHA-256` condition (`A0258020` + 64 hex + `810120`), and `CancelAfter` is set.
2. **Verify settlement or refund (`EscrowFinish` or `EscrowCancel`):**
   - Query the XRPL `tx` method with the row's close transaction hash.
   - Confirm `validated === true` and `meta.TransactionResult === "tesSUCCESS"`.
   - For `EscrowFinish`: confirm `Owner` and `OfferSequence` match the `EscrowCreate`, `Condition` and `Fulfillment` are present, and the full escrowed amount settled to `Destination` (0 XRP to any VeriChar address).
   - For `EscrowCancel`: confirm `Owner` and `OfferSequence` match and the close time was strictly after `CancelAfter`, returning 100% of the escrowed XRP to `Owner`.
3. **Verify hash-only audit memos (`backend/src/auditMemo.js`):**
   - Decode the transaction's `Memos` array (hex-encoded `MemoType` starting with `verichar/`).
   - Confirm `MemoData` parses as `{ codeHash, dataHash, event, v }` — hashes and commit hash only, with zero names, EINs, emails, addresses, or secrets on-chain.

---

## 5. 501(c)(3) Charity & Vendor Verification Audit Trail

- **Public machine-readable standards:** `GET /v1/verification-standards` (`backend/src/verificationStandards.js`) publishes the exact Open and VeriChar Verified criteria for charities and Tier 1 / Tier 2 vendors.
- **Charity verification (`backend/src/reviewerApi.js`, `reviewerChecklist.js`):**
  - Automated registry checks screen against IRS EO BMF, IRS Publication 78, IRS Auto-Revocation List, OFAC SDN, and SAM.gov Exclusions (IRS datasets no more than 45 days old; OFAC SDN and SAM.gov Exclusions no more than 7 days old, per `backend/src/registryDatasets.js`; the reviewer checklist in `reviewerChecklist.js` also requires the application's latest automated screening to be within 7 days), paired with wallet-ownership proof and reviewer checks of official state/federal records.
  - Every screen, checklist entry, status transition, flag, and flag clearance is written transactionally to `application_review_events` (accessible to scoped reviewers via `GET /v1/reviewer/applications/{id}/review`).
- **Vendor verification (`backend/src/vendorRegistryCheck.js`, `vendorVerification.js`):**
  - Screens business names, DBAs, officers/aliases, UEI, and payout wallets against OFAC SDN and SAM.gov Exclusions, and enforces fail-closed Tier 1 (signed fulfillment attestation and delivery confirmation, each from a different registered key of VeriChar's own oracle) or Tier 2 (vendor-signed + charity-countersigned proof of delivery) release gates.
