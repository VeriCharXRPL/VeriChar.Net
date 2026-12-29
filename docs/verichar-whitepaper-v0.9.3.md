<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar Whitepaper

**Verifiable charity onchain**  
*Charity infrastructure built for transparency and proof.*

**Brianne Salato**  
Founder & Architect, VeriChar.Net

Brianne Salato founded and built VeriChar as a solo founder to develop practical XRPL infrastructure for accountable charitable giving. Her work focuses on clear fund flows, defined release conditions, and evidence that can be reviewed. VeriChar is built and tested on XRPL Testnet, and this paper distinguishes the intended model from what is currently live.

**Version 0.9.3 (Draft)** · November 21, 2026 · updated December 5, 2026  
[verichar.net](https://verichar.net) · [VeriChar@proton.me](mailto:VeriChar@proton.me) · X: [@VeriCharOnChain](https://x.com/VeriCharOnChain)

---

## Document status

This is **Version 0.9.3**, a draft. It is the current paper. It builds on Versions 0.9.2 and 0.9.1 and does not change the fully non-custodial architecture introduced in Version 0.9. Version 0.9.2 is kept at [verichar-whitepaper-v0.9.2.md](../archive/whitepapers/verichar-whitepaper-v0.9.2.md) and Version 0.9.1 at [verichar-whitepaper-v0.9.1.md](../archive/whitepapers/verichar-whitepaper-v0.9.1.md), the same public URLs sent with earlier outreach. Earlier drafts (v0.7, v0.8, and v0.9) are kept as historical records in [archive/whitepapers/](../archive/whitepapers). The native conditional escrow flow has **passed XRP Ledger Testnet**.

**What changed from 0.9.2 to 0.9.3 (December 5, 2026)**

| Topic | v0.9.2 (December 5, 2026) | v0.9.3 (December 5, 2026) |
|---|---|---|
| Anticipated objections | The hard questions a reviewer is likely to ask (delivery verification, crypto friction, tax records and deductibility, custody, oracles, price risk) were answered across several sections and in correspondence | A new [section 8, Anticipated objections and answers](#8-anticipated-objections-and-answers), gathers them with a status label on each (addressed by design, path defined and waiting on an external party, open under legal review, or open design question). The full text is public at [verichar.net/hurdles](https://verichar.net/hurdles) and in [HURDLES_AND_ANSWERS.md](HURDLES_AND_ANSWERS.md). |
| Section numbering | Roadmap was section 8 and Conclusion was section 9 | Roadmap is section 9 and Conclusion is section 10. Sections 1 through 7 are unchanged. |
| Test suite | 451/451 tests passing (106 suites) | **1,714 backend tests** and **111 mobile tests** as of December 25, 2026, including live XRP Ledger Testnet checks. The added tests cover the new public page. |
| Architecture, controls, and status | Unchanged | Unchanged. No new capability, partnership, legal conclusion, or Mainnet claim is added. |

The 0.9.1 → 0.9.2 changes (test count, the published draft Privacy Policy and Terms of Use, on-chain spelling and date format, front-matter treatment of Document status and Implementation status, and the archive of v0.7–v0.9 drafts) are recorded in [verichar-whitepaper-v0.9.2.md](../archive/whitepapers/verichar-whitepaper-v0.9.2.md). The 0.9 → 0.9.1 changes — founder attribution, the live readiness checklist, donation rails, RLUSD / TokenEscrow status, Mainnet hardening and unsigned audit packets, the Corporate & Enterprise Analytics Portal, the Architectural Statement, and the business-model framing already on the public site — are recorded in [verichar-whitepaper-v0.9.1.md](../archive/whitepapers/verichar-whitepaper-v0.9.1.md). The 0.8 → 0.9 architecture change — from a dedicated charity account under multi-signature rules to a donor-created native conditional escrow that VeriChar never holds, signs, or co-signs — is unchanged. See [archive/whitepapers/verichar-whitepaper-v0.9.md](../archive/whitepapers/verichar-whitepaper-v0.9.md) for that comparison table.

The backend test suite at this `main` tip, run with `XRPL_WS_URL=wss://testnet.xrpl-labs.com RUN_LIVE_TESTNET=1 npm test`, reports **1,714 backend tests** and **111 mobile tests** as of December 25, 2026, including live XRP Ledger Testnet checks.

As of December 5, 2026, the Testnet helpers described in this paper — hash-only audit memos, 2-of-2 multisig release, zero-custody fulfillment sealing, public-registry credential issue and revoke, DepositAuth and Permissioned Domain gating, permissionless `EscrowCancel`, wallet-ownership proof, two-tier vendor verification, and non-custodial donation rails — have been built and verified on XRP Ledger Testnet. Application intake with encrypted Postgres storage and Cloudflare Turnstile is configured in production. A Privacy Policy and Terms of Use are published as drafts pending legal review. The public site does not accept donations. All four product doors stay closed. While `NETWORK` is `testnet` (the default), Mainnet API paths return `404 network_unavailable`. No endpoint accepts or returns a signing seed. No personal data or secrets are written on-chain or committed to git. See [Implementation & XRPL Testnet Verification Status](#implementation--xrpl-testnet-verification-status-december-5-2026) below, and [section 8](#8-anticipated-objections-and-answers) for the hard questions a reviewer is likely to ask and the status of each answer.

**December 2026 documentation sync (Plan v8 and XRPL corrections).** This copy of v0.9.3 adds the Plan v8 release model, corrects the `EscrowFinish` fee formula, the `CancelAfter` rule, and who can submit `EscrowCancel`, discloses that XRPL network fees are destroyed by the protocol, and refreshes Mainnet amendment and RLUSD issuer status as read from the live ledger on December 11, 2026. It adds no Mainnet, partnership, or legal claim. A follow-up sync documents the December 2026 security hardening pass (Account & Privacy Settings with a passcode and 2-step verification, mandatory for charity, vendor, and enterprise accounts and not required for donors to give; the zero-knowledge key vault; hybrid post-quantum share wrapping; wallet-signed release keys; per-page CSP and SRI; the Mainnet startup gate; and fail-closed screening), all on Testnet, and the locked delivery-to-release flow, marking which parts are built.

VeriChar is **in development** on XRPL Testnet. The public site does not accept donations. No real donations or Mainnet funds are processed. This paper invents no customers, live traction, partnerships, or Mainnet launch.

**This document is not legal, financial, tax, or investment advice.** A qualified tax attorney must review the final structure before any claim of deductibility on real funds.

---

## Implementation & XRPL Testnet Verification Status (December 5, 2026)

This section records what has been built and verified as of December 5, 2026, grounded in this repository. It does not claim a live giving product, a Mainnet deployment, a legal determination, or any partnership. The public site does not accept donations. No real donations are accepted.
The work is implemented as Testnet helpers, read-only APIs, and automated tests in this repository. `backend/src/config.js` uses one fail-closed `NETWORK` switch: `NETWORK` defaults to `testnet`, rejects unknown values, and refuses `NETWORK=mainnet` unless `MAINNET_ENABLED=true` is also set; the WebSocket URL must be on the active network's allowlist (`assertNetworkUrl`). The four product doors in `backend/src/compliance.js` — accepting donations, marking a charity verified as a product action, issuing tax receipts, and submitting ledger transactions as a product — remain closed in source and return `403 compliance_closed`. Opening one requires an edit to that file after counsel, not an environment variable. While `NETWORK` is `testnet`, every Mainnet API path returns `404 network_unavailable`. No endpoint accepts or returns a signing seed; `POST /v1/networks/testnet/credentials` returns `405`.

### Mainnet readiness checklist

The same 34-gate list (24 Core Goods gates, including the five Goods-scope legal gates added in Wave 5, plus the ten Phase 2 Care Voucher counsel gates added in Wave 4; both December 2026) is documented in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) and served live at `GET /v1/mainnet/readiness` (`backend/src/mainnetReadiness.js`). A finished checklist does not switch anything on.

| Status | Count | Meaning |
|---|---|---|
| Verified | **8** | Seven technical XRPL gates proven by live Testnet tests, plus `live_intake_database_turnstile` verified as production configuration on November 30, 2026 (`GET https://api.verichar.net/v1/monitoring/status` reported `database: ok`, `application_data_key_valid: true`, and `turnstile_secret_key: true`; `verichar.net` serves Turnstile site key `0x4AAAAAAGaifTetgq1SppMC`). That last gate is a configuration check, not a privacy, legal, or security sign-off. |
| Pending sign-off | **26** | Every legal, audit, key-ceremony, penetration-test, incident-response review, sanctions-cadence, privacy, production-monitoring, oracle-partner, and founder-sign-off gate (16 core: the original 11 plus the five Goods-scope legal gates added in Wave 5), plus the ten Phase 2 Care Voucher counsel gates. Code cannot give itself these sign-offs. |
| Ready for Mainnet | **`false`** | Mainnet stays closed until every gate is closed: `config.js` needs `NETWORK=mainnet` plus `MAINNET_ENABLED=true`, `server.js` refuses to start on Mainnet unless this checklist reports ready, and the product doors in `compliance.js` open only through a reviewed source change. |

Verified technical gates: `testnet_e2e_escrow`, `multisig_2of2_disable_master`, `zero_custody_fulfillment`, `deposit_auth_preauth`, `permissionless_escrow_cancel`, `two_tier_vendor_verification`, and `zero_signing_seed_endpoints`.

### On-chain hash-only audit memos

Testnet helpers can attach one optional VeriChar audit memo on supported transactions, using the XRPL `Memos` common field. The memo uses schema version 1: `MemoType` `verichar/<event>`, `MemoFormat` `application/json`, and hex-encoded `MemoData` that carries a code commit hash, a SHA-256 hash of canonical off-chain JSON, the event name, and `v: 1`. Personal data, keys, fulfillments, and preimages are not written on-chain. Events currently used by helpers include `page`, `verification`, `escrow-create`, `escrow-finish`, `escrow-cancel`, `credential-issue`, `credential-accept`, `credential-delete`, `permissioned-domain-set`, `proof`, `signer-list-set`, `account-set`, and `deposit-preauth`. The serialized `Memos` field stays within the 1 KB binary limit documented by xrpl.org.

### Plan v8 release model (design locked December 2026; running on XRPL Testnet)

Plan v8 is the release model VeriChar has adopted. It keeps the v0.9 rule that nobody holds the funds and makes the release path concrete:

1. **One need, one escrow.** Each listed need keeps its own conditional escrow, its own unique, non-zero `DestinationTag` (1 to 4,294,967,295), and its own `CancelAfter`. Gifts are never pooled across needs.
2. **The donor's side makes the condition.** When the donor prepares a gift, the donor's own browser creates a random 32-byte preimage and its PREIMAGE-SHA-256 `Condition`, and seals the fulfillment automatically into the vault. VeriChar never generates, receives, or stores a preimage, fulfillment, sealing key, or readable key share.
3. **What the vault is.** The vault is an off-ledger cryptographic fulfillment vault, made of data, not money: the sealed AES-256-GCM fulfillment envelope plus the two encrypted halves of its sealing key (a 2-of-2 split). It is never a wallet and never holds funds, and it opens only when both halves are combined. Its public, encrypted parts are published as the gift's **release kit** (`GET /v1/custody/release-kits/{condition}`): the condition, the sealed envelope, the two encrypted shares, and later the re-locked charity half. It is not an XRP Ledger vault: it has nothing to do with the `SingleAssetVault` amendment (XLS-65), which is not enabled on Mainnet. The account-bound zero-knowledge key vault described below is a separate thing that protects a party's own release key on its device; neither is a ledger object.
4. **2-of-2 key split.** One share is encrypted to the vendor's registered release key. The other is encrypted to the charity's release key, kept encrypted in the charity's account vault and opened with a passkey (Face ID, fingerprint or device PIN) or the Vault Recovery Kit, so charity staff never handle crypto or raw keys and the key works on any device or the web. Both keys must be signed by the party's XRPL wallet, and the donor's browser checks those signatures before it encrypts anything. When a key also carries an ML-KEM-768 public key, its share is wrapped with hybrid ML-KEM-768 + P-256 ECDH; Mainnet requires hybrid keys for both parties.
5. **The donor locks the gift.** The donor signs `EscrowCreate` from their own wallet: `Destination` is the need's vendor, with the need's `DestinationTag`, the exact amount, the vault's `Condition`, and `CancelAfter`.
6. **Vendor delivers, charity confirms.** The vendor submits signed delivery proof and metadata (SHA-256 fingerprints of the itemized invoice and delivery records; the files never leave the vendor). The charity confirms receipt on its verified device.
7. **Release from the vendor's account vault.** After the charity confirms delivery, it unlocks its device and its browser re-locks the charity share to the vendor's key, posting only ciphertext. On the vendor page, "Release now", after one unlock of their account vault with a passkey (fingerprint or Face ID) or the Vault Recovery Kit, the vendor's browser recovers the fulfillment from its own share plus the charity half, checks it against the on-ledger `Condition` and the gift's terms, and submits `EscrowFinish` signed by the vendor's own wallet, which pays the network fee. The ledger settles the XRP directly to the vendor. VeriChar's server never sees the fulfillment and has no code path that signs or submits `EscrowFinish`. On the XRP Ledger an escrow does not finish by itself: some account must submit `EscrowFinish` with the correct fulfillment. The legacy `oracle:auto-release` engine, which reads a key file, is kept only for vendor keys registered earlier. No release gives VeriChar any ability to release or redirect funds.
8. **Refund backstop.** If delivery is not confirmed before `CancelAfter`, anyone (the donor, a sweeper, or VeriChar) can submit `EscrowCancel`, and the XRP can only return to the donor.
9. **No release-condition pool, ever.** Conditions are never made in advance, stocked, or handed out by VeriChar or anyone else.

**Status.** Plan v8 runs on XRPL Testnet in this repository: the donor-device release kit, per-need vendor and charity account-vault release keys, the charity re-lock in the Charity Portal, and the vendor's release from the vendor page. Migration `009_donor_side_release_conditions.sql` permanently drops the Stage 5 condition pool table, and its `/v1/custody/conditions` routes are gone. It is not a live product: the release rule book is a draft that is not in force, automatic delivery checking (`oracle.js`) is a fail-closed stub, and Mainnet stays closed behind the `NETWORK` switch and the `server.js` Mainnet startup gate. Counsel should confirm the FinCEN and digital-asset (DACPA) posture, including that VeriChar serves the SRI-pinned release-kit script and the registered public keys.

**Later Testnet additions (December 2026).** These add guardrails around the Plan v8 flow and do not change it. An XRPL escrow's `CancelAfter` cannot be changed, so a gift that needs more time can be rolled over: `POST /v1/donor/gifts/:id/rollover` prepares an unsigned replacement `EscrowCreate` with a later `CancelAfter`, the same destination, destination tag, and amount, and a fresh condition, which the donor signs in their own wallet. Until the original escrow expires, both are locked (a temporary 2× lockup); after its `CancelAfter`, the original XRP returns to the donor, and once the replacement is linked the original release kit is superseded so both escrows cannot be finished. A charity can choose one of five shipping tiers for a need (`same_day_local`, `domestic_express`, `freight_pallet`, `crew_dispatch`, `international_customs`), snapshotted on the gift and escrow; a vendor can flag a shipped order as delayed in transit, and a shipped, unconfirmed gift that is delayed or within 48 hours of `CancelAfter` raises a rollover prompt for the donor. A recipient credential must be accepted, and with the default tier the credential must have at least 120 hours left when the escrow is created. The release-kit library can also seal extra copies of a party's share to backup-officer keys, each bound by a party's signed statement; the donor routes do not store those backup shares.

### December 2026 security hardening (XRPL Testnet)

The December 2026 hardening pass adds the following on Testnet, covered by offline tests. None of it is a security audit or legal sign-off.

- **Account & Privacy Settings** (`/account`, `/v1/account/*`): wallet sign-in, a passcode, and a second factor (authenticator app, email code, or SMS code, plus single-use recovery codes). These are mandatory for charity, vendor, and enterprise accounts. Donor giving stays frictionless: a donor needs no account, passcode, or 2-step verification to give. The code enforces a full session on charity and vendor key registration and the charity-half step; enterprise routes are not gated yet.
- **Zero-knowledge key vault:** the passcode is stretched in the browser (PBKDF2-SHA-256, 600,000 iterations, then HKDF-SHA-256) into a vault key that never leaves the device and a verifier that VeriChar stores only as a scrypt hash. The vault is AES-256-GCM, and passkeys (WebAuthn PRF, user verification required) can also open it. VeriChar never receives the passcode, a private key, the PRF output, or biometric data (Illinois BIPA, 740 ILCS 14; counsel review pending).
- **Hybrid post-quantum share wrapping:** a release key may carry an ML-KEM-768 public key (NIST FIPS 203) next to its P-256 key. Then its share is wrapped with both, so breaking either one alone reveals nothing. The ledger side is unchanged. XRPL wallet signatures (secp256k1/Ed25519, including Xaman) still use classical cryptography for everyone on XRPL today, and VeriChar will adopt Ripple's post-quantum signature upgrades when they ship.
- **Wallet-signed release keys** checked in the donor's browser, **per-page Content-Security-Policy with script hashes and Subresource Integrity**, a **Mainnet startup gate** (`server.js` refuses to start on Mainnet unless every readiness gate reports ready, account security is on, and rate limiting is on), and a **fail-closed screening gate** (stale or missing OFAC or IRS data, or an OFAC address match, blocks a gift start and the charity-half step).

**Locked delivery-to-release flow (Plan v8, Brianne, December 2026) and what this release candidate (Plan v8 post-quantum branches merged) implements on Testnet.**

| Step | Locked design | Implemented in this release candidate (Testnet) |
|---|---|---|
| Consent | Vendors and charities explicitly consent to capture of GPS / location and photo metadata for delivery verification. That data stays strictly private and is never exposed publicly, to protect sensitive locations such as domestic violence shelters. | **Built (Testnet).** The vendor page (`/vendor`) and the charity page (`/charity`) each show a required consent checkbox (consent version `verichar/location-photo-consent/v1`) before any location is read. The API refuses a proof or confirmation without consent, a GPS fix, and the photo-metadata fingerprint (`400 location_consent_required`, `gps_required`, `photo_metadata_required`). The GPS fix and photo-metadata fingerprint are sealed with AES-256-GCM in a private table (migration 014), never placed in the proof bundle, a statement, a memo, or the ledger, and never shown on public, donor, or shelter pages. |
| Vendor drop-off | The vendor drops off the goods, takes a photo, and captures the photo with GPS, timestamp, and metadata. | **Built (Testnet).** At drop-off the vendor takes a live photo with the device camera (`capture="environment"`) and the page reads the live browser location (coordinates, accuracy, time). The photo and files stay on the vendor's device: the signed proof carries SHA-256 fingerprints, and the API receives the consent, the GPS fix, and a SHA-256 fingerprint of the photo's metadata (file fingerprint, type, size, last-modified time, image size), sealed in the private record. Only `/vendor` and `/charity` are allowed camera and geolocation by `Permissions-Policy`, and only while the page is in use. |
| Charity notification and review | The charity receives a notification and reviews the delivery. | **Partly built.** The charity reviews pending proofs in the Charity Portal (`GET /v1/charity/deliveries`). No push, email, or SMS notification is sent. |
| Confirm and authenticate | The charity slides a green confirmation bar, then authenticates with fingerprint / Face ID or its account passcode right before signing. | **Built (Testnet), offline-tested.** After consent, its own live location check, and a live photo of what arrived (only its metadata fingerprint is sent), the charity drags a green confirmation slider on the charity page (`role="slider"`, usable by touch, mouse, or keyboard). Reaching the end always asks for Face ID / fingerprint (passkey) or the account passcode right before signing. The API refuses the confirmation and the charity-half hand-off with `403 step_up_required` unless the passcode or a 2-step code was checked within the last 5 minutes (when `ACCOUNT_SECURITY_ENFORCED=true`, always on Mainnet). The charity still signs with its linked wallet in Xaman. A live browser pass still needs to confirm real passkeys and wallets. |
| Unlock share and release | Confirming unlocks the charity's zero-knowledge vault share and triggers the automatic `EscrowFinish` release. | **Built (Testnet), offline-tested.** The charity and vendor pages register hybrid ML-KEM-768 + P-256 keys held in the account-bound zero-knowledge vault (`mlKemPublicKey`, `keyProtection: 'zk_vault'`, wallet-signed through Xaman). After the step-up, the charity's browser opens its vault share and re-locks the charity half to the vendor's key (R35), and the vendor page ("Release now", after one account-vault unlock) or, for keys registered earlier, the legacy engine (`npm run oracle:auto-release`) submits `EscrowFinish` from the vendor's wallet. Gifts locked earlier to a legacy device key can still be released on that device. VeriChar never submits `EscrowFinish`. |

Settled for storage and consent: the GPS fix and photo-metadata fingerprint live only in a private AES-256-GCM record on VeriChar's server, and the consent version and time are kept as the consent record. Still open: how long the private location records are kept (no retention or deletion period is set yet), and counsel review of the consent, privacy, and terms wording, which is still a draft.

### 2-of-2 multisig and zero-custody fulfillment sealing (Testnet helper)

This is a Testnet helper from the earlier release-account model. Under Plan v8, the two key halves go to the vendor and to the charity's verified device instead of to two release-account signers (see above).

A release account can set a `SignerListSet` naming two independent signer keys (weight 1 each, `SignerQuorum` 2) and then disable its master key (`AccountSet` `asfDisableMaster`). After that, only both signers together can authorize a transaction from that account. The escrow fulfillment is sealed with AES-256-GCM (a random 12-byte IV, with AAD bound to the escrow owner, `offerSequence`, condition, and envelope version) and the 32-byte sealing key is split into 2-of-2 shares over GF(256). One share reveals nothing. A recovered fulfillment is checked against the on-chain `Condition` before use. A live Testnet test ran `SignerListSet`, a donor `EscrowCreate`, and a multi-signed `EscrowFinish`, and confirmed that a signature from only one signer is rejected (`tefBAD_QUORUM`). Honest limit: on XRPL anyone who holds the fulfillment may submit `EscrowFinish`; the multi-signature is a public record that both signers approved the release, not a ledger-level lock on the escrow itself. VeriChar does not hold funds, keys, or fulfillments, and does not co-sign.

### Automated XLS-70 credential issue and revoke, backed by public registries

An off-chain check reads official snapshots of the IRS Exempt Organizations Business Master File, IRS Publication 78, the IRS Automatic Revocation of Exemption list, and OFAC's SDN files (`SDN.CSV`, `ALT.CSV`, and `SDN_COMMENTS.CSV`; the comments file is required because OFAC can overflow listed XRP addresses out of the truncated Remarks field). The check fails closed: a missing dataset, an EO BMF miss or a non-`03` subsection, a Publication 78 miss, an active automatic revocation, or an OFAC name, alias, or listed XRP address match makes the organization ineligible. Each snapshot is SHA-256 hashed so the decision can be reproduced; only hashes and reason codes are suitable for an audit memo. `credentialLifecycle.js` then reads the XLS-70 `Credential` entry from one validated ledger and issues (`CredentialCreate`, default 31-day and maximum 90-day Ripple-epoch expiration), leaves it unchanged, or revokes it (`CredentialDelete`). The subject accepts with `CredentialAccept`. A live Testnet test ran issue, accept, no-op, and automatic revocation. Honest limit: the credential is VeriChar's attestation about a dated public snapshot. It is not an IRS determination and it is not a legal sanctions clearance.

### DepositAuth, Permissioned Domain gating, permissionless `EscrowCancel`, and wallet-ownership proof

A recipient can enable `DepositAuth` and preauthorize XLS-70 credentials with `DepositPreauth` (`AuthorizeCredentials` / `UnauthorizeCredentials`), so only credentialed senders can pay in. A Permissioned Domain plus `Credential` membership check is read from a single validated ledger, matching xrpld's `accountInDomain` rule. Expired donor escrows can be found on that same validated ledger and cancelled with `EscrowCancel`; any third party may submit the cancel, and the exact escrowed XRP returns to the donor. Wallet-ownership proof is an off-ledger, time-limited challenge bound to a classic XRPL address, a 9-digit EIN, a relying domain, and a one-time nonce; the wallet signs the exact bytes, and the verifier checks that the public key derives to that address and that the signature is valid. Only hashes are retained. A live Testnet test showed an uncredentialed Payment rejected (`tecNO_PERMISSION`), a credentialed Payment succeeding, and an independent sweeper cancelling an expired escrow and returning the exact amount to the donor.

### Two-tier vendor verification

Every gift is a conditional escrow the donor creates from their own wallet, payable to the vendor. The XRP stays locked until delivery is proven. If no proof arrives before `CancelAfter`, the XRP returns to the donor.

- **Tier 1, large vendors (`oracle_integrated`).** Tier 1 uses a signed fulfillment attestation and delivery confirmation. Release follows VeriChar's own oracle: the vendor proves delivery and the charity confirms it. Neither is VeriChar. They contain only a hash of the order reference, never customer details.
- **Tier 2, small vendors (`proof_of_delivery`).** The vendor hashes its delivery evidence on its own device and signs the list of hashes with its XRPL wallet. The receiving charity, or an independent verifier, countersigns to confirm arrival. Raw files never leave the vendor; only hashes are checked or recorded.

In both tiers, each statement is tied to one escrow, expires within 24 hours, and cannot be reused. When every check passes, VeriChar prepares an unsigned `EscrowFinish` that carries a hash-only audit memo. VeriChar never signs it and never holds the fulfillment. A live Testnet test ran `EscrowCreate`, Tier 2 verification, and `EscrowFinish` with a `verichar/vendor-pod-verified` memo (`backend/tests/vendorVerification_test.js`). Honest limit: a valid signature proves who signed what. It does not prove that the signer told the truth. That is why two independent parties are required in each tier.

### Multi-currency donation rails (Testnet; live giving closed)

Donors can start from a card, bank account, BTC, ETH, SOL, USDC, an XRPL token such as RLUSD, or XRP, without VeriChar ever holding money or keys. The only parties in the money path are the donor, the on-ramp the donor chose (for a fiat leg), the XRP Ledger, and the vendor. VeriChar is software that prepares unsigned requests and reads the public ledger. Details: [`DONATION_RAILS.md`](DONATION_RAILS.md), `backend/src/donationRails.js`.

```
Card / bank / BTC / ETH / SOL / USDC          XRPL tokens already held (RLUSD, USD, EUR, ...)
            |                                              |
            v                                              |
  On-ramp (MoonPay, Coinbase Onramp)                       |
  delivers XRP to the DONOR'S OWN address                  |
            |                                              |
            +-------------------> Donor's own Xaman / XRPL wallet <---+
                                          |
              (optional) donor-signed cross-currency Payment to self,
              Paths from ripple_path_find, bounded by SendMax / DeliverMin
                                          |
                                          v
              Donor signs a conditional EscrowCreate (XRP) in Xaman,
              Destination = verified vendor, mandatory CancelAfter
```

- `GET /v1/donation-rails` returns the catalog: wallet, on-ramp adapters, path-finding rules, escrow-asset status, and guardrails.
- `POST /v1/networks/testnet/xaman/escrow-payload` builds the body for Xaman's Platform API: an unsigned `EscrowCreate` (`Account` = donor, `Destination` = vendor, mandatory `DestinationTag` from 1 to 4,294,967,295, PREIMAGE-SHA-256 `Condition`, mandatory `CancelAfter`, optional hash-only memo). It has no `Fee`, `Sequence`, signature, or `Fulfillment`. `options.submit` is `true` so Xaman submits after the donor signs; VeriChar never submits. `force_network` is `TESTNET`. Any seed, secret, private key, mnemonic, preimage, fulfillment, or API secret field is rejected with `400 secret_fields_not_accepted`. VeriChar-controlled addresses can never own or receive a donor escrow. When `XAMAN_API_KEY` is not configured, the route reports `xaman_api_status: "adapter_ready_unconfigured"` and posts nothing to Xaman; on the live Testnet deployment, Xaman signing is active.
- MoonPay and Coinbase Onramp adapters describe a funding step that may deliver XRP only to the donor's own address. They reject a different address, a destination tag, and any VeriChar-controlled address. Without partner keys the status is `adapter_ready_unconfigured`; with a key it is `adapter_configured_pending_launch` and `live_checkout` stays `false`. **No partnership with MoonPay, Coinbase, or Xaman is claimed.** Ripple Payments / ODL is **not integrated**; VeriChar is not a Ripple Payments customer or partner.
- `buildPathFindRequest` / `fetchTestnetPathQuote` build and, on Testnet, run a read-only `ripple_path_find` from a donor-held token to XRP in the donor's own wallet. `summarizeBridgeQuote` turns the result into an unsigned self-Payment with `SendMax` (and optional `DeliverMin`) and slippage capped at 5%. The donor signs that Payment. It either delivers within its bounds in one validated ledger transaction or fails.
- A live Testnet suite (`backend/tests/donationRails_test.js`) issues USD to a donor, posts a USD/XRP offer, finds a USD→XRP path, checks `delivered_amount` on the slippage-bounded self-Payment, and has the donor sign the exact `txjson` from `buildXamanEscrowPayload`. The escrow is read back with `ledger_entry` and finished to the vendor with the fulfillment. Test keys stand in for the donor's Xaman wallet. VeriChar code signs nothing. On December 18, 2026, VeriChar completed its first live end-to-end XRPL Testnet escrow signed from the Xaman mobile app (`EscrowCreate` `CA82AB16545311A2ECAD43A2ACA3D9336868E4D14D8EFF3BC0ABCB5F1FF92448` and `EscrowFinish` `9A2C3911B5A5FD9EE10C5B49B8C4E673C8AA3BECFF4F0B5DC2B14948F9AE1D87`), releasing 2 Testnet XRP to the Testnet vendor via the hybrid P-256 + ML-KEM-768 split-key flow with zero VeriChar custody.
- `POST /v1/networks/mainnet/xaman/escrow-payload` returns `404 network_unavailable` while `NETWORK` is `testnet`. `POST /v1/donations` remains `403 compliance_closed`.

### Mainnet security hardening, operational monitoring, and audit packets

These are readiness preparations. None of them is a completed audit, penetration test, legal opinion, or live Mainnet deployment.

- **API hardening** (`backend/src/securityHeaders.js`): production security headers on every response, a per-IP sliding-window rate limiter (`429 rate_limited`), and a JSON depth cap (`400 invalid_json_depth`, max depth 12). Request bodies over 16 KiB are refused.
- **OFAC SDN sync** (`backend/src/ofacDatasetSync.js`): downloads official U.S. Treasury SDN XML/CSV exports over https from Treasury hosts only, records SHA-256 provenance of the exact bytes, and pins allowed GovCloud redirect targets for the Sanctions List Service. The re-screening runner (`backend/src/scheduledScreening.js`) is report-only. The Render Cron Job command is written down in [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md) but is not created yet. IRS and SAM.gov downloads are automated (`npm run registry:sync`, `npm run sam:sync` with `SAM_GOV_API_KEY`), but the scheduled job that runs them is not created yet, and counsel has not reviewed the cadence. The `sanctions_screening` gate stays pending.
- **Operational monitors** (`backend/src/monitoring.js`): live health probes at `GET /v1/monitoring/status` (booleans only; secrets are never returned). An escrow-expiry watchdog (`evaluateEscrowExpiries`), an oracle-liveness and signer-list drift check (`evaluateOracleAccountHealth`), and a secret-free alert payload (`buildAlertPayload`) are built and tested on live Testnet, with CLI `npm run monitor:watch`. No external uptime monitor, scheduled watch job, alert routing, or on-call owner is in place yet. The `production_monitoring` gate stays pending.
- **External sign-off packets** (drafted, not reviewed, and not a sign-off by themselves): [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md), [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md), [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md), [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md), and [`LEGAL_AND_AUDIT_BRIEFING.md`](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_AND_AUDIT_BRIEFING.md). A Privacy Policy and Terms of Use are published at [verichar.net/privacy](https://verichar.net/privacy) and [verichar.net/terms](https://verichar.net/terms) and are marked draft, pending legal review. No independent security audit, penetration test, witnessed key ceremony, tabletop exercise, or counsel review has been started or is claimed.

### Corporate & Enterprise Analytics Portal

The Corporate & Enterprise Analytics Portal is live at [https://verichar.net/enterprise](https://verichar.net/enterprise). It is the paid SaaS surface around the free giving network: audit-ready CSR / ESG reporting views, giving-policy rules, an auditable charity chooser, IRS and compliance views, and exportable JSON / CSV proof bundles. It is **not** legal or tax advice, and VeriChar does not file returns. Giving is not live, so the portal does not invent customers, bookings, or revenue figures. Sandbox data is fictional and labeled. Mainnet grants are disabled until every readiness gate is signed off.

Six tabs: Executive Overview, Giving Rules, Charity Chooser, IRS & Compliance, Data Explorer, and Sources & Method.

Three data modes: **Live Testnet API**, **Interactive Sandbox**, and **Import JSON / CSV** (analyzed in the browser; nothing is uploaded to VeriChar).

Read-only and stateless APIs:

- `GET /v1/enterprise/portal-config` — schema, policy rules, and guardrails
- `GET /v1/enterprise/analytics-schema` — report line schema
- `POST /v1/enterprise/policy/validate` — validates a giving policy and returns a SHA-256 over canonical JSON
- `POST /v1/enterprise/charity-matcher` — auditable matcher

`POST /v1/enterprise/policy/validate` and `POST /v1/enterprise/charity-matcher` store nothing, sign nothing, submit nothing, and refuse any seed, secret, or private-key field. Employee matching remains a roadmap item.

### Architectural Statement

The short public statement of protocol-enforced settlement is published at [https://verichar.net/ARCHITECTURAL_STATEMENT.md](https://verichar.net/ARCHITECTURAL_STATEMENT.md). In brief: conventional charitable infrastructure needs custodial licensing and manual reconciliation because an operator sits in the middle holding third-party funds. VeriChar replaces custodial discretion with protocol-level enforcement on the XRP Ledger — native conditional escrow, zero-custody fulfillment sealing and 2-of-2 multi-signature governance, permissioned deposit gating, deterministic `EscrowFinish` to the vendor (or permissionless `EscrowCancel` back to the donor), cross-currency path-finding the donor signs, and hash-only on-chain memos. The stack is open-source at [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net).

**You don't have to trust us—the XRP Ledger enforces every release, and VeriChar never holds the funds. Proof over promises.**

### What is still not live

The public giving flow does not accept donations yet. Waitlist and organization application intake is configured in production (encrypted Postgres and Cloudflare Turnstile), but it does not accept donations. Separately, the Testnet donor page can create a Xaman sign request for a donor's own `EscrowCreate` (Testnet XRP has no value); the donor signs in Xaman and Xaman submits from the donor's app. VeriChar never signs or submits. The Privacy Policy and Terms of Use pages are published as drafts pending legal review. Reviewer "verified" status is an internal review decision, not an IRS certification. The API does not accept donations, issue tax receipts, or take signing seeds. Mainnet remains unavailable. Token escrow is not implemented. No vendor, on-ramp, oracle, or institutional partnership is claimed. Open design questions — including charity device-key recovery, dispute and return handling, issued-token escrow once the issuer flag allows it, minimum gift size, and tax-counsel review — remain listed in the appendix.

---

## 1. Executive summary

Charitable giving still runs on trust that is hard to verify. Money moves first. Proof comes later — if at all.

**VeriChar** is infrastructure and software for charitable giving on the XRP Ledger. It is not a custodian, a wallet holder, or a co-signer. The goal is the **gold standard** — the BBB of giving: strict, transparent, cheap to use, easy to integrate, and designed for compliance without abandoning pure intent.

The code exists to eliminate unverifiable charity flows.  
Proof before payment. Encoded integrity.

The XRP Ledger makes this practical: deep liquidity, instant settlement, energy-efficient consensus, and fees of fractions of a penny on the dollar.

**Core rules (non-negotiable)**

- Proof comes **before** payment.
- Dual verification required: **itemized merchant invoice** (or vendor order and delivery data) and **proof of delivery**.
- Funds release **directly to the vendor**.
- The charity does **not** receive, hold, or spend the funds.
- VeriChar does **not** hold funds, private keys, release keys, or fulfillments, and does **not** co-sign.
- Nobody holds the funds. The ledger locks them until proof is met or the escrow expires.
- Every settlement step is recorded on a **public ledger**.
- No opacity. No ambiguity. No unverifiable release.

**Architecture direction (v0.9 control model, with the Plan v8 release path)**

A donor chooses a specific need listed by a verified 501(c)(3) — cases of water, cat food for a shelter, a program supply order from a named vendor (e.g., Walmart). From their own wallet, the donor creates a native XRPL **conditional escrow** payable to that vendor. The ledger itself locks the funds. There is no custodian.

A **two-party release path** (Plan v8) unlocks them. The vendor submits signed delivery proof and metadata, and the charity confirms receipt on its verified device; neither party is VeriChar. The fulfillment that opens the escrow is created on the donor's side and sealed automatically into the vault, with one encrypted key half held by the vendor and the other bound to the charity's device. When both are verified and the charity's browser has re-locked its half to the vendor's key, the vendor's own release engine automatically submits `EscrowFinish` from the vendor's wallet, and funds move directly to the vendor. If confirmation never arrives, the required `CancelAfter` date lets anyone submit `EscrowCancel`, which returns the funds to the donor.

The donor, the vendor, and the ledger are the only parties in the money path. VeriChar is the software that makes that path usable.

**Who pays nothing on core giving flows**

Donors, charities, and vendors pay **$0** in platform settlement fees. Network fees on the XRP Ledger remain fractions of a penny.

**How the platform is funded**

1. Donations to VeriChar itself (trackable as the system matures).
2. Enterprise SaaS — the Corporate & Enterprise Analytics Portal — for audit-ready CSR / ESG reporting and related tooling. The portal is built and exercised on Testnet. Giving is not live, and this paper does not invent customers, bookings, or revenue figures.

---

## 2. The problem

Four structural failures persist in conventional giving:

1. **Opacity** — donations pool into general funds; individual dollars are hard to trace.
2. **Diversion risk** — money moves before evidence exists.
3. **Burden of proof** — honest organizations still assemble evidence after the fact.
4. **Trust gap** — donors must rely on reputation and reports instead of verifiable release conditions.

VeriChar inverts the sequence: lock first, prove, then release. Because nobody holds the funds in between, a charity cannot black-box the money, and VeriChar cannot either.

---

## 3. The VeriChar approach

### Intended flow

1. A verified 501(c)(3) lists a **specific, itemized organizational or program need**, with a named vendor and price — for example, cases of water or cat food for a shelter.
2. The donor, from **their own wallet**, creates a native XRPL **conditional escrow** payable to that vendor, with the need's own `DestinationTag`, a PREIMAGE-SHA-256 condition created on the donor's side (its fulfillment is sealed automatically into the vault), and a mandatory `CancelAfter` expiry. Donors who start in another currency convert into XRP in their own wallet first (see donation rails above), until issued-token escrow is implemented and permitted.
3. The vendor delivers and submits signed delivery proof and metadata (SHA-256 fingerprints of the itemized invoice and delivery records, for example carrier tracking). The charity confirms receipt on its verified device. **Neither party is VeriChar**, and both are required.
4. When the vendor's proof and the charity's confirmation are both verified, the charity's browser re-locks its half to the vendor's key, and the vendor's own release engine automatically recovers the fulfillment and submits **EscrowFinish** from the vendor's wallet; the ledger releases funds **directly to the vendor**.
5. If delivery is not confirmed before `CancelAfter`, anyone can then submit `EscrowCancel`, and the funds return to the donor. The donor never has to trust VeriChar or the charity to send them back.

### Nobody holds the funds

- The XRP Ledger replaces a third-party escrow holder. Funds are locked by the ledger itself.
- VeriChar never holds the funds, never holds private keys or release keys, never holds the escrow fulfillment, and never co-signs any account.
- The charity never takes intermediate custody of spendable cash.
- On a conditional escrow, anyone can submit EscrowFinish, but only by supplying the correct fulfillment. In this design, the fulfillment stays sealed in the vault until the vendor's delivery proof and the charity's confirmation are both verified, and is then recovered only on the vendor's machine; VeriChar never holds it.
- The XRP Ledger requires `CancelAfter` on a conditional escrow when `FinishAfter` is omitted ([EscrowCreate](https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate)). VeriChar requires `CancelAfter` on every escrow by design, so if delivery is never confirmed, a permissionless `EscrowCancel` returns the funds directly to the donor.

This is the structural change introduced in v0.9 and carried forward here. It keeps pure intent and makes the "we are just infrastructure" position match the actual control model.

### Building blocks

**Verified charities** — EIN (or equivalent) check + identity binding. Listed organizations are verified 501(c)(3)s.  
**Itemized needs** — specific goods or services with a named vendor and price, framed as organizational or program needs.  
**Conditional escrow** — PREIMAGE-SHA-256 (the only supported crypto-condition type on XRPL), created by the donor, with mandatory expiry (`CancelAfter`).  
**Two-party release** — the vendor's signed delivery proof and the charity's confirmation on its verified device; both required, neither is VeriChar.  
**Vault** — an off-ledger cryptographic fulfillment vault: the sealed fulfillment envelope plus its two encrypted key halves (vendor, charity), published as the gift's release kit. It holds data, never funds, and is not an XRPL `SingleAssetVault` (XLS-65). No release-condition pool, ever.  
**Direct vendor settlement** — charity does not take intermediate custody of spendable cash.  
**Infrastructure only** — VeriChar is software. It does not stand in the money path.

---

## 4. System architecture

### Ledger layer (XRPL)

- Native **EscrowCreate / EscrowFinish / EscrowCancel**.
- Conditional escrows with PREIMAGE-SHA-256 crypto-conditions.
- Public, validated ledger records for every material step.
- Instant settlement, native escrow (no custom custody contract), energy-efficient consensus, and fees of fractions of a penny.

Key references (xrpl.org):
- Escrow concepts and conditional escrow tutorials
- EscrowCreate / EscrowFinish / EscrowCancel transaction references
- Mainnet amendment status, read from the live Mainnet `Amendments` ledger entry on December 11, 2026 (rippled 3.4.1): enabled: `TokenEscrow` (XLS-85, February 12, 2026) and `fixTokenEscrowV1`, `Credentials` (XLS-70, September 2025), `PermissionedDomains` (February 2026), `PermissionDelegationV1_1`, `PriceOracle`, `DynamicNFT`, `XRPFees`, `fixPreviousTxnID`, `fixEmptyDID`, and `BatchV1_1` with `fixBatchV1_2` (the original `Batch` amendment is not enabled; `BatchV1_1` is its enabled successor). Not enabled: `SingleAssetVault` (XLS-65), `Sponsor`, `LendingProtocol`, `SmartEscrow`, and `fixCleanup3_5_0` ([Known Amendments](https://xrpl.org/resources/known-amendments))
- Future Smart Escrows (XLS-0100) noted but not assumed; `SmartEscrow` is not enabled on Mainnet

### Control model

1. The donor, from their own wallet, submits EscrowCreate for a specific listed need, with the vendor as destination, the need's own `DestinationTag`, a `Condition` created on the donor's side, and a mandatory `CancelAfter`.
2. The ledger locks the funds. No party — not VeriChar, not the charity, not the vendor — can spend them until the condition is met or the escrow expires.
3. The vendor submits signed delivery proof and metadata, and the charity confirms receipt on its verified device. Neither is VeriChar.
4. Only if both are verified does the charity re-lock its half to the vendor's key; the vendor's release engine then recovers the fulfillment and submits `EscrowFinish` from the vendor's wallet, so funds move to the vendor. VeriChar cannot unilaterally finish the escrow or redirect funds. After `CancelAfter`, anyone, including the donor or VeriChar, can submit a permissionless `EscrowCancel`, which can only return the funds to the donor.
5. If the vendor's proof and the charity's confirmation do not both arrive, funds are not released. After `CancelAfter`, they can only return to the donor.

### Reserves and fees

Each open escrow counts as one object toward the **sender's** owner reserve. The donor, as sender, has 0.2 XRP of owner reserve locked for every open escrow (on top of the account's 1 XRP base reserve) until it is finished or canceled. On Mainnet the current figures are 1 XRP base reserve + 0.2 XRP per owned object, subject to validator fee voting ([Reserves](https://xrpl.org/docs/concepts/accounts/reserves); a live Mainnet `server_info` read on December 11, 2026 returned `reserve_base_xrp: 1` and `reserve_inc_xrp: 0.2`).

An `EscrowFinish` that carries a fulfillment costs at least 330 drops plus 10 drops per 16 bytes of fulfillment ([Transaction Cost](https://xrpl.org/docs/concepts/transactions/transaction-cost): 10 drops × (33 + fulfillment size in bytes ÷ 16, rounded down), scaled if validators change the reference fee; condition bytes are not counted). A 32-byte preimage gives a 36-byte fulfillment, so about 350 drops. These network costs, plus the owner reserve, set a practical **minimum gift size**. Fees remain fractions of a penny; the reserve, not the transaction fee, is what matters for small gifts.

**Network fees go to no one.** Every XRPL transaction destroys a small amount of XRP as its transaction cost: the 10-drop reference cost for most transactions, and about 350 drops for a conditional `EscrowFinish`. xrpl.org: "The transaction cost is not paid to any party: the XRP is irrevocably destroyed" ([Transaction Cost](https://xrpl.org/docs/concepts/transactions/transaction-cost)). It is not paid to VeriChar. The account that submits each transaction pays its cost, and VeriChar charges no platform fee.

### Verification layer

Application-level dual check: the vendor's signed delivery proof and metadata (itemized invoice and delivery evidence, as SHA-256 fingerprints) and the charity's confirmation on its verified device. Only when both are verified does the vault open and `EscrowFinish` go out automatically. The public product is not live yet; the escrow flow has passed Testnet.

### Application layer

Donor experience, charity need-listing portal, waitlist intake, and the Corporate & Enterprise Analytics Portal. VeriChar's software can display status, package evidence, help a donor construct an unsigned escrow transaction, and help a corporation model giving rules and export proof bundles. It cannot sign, release, or cancel on anyone's behalf. The public giving experience stays closed until productized settlement is ready.

### Token / RLUSD path

**TokenEscrow (XLS-85)** is enabled on XRPL Mainnet as of February 12, 2026 (confirmed enabled in the live Mainnet `Amendments` ledger entry on December 11, 2026; see [Known Amendments](https://xrpl.org/resources/known-amendments)). It lets trust-line tokens and MPTs be escrowed, but only if the issuer has Allow Trust Line Locking on (trust-line tokens) or Can Escrow plus Can Transfer (MPTs). The issuer can turn the trust-line flag off later, and authorization and deep-freeze rules apply.

Ripple's official RLUSD issuer on Mainnet is `rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De` ([Ripple docs](https://docs.ripple.com/products/stablecoin/overview/token-addresses)). As of December 11, 2026 (validated Mainnet ledger 108,929,303), that account's `allowTrustLineLocking` flag is **`false`** (`Flags` `0x819A0000`), so RLUSD IOUs cannot be locked in an Escrow object today. That is why VeriChar's current flow converts a donor-held token into XRP in the donor's own wallet, then locks **native XRP** in a conditional escrow. Once the issuer enables the flag, and after VeriChar implements issuer-flag checks and tests, the gift itself can stay in RLUSD and avoid XRP price moves during the lock.

**VeriChar has not implemented token escrow yet.** Optional RLUSD (or similar) escrows remain the intended path for a stable gift amount, on the same ledger with the same release rules, when those conditions are met.

---

## 5. Business model

**Free for the giving network** — donors, charities, vendors: no platform settlement take-rate.

One set of rules solves the same problem from every angle: a gift stays locked in the donor's own conditional escrow until delivery is confirmed, then it pays the vendor directly. VeriChar never holds the funds, the keys, or the fulfillment.

- **Donors · 0% fee.** Give in any currency. A donor does not need to hold XRP, and VeriChar never takes custody. The ledger record shows that the goods or services were delivered — or, if confirmation never arrives, anyone can cancel the expired escrow and the funds return to the donor.
- **Charities · 0% fee.** Verified needs are funded directly at the named vendor. Charities never hold the donated cash.
- **Vendors · 0% fee.** Payment is locked in escrow, payable only to the vendor, before shipment. After `EscrowFinish`, there is no card-style chargeback.
- **Corporations, CEOs, and ESG teams.** Corporate giving can be publicly auditable: transaction hashes, hash-only verification records, and structured exports suitable for board and auditor review. This is not legal or tax advice, and VeriChar does not file returns.

**Revenue**

- Enterprise SaaS: the Corporate & Enterprise Analytics Portal for audit-ready CSR / ESG reporting, credential audit trails, compliance workflows, and structured exports. The report schema and portal are built and exercised on Testnet. Giving is not live, and VeriChar will not invent customers, bookings, or revenue figures.
- Donations to VeriChar (platform support, trackable over time).
- Yield for Good and further institutional tooling remain roadmap items. Yield for Good would turn on only after the XRPL Lending Protocol has a proven safety record and after independent audit and legal sign-off. Lending carries real risk, including loss of principal. VeriChar promises no yield.

**Rejected**

- Default percentage fees on vendor payouts.
- Opaque pooling of donor funds inside VeriChar.
- Any design in which VeriChar holds funds, keys, or fulfillments.

**Savings framing (illustrative, not a result)**

The public site includes a browser-only fee and audit-prep comparison under the Business model tab. Nothing is sent or saved. It is a comparison the visitor controls, not a VeriChar result, forecast, or customer case. Direct fee savings = annual volume × the traditional fee entered (VeriChar's platform fee is 0%). Cross-border friction saved = annual volume × the FX or wire spread entered. Audit-prep savings = hours saved per campaign × campaigns per year × hourly cost, shown separately as operating cost. "Additional dollars reaching real needs" is fee savings plus FX savings only. XRPL network fees (a 10-drop `EscrowCreate` reference of 0.00001 XRP, and a typical `EscrowFinish` near 350 drops) are destroyed by the XRP Ledger protocol, go to no one (including VeriChar), and are fractions of a penny and are omitted from those dollar totals because they are de minimis next to gift size. They are not zero. Combined savings are not a promise of results.

**Tax compliance remains with the charity.** The ledger trail supports substantiation and donor records, but VeriChar does not issue deductions, file returns, or act as a donor-advised fund.

---

## 6. Compliance & Responsible Design

These are **design commitments**, not legal conclusions. This section is not legal, tax, or regulatory advice. Counsel should review the live structure before Mainnet use.

- **Non-custodial / no control.** VeriChar is designed so that users retain control of their own wallets and VeriChar cannot move, freeze, or release funds. The intended posture is a software provider whose users keep total independent control of the value, consistent with the approach described in FinCEN FIN-2019-G001, and a software-only role under Illinois DACPA (205 ILCS 731) when the provider does not control transactions. Whether a regulator agrees depends on the implemented control model, which this version is written to match.
- **Qualified charities.** Listed organizations are designed to be verified 501(c)(3) entities registered with applicable state charity regulators.
- **Donor acknowledgments.** The charity, not VeriChar, issues donor acknowledgments. Because an unfulfilled escrow can return to the donor at `CancelAfter`, acknowledgments should reflect a completed fulfillment, not merely the opening of an escrow.
- **Program needs, not personal earmarks.** Needs are listed as organizational or program needs (for example, cat food for a shelter, cases of water for a relief program). The design avoids earmarking gifts to named individuals, which can affect deductibility.
- **Sanctions screening.** The design includes OFAC screening of relevant wallets — donors, charities, and vendors — against U.S. sanctions lists. Automated official SDN downloads and a report-only re-screening runner are built; the production cron job, remaining dataset automation, and counsel review of cadence are still pending.
- **Missing confirmation and disputes.** If the vendor's proof and the charity's confirmation do not both arrive, or if delivery is disputed (for example, a "delivered" scan on goods that did not arrive, or a return after delivery), funds are not released. The escrow remains locked until both are verified, or until `CancelAfter`, after which anyone can submit `EscrowCancel` to return the funds to the donor. A documented dispute path is part of the design.
- **Minimum gift size.** Owner reserve and EscrowFinish costs make very small gifts impractical. The design will set a minimum gift size based on measured XRPL costs rather than process gifts that cannot settle efficiently.
- **Privacy.** Nothing personal is written on-chain. Intake fields are encrypted at rest with AES-256-GCM. A public Privacy Policy and Terms of Use are published at [verichar.net/privacy](https://verichar.net/privacy) and [verichar.net/terms](https://verichar.net/terms); both are marked draft, pending legal review. The data map for counsel is in [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md). A GDPR / CCPA review has not been obtained, and the privacy readiness gate remains pending.

Illinois registration and other jurisdictional requirements remain in scope as the project moves toward productized settlement.

---

## 7. Security and risk

- The fulfillment is the control point on a conditional escrow: anyone who has it can finish the escrow. VeriChar must not hold it. Under Plan v8 it is sealed in the vault on the donor's side, and only the vendor's half plus the charity's account-vault half together can open it.
- Key-half integrity is an operational responsibility. The vendor is the payee, so the charity's account-vault half is the independent check; if the vendor and the charity collude, or a charity's key is compromised together with the vendor's half, the ledger cannot stop a release, although both parties' signed statements stay in the gift's audit trail. Device loss and recovery for the charity's half is an open design question. A witnessed key ceremony and hardware protection for those keys have been specified ([`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md)) and have not been performed.
- The December 2026 hardening (passcode + 2FA, the zero-knowledge key vault, hybrid post-quantum shares, per-page CSP) narrows account-takeover, key-swap, and script-injection risk. It does not remove it: SMS and email codes are weaker than an authenticator app, an older classical P-256 device key, and JavaScript cannot guarantee memory wiping.
- Delivery location data is sensitive. Under the locked Plan v8 design, GPS / location and photo metadata are captured only with the vendor's and charity's explicit consent and are never exposed publicly (for example, to protect domestic violence shelters). This capture is not built yet.
- Escrows must carry `CancelAfter` to avoid permanent lock and to return unfulfilled gifts to the donor.
- Cryptographic and ledger records prove authenticity of records; they do not by themselves prove real-world honesty. The system makes misuse harder and more visible. Proof of delivery is not, by itself, proof of later use, which is why gifts are tied to a specific listed need and paid to the vendor rather than to the charity.
- API hardening, OFAC sync, and monitoring watchdogs reduce operational risk. They are not a substitute for an independent security audit or penetration test, neither of which has been started. See [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md) and [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md).

---

## 8. Anticipated objections and answers

Anyone who looks hard at charity on a blockchain asks the same questions. This section lists the most predictable ones and answers each from what this paper, the code, and the tests show. The full text of every answer, with the concern stated fairly, what is still open, and where to check, is published at [verichar.net/hurdles](https://verichar.net/hurdles) and as [HURDLES_AND_ANSWERS.md](HURDLES_AND_ANSWERS.md). Nothing in this section is a legal conclusion, and it adds no claim beyond the rest of this paper.

Each answer carries one of four labels:

- **Addressed by design.** The mechanism is built into the architecture and has been exercised on XRP Ledger Testnet or is a published design rule.
- **Path defined, waiting on an external party.** The path is written down. The next step needs someone outside VeriChar: an auditor, a vendor or charity pilot partner, Ripple, an on-ramp, or a vendor.
- **Open, under legal review.** This is a legal question. VeriChar makes no claim until qualified counsel has answered it in writing.
- **Open design question.** Not decided yet. VeriChar says so rather than guessing.

| Question | Status | Short answer |
|---|---|---|
| Can a blockchain verify a delivery? | Addressed by design | Not alone. Two independent confirmations, neither from VeriChar, must agree: the vendor's signed delivery proof and the charity's confirmation. Otherwise nothing releases, and after `CancelAfter` anyone can submit `EscrowCancel` to refund the donor. |
| Is crypto a barrier for charities and vendors? | Path defined, waiting on an external party | Charities never touch crypto. Donors can start from card or bank adapters (built, not live). Vendors currently need an XRPL address and receive XRP. RLUSD payout waits on Ripple's issuer setting. |
| Why would vendors supply the data? | Addressed by design | The vendor is paid only by submitting complete, matching order and delivery data, and sees the funds locked on the ledger before shipping. No vendor has agreed yet. |
| Who produces tax and audit records, and who files? | Addressed by design | VeriChar produces auditable records. Donors, charities, and accountants file. VeriChar does not file, issue receipts, or advise. |
| Is a gift deductible? Dominion and control? | Open, under legal review | Open. No claim until a tax attorney answers in writing. |
| Doesn't item-by-item giving hurt overhead funding? | Addressed by design | VeriChar complements unrestricted giving. Organizational needs with a vendor and invoice are in scope. Payroll is not. |
| Money transmitter or custodian? | Open, under legal review | Designed so VeriChar holds no funds, keys, or release secrets. No legal opinion yet. |
| Fake charities and sanctions? | Path defined, waiting on an external party | Fail-closed IRS-registry and OFAC checks are built. The production schedule and counsel review of it are pending. |
| VeriChar's own oracle, collusion, and compromised keys? | Path defined, waiting on an external party | Plan v8 splits the release key 2-of-2 between the vendor and the charity's verified device; that code runs on Testnet only. Under Plan v8 VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. Vendor-charity collusion remains a residual risk. The remaining step is sign-off on a real-world proof-of-delivery pilot with at least one verified charity and one vendor; no vendor is engaged and no key ceremony has been performed. |
| Price moves while funds are locked? | Path defined, waiting on an external party | XRP escrow today. RLUSD escrow waits on Ripple enabling trust-line locking, which was off on December 11, 2026. |
| Live? Audited? Scale? | Path defined, waiting on an external party | Testnet only. 8 of 34 readiness gates verified, 26 pending. No audit started. No vendor relationship claimed. |

**Why vendors take part.** The vendor is the only party a gift can pay, and it is paid only after its own order and delivery data is complete and matches the escrow. The party with the most to gain from complete paperwork is the one that has to produce it. The money is locked on the public ledger before the vendor ships, there is no chargeback after release, and the platform fee is 0%. This is an incentive design, not a track record: no vendor has agreed to anything, and no vendor relationship is claimed.

**Who produces the records, and who files them.** VeriChar produces auditable records: the verified charity and its IRS-registry check, the itemized need and named vendor, transaction hashes and timestamps, and the proof-of-delivery verification, exported from the Corporate & Enterprise Analytics Portal as an IRS / board audit packet. Donors, charities, and their accountants file them. VeriChar does not submit anything to the IRS, does not issue tax receipts, is not a donor-advised fund, does not claim to be a 501(c)(3), and does not give tax advice. When a gift counts as complete for deduction purposes is an open question for tax counsel (section 6 and the appendix), and VeriChar makes no deductibility claim until it is answered.

---

## 9. Roadmap (high level)

1. **Done (Testnet, through December 5, 2026):** native conditional escrow; hash-only `verichar/*` audit memos (schema v1); 2-of-2 multisig and AES-256-GCM + GF(256) fulfillment sealing; public-registry XLS-70 credential issue and revoke; DepositAuth / DepositPreauth / Permissioned Domain gating; permissionless `EscrowCancel`; wallet-ownership proof; two-tier vendor verification; non-custodial donation rails (unsigned Xaman payloads and Testnet path finding); API hardening, OFAC SDN sync, and monitoring watchdogs; encrypted waitlist intake with Turnstile in production; the Corporate & Enterprise Analytics Portal; the Architectural Statement; and published draft Privacy Policy and Terms of Use (pending legal review). The public giving flow is not live yet, and all four product doors remain closed.
2. Plan v8 on Testnet: donor-side condition and vault sealing, the vendor and charity account-vault key halves, and automatic release after vendor proof and charity confirmation. Then a first vendor integration (for example, a retailer whose order and delivery data is already digitized). No vendor relationship is claimed today.
3. Missing confirmation, returns, and dispute handling in the release path.
4. Exportable audit packages for live gifts, suitable for substantiation (portal JSON / CSV exports exist today against schema and sandbox or imported data, not against live donations).
5. Legal, tax, and regulatory review of the completed non-custodial design, plus the remaining Mainnet readiness sign-offs (audit, pentest, key ceremony, privacy, sanctions cadence, production monitoring, founder sign-off).
6. Controlled productization toward launch, including token escrow after the RLUSD issuer enables Allow Trust Line Locking and after issuer-flag checks and tests.
7. Further enterprise tooling (including employee matching) and, only after a safety track record and audit and legal sign-off, Yield for Good.

---

## 10. Conclusion

VeriChar exists to answer one question with evidence: **where did the money go?**

The answer is proof before payment on the XRP Ledger: itemized needs, a donor-created conditional escrow that nobody holds, two-party verification (vendor delivery proof and charity confirmation), and direct vendor settlement. Instant, cheap, and energy-efficient, because the ledger already works that way.

The pure intent remains. The structure in this version is the practical path toward making that intent the gold standard others can integrate and trust — infrastructure, not a middleman.

No opacity. No ambiguity. No unverifiable release.

**You don't have to trust us—the XRP Ledger enforces every release, and VeriChar never holds the funds. Proof over promises.**

**Brianne Salato**  
Founder & Architect, VeriChar.Net

---

## Appendix — Open design questions

- Plan v8 open details: the exact delivery-metadata format; recovery if a charity loses or clears its device key (keys are write-once, so affected gifts are refund-only after `CancelAfter`); and counsel's review of the FinCEN and digital-asset (DACPA) posture, including that VeriChar serves the SRI-pinned release-kit script and the registered public keys. (Settled in code: the vendor's engine submits `EscrowFinish` and the vendor pays its network cost.)
- Dispute, return, and false-delivery procedures in production.
- RLUSD (and other issued-token) escrow configuration, including issuer flags and pre-authorization, now that TokenEscrow is enabled on Mainnet and while Ripple's official RLUSD issuer still has `allowTrustLineLocking: false`.
- Minimum gift size after measured XRPL costs (including owner reserves).
- Final tax-counsel-approved acknowledgment and documentation package, including when a gift is treated as complete.
- Vendor API or partnership terms for the first digitized retailer integration (no vendor relationship is claimed in this draft).

---

## Version history

| Version | Date | Notes |
|---|---|---|
| v0.7 | Historical | Early draft. See [archive/whitepapers/verichar-whitepaper-v0.7.md](../archive/whitepapers/verichar-whitepaper-v0.7.md). |
| v0.8 | Historical | Dedicated XRPL account per verified 501(c)(3) under controlled multi-signature rules. See [archive/whitepapers/verichar-whitepaper-v0.8.md](../archive/whitepapers/verichar-whitepaper-v0.8.md). |
| v0.9 | November 21, 2026, updated November 30, 2026 | Fully non-custodial donor-created conditional escrow; Testnet verification of memos, 2-of-2 signers, credentials, gating, `EscrowCancel`, and wallet proof. Kept as a historical record at [archive/whitepapers/verichar-whitepaper-v0.9.md](../archive/whitepapers/verichar-whitepaper-v0.9.md). |
| v0.9.1 | December 1, 2026 | No change to the v0.9 control model. Adds the approved founder attribution and tagline; the live 8-verified / 11-pending readiness checklist; multi-currency donation rails; accurate RLUSD / TokenEscrow status; Mainnet hardening, monitoring, and unsigned audit packets; the Corporate & Enterprise Analytics Portal; the Architectural Statement; and business-model / savings framing already on the public site. Kept at [verichar-whitepaper-v0.9.1.md](../archive/whitepapers/verichar-whitepaper-v0.9.1.md) and [verichar-whitepaper-v0.9.1.pdf](../archive/whitepapers/verichar-whitepaper-v0.9.1.pdf). |
| v0.9.2 | December 5, 2026 | No change to the v0.9 control model. Updates the test-suite count as of December 5, 2026; records the published draft Privacy Policy and Terms of Use; standardizes on-chain spelling and date format; treats Document status and Implementation status as front matter; and moves v0.7–v0.9 drafts into [archive/whitepapers/](../archive/whitepapers). |
| **v0.9.3** | **December 5, 2026** | This document. No change to the v0.9 control model. Adds section 8, Anticipated objections and answers, with a status label on each answer and a public companion page at [verichar.net/hurdles](https://verichar.net/hurdles) ([HURDLES_AND_ANSWERS.md](HURDLES_AND_ANSWERS.md)); renumbers Roadmap to section 9 and Conclusion to section 10; updates the test-suite count as of December 5, 2026. Updated December 11, 2026 with the Plan v8 release model, XRPL fee, `CancelAfter`, and amendment corrections, the December 2026 security hardening, and the locked delivery-to-release flow. Kept at [verichar-whitepaper-v0.9.3.md](verichar-whitepaper-v0.9.3.md) and [verichar-whitepaper-v0.9.3.pdf](../assets/verichar-whitepaper-v0.9.3.pdf). v0.9.2 stays at [verichar-whitepaper-v0.9.2.md](../archive/whitepapers/verichar-whitepaper-v0.9.2.md) and [verichar-whitepaper-v0.9.2.pdf](../archive/whitepapers/verichar-whitepaper-v0.9.2.pdf). |

---

*Version 0.9.3 (Draft) · November 21, 2026 · updated December 5, 2026 · verichar.net*
