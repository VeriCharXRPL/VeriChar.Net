<p align="center"><img src="assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar Architecture Direction

**Status:** Draft design direction (October 2026)  
**Goal:** Become the gold standard verification layer for charitable giving (the BBB of giving) while remaining pure, compliant, cheap, and easy to integrate.

## Core Intent (non-negotiable)

- Proof comes **before** payment.
- Dual verification required: itemized merchant invoice **and** proof of delivery.
- Funds release directly to the vendor.
- Charity does not freely control or spend the funds.
- Full transparency on the XRP Ledger.

> **Whitepaper v0.9 supersedes the dedicated-account model below.** In v0.9 the donor creates the conditional escrow from their own wallet, two independent oracles (neither operated by VeriChar) must both confirm, and VeriChar never holds funds, keys, or fulfillments and never co-signs. The section [Double-oracle release and fulfillment custody](#double-oracle-release-and-fulfillment-custody-whitepaper-v09) describes the code that implements that model on Testnet. The v0.8 text is kept for history.

## Recommended Structure: Dedicated Account per Verified 501(c)(3)

Each verified charity receives its own dedicated XRPL account. This account is the legal and on-ledger home for funds intended for that organization’s verified needs.

### Why this structure

- Improves the path toward treating contributions as completed gifts to a qualified 501(c)(3).
- Still allows strict on-ledger controls so the charity cannot simply withdraw funds at will.
- Keeps every settlement step public and auditable.
- Aligns with native XRPL features documented at xrpl.org.

### Control model (aligned with xrpl.org)

We use **multi-signing** (see [Multi-Signing](https://xrpl.org/docs/concepts/accounts/multi-signing)) combined with **conditional escrow** (see [Escrow](https://xrpl.org/docs/concepts/payment-types/escrow)).

Typical configuration:

1. A dedicated XRPL account is created and linked to the verified 501(c)(3).
2. A SignerList is set on that account (SignerListSet transaction).
3. Quorum and weights are designed so that:
   - The charity cannot unilaterally finish or cancel escrows in a way that bypasses proof requirements.
   - VeriChar (or an oracle process) participates in the release path only after dual proofs are verified.
4. Funds for a specific need are locked with EscrowCreate using a crypto-condition (PREIMAGE-SHA-256) and appropriate CancelAfter.
5. EscrowFinish is only possible when the correct fulfillment is supplied after invoice + proof of delivery have been checked.

This follows official XRPL patterns for shared custody and conditional release.

### Key XRPL references used

- Multi-Signing: https://xrpl.org/docs/concepts/accounts/multi-signing
- Set Up Multi-Signing tutorial: https://xrpl.org/docs/tutorials/best-practices/key-management/set-up-multi-signing
- Escrow concepts: https://xrpl.org/docs/concepts/payment-types/escrow
- Conditional Escrow tutorial: https://xrpl.org/docs/tutorials/payments/send-a-conditional-escrow
- EscrowCreate reference: https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
- Smart Escrows (future programmability): XLS-0100

### What stays the same

- Dual proof requirement (invoice + delivery) remains mandatory.
- Public ledger records every step.
- Free for donors, charities, and vendors on core giving flows.
- Enterprise layer for CSR/audit tooling remains separate.

### What changes

- Move from purely open/anonymous escrow toward per-charity dedicated accounts under controlled multi-signature rules.
- Clearer ownership path for tax and compliance discussions.
- Slightly higher operational complexity (key management, signer lists, account lifecycle).

## Double-oracle release and fulfillment custody (whitepaper v0.9)

Testnet helpers in `backend/src/multisig.js` and `backend/src/fulfillmentCustody.js`. Nothing here opens a product door in `backend/src/compliance.js`; `config.js` uses the fail-closed `NETWORK` switch: `testnet` by default, unknown values refused, and Mainnet only with `NETWORK=mainnet` plus `MAINNET_ENABLED=true`.

**Flow (as exercised by `backend/tests/multisig_custody_testnet_test.js`)**

1. **Release account.** A release account sets a `SignerListSet` naming the two oracle keys (weight 1 each, `SignerQuorum` 2 = both required), then disables its master key (`AccountSet` `asfDisableMaster`). After that, only both oracles together can authorize a transaction from it. VeriChar addresses can be passed as `excludedAccounts` so the builder refuses to list them.
2. **Donor escrow.** The donor's own wallet submits `EscrowCreate` to the vendor with a PREIMAGE-SHA-256 `Condition` and a mandatory `CancelAfter`.
3. **Fulfillment custody.** Whoever generates the condition seals the fulfillment with AES-256-GCM (random 12-byte IV; AAD binds `owner`, `offerSequence`, `condition`, `v: 1`) and splits the 32-byte sealing key into threshold shares over GF(256), one per oracle (default 2-of-2). The sealed envelope can be stored anywhere. One share reveals nothing; a tampered share, envelope, or an envelope moved to another escrow fails authentication; every recovered fulfillment is checked against the on-chain `Condition`.
4. **Release.** When both oracles confirm, they recover the fulfillment, build `EscrowFinish` (`Owner`, `OfferSequence`, `Condition`, `Fulfillment`, `verichar/escrow-finish` memo), fix every field with `client.autofill(tx, signerCount)`, sign individually (`wallet.sign(tx, true)`), and combine with `xrpl.multisign`. The ledger records both oracle signatures in `Signers`. A single-oracle signature is rejected by the ledger (`tefBAD_QUORUM`, asserted live).
5. **Expiry.** If the oracles never both confirm, `CancelAfter` returns the funds to the donor.

**Honest limits.** On XRPL anyone may submit `EscrowFinish`; the fulfillment is the real control point. The multi-signature does not gate the escrow by itself. It gives a public, on-ledger record that both oracles approved the release, while the threshold-split key keeps either oracle from recovering the fulfillment alone. Oracle operators, their attestation format, and dispute handling are still open design questions (whitepaper v0.9 appendix). Testnet only.

**Fees and reserves (xrpl.org).** Multi-signed: reference fee x (1 + N). Multi-signed `EscrowFinish` with fulfillment: reference fee x (N + 33 + floor(fulfillment bytes / 16)), for example 370 drops for 2 signers and a 36-byte fulfillment at a 10-drop reference fee. A signer list counts as one owner-reserve item. `calculateMultisigFeeDrops` implements this; `prepareMultisigTx` never sets a lower fee.

**Audit memos.** New events `signer-list-set` and `account-set`. `custodyAuditData` returns only hashes and metadata (envelope hash, share commitments, threshold, custodian count) and never the preimage, fulfillment, key, or share values.

References: [SignerListSet](https://xrpl.org/docs/references/protocol/transactions/types/signerlistset), [SignerList](https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/signerlist), [Multi-Signing](https://xrpl.org/docs/concepts/accounts/multi-signing), [Send a Multi-Signed Transaction](https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/send-a-multi-signed-transaction), [Transaction Cost](https://xrpl.org/docs/concepts/transactions/transaction-cost), [Escrow](https://xrpl.org/docs/concepts/payment-types/escrow), [EscrowFinish](https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish), [Disable Master Key Pair](https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/disable-master-key-pair).

## Public-registry checks and credential lifecycle (whitepaper v0.9, Testnet)

Whitepaper v0.9 lists verified 501(c)(3)s only and screens wallets against U.S. sanctions lists. `backend/src/publicRegistryCheck.js` and `backend/src/credentialLifecycle.js` turn that into a repeatable check and an XLS-70 credential that follows it. Nothing here opens a product door in `backend/src/compliance.js`; `config.js` and `reconcileOrganizationCredential` both refuse any non-Testnet endpoint.

**Check (off-chain, deterministic).** `evaluatePublicRegistries({ ein, legalName, xrplAddress, datasets })` reads official snapshots the operator downloaded: IRS EO BMF (the existing `irs:sync` checksums and record), IRS Publication 78, the IRS Automatic Revocation of Exemption list ([IRS bulk data](https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads)), and OFAC's legacy SDN files `SDN.CSV`, `ALT.CSV`, and `SDN_COMMENTS.CSV` ([OFAC data spec](https://ofac.treasury.gov/system/files/126/dat_spec.txt)). The comments file is required because OFAC truncates Remarks at 1,000 characters and digital currency addresses (`Digital Currency Address - XRP r...`) can spill into it. The check fails closed: a missing or unreadable dataset, an EO BMF miss or non-`03` subsection, a Pub 78 miss, an active auto-revocation, or any OFAC name, alias, or XRPL-address match gives `eligible: false` and `shouldRevoke: true` with sorted reason codes. Each snapshot's SHA-256 goes into `auditData`, so anyone holding the same files gets the same decision and the same hash. `auditData` holds hashes and codes only (no EIN, name, or address).

**Credential (on-ledger).** `reconcileOrganizationCredential` reads the `Credential` entry from one validated ledger (`ledger_entry`, `lsfAccepted`, `Expiration`) and then: eligible and absent issues `CredentialCreate` with an `Expiration` bounded from that ledger's close time (default 31 days, at most 90, because the IRS files refresh monthly); ineligible and present revokes with `CredentialDelete`; eligible and expired deletes and re-issues; anything already in the desired state is a `noop` with no transaction. The subject still accepts with `CredentialAccept`. Memos: `verichar/credential-issue` and `verichar/credential-delete`. Without a signing wallet it returns unsigned transactions, so a multi-signed issuer can sign them with `backend/src/multisig.js`.

**Honest limits.** A credential is VeriChar's attestation that the listed public data matched on a given snapshot. It is not an IRS determination or a legal sanctions clearance. The data is only as fresh as the last download (IRS files monthly, OFAC on each list change). OFAC name matching is exact on normalized tokens, so it can miss spelling variants and can flag a namesake; a hit withholds or revokes the credential until a person reviews it. Revocation is a ledger transaction, not instant; until the next run, the previous ledger state stands.

References: [CredentialCreate](https://xrpl.org/docs/references/protocol/transactions/types/credentialcreate), [CredentialAccept](https://xrpl.org/docs/references/protocol/transactions/types/credentialaccept), [CredentialDelete](https://xrpl.org/docs/references/protocol/transactions/types/credentialdelete), [Credential entry](https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/credential), [ledger_entry](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/ledger-methods/ledger_entry), [Credentials](https://xrpl.org/docs/concepts/decentralized-storage/credentials). The CredentialDelete page lists a 256-byte `CredentialType` limit; rippled rejects more than 64 bytes (`kMaxCredentialTypeLength`), so the code enforces 64.

## Deposit gating, automatic donor refund, and wallet-ownership proof (whitepaper v0.9, Testnet)

Three small helpers that use only native XRPL features. Nothing here opens a product door in `backend/src/compliance.js`; every submitting helper calls `assertNetworkUrl` (the active network's allowlist), and `config.js` uses the fail-closed `NETWORK` switch: `testnet` by default, unknown values refused, and Mainnet only with `NETWORK=mainnet` plus `MAINNET_ENABLED=true`.

**Wallet-ownership proof (`backend/src/walletProof.js`, off-ledger, no fee).** VeriChar issues a challenge bound to one classic address, one normalized EIN, the relying domain, a random 32-byte nonce, and a 30 s to 1 h lifetime. The wallet signs the exact UTF-8 bytes (header line `VeriChar wallet-ownership proof v1`, then one `field: value` line each). The verifier derives the classic address from the public key (RIPEMD160 of SHA-256, per [Addresses](https://xrpl.org/docs/concepts/accounts/addresses)), requires an exact match, checks the Ed25519 or secp256k1 signature with xrpl.js `verifyKeypairSignature`, and checks expiry. It returns `{ valid, address, publicKeyHash, challengeHash, reason }`; `ownershipProofAuditData` keeps only the two hashes for a `verichar/proof` memo. **Limits:** it proves control of the master key pair, so an account that signs only with a regular key or a signer list cannot use it. The verifier itself is stateless; the API makes each proof single use (`walletProofNonces.js`: `/challenge` records the nonce, `/verify` consumes it once), and any other caller must accept each nonce once.

**Deposit gating (`backend/src/depositGating.js`).** A recipient sets `AccountSet` `SetFlag` 9 (`asfDepositAuth`, ledger flag `lsfDepositAuth` 0x01000000), then `DepositPreauth` with `AuthorizeCredentials` (1-8 `{ Issuer, CredentialType }`). From then on, a `Payment` or `EscrowFinish` into that account succeeds only if the sender is preauthorized: it must hold every listed credential (accepted, unexpired) and name them in `CredentialIDs`. An `EscrowFinish` sent by the destination itself is always allowed, and `EscrowCancel` always returns XRP to the owner ([Deposit Authorization](https://xrpl.org/docs/concepts/accounts/depositauth)). `UnauthorizeCredentials` closes the gate again. Memos: `verichar/account-set`, `verichar/deposit-preauth`. `verifyDomainAndCredentialGate` reads a `PermissionedDomain` and the subject's `Credential` entries from one validated ledger and applies rippled's `accountInDomain` rule: the domain owner is in; anyone else needs at least one matching credential that is accepted and not expired (expired means close time > `Expiration`). `checkDepositAuthorized` wraps the `deposit_authorized` method.

**Automatic donor refund (`backend/src/escrowAutoCancel.js`).** `findExpiredEscrows` reads the owner's escrows (`account_objects` `type: "escrow"`, paginated) and the close time from the same validated ledger. It keeps escrows the owner funded (the owner directory also lists escrows where the account is only the destination), and those with `CancelAfter` set and close time > `CancelAfter`, the exact rule in rippled's `EscrowCancel` (`after()` is strictly greater). It recovers `OfferSequence` from the `EscrowCreate` named in `PreviousTxnID` (`TicketSequence` if a Ticket was used) and recomputes the Escrow ID, `SHA-512Half(0x0075, owner, sequence)`, to confirm it. `sweepExpiredEscrows` submits one `EscrowCancel` per escrow with a `verichar/escrow-cancel` memo. Any account may submit `EscrowCancel` and the XRP always goes back to the owner, so anyone can run the sweep without being able to redirect funds. A second run finds nothing. A lost race (someone else cancelled first) is reported in `failed`.

**Live Testnet test (`backend/tests/core_gating_testnet_test.js`).** One faucet request funds four accounts (donor, recipient, independent sweeper, lab credential issuer). It verifies the recipient's ownership proof; enables `DepositAuth`; issues and accepts a lab credential for the donor; preauthorizes it; creates a Permissioned Domain and passes its gate; shows `deposit_authorized` false without and true with `CredentialIDs`; shows a Payment without credentials fails with `tecNO_PERMISSION` and one with them succeeds; creates a donor escrow with `CancelAfter` +10 s; waits until a validated close time passes it; has the sweeper cancel it; checks the memo on-ledger and that the donor got back exactly the escrowed amount; checks a second sweep cancels nothing; then unauthorizes the credential and shows the gate closed.

**Honest limits.** Credentials gate who may deposit, not why; they are attestations by their issuer. `DepositAuth` cannot stop the destination from finishing an escrow itself. Expiry is judged by validated ledger close time, not wall-clock time, so a cancel becomes possible a few seconds after `CancelAfter`. Testnet only.

References: [Deposit Authorization](https://xrpl.org/docs/concepts/accounts/depositauth), [AccountSet](https://xrpl.org/docs/references/protocol/transactions/types/accountset), [DepositPreauth](https://xrpl.org/docs/references/protocol/transactions/types/depositpreauth), [DepositPreauth entry](https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/depositpreauth), [deposit_authorized](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/deposit_authorized), [Payment](https://xrpl.org/docs/references/protocol/transactions/types/payment), [EscrowFinish](https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish), [PermissionedDomain](https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/permissioneddomain), [PermissionedDomainSet](https://xrpl.org/docs/references/protocol/transactions/types/permissioneddomainset), [Permissioned Domains](https://xrpl.org/docs/concepts/tokens/decentralized-exchange/permissioned-domains), [Credential entry](https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/credential), [EscrowCancel](https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel), [Escrow entry](https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/escrow), [account_objects](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_objects), [tx](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/transaction-methods/tx), [ledger_entry](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/ledger-methods/ledger_entry), [Cryptographic Keys](https://xrpl.org/docs/concepts/accounts/cryptographic-keys), [Addresses](https://xrpl.org/docs/concepts/accounts/addresses).

## Delivery confirmation (Testnet)

The last step of a listed need closes the loop between the donor's escrow and the Tier 2 proof-of-delivery gate: listed → funded (a donor's own matching escrow, read from the validated ledger and created after the need was published) → delivered (the vendor signs SHA-256 fingerprints of an itemized invoice and delivery records) → confirmed (the charity's linked wallet signs) → released (the charity unlocks its device and its browser re-locks the charity half to the vendor key; the vendor's engine on the vendor's machine rebuilds the sealing key from its own share and the charity half and adds the fulfillment to the unsigned `EscrowFinish`, off VeriChar's servers) or refunded after `CancelAfter`. A charity can instead report a problem, which pauses the gift in VeriChar; there is no arbitration, and the refund window is the backstop. Each step is an audit-trail entry with Testnet explorer links. See [API-DESIGN.md](./API-DESIGN.md#delivery-confirmation-testnet).

## Gift tags and donor giving (Testnet)

Every need has its own permanent gift tag (an XRPL `DestinationTag`). A gift counts for a need only when its escrow carries that tag and pays that vendor the exact amount, so needs that share a vendor and price never collide. Vendors can make the ledger enforce tags with `asfRequireDest`.

Donors give from their own wallet on the donor page. VeriChar prepares the unsigned `EscrowCreate`, and the donor signs it in Xaman (Xaman submits it from the donor's app) or in any other wallet. The API links the gift only after the validated ledger shows a matching escrow with the condition the request was given.

The release lock is made on the donor's own device (whitepaper v0.9.3). The donor page's script (`backend/src/releaseKit.js`, served as `/assets/verichar-release-kit.js` under Subresource Integrity) makes the PREIMAGE-SHA-256 condition and fulfillment with Web Crypto. It seals the fulfillment with AES-256-GCM, bound to the gift's terms (envelope v3), splits the key 2-of-2, and encrypts one share to the need's registered vendor release key and one to its registered charity release key (rule book R10). The charity's key is device-bound: non-extractable in the charity's browser and unlocked with passcode, fingerprint or Face ID (WebAuthn), registered under the charity's wallet sign-in, so charities never handle crypto keys. The vendor registers its key with a statement signed by its wallet. Keys are write-once per need. The server receives and stores only the public condition, the sealed envelope, and the encrypted shares, and publishes them at `GET /v1/custody/release-kits/{condition}`. It cannot open any of them. On the validated ledger it checks that the escrow's `Condition` is exactly the registered one. Each condition locks one gift, ever. Release is automatic: the vendor proves delivery, the charity confirms and unlocks its device, whose browser re-locks the charity share to the vendor key (R35), and the vendor's auto-release engine (`backend/src/releaseEngine.js`, on the vendor's machine) recovers the fulfillment, checks it (R36), and submits `EscrowFinish` (R37). There is no release condition pool and no replacement batch (migration 009 drops the stage 5 pool). VeriChar holds no funds, keys, or fulfillments at any point.

Not built yet: a browser UI for the vendor engine (it is a command-line daemon), and automatic delivery checking in `oracle.js` (a stub that refuses every release).

Donors follow their gifts by address ("My gifts"). Once the refund window opens, they get an unsigned `EscrowCancel` to take a gift back. See [API-DESIGN.md](./API-DESIGN.md#donors-testnet).

## Tax & Compliance Note

This architecture is designed to improve the chance that contributions can be treated as gifts to a qualified 501(c)(3). It does **not** constitute legal or tax advice. A qualified tax attorney must review the final structure, acknowledgment process, and documentation package before any real-money or Mainnet deployment that claims deductibility.

## On-chain audit memos

Testnet transaction helpers can attach one optional VeriChar audit memo, using the `Memos` common field documented at [Transaction Common Fields](https://xrpl.org/docs/references/protocol/transactions/common-fields). EscrowCreate, EscrowFinish, EscrowCancel, CredentialCreate, CredentialAccept, CredentialDelete, and PermissionedDomainSet all inherit that field.

Schema (`MemoType` `verichar/<event>`, `MemoFormat` `application/json`, values hex-encoded with xrpl.js):

```json
{"codeHash":"<40- or 64-char commit SHA>","dataHash":"<sha256 of canonical off-chain JSON>","event":"escrow-create","v":1}
```

Events currently used by helpers: `page`, `verification`, `escrow-create`, `escrow-finish`, `escrow-cancel`, `credential-issue`, `credential-accept`, `credential-delete`, `permissioned-domain-set`, `proof`, `signer-list-set`, `account-set`, `deposit-preauth`. The serialized `Memos` field stays within the 1 KB binary limit. Callers pass off-chain data; only the hash is written to the ledger. This does not by itself record every product step on-chain — application intake and IRS and OFAC checks are still off-ledger (only their hash is recorded), and product donation/verify doors remain closed.

## Implementation Status

- Current repo: Testnet escrow helpers, optional audit memos, double-oracle multisig release and sealed fulfillment custody, public-registry checks with automatic credential issue and revoke, credential-gated deposits (`DepositAuth` / `DepositPreauth`) with a Permissioned Domain check, a permissionless expired-escrow refund sweep, and wallet-ownership proof (all Testnet), and simulation only.
- This document describes the target architecture direction.
- White paper should be updated to v0.8 once this direction is accepted and detailed control flows are finalized.

## Next engineering steps

1. Prototype dedicated account creation + SignerListSet on Testnet.
2. Define exact quorum/weight policy and recovery procedures.
3. Map oracle / proof-verification service into the multi-sign release path.
4. Generate exportable audit packages (on-chain IDs + invoice + delivery proof) suitable for substantiation.
5. Legal review of the completed design.
