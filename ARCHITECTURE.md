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

Testnet helpers in `backend/src/multisig.js` and `backend/src/fulfillmentCustody.js`. Nothing here opens a product door in `backend/src/compliance.js`; `config.js` still refuses any non-Testnet endpoint.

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

## Tax & Compliance Note

This architecture is designed to improve the chance that contributions can be treated as gifts to a qualified 501(c)(3). It does **not** constitute legal or tax advice. A qualified tax attorney must review the final structure, acknowledgment process, and documentation package before any real-money or Mainnet deployment that claims deductibility.

## On-chain audit memos

Testnet transaction helpers can attach one optional VeriChar audit memo, using the `Memos` common field documented at [Transaction Common Fields](https://xrpl.org/docs/references/protocol/transactions/common-fields). EscrowCreate, EscrowFinish, EscrowCancel, CredentialCreate, CredentialAccept, and PermissionedDomainSet all inherit that field.

Schema (`MemoType` `verichar/<event>`, `MemoFormat` `application/json`, values hex-encoded with xrpl.js):

```json
{"codeHash":"<40- or 64-char commit SHA>","dataHash":"<sha256 of canonical off-chain JSON>","event":"escrow-create","v":1}
```

Events currently used by helpers: `page`, `verification`, `escrow-create`, `escrow-finish`, `escrow-cancel`, `credential-issue`, `credential-accept`, `permissioned-domain-set`, `proof`, `signer-list-set`, `account-set`. The serialized `Memos` field stays within the 1 KB binary limit. Callers pass off-chain data; only the hash is written to the ledger. This does not by itself record every product step on-chain — application intake and IRS checks are still off-ledger, and product donation/verify doors remain closed.

## Implementation Status

- Current repo: Testnet escrow helpers, optional audit memos, double-oracle multisig release and sealed fulfillment custody (Testnet), and simulation only.
- This document describes the target architecture direction.
- White paper should be updated to v0.8 once this direction is accepted and detailed control flows are finalized.

## Next engineering steps

1. Prototype dedicated account creation + SignerListSet on Testnet.
2. Define exact quorum/weight policy and recovery procedures.
3. Map oracle / proof-verification service into the multi-sign release path.
4. Generate exportable audit packages (on-chain IDs + invoice + delivery proof) suitable for substantiation.
5. Legal review of the completed design.
