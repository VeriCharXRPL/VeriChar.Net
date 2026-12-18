# Architectural Statement: Protocol-Enforced Settlement & Verifiable Compliance

*VeriChar.Net — Open-Source Infrastructure Built on the XRP Ledger*

Conventional charitable infrastructure requires layers of custodial licensing, fiduciary intermediaries, and manual reconciliation because an operator sits in the middle holding third-party funds.

VeriChar replaces custodial discretion with protocol-level enforcement on the XRP Ledger.

Rather than bolting compliance on after the fact, VeriChar's open-source stack uses native XRPL primitives and cryptographic controls so the platform never takes possession of funds, never holds signing keys, and cannot unilaterally release or redirect an escrow:

- **Native XRPL Conditional Escrow (`PREIMAGE-SHA-256`):** Donors sign `EscrowCreate` transactions directly from self-custody wallets, locking capital on-ledger payable exclusively to the verified vendor, with each need's own non-zero `DestinationTag` and a mandatory `CancelAfter` expiry.
- **Zero-Custody Fulfillment Vault & 2-of-2 Key Split (Plan v8):** The donor's own browser creates each gift's `PREIMAGE-SHA-256` condition and seals the fulfillment automatically into an off-ledger cryptographic vault: an AES-256-GCM envelope, bound to that gift's terms, whose key is split 2-of-2 over GF(256) between the need's vendor key and the charity's account-bound release key (held in its zero-knowledge key vault). The vault holds data, never funds, and is not an XRPL `SingleAssetVault`. The vendor proves delivery, the charity confirms it, and only then can the vendor open it, so no single party — and never VeriChar — can act alone. There is no release-condition pool, ever: every need keeps its own escrow, gift tag (`DestinationTag`), and refund date (`CancelAfter`). `SignerListSet` quorum enforcement with `asfDisableMaster` remains available as an additional Testnet governance helper.
- **Permissioned Protocol Gating (`DepositAuth`, `DepositPreauth`, & Permissioned Domains):** A recipient can turn on Deposit Authorization and preauthorize credentials with DepositPreauth, and Permissioned Domain membership can be checked on the ledger (built and checked on Testnet). The vendor proves delivery with an itemized invoice, a live photo and live GPS location taken at drop-off, plus signed delivery metadata, and the charity confirms receipt with a step-up check. Optional independent delivery oracles for large vendors are a roadmap item.
- **Deterministic Settlement & Permissionless Recovery:** Once the vendor's delivery proof and the charity's confirmation are verified, the vendor opens "Release now" on the vendor page, unlocks the account vault once with a passkey or the vault passcode, and the vendor's own wallet signs and submits `EscrowFinish` (VeriChar never submits it; the legacy auto-release engine works only for vendor keys registered earlier). It settles directly to the vendor in 3–5 seconds at sub-cent network cost (XRPL transaction costs are destroyed by the protocol and paid to no one), with 0% VeriChar platform fees for donors, charities, and vendors. If confirmation never arrives, permissionless `EscrowCancel` returns capital directly to the donor after expiry.
- **Cross-Currency Liquidity & Hash-Only Auditability:** Native XRPL path-finding bridges currencies into settlement without VeriChar touching funds, while structured hash-only `verichar/*` on-chain memos create a permanent, publicly verifiable audit trail with zero personal data on-ledger.

Every layer of the protocol, verification logic, and compliance architecture is open-source and inspectable by donors, charities, corporate boards, auditors, and regulators at [verichar.net](https://verichar.net/) and [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net).

*Status: Plan v8 runs on XRPL Testnet only. The release rule book is a draft, and Mainnet is closed by default (fail-closed `NETWORK` switch).*

**You don't have to trust us. Verifiable charity onchain. Proof over promises.**

**Brianne Salato**
Founder & Architect, VeriChar.Net
