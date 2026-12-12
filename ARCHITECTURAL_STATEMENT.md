# Architectural Statement: Protocol-Enforced Settlement & Verifiable Compliance

*VeriChar.Net — Open-Source Infrastructure Built on the XRP Ledger*

Conventional charitable infrastructure requires layers of custodial licensing, fiduciary intermediaries, and manual reconciliation because an operator sits in the middle holding third-party funds.

VeriChar replaces custodial discretion with protocol-level enforcement on the XRP Ledger.

Rather than bolting compliance on after the fact, VeriChar's open-source stack uses native XRPL primitives and cryptographic controls so the platform never takes possession of funds, never holds signing keys, and cannot unilaterally release or redirect an escrow:

- **Native XRPL Conditional Escrow (`PREIMAGE-SHA-256`):** Donors sign `EscrowCreate` transactions directly from self-custody wallets, locking capital on-ledger payable exclusively to the verified vendor, with each need's own non-zero `DestinationTag` and a mandatory `CancelAfter` expiry.
- **Zero-Custody Fulfillment Vault & 2-of-2 Key Split (Plan v8):** The donor's browser creates the `PREIMAGE-SHA-256` condition and seals the fulfillment automatically into an off-ledger cryptographic vault: an AES-256-GCM envelope whose key is split 2-of-2 over GF(256). The vault holds data, never funds, and is not an XRPL `SingleAssetVault`. One encrypted half is held by the vendor and the other is bound to the charity's verified device, so no single party — and never VeriChar — can release alone. There is no release-condition pool, ever. `SignerListSet` quorum enforcement with `asfDisableMaster` remains available as an additional Testnet governance helper.
- **Permissioned Protocol Gating (`DepositAuth`, `DepositPreauth`, & Permissioned Domains):** Settlement accounts enforce ledger-native deposit gating and cryptographic credential checks alongside two-tier delivery verification (independent delivery oracles for enterprise vendors; vendor-signed, charity-countersigned proof of delivery for local vendors).
- **Deterministic Settlement & Permissionless Recovery:** Once the vendor's delivery proof and the charity's confirmation are verified, `EscrowFinish` is submitted automatically and settles directly to the vendor in 3–5 seconds at sub-cent network cost (XRPL transaction costs are destroyed by the protocol and paid to no one), with 0% VeriChar platform fees for donors and charities. If confirmation never arrives, permissionless `EscrowCancel` returns capital directly to the donor after expiry.
- **Cross-Currency Liquidity & Hash-Only Auditability:** Native XRPL path-finding bridges currencies into settlement without VeriChar touching funds, while structured hash-only `verichar/*` on-chain memos create a permanent, publicly verifiable audit trail with zero personal data on-ledger.

Every layer of the protocol, verification logic, and compliance architecture is open-source and inspectable by donors, charities, corporate boards, auditors, and regulators at [verichar.net](https://verichar.net/) and [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net).

*Status: Plan v8 is the locked design. Its code is being built on XRPL Testnet and is not yet merged; Mainnet is disabled.*

**You don't have to trust us. Verifiable charity onchain. Proof over promises.**

**Brianne Salato**
Founder & Architect, VeriChar.Net
