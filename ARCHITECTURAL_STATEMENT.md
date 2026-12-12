# Architectural Statement: Protocol-Enforced Settlement & Verifiable Compliance

*VeriChar.Net — Open-Source Infrastructure Built on the XRP Ledger*

Conventional charitable infrastructure requires layers of custodial licensing, fiduciary intermediaries, and manual reconciliation because an operator sits in the middle holding third-party funds.

VeriChar replaces custodial discretion with protocol-level enforcement on the XRP Ledger.

Rather than bolting compliance on after the fact, VeriChar's open-source stack uses native XRPL primitives and cryptographic controls so the platform never takes possession of funds, never holds signing keys, and cannot unilaterally release or redirect an escrow:

- **Native XRPL Conditional Escrow (`PREIMAGE-SHA-256`):** Donors sign `EscrowCreate` transactions directly from self-custody wallets, locking capital on-ledger payable exclusively to the verified vendor with a mandatory `CancelAfter` expiry.
- **Zero-Custody Fulfillment Sealing on the Donor's Device:** The donor's own browser creates each gift's condition and seals its fulfillment with AES-256-GCM bound to that escrow, then splits the sealing key 2-of-2 over GF(256) between the need's vendor key and the charity's device-bound key. The vendor proves delivery, the charity confirms it, and only then can the vendor open it, so no single party — and never VeriChar — can act alone. There is no release-condition pool: every need keeps its own escrow, gift tag (`DestinationTag`), and refund date (`CancelAfter`).
- **Permissioned Protocol Gating (`DepositAuth`, `DepositPreauth`, & Permissioned Domains):** Settlement accounts enforce ledger-native deposit gating and cryptographic credential checks alongside two-tier delivery verification (independent delivery oracles for enterprise vendors; vendor-signed, charity-countersigned proof of delivery for local vendors).
- **Deterministic Settlement & Permissionless Recovery:** Once delivery is cryptographically confirmed, `EscrowFinish` settles directly to the vendor in 3–5 seconds at sub-cent network cost, with 0% VeriChar platform fees for donors and charities. If confirmation never arrives, permissionless `EscrowCancel` returns capital directly to the donor after expiry.
- **Cross-Currency Liquidity & Hash-Only Auditability:** Native XRPL path-finding bridges currencies into settlement without VeriChar touching funds, while structured hash-only `verichar/*` on-chain memos create a permanent, publicly verifiable audit trail with zero personal data on-ledger.

Every layer of the protocol, verification logic, and compliance architecture is open-source and inspectable by donors, charities, corporate boards, auditors, and regulators at [verichar.net](https://verichar.net/) and [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net).

**You don't have to trust us. Verifiable charity onchain. Proof over promises.**

**Brianne Salato**
Founder & Architect, VeriChar.Net
