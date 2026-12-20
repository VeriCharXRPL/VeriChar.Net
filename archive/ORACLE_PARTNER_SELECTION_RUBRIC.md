> **Retired.** This rubric is historical: under the Plan v8 own-oracle design, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. No outside partner is selected for delivery verification.

# VeriChar.Net — Outside Oracle Partner Selection Rubric

**Document type:** Pre-engagement governance and selection rubric, plus an exploratory outreach template. This is **not** a partner agreement, a short-list, a letter of intent, or a claim that any organization has been contacted, selected, or engaged.

**Prepared:** 1 December 2026 (America/Chicago)  
**Prepared by:** Brianne Salato — Founder & Architect, VeriChar.Net (solo founder; never a group project)  
**Code base:** `github.com/VeriCharXRPL/VeriChar.Net`, branch `main` at `468bf6b` (merge of PR #23)  
**Contact:** [VeriChar@proton.me](mailto:VeriChar@proton.me) · [verichar.net](https://verichar.net) · [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net)

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper.


**No oracle partner, vendor, audit firm, carrier, or other organization is named as a candidate or partner in this document.** Bracketed `[PLACEHOLDER]` fields in the email template are to be filled only when the founder actually selects a recipient. Nothing here has been sent. Weights, passing scores, and archetypes below are a proposed framework for the founder to apply; they are not a signed policy and they close no readiness gate.

---

## Candid status (please read first)

| Fact | Current state |
| --- | --- |
| Network | **XRPL Testnet only** |
| Mainnet readiness | **`ready_for_mainnet: false`** — 8 of 34 gates verified (24 Core Goods + 10 Care Vouchers), **26 pending sign-off**, including `oracle_partner_and_pod_pilot` and `key_ceremony_signer_custody` |
| Product doors | All four closed; endpoints answer **`403 compliance_closed`** |
| Oracle partners | **None engaged. None claimed. No production signer key exists. No key ceremony has been performed.** |
| Test suite | **392 / 392** backend tests passing, including live Testnet coverage of 2-of-2 release and single-signer rejection (`tefBAD_QUORUM`) in `backend/tests/multisig_custody_testnet_test.js` |

The earlier architecture **required outside oracle partners**. Either missing partner, or any partner that is VeriChar or under VeriChar's common control, means the 2-of-2 release path must not be used with real funds.

---

## 1. Governance rule: two independent signers, never VeriChar

VeriChar's release path is a native XRPL 2-of-2. Both signatures are required. The master key of the release account is disabled. The escrow fulfillment is sealed and the sealing key is split 2-of-2. These mechanics are specified in [`ARCHITECTURAL_STATEMENT.md`](../docs/ARCHITECTURAL_STATEMENT.md), [`KEY_CEREMONY_PROTOCOL.md`](../docs/KEY_CEREMONY_PROTOCOL.md), whitepaper v0.9.1, and `backend/src/multisig.js` (`DOUBLE_ORACLE_POLICY = { signerCount: 2, signerQuorum: 2, signerWeight: 1 }`).

**Non-negotiable independence rules (proposed for every future agreement):**

1. **Neither oracle may be VeriChar, an employee or contractor of VeriChar, or an entity under common control with VeriChar.** "Common control" here means overlapping ownership, overlapping directors or officers with signatory authority, or any arrangement in which Brianne Salato or VeriChar can direct the oracle's attestation or key use.
2. **The two outside partners must be independent of each other** on the same terms. No person may control both signer keys. No shared HSM, shared seed, or shared operational wallet.
3. **VeriChar never holds a signer key, seed, private key, key share, backup, or "temporary" copy.** VeriChar receives only each signer's classic address and public key. This is rule 1 of [`KEY_CEREMONY_PROTOCOL.md`](../docs/KEY_CEREMONY_PROTOCOL.md).
4. **Quorum stays 2-of-2 and is never lowered.** A single signature must continue to be rejected by the ledger (`tefBAD_QUORUM`).
5. **Attestations are bound to one escrow** (owner, sequence, and condition), expire within 24 hours, carry only hashes of order or delivery references (never customer personal data), and cannot be reused on a different escrow.
6. **An oracle may refuse to attest** a disputed or unverified delivery. Disagreement means the escrow is not released; after `CancelAfter`, permissionless `EscrowCancel` returns funds to the donor. That refund path was proven live on Testnet on 1 December 2026 (`EscrowCancel` `F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3`, ledger 137413; 5,000,000 drops returned to the donor). See [`OPS_DRILL_EVIDENCE_2026-12-01.md`](../docs/OPS_DRILL_EVIDENCE_2026-12-01.md) § 4.3.
7. **Selection, scoring, and recusal are documented.** A candidate that fails independence (criterion A below) is disqualified, regardless of score on other criteria.

Until two partners have signed, completed a witnessed key ceremony, and a Testnet pilot has been written up, gate `oracle_partner_and_pod_pilot` stays pending. Until the ceremony is actually carried out and logged (public values only), gate `key_ceremony_signer_custody` stays pending.

---

## 2. Two roles that must not collapse into one organization

The integration is vendor-agnostic: any party that can sign with an Ed25519 or secp256k1 key can technically take part. The *roles* are not interchangeable.

| Role | What this partner attests | Typical (not selected) archetype |
| --- | --- | --- |
| **Signer A — `vendor_fulfillment`** | The named vendor's order was fulfilled as invoiced for *this* escrow (item, quantity, destination hash, order-reference hash). | The vendor's own order and delivery system, operated so that its signing key is organizationally independent of VeriChar; or an independent invoice / procurement attestation provider acting for that vendor |
| **Signer B — `delivery_confirmation`** | Independent confirmation that delivery occurred (carrier scan, receiving-charity countersignature, or equivalent). | An independent logistics or tracking attestation provider, a CPA / assurance firm performing agreed-upon procedures, or an independent nonprofit verification organization |

Tier 2 (small-vendor proof of delivery) is a related pilot path: the vendor hashes evidence on its own device and signs; the receiving charity or an independent verifier listed in `VENDOR_POD_TRUSTED_RECEIVERS_JSON` countersigns. A complete Mainnet-quality program still needs at least one Tier 1 2-of-2 arrangement **and** one Tier 2 pilot, signed off, as stated in [`MAINNET_READINESS.md`](../docs/MAINNET_READINESS.md). No vendor relationship is claimed today.

Reference helpers (run on the partner's machine, with the partner's key): `createOracleAttestation` and `signOracleAttestation` in `backend/src/vendorVerification.js`. Registration with VeriChar is **public key + role + `independent_of_verichar: true` only**, via `VENDOR_ORACLE_REGISTRY_JSON`.

---

## 3. Weighted evaluation criteria (proposed)

Score each candidate 0–5 on every criterion (0 = fail / not evidenced, 5 = strong, independently evidenced). Multiply by the weight. **Independence is a gate, not just a weight:** a 0 on criterion A disqualifies the candidate, even if the weighted total would otherwise pass.

Proposed passing bar for a partner to advance to a Testnet pilot discussion: no disqualify on A, and a weighted total of **at least 70 / 100**, with no score below 3 on B, C, or D. The founder may raise this bar; it should not be lowered quietly to "get someone signed."

| ID | Criterion | Weight | What "5" looks like | What "0" looks like |
| --- | --- | --- | --- | --- |
| **A. Legal and organizational independence** | 25% | Separate legal entity from VeriChar and from the other oracle; no common control, overlapping signatories, or revenue share that lets VeriChar direct attestations; independence representation is contract-ready | Common officers, VeriChar-held key, or an arrangement where VeriChar can compel a signature |
| **B. Invoice and delivery verification capability** | 20% | Can verify, from primary evidence it is authorized to see, that a nonprofit vendor invoice and a delivery event match the escrowed need, and can hash that evidence without sending personal data to VeriChar | Cannot see or attest delivery or invoice facts except by taking VeriChar's word |
| **C. Operational security and key-management readiness** | 20% | Willing and able to follow [`KEY_CEREMONY_PROTOCOL.md`](../docs/KEY_CEREMONY_PROTOCOL.md): new HSM or XRPL-capable hardware wallet, witnessed generation, offline backup the partner holds, public-key-only export, possession proof via `walletProof.js`, no secret in email or chat | Willing to let VeriChar generate or store the key, or to keep a seed on a networked general-purpose machine |
| **D. Liveness, SLA, and failover** | 15% | Written liveness target (for example, attestation or reasoned refusal within an agreed number of business hours); documented backup signer *inside the same organization* who is not a second oracle; understands that downtime delays release but does not strand funds after `CancelAfter` | No uptime commitment, and no plan if the signer is unavailable |
| **E. Conflicts of interest and recusal** | 10% | Written recusal when the partner, an affiliate, or a major client is the vendor, the charity, or a party to a disputed delivery; log of recusals available for audit | Would attest its own disputed delivery, or has undisclosed conflicts |
| **F. Liability, insurance, and auditability** | 10% | Professional-liability and cyber coverage appropriate to attestation risk; willingness to keep an audit trail of attestation hashes and refusals (no personal data); contract terms Illinois counsel can review | No insurance, no audit trail, or terms that forbid any review of the partner's process |

**Scoring notes.**

- Evidence should be documents and a conversation, not marketing copy. This rubric invents no "certified partner" mark.
- A candidate may be strong for Signer B and weak for Signer A (or the reverse). Score the role they are being considered for.
- Compatibility with the incident runbook ([`INCIDENT_RESPONSE_RUNBOOK.md`](../docs/INCIDENT_RESPONSE_RUNBOOK.md) §§ 2 and 4: compromise, lost key, signer-list rotation that must be multi-signed by the *current* 2-of-2, never re-enabling the master key) is part of criteria C and D.

---

## 4. Candidate archetypes (illustrative only — no named organizations)

These are **types of organization** the founder may later consider. Listing an archetype is not a partnership, a solicitation of a named firm, or a claim of interest from anyone.

| Archetype | Roles it may fit | Why it might score well | Typical independence / conflict watch-outs |
| --- | --- | --- | --- |
| Independent nonprofit audit or verification organization | Signer B; sometimes a Tier 2 trusted countersigner | Experience confirming that a delivery or program expense occurred, and a mission aligned with public evidence | Must not be funded or controlled by VeriChar; recuse if it is also the receiving charity |
| CPA or assurance firm (agreed-upon procedures, not a financial-statement audit of VeriChar) | Signer B; possibly Signer A for invoice fidelity | Professional standards, insurance, and audit trails | The firm that may later audit VeriChar's own financials should not also be an oracle, to preserve independence both ways |
| Independent logistics, carrier-tracking, or procurement attestation provider | Signer B (delivery); sometimes Signer A if it independently attests vendor fulfillment | Primary access to tracking or receiving events | Must not be the vendor's only internal shipping clerk with no organizational separation; must not share a signing key with the vendor oracle |
| Vendor's own order system, if legally and operationally separate from VeriChar | Signer A only | Closest to the invoice and fulfillment record | **Cannot also be Signer B.** Cannot be under VeriChar control. Recuse on self-disputed deliveries; Signer B must still independently confirm |

Do not treat a well-known brand in any of these categories as a pre-selected partner. Outreach happens only when the founder fills in a real `[ORGANIZATION_NAME]` and sends a message.

---

## 5. Structured scorecard (copy for each candidate)

Use one sheet per organization, per role. Keep it offline if it contains non-public notes. **Do not commit evaluations that name a real organization to git unless the founder later decides to publish a redacted version.**

```text
VeriChar.Net oracle-partner scorecard (template)
Date (America/Chicago): __________
Scorer: Brianne Salato, Founder & Architect
Candidate organization: [ORGANIZATION_NAME]     (not a partner unless a later agreement is signed)
Proposed role:  Signer A (vendor_fulfillment)  /  Signer B (delivery_confirmation)  /  Tier 2 countersigner
Network under discussion: XRPL Testnet only (Mainnet is not in scope until all 24 Core Goods gates close; the 10 Care Voucher gates block Care Vouchers only)

Independence gate (A):  pass / FAIL (fail = stop)
Common-control check vs VeriChar:            pass / fail    Notes: __________
Independence vs the other prospective oracle: pass / fail / n/a (other not yet identified)
VeriChar would hold a key or share:          no / YES (disqualify)

Criterion          Score (0-5)    Weight    Weighted (score x weight x 20)
A Independence         __ / 5      25%         ______
B Verification cap.    __ / 5      20%         ______
C Key-ceremony ready   __ / 5      20%         ______
D Liveness / SLA       __ / 5      15%         ______
E Conflicts / recusal  __ / 5      10%         ______
F Insurance / audit    __ / 5      10%         ______
Weighted total                                 ______ / 100

Any score below 3 on B, C, or D?   yes / no
Advances to Testnet pilot talk?    yes / no    (proposed bar: A pass, total >= 70, no B/C/D below 3)
Disqualifiers observed: __________
Follow-up questions: __________
Decision:  do not contact  /  exploratory conversation only  /  postpone
This sheet is not an agreement.
```

The "weighted" column is `score × weight × 20` so that a perfect 5 on every row totals 100 (because `5 × 1.00 × 20 = 100`). Example: a 4 on criterion A contributes `4 × 0.25 × 20 = 20`.

---

## 6. Suggested exploratory process (no one is in it today)

1. Founder identifies a possible archetype and a real organization, fills the placeholders, and sends the template in § 7 (or a close rewrite).
2. Introductory call: explain Testnet-only status, independence rules, and that this is exploratory.
3. Complete the scorecard with evidence. Stop if independence fails.
4. If the bar is met, a **Testnet-only** pilot discussion may begin: witnessed key ceremony on Testnet, a handful of simulated or Testnet-value needs, written review of failures. Success criteria are agreed in writing before any Mainnet discussion. This matches the pilot shape already proposed in [`LEGAL_AND_AUDIT_BRIEFING.md`](../docs/LEGAL_AND_AUDIT_BRIEFING.md) Part C.
5. A second, independent partner is recruited the same way. One partner is not enough.
6. Only after legal counsel, the security review, both ceremonies, and a signed-off pilot would the founder consider the `oracle_partner_and_pod_pilot` gate. Even then, Mainnet stays off until every other gate, including `founder_signoff`, is closed.

---

## 7. Ready-to-send exploratory outreach email (template only)

Replace every `[PLACEHOLDER]` before sending. **Do not send this message with placeholders intact. No recipient is selected in this repository.**

**From:** Brianne Salato — Founder & Architect, VeriChar.Net (`VeriChar@proton.me`)  
**To:** `[CONTACT_NAME]`, `[ORGANIZATION_NAME]` (`[CONTACT_EMAIL]`)  
**Subject:** Exploratory conversation: independent delivery-verification role for VeriChar.Net (Testnet; no agreement proposed yet)

Dear `[CONTACT_NAME]`,

I am Brianne Salato, the solo founder and architect of VeriChar.Net, an open-source project that uses native XRP Ledger conditional escrow so a donor can fund a charity's itemized need by paying the vendor directly. Release is designed to require two independent confirmations of delivery. VeriChar cannot be one of those two confirmers, and it never holds donor funds or signing keys.

I am writing to explore, with no commitment on either side, whether `[ORGANIZATION_NAME]` would ever be open to a conversation about serving as one independent verification party — specifically in a `[PROPOSED_ROLE: vendor-fulfillment signer / delivery-confirmation signer / Tier 2 countersigner]` role — in a **Testnet pilot** that would be scoped in writing before any work started. No oracle partner is currently engaged, and this message is not an offer, a nomination, or a claim of partnership.

The current state of the project is public and deliberately conservative: XRPL Testnet only, `ready_for_mainnet: false` (8 of 34 gates verified, 26 pending), and all four product doors closed (`403 compliance_closed`). The backend test suite is 392 / 392 passing. A 1 December 2026 drill showed, among other things, that if confirmation never arrives, a third party can cancel the expired escrow and the funds return to the donor (`EscrowCancel` transaction `F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3` on XRPL Testnet).

The selection rubric, the key-ceremony protocol (no ceremony has been performed), the architectural statement, and the legal briefing's partner outline are here:

- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/archive/ORACLE_PARTNER_SELECTION_RUBRIC.md
- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/KEY_CEREMONY_PROTOCOL.md
- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/ARCHITECTURAL_STATEMENT.md
- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_AND_AUDIT_BRIEFING.md

If a partnership ever happened, the non-negotiable terms would include: your organization generates and holds its own hardware key; VeriChar never sees a seed or share; attestations contain only hashes, never constituent personal data; you may refuse to attest a disputed delivery; and you would remain independent of VeriChar and of the other oracle.

I would welcome a brief introductory call, or a frank note if this is not something `[ORGANIZATION_NAME]` would consider. There is no deadline and no expectation of a yes.

Thank you for your time.

Brianne Salato  
Founder & Architect, VeriChar.Net  
VeriChar@proton.me  
https://verichar.net

---

*End of template. This file is a selection rubric prepared prior to any outreach or engagement. It names no partners and creates no relationship.*
