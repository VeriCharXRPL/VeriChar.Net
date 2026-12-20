# VeriChar.Net — Legal Counsel Outreach Packet

**Document type:** Pre-engagement outreach and inquiry template. This is **not** a legal opinion, engagement letter, or claim that counsel has been retained.

**Prepared:** 1 December 2026 (America/Chicago)  
**Prepared by:** Brianne Salato — Founder & Architect, VeriChar.Net (solo founder; never a group project)  
**Code base:** `github.com/VeriCharXRPL/VeriChar.Net`, branch `main` at `468bf6b` (merge of PR #23)  
**Contact:** [VeriChar@proton.me](mailto:VeriChar@proton.me) · [verichar.net](https://verichar.net) · [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net)

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper. **December 12, 2026 (Wave 5) update:** the network, release, and control wording in this file's body has been updated to Plan v8; the release account now appears only as an optional Testnet helper, not the release path.


**No firm, attorney, or engagement is named or implied in this packet.** Bracketed `[PLACEHOLDER]` fields in the email template are to be filled only when the founder actually selects a recipient. Nothing here has been sent.

---

## Candid status (please read first)

| Fact | Current state |
| --- | --- |
| Network | **XRPL Testnet only.** Mainnet is closed by one fail-closed `NETWORK` switch in `config.js`: it defaults to `testnet`, rejects unknown values, and refuses `NETWORK=mainnet` unless `MAINNET_ENABLED=true` is also set, and `XRPL_WS_URL` must be `wss:` on the active network's allowlist. The M2 startup readiness gate in `server.js` also refuses Mainnet boot unless `ready_for_mainnet: true`, and `compliance.js` keeps the product doors closed in source |
| Mainnet readiness | **`ready_for_mainnet: false`** — 8 of 34 gates verified (24 Core Goods + 10 Care Vouchers), **26 pending sign-off** ([`MAINNET_READINESS.md`](MAINNET_READINESS.md); live at `GET https://api.verichar.net/v1/mainnet/readiness`) |
| Product doors | All four remain closed in source (`accept donation`, `issue tax receipt`, `mark charity verified`, `submit ledger transaction`) and answer **`403 compliance_closed`** |
| Mainnet API paths | **`404 network_unavailable`** |
| Signing seeds | No endpoint accepts or returns a seed. `POST /v1/networks/testnet/credentials` answers `405` |
| Test suite | **392 / 392** backend tests passing (`XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test`) |
| Legal opinion | **None obtained. None claimed. No counsel is engaged.** |
| Public site | In development, Testnet only. No real donations, no Mainnet funds, no live yield, no dust sweeps. |

This packet exists so tax/nonprofit counsel and fintech/money-transmission counsel can start from the actual architecture, the live Testnet evidence, and a precise question list instead of burning hours on basic plumbing. It does not close any gate. Gates `non_custodial_legal_opinion`, `charity_verification_signoff`, counsel review of `sanctions_screening`, and `privacy_review` stay **pending sign-off** until a written opinion or review exists.

---

## 1. Executive architectural brief (one page)

**What VeriChar is.** Open-source charitable-giving infrastructure on the XRP Ledger, designed so the platform never takes possession of funds, never holds signing keys, and cannot unilaterally release or redirect an escrow. The current paper is [`verichar-whitepaper-v0.9.3.md`](verichar-whitepaper-v0.9.3.md). Its section 8 and the public page [verichar.net/hurdles](https://verichar.net/hurdles) ([`HURDLES_AND_ANSWERS.md`](HURDLES_AND_ANSWERS.md)) list the objections the founder expects, with a status label on each. The legal ones (completed-gift timing, money transmission, solicitation) are marked open and are the questions below. The one-page design summary is [`ARCHITECTURAL_STATEMENT.md`](ARCHITECTURAL_STATEMENT.md). The longer counsel briefing, with file-level citations, is [`LEGAL_AND_AUDIT_BRIEFING.md`](LEGAL_AND_AUDIT_BRIEFING.md).

**The money path (today's intended model, proven on Testnet, not live on Mainnet).**

1. A donor, from **their own self-custody wallet**, signs a native XRPL `EscrowCreate` with a PREIMAGE-SHA-256 condition and a mandatory `CancelAfter`. The destination is the **vendor** that will supply a charity's itemized need — not VeriChar, and not a pooled VeriChar account.
2. The XRP is locked by the ledger itself. VeriChar is not on the money path and has no account that receives the gift.
3. Release (`EscrowFinish`) is designed to occur only after **the vendor's signed delivery proof and the charity's confirmation** (Plan v8). Neither party is VeriChar. The donor's own browser creates the PREIMAGE-SHA-256 condition and seals the fulfillment (AES-256-GCM) into an off-ledger fulfillment vault, the gift's release kit. The release kit is data, never funds, and is not an XRPL `SingleAssetVault` (XLS-65). The sealing key is split 2-of-2: one share is encrypted to the need's vendor release key and one to the charity's device-bound key, so one half alone opens nothing. After confirming, the charity's browser re-locks its half to the vendor key and posts only ciphertext. The vendor's own release engine (`npm run oracle:auto-release`) or the vendor page's "Release now" then recovers the fulfillment on the vendor's side and submits `EscrowFinish` from the **vendor's own wallet**, which pays the network fee. VeriChar never signs or submits `EscrowFinish` and never holds funds, keys, readable key shares, or fulfillments. There is no release-condition pool, ever. (A 2-of-2 `SignerListSet` + `asfDisableMaster` release account remains in the code only as an optional Testnet helper; it is not the release path.)
4. If confirmation never arrives, **anyone** may submit `EscrowCancel` after `CancelAfter`. The ledger always returns 100% of the escrowed XRP to the **donor (escrow owner)**, never to the cancel submitter, never to VeriChar.
5. VeriChar's stated platform fee is **0%**. Only XRPL network fees apply. The charity never receives or holds the donated principal.

**What the code enforces today (not a legal conclusion).** Donor-created escrows; no seed endpoints; four product doors closed; fail-closed network startup (`NETWORK` defaults to `testnet`; Mainnet needs `MAINNET_ENABLED=true` and every readiness gate signed off); hash-only `verichar/*` on-chain memos (no personal data on the ledger); official U.S. Treasury OFAC SDN sync with SHA-256 provenance; encrypted waitlist/intake (AES-256-GCM) behind Cloudflare Turnstile. A written inventory of personal data, sub-processors, proposed retention, and data-subject procedures is in [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md).

**Live Testnet mechanics already demonstrated (1 December 2026 drill).** Recorded in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md), network `wss://testnet.xrpl-labs.com`, explorer `https://testnet.xrpl.org/transactions/<hash>`:

| Mechanic | Result | Evidence |
| --- | --- | --- |
| Wallet-ownership proof | Off-ledger proof verified; address read back at validated ledger **137399** | Section 4.1 of the drill record |
| `DepositAuth` enabled | `AccountSet` `tesSUCCESS` | `CDFE8AD738533DBAA947BC23EF1E5FFCD480470CE4D58CEBCB27D7C1199931FF` (ledger 137401) |
| Unauthorized payment blocked | `tecNO_PERMISSION` | `F993D165A6B974FA327738073C816C8D9ED1ADE87547A855CC66F146A325FD1E` (ledger 137403) |
| `DepositPreauth` then authorized payment | both `tesSUCCESS` | `8B68679DE54B0FAE2C821C51490B4DD8F9B75DA8DEF316D398B4FB80024CA961` (137405); `F67EA3D4157B037D10503ACFBEEE342D84559C57425FCF5E230C9942DEC2A107` (137407) |
| Donor `EscrowCreate` (5 XRP, `CancelAfter` required) | `tesSUCCESS` | `9DFA5C36B52B9E9179E9CBEAD5537404E77811C95204C3ADEEDC75054A604DFD` (ledger 137409) |
| Third-party permissionless `EscrowCancel` | `tesSUCCESS`; **5,000,000 drops returned to the donor**; sweeper received none of the escrow | `F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3` (ledger 137413) |

Public Testnet addresses used in that drill (no seeds recorded): donor / escrow owner `rGppzxDowSN6eaLru4svk2NzQdwz7PhQxn`; recipient `raueoYUJwSp1j9YYZ9TZW9gQNCQ5QLgzdU`; independent sweeper `rJW1RsDKiV22w2fzLZkF3tyKaNxwRj7eCU`.

**What has not happened, and must not be assumed.** No Mainnet funds. No tax receipts. No completed-gift determination. No money-transmitter license, exemption, or no-action letter. No charitable-solicitation or commercial co-venturer registration. No privacy review by counsel. No oracle-partner agreement. No security audit or penetration test. "Yield for Good," "From Dust to Dreams," and any endowment or dust-sweep idea are **roadmap / Phase 2 only** and are not active.

**Design posture the founder is asking counsel to test — not to accept as true.** Whitepaper v0.9.1, section 6, describes VeriChar as intending to be a software provider whose users keep total independent control of the value, consistent with the approach in FinCEN FIN-2019-G001, and a software-only role under the Illinois Digital Assets and Consumer Protection Act (205 ILCS 731) when the provider does not control transactions. Whether a regulator or a court would agree is exactly what this engagement must answer. The whitepaper is not legal advice.

---

## 2. Specific legal questions to resolve before Mainnet

Please treat these as the core of a written opinion or memorandum. Additional file-level questions already listed in [`LEGAL_AND_AUDIT_BRIEFING.md`](LEGAL_AND_AUDIT_BRIEFING.md) Parts A3–A6 remain in scope and should be read with this list. Illinois is the founder's starting jurisdiction; counsel should say which other states to prioritize.

### 2.1 IRC §170 completed-gift and charitable deductibility timing

**Facts counsel should assume, unless they tell us the facts are incomplete:**

- The donor signs `EscrowCreate` from their own wallet, payable to a vendor supplying a listed need of a 501(c)(3), not to VeriChar.
- The escrow is conditional (PREIMAGE-SHA-256) and has a mandatory `CancelAfter`.
- After `CancelAfter`, **permissionless** `EscrowCancel` returns 100% of the escrowed amount to the donor. This was proven live on Testnet (`F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3`).
- Release to the vendor occurs only if the vendor's delivery proof and the charity's confirmation arrive and the vendor's own wallet then submits a successful `EscrowFinish` (Plan v8).
- Whitepaper v0.9.1, section 6: "The charity, not VeriChar, issues donor acknowledgments. Because an unfulfilled escrow can return to the donor at `CancelAfter`, acknowledgments should reflect a completed fulfillment, not merely the opening of an escrow."
- VeriChar does not issue tax receipts (that product door is closed). VeriChar is not a donor-advised fund. VeriChar does not claim to be a 501(c)(3).

**Questions:**

1. Under IRC §170 and the completed-gift cases (dominion and control; conditions subsequent vs. conditions precedent; possibility of reversion), is a donor's `EscrowCreate` a completed charitable contribution at the moment of escrow, or only if and when `EscrowFinish` pays the vendor? If neither, when?
2. If deductibility attaches only at `EscrowFinish`, what acknowledgment (IRC §170(f)(8) / contemporaneous written acknowledgment, and Pub 526 substantiation) should the charity issue, and what must it not say at `EscrowCreate`? If the escrow later cancels, what correction is required?
3. Does paying a **vendor** (rather than the charity's bank account) for a listed program need still qualify as a contribution "to or for the use of" a qualified organization, provided the need is an organizational/program need and not a personal earmark? What facts would break that?
4. What is the tax treatment if the donor's escrow cancels and the XRP returns? Is there a contribution at all for that tax year?
5. What, if anything, may VeriChar say on the public site about deductibility **before** this opinion exists? (Current posture: no deductibility is claimed.)

### 2.2 FinCEN and state money-transmitter boundaries (non-custodial design)

**Facts:** zero custody of donor funds; zero signing seeds or private keys held by VeriChar; direct donor-to-vendor settlement on the ledger; the donor's own browser creates the condition and seals the fulfillment into the off-ledger fulfillment vault (not an XRPL `SingleAssetVault`); the sealing key is split 2-of-2 between the need's vendor (its registered release key) and the charity (its device-bound key); the vendor's own release engine or browser submits `EscrowFinish` from the vendor's wallet after delivery proof and the charity's confirmation and re-locked half; VeriChar's server prepares only unsigned payloads (the donor's `EscrowCreate`, the refund `EscrowCancel`, and an `EscrowFinish` template with no fulfillment) and never signs or submits `EscrowFinish`; VeriChar serves the SRI-pinned release-kit script and stores the ciphertext key halves and the parties' wallet-signed public release keys; a fail-closed gate can *refuse to prepare* a release or pause giving to a need but cannot move funds; VeriChar can help issue or revoke an XLS-70 credential that gates `DepositAuth` accounts; there is no release-condition pool.

**Questions:**

1. **Federal (FinCEN / BSA).** Given those facts, is VeriChar a money transmitter under 31 C.F.R. § 1010.100(ff) as interpreted in FIN-2019-G001? Does that change because VeriChar runs the public API that prepares unsigned payloads, operates official OFAC SDN sync and a report-only re-screening runner, serves the SRI-pinned release-kit script, stores the ciphertext key halves and public release keys, or will register Tier 1 oracle public keys in `VENDOR_ORACLE_REGISTRY_JSON`?
2. **The key-share holders (the vendor and the charity) and a future Tier 1 attestation signer.** Under Plan v8 the two encrypted key halves are held by the need's vendor and the charity's device; the charity re-locks its half to the vendor key, and the vendor's own wallet submits `EscrowFinish`. Does holding a half, re-locking it, or submitting `EscrowFinish` create money-transmitter or custodial exposure for them, or for VeriChar? Would a future Tier 1 attestation signer that only signs delivery attestations create that exposure? (No such signer exists today; none is engaged.)
3. **State money transmission, starting with Illinois.** Under 205 ILCS 731 and Illinois money-transmission law, and then in other states where donors, charities, or vendors will be located, does this model need a license, qualify for an exemption, or need a no-action position? Which states should be analyzed first?
4. **Control edge cases.** Are any of these "control" for licensing purposes: (a) VeriChar serving the SRI-pinned release-kit script and storing the ciphertext key halves and public release keys (it never holds a key, a readable half, or the fulfillment); (b) VeriChar's ability to deny a release through the fail-closed gate; (c) credential revocation that gates deposits; (d) a permissionless `EscrowCancel` sweeper that can only return funds to the donor?

### 2.3 State charitable solicitation and commercial co-venturer registration

**Facts:** the public site lists charitable needs and invites gifts; the giving flow is still in development and runs on Testnet only; VeriChar charges a 0% platform fee and never holds donated principal; VeriChar is associated with a sole-proprietorship legal name for tax setup (EIN is not published). See [`SECURITY.md`](../SECURITY.md) ("Illinois gates") and [`PUBLIC-IDENTITY.md`](PUBLIC-IDENTITY.md).

**Questions:**

1. Does operating [verichar.net](https://verichar.net) — even while in development on Testnet, listing needs and inviting future gifts — already trigger charitable-solicitation registration in Illinois (Solicitation for Charity Act, 225 ILCS 460; Ill. Admin. Code tit. 14, § 400.30) or the Charitable Trust Act (760 ILCS 55)? If not now, what act would?
2. Is VeriChar, or would it become, a professional fundraiser, professional solicitor, or **commercial co-venturer** under Illinois law, or under other states' CCV / fundraising-counsel statutes, despite a 0% take-rate and a non-custodial architecture? If yes, what registrations, contracts, and disclosures are required, and when?
3. Which other states should be first in line once any real solicitation begins? What consumer-protection review is needed for words such as "verified," "proof," and "tracked"?
4. What is the tax and solicitation treatment of the public "Support VeriChar" platform-support path (gifts *to the project*, not through the escrow-to-vendor flow)?

### 2.4 OFAC sanctions-screening cadence and record retention

**What is built, and what is not.** Official U.S. Treasury OFAC SDN downloads are automated (`backend/src/ofacDatasetSync.js`) with HTTPS, official-host and GovCloud-redirect pinning, SHA-256 provenance, and fail-closed behavior. A report-only re-screening runner is built (`npm run screening:run`). A combined cadence runner (`npm run ops:cadence`) was exercised against live Treasury exports on 1 December 2026 at 2:27:04 AM CST:

- `SDN_ADVANCED.XML`: 129,071,029 bytes, SHA-256 `0d217ae9abb92aacaebb7d7f721f8a6a1fb3b4e167d9096d1aa3890d5106f04a`, 1 labeled XRP address (`rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66`, SDN entity 33854).

Proposed (not approved) cadence, from [`LEGAL_AND_AUDIT_BRIEFING.md`](LEGAL_AND_AUDIT_BRIEFING.md) § A5: OFAC SDN and SAM.gov Exclusions daily and before any release; IRS files after each monthly publication; credentials expire after at most 31 days. A production Render Cron Job is **not** created yet. IRS and SAM.gov downloads are **not** yet automated. Name matching is exact on normalized tokens (can miss spelling variants and can flag namesakes). A hit is held for human review and is never published as a legal finding. See also [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md) for intake-data retention proposals; **sanctions-screening log retention is not yet specified there** and needs counsel's number.

**Questions:**

1. Is the proposed cadence adequate for a non-custodial software provider that may list, credential, or prepare unsigned settlement payloads involving donor, charity, and vendor wallets? What must change?
2. What records must be retained, for how long, and in what form (dataset SHA-256s, decision logs, unsigned `CredentialDelete` payloads, human-review notes)? How should that sit next to the GDPR/CCPA retention windows proposed in the data map?
3. Does report-only, fail-closed screening — with no automated publication of a "hit" and no automated ledger revoke until a human reviews an unsigned payload — satisfy reasonable OFAC compliance expectations for this design? Where is the residual risk?
4. Please also complete the privacy review described in [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md) § 7 (notice and consent wording, lawful basis, international transfers to Render Oregon and Cloudflare, hash-only memo treatment, data-subject procedures).

### 2.5 Future opt-in dust / round-up or endowment structures (Phase 2 — **not active today**)

**Flag, in the strongest terms: this is not live, not implemented as a product door, and not offered to the public except as clearly labeled roadmap copy.** See the Donors tab section "Crypto Dust, Scaling & Yield" on [verichar.net](https://verichar.net), whitepaper v0.9.1 § 5 and § 8, and `GET /v1/verification-standards`. Two roadmap sketches exist:

- **From Dust to Dreams.** Opt-in spare-crypto and checkout round-ups would collect in the **donor's own wallet** until a gift-sized threshold; then the donor would sign one conditional `EscrowCreate`. VeriChar would not hold the dust. Status: roadmap only.
- **Yield for Good.** A possible future endowment idea in which principal might sit in an XRPL vault in the donor's own name, with only consented yield (if any) directed to verified needs, and only after the XRPL Lending Protocol has a proven safety record and after independent audit and legal sign-off. Lending carries real risk, including loss of principal. VeriChar promises no yield. Funds inside an escrow stay locked and never earn yield. Status: roadmap only.

**Questions (for a Phase 2 memo, not a Mainnet-open recommendation):**

1. Would an opt-in, donor-wallet dust or round-up sweep — still non-custodial, still donor-signed at escrow time — change the §170 timing analysis, the money-transmitter analysis, or solicitation/CCV analysis?
2. Would any yield, lending, or endowment structure require a different entity, a licensed fiduciary or custodian, securities or banking analysis, and revised donor disclosures? What would make the current non-custodial posture no longer tenable?
3. What, if anything, must change in today's public wording so that roadmap sketches cannot be mistaken for a live offering? (The site already labels them Roadmap and states they are not live; please confirm or redline.)

**Please do not treat Phase 2 answers as permission to build or market those features.** They are listed so counsel can warn us early and so today's opinion is not silently undermined by later copy.

---

## 3. Index of attached and linked repository documents

All paths are in this repository on `main` (`468bf6b`) unless noted. Please read these before scoping the engagement.

| Document | Why it is in the packet |
| --- | --- |
| [`verichar-whitepaper-v0.9.3.md`](verichar-whitepaper-v0.9.3.md) | Current paper (draft). Architecture, compliance design commitments (not conclusions), roadmap, honest "what is not live" list. |
| [`LEGAL_AND_AUDIT_BRIEFING.md`](LEGAL_AND_AUDIT_BRIEFING.md) | Longer briefing with function-level citations, money-transmitter questions, verification disclaimer, OFAC and privacy tables, audit scope, and oracle-pilot outline. Prepared 30 November 2026; some commit hashes and test counts in it predate PR #23 — prefer this packet and the drill record for current evidence counts. |
| [`ARCHITECTURAL_STATEMENT.md`](ARCHITECTURAL_STATEMENT.md) | One-page public statement of protocol-enforced, non-custodial settlement. |
| [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md) | Every Postgres table, encryption, sub-processors, hash-only memo proof, proposed retention, data-subject procedure, and open items for counsel. **Not a privacy opinion.** |
| [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md) | Live OFAC SDN sync, monitoring probe, and Testnet DepositAuth / wallet-proof / permissionless `EscrowCancel` evidence (transaction hashes above). **Not a legal or audit sign-off.** |
| [`MAINNET_READINESS.md`](MAINNET_READINESS.md) | The 34-gate checklist (24 Core Goods gates plus ten Phase 2 Care Voucher counsel gates). 8 of 34 verified / 26 pending; `ready_for_mainnet: false`. |
| [`SECURITY.md`](../SECURITY.md) | Operational and Illinois-gate checklist, including charitable solicitation references. |
| [`PUBLIC-IDENTITY.md`](PUBLIC-IDENTITY.md) | What is published (founder name, VeriChar@proton.me, site, X, GitHub) and what is not (EIN). |
| [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md) / [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md) | Draft runbook and unsigned key-ceremony protocol. Tabled on 1 December 2026; neither ceremony nor independent review has occurred. |
| Live API | `GET https://api.verichar.net/v1/mainnet/readiness` and `GET https://api.verichar.net/v1/monitoring/status` |

---

## 4. Ready-to-send initial inquiry (template only)

Replace every `[PLACEHOLDER]` before sending. **Do not send this message with placeholders intact. No recipient is selected in this repository.**

**From:** Brianne Salato — Founder & Architect, VeriChar.Net (`VeriChar@proton.me`)  
**To:** `[ATTORNEY_NAME]`, `[FIRM_NAME]` (`[ATTORNEY_EMAIL]`)  
**Subject:** Inquiry: tax and non-custodial regulatory review of VeriChar.Net (XRPL Testnet; pre-Mainnet)

Dear `[ATTORNEY_NAME]`,

I am Brianne Salato, the solo founder and architect of VeriChar.Net, an open-source project that uses native XRP Ledger conditional escrow so donors can fund a charity's itemized need by paying the vendor directly. VeriChar never holds donor funds or signing keys. The public site is [verichar.net](https://verichar.net); the code is [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net).

I am writing to inquire whether `[FIRM_NAME]` would be available to provide a written legal review of this design **before** any Mainnet use or any claim of deductibility. No counsel is currently engaged. The project is Testnet-only. The live readiness endpoint still reports `ready_for_mainnet: false` (8 of 34 gates verified, 26 pending). All four product doors are closed in source (`403 compliance_closed`). I am not asking you to bless a launch; I am asking whether you can scope, quote, and then answer the questions in the outreach packet.

The packet, and the underlying briefing, privacy data map, architectural statement, whitepaper v0.9.1, and 1 December 2026 Testnet drill record (including a third-party `EscrowCancel` that returned 5 XRP to the donor), are in the public repository:

https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_COUNSEL_OUTREACH_PACKET.md

The questions I most need answered are: (1) IRC §170 completed-gift and deductibility timing under a non-custodial conditional escrow that can be cancelled back to the donor; (2) FinCEN and state money-transmitter boundaries given zero custody and direct donor-to-vendor settlement; (3) Illinois and multi-state charitable solicitation / commercial co-venturer registration triggers; (4) OFAC screening cadence and record retention, plus a GDPR/CCPA review of the published data map; and (5) a clearly separated Phase 2 note on possible future opt-in dust/round-up or endowment ideas, which are **not active today**.

I would be grateful for a short call or a written proposal covering scope, timeline, fee (fixed-fee preferred if workable), the lawyers who would staff it, and any conflicts check you need from me. I can also send a ZIP of the packet on request.

Thank you for considering this.

Brianne Salato  
Founder & Architect, VeriChar.Net  
VeriChar@proton.me  
https://verichar.net

---

*End of template. This file is an outreach packet prepared prior to any engagement. It is not legal advice and does not retain anyone.*
