# VeriNow GTM Brief — Emergency Relief Outreach

**Owner:** VeriChar business / GTM · **Status:** Draft for Brianne's review; outreach itself is not authorized · **Network:** XRPL Testnet only; Mainnet stays disabled

> **Status.** VeriNow, the Emergency Relief branch of VeriChar, is **in development** on its scaffold branch (`feature/verinow-scaffold`), fail-closed behind its own `VERINOW_TESTNET` flag until Brianne approves launch. This brief describes how VeriNow will be positioned and piloted. It makes no claims about customers, deployments, or results.
>
> **Sources.** Grounded in [`VERINOW_PLAN.md`](../VERINOW_PLAN.md) (scaffold branch) and the Plan v8 invariants restated there and in [`VERICARE_PLAN.md`](../VERICARE_PLAN.md) §2. Where this brief proposes something the scaffold does not yet define (for example, new relief categories), it says so.

---

## 1. What VeriNow is, in one paragraph

VeriNow applies VeriChar's per-need, zero-custody XRPL escrow to emergency relief. A verified applicant lists a relief need and names the vendor, a donor locks a gift for that one need, the vendor delivers, the applicant confirms delivery, and the vendor's own wallet releases the escrow to the vendor. VeriChar never holds funds and never touches funds.

**Eligible applicants** (per `VERINOW_PLAN.md` §3.2): public officials, emergency managers, FEMA, state / county / municipal emergency agencies, and disaster-relief 501(c)(3) charities. Government applicants are verified by a public-record cross-check plus a verified official email on a `.gov` or `.mil` domain. Charity applicants are verified against the IRS exempt-organization record (subsection 03, revocation cleared) plus a verified email on the organization's official domain as listed in that record. Both checks, complete onboarding, and clear OFAC / sanctions screening are required.

## 2. Core differentiators

| Differentiator | What it means for relief buyers and funders |
| --- | --- |
| **Zero-custody XRPL escrow** | Each gift sits in the donor's own escrow on the XRP Ledger until it is finished or cancelled. Funds are never pooled and never held by VeriChar. VeriChar never co-signs and never holds keys. Conditions and fulfillments are never pre-generated, pooled, or held by VeriChar. |
| **0% platform fee** | VeriChar takes 0% of relief gifts and 0% of vendor payouts, forever. The only costs are standard XRPL network fees, which the ledger burns (base fee 0.00001 XRP; a conditional `EscrowFinish` is about 0.00035 XRP, paid by the vendor's own wallet). Revenue comes only from flat-rate software subscriptions for enterprise/agency analytics and compliance exports, never a percentage or volume-linked share of gifts (pricing itself is pending legal sign-off and is not quoted here). |
| **Proof-before-payment** | The vendor submits an itemized invoice, a live photo, and consented GPS / photo metadata; the verified applicant confirms. Only then can both halves of the 2-of-2 release kit open the fulfillment, and the vendor's own wallet submits `EscrowFinish`, paying only the named vendor. |
| **Per-need escrow and donor return** | Each relief need keeps its own escrow, its own unique non-zero `DestinationTag`, and its own `CancelAfter`. After `CancelAfter`, anyone may submit `EscrowCancel` and the gift returns to the donor. |
| **Sensitive-location privacy** | GPS fixes and photo-metadata fingerprints are sealed with AES-256-GCM in a private table and never placed in a proof bundle, statement, memo, or on the ledger; sensitive sites such as shelters can show area only (`areaOnly`). |
| **Software-only posture** | VeriNow is software that coordinates proof and release. It does not custody, transmit, or convert money for anyone. |

## 3. Relief categories and vendor types

Categories defined in the scaffold (`VERINOW_PLAN.md` §2):

| Code | Category | Example vendors |
| --- | --- | --- |
| `linemen_power_restoration` | Linemen and utility / power restoration | Utility mutual-aid crews, contract line crews, generator providers |
| `debris_removal` | Debris removal | Debris removal contractors, haulers |
| `temporary_housing_shelter` | Temporary housing / shelter | Hotels, temporary housing and shelter operators, shelter suppliers |
| `emergency_supplies` | Emergency supplies (fuel, generators and similar) | Fuel, generator, water and supply logistics vendors |
| `disaster_response_services` | Related disaster-response vendor services | Other disaster-response contractors |

**Proposed addition (Brianne, December 17, 2026): emergency construction and relevant skilled trades.**

| Proposed category | Examples | Suggested proof-of-delivery and credential checks |
| --- | --- | --- |
| Emergency roofing and tarping | Blue-roof tarps, emergency roof repair | Before/after photos with consented metadata, work-order or permit reference, itemized invoice |
| Electrical | Service reconnection prep, generator hookups, panel repair | State or local electrical license where required, inspection sign-off where applicable |
| Plumbing | Water-line and fixture repair, sanitation restoration | Plumbing license where required, itemized invoice, completion attestation |
| HVAC | Heating, cooling, dehumidification after flooding | HVAC license/certification where required, equipment serial/installation record |
| Carpentry and structural stabilization | Shoring, boarding up, structural stabilization | Contractor license where required, engineer/inspector attestation where applicable |
| Heavy equipment and excavation | Excavation, debris staging, site clearing | Equipment logs or operator records, site photos, itemized hours/quantities |

Today the scaffold has no emergency-construction category; unknown categories fail closed. Adding one (or mapping these trades to `disaster_response_services`) is a parameter decision for Brianne and an implementation item for the VeriNow scaffold owner. This brief does not change code.

## 4. Target audiences and tailored value propositions

| Audience | What they care about | VeriNow value proposition |
| --- | --- | --- |
| **Public officials and emergency managers** (governors' offices, county/municipal offices of emergency management, mayors) | Getting verified help to specific relief needs quickly, with a record they can defend | Each relief need is funded individually and paid only after delivery is confirmed by the applicant; the gift is visible on a public ledger and returns to the donor if delivery is not confirmed before `CancelAfter`. Counsel must first confirm officials' authority to request or direct donor-funded relief (§8). |
| **FEMA and state / local emergency-management agencies** | Auditability, documentation, clean separation from fund handling | Per-need escrow records, itemized invoices, and proof-of-delivery confirmations form an evidence trail that can support disaster cost documentation; VeriChar is software-only and never holds funds. Compatibility with FEMA Public Assistance / Stafford Act documentation formats is a counsel and agency question, not a current claim. |
| **Disaster-relief 501(c)(3)s** (VOADs, community foundations, local relief organizations) | Donor trust, restricted-gift integrity, low overhead | 0% platform fee, donors fund a named need and named vendor, and proof-before-payment protects restricted gifts. Verified through IRS exempt-organization records and official-domain email. |
| **Response vendors** (linemen and utility crews, debris removal contractors, temporary housing / hotel and shelter providers, supply logistics, emergency construction and skilled trades) | Getting paid promptly and predictably once work is done | The vendor submits its invoice and proof, the applicant confirms, and the vendor's own wallet releases payment directly from the donor's escrow, with 0% taken by VeriChar. The vendor pays only the standard XRPL network fee for `EscrowFinish`. |

## 5. GTM motion: pre-season preparedness pilots

The goal is to have partners verified and rehearsed **before** a disaster, so a pilot is a preparedness exercise rather than a response improvised mid-event.

| Phase | Activity | Exit gate |
| --- | --- | --- |
| **0. Internal readiness** | Confirm VeriNow scaffold status, counsel questions (§8), and Brianne's approval to do any outreach | Brianne approval |
| **1. Private briefings** | One-to-one briefings with a small set of emergency managers, relief 501(c)(3)s, and response vendors (including trades contractors) using a Testnet walkthrough | Brianne approval of each contact and message |
| **2. Tabletop pilot (Testnet)** | A preparedness tabletop: list a relief need, lock a Testnet gift, submit invoice and proof, confirm, release | Explicit `VERINOW_TESTNET=enabled` on a Testnet pilot service only; Brianne approval |
| **3. Post-pilot review** | Collect feedback on proof artifacts, vendor credentials, and documentation exports; refine categories | Counsel review of findings |
| **4. Public visibility** | Public page, nav link, and indexing | Brianne approval plus counsel sign-off; separate decision |

No outreach, submission, or publication happens without Brianne's explicit approval.

## 6. Outreach positioning and objection handling

**Positioning line (adapt per audience):** *"VeriNow lets verified officials, agencies, and relief charities fund one specific relief need from a named vendor. The donor's gift stays in the donor's own XRPL escrow until the vendor delivers and the applicant confirms. VeriChar never holds the money and takes 0%."*

| Objection | Response |
| --- | --- |
| "Do you hold or pool our disaster funds?" | No. Each gift stays in the donor's own escrow on the XRP Ledger. VeriChar never holds, pools, co-signs, or holds keys. |
| "What do you charge?" | 0% of gifts and vendor payouts. Any paid offering is a flat-rate software subscription for analytics and compliance exports, quoted directly and subject to legal sign-off. |
| "How do we know the work was done?" | Payment releases only after the vendor's itemized invoice and proof are submitted and the verified applicant confirms delivery. |
| "What if the vendor never delivers?" | Each escrow has its own `CancelAfter`; afterward anyone may submit `EscrowCancel` and the gift returns to the donor. |
| "Is this live money?" | No. VeriNow is on XRPL Testnet only, and Mainnet stays disabled. |
| "Are we committing public funds or adopting a vendor?" | A pilot briefing or tabletop is not a procurement commitment; any agency adoption would follow the agency's own procurement process. |
| "Will shelter or sensitive locations be exposed?" | Location evidence is sealed privately and never written to the ledger; sensitive sites can display area only. |

## 7. Procurement and compliance posture

- **Software-only, non-custodial.** VeriNow coordinates proof and release; it does not take custody of funds.
- **Licensing.** Open-core split: the backend (`backend/`) is **BUSL-1.1**; documentation and client code are **Apache-2.0**.
- **Hosting.** Render only, consistent with the core platform.
- **Screening.** OFAC / sanctions screening is required for applicants; vendor screening uses the existing VeriChar vendor checks.
- **Verification.** Government applicants: public-record cross-check plus verified `.gov` / `.mil` email. Charity applicants: IRS record plus official-domain email. Personal mailboxes never qualify.

## 8. Legal and counsel gates before any public-agency deployment

From `VERINOW_PLAN.md` §3.4 and §5, plus items raised by this brief:

1. Authority of public officials and agencies to request or direct donor-funded relief.
2. Disaster-relief charity solicitation rules.
3. IRC §170 charitable class and anti-earmarking when the requester is a government body.
4. Which official email domains count for agencies that use `.us` or other non-`.gov` domains (today these fail closed; a per-agency allow-list would need counsel approval).
5. Public name "VeriNow" and `/verinow` URL before any nav link or sitemap entry.
6. Whether emergency construction and skilled-trades categories require license or permit verification as a release condition, and who verifies them.
7. Whether VeriNow documentation can be represented as supporting FEMA Public Assistance / Stafford Act documentation, and in what terms.
8. Any flat-rate agency or enterprise subscription terms, before pricing is published.

**Approval split.** Brianne approves outreach targets, messages, Testnet pilots, and visibility. Outside counsel clears items 1–4 and 6–8 before any public-agency deployment.
