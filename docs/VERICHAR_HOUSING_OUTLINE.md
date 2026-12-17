# VeriChar Housing — Vertical Scaffold Outline

**Owner:** VeriChar business / GTM · **Status:** Outline only; no Housing code, page, or branch exists · **Network:** XRPL Testnet only; Mainnet stays disabled

> **Status.** VeriChar Housing is **in development** as a concept: this document is a scaffold outline for Brianne and counsel, not an implementation or launch plan. It follows the scaffold pattern of [`VERICARE_PLAN.md`](../VERICARE_PLAN.md) and `VERINOW_PLAN.md`: same core, swapped parameters.

---

## 1. Principle: the same core, swapped parameters

VeriChar Housing would apply VeriChar's per-need, zero-custody XRPL escrow to housing stability. A verified housing partner lists a program housing need and names the vendor, a donor locks a gift for that one need, the vendor delivers, the housing partner confirms, and the vendor's own wallet releases the escrow. VeriChar never holds funds and never touches funds. Needs stay organizational or program needs (for example, a deposit for a transitional-housing placement arranged by a caseworker), not payments to individuals.

## 2. What stays identical (core reuse)

| Core element | Reused as-is |
| --- | --- |
| **Zero-custody escrow engine** | Plan v8: each gift sits in the donor's own escrow on the XRP Ledger; VeriChar never co-signs and never holds keys. |
| **0% platform fee** | 0% of gifts and vendor payouts; only standard XRPL network fees, burned by the ledger. |
| **No release-condition pool** | Conditions and fulfillments are never pre-generated, pooled, or held by VeriChar. |
| **Release kit** | Donor's browser creates the 32-byte preimage and `PREIMAGE-SHA-256` condition and seals the fulfillment in the off-ledger AES-256-GCM vault with 2-of-2 encrypted key halves (vendor and housing partner). |
| **Proof-of-delivery release** | Itemized invoice plus consented proof; both halves are needed; the vendor's own wallet submits `EscrowFinish`. |
| **Per-need escrow** | Own escrow, unique non-zero `DestinationTag`, and `CancelAfter` per need; after `CancelAfter` the gift returns to the donor. |
| **Sensitive-location / DV-shelter privacy** | GPS and photo-metadata evidence sealed with AES-256-GCM in a private table, never on the ledger; carrier tracking numbers encrypted at rest; `areaOnly` shows city/region only and discards street and postal code. |
| **Compliance and audit exports** | Existing IRS / OFAC / SAM screening and enterprise audit-trail exports. |
| **Licensing** | Backend (`backend/`) **BUSL-1.1**; documentation and client code **Apache-2.0**. |

## 3. What swaps (vertical parameters)

| Parameter | VeriChar core / VeriCare / VeriNow | VeriChar Housing (proposed) |
| --- | --- | --- |
| Requester / confirmer | Charity, care charity, or verified relief applicant | **Verified housing partner**: Continuum of Care (CoC) agencies, 501(c)(3) housing nonprofits, DV shelters, veteran and family housing caseworkers |
| Partner verification | IRS / registry checks; public records + official email for government | IRS exempt-organization record plus official-domain email for nonprofits; public-record plus official-email checks (as in VeriNow) for government housing agencies |
| Paid party | Named vendor / provider | Named housing vendor (below) |
| Proof artifacts | Itemized invoice, live photo, GPS / photo metadata | Housing-specific artifacts (§4), with location privacy applied |
| Gate | Existing per-branch flags | Proposed own `HOUSING_TESTNET` flag, closed by default, mirroring VeriNow's dedicated door |

**Zero PII / tenant-identity leakage on-chain.** Household or tenant names, addresses, case numbers, and DV status never appear in ledger memos, proofs shown publicly, or statements. Proof references a program need, not a person.

### 3.1 Proposed verified vendor registry

| Vendor type | Examples | Suggested credential checks |
| --- | --- | --- |
| Landlords / property managers | Private landlords, property management companies | Business or ownership record, lease authority, OFAC / SAM screening |
| Utility providers | Electric, gas, water utilities | Provider identity, account-credit confirmation |
| Transitional housing / motel operators | Transitional housing programs, motels, shelters | Operating license where required, OFAC / SAM screening |
| Moving / furnishing vendors | Movers, furniture and household-goods suppliers | Business registration, itemized invoice |
| **Emergency construction and skilled trades** (Brianne, December 17, 2026) | Roofing/tarping, electrical, plumbing, HVAC, carpentry/structural stabilization, heavy equipment/excavation for habitability repairs | State or local trade license where required (electrical, plumbing, HVAC, contractor), permit or inspection sign-off where applicable, OFAC / SAM screening |

## 4. End-to-end flow

1. **Escrow creation.** A verified housing partner lists a program housing need with a named vendor and price; the donor's browser creates the condition and seals the fulfillment into the release kit; the donor locks the gift in its own escrow.
2. **Partner / vendor onboarding.** Housing partner verified (registry plus official email); vendor verified against the registry checks above, including trade license where required.
3. **Itemized invoice.** The vendor submits an itemized invoice for the need.
4. **Proof-of-delivery verification.** Housing-specific artifacts, for example:
   - signed lease and deposit receipt (landlord / property manager);
   - utility account credit confirmation;
   - move-in / habitability attestation;
   - stay-night invoice (transitional housing / motel);
   - for repairs: before/after photos with consented metadata, permit or inspection sign-off where applicable, and completion attestation.
   Location evidence stays sealed and private; sensitive sites use `areaOnly`.
5. **Housing partner confirms.** Confirmation plus the vendor's half opens the fulfillment.
6. **Cryptographic escrow release.** The vendor's own wallet submits `EscrowFinish`, paying only the named vendor.
7. **Audit-ready compliance export.** Screening results, invoice, and confirmation records feed the existing compliance and enterprise audit exports.

## 5. Fail-closed gates

| Gate | Behavior |
| --- | --- |
| **Pre-Mainnet / feature flag** | Closed by default; opens on Testnet only with an explicit `HOUSING_TESTNET=enabled`; Mainnet stays closed until Brianne's launch approval, core Mainnet readiness, and all Housing counsel gates are verified. |
| **Zero custody / zero pooling** | Any path that would let VeriChar hold, pool, co-sign, or pre-generate release conditions is refused. |
| **Sanctions screening** | OFAC / SAM screening of partners and vendors; unclear or failed screening refuses onboarding. |
| **Sensitive-address privacy** | DV shelters and other sensitive sites default to `areaOnly`; any artifact that would expose a street address, tracking number, or GPS fix publicly is refused. |
| **No direct cash to individuals** | No disbursement to a tenant's or household's own wallet or account; payment goes only to the named verified vendor. |
| **Unknown categories or vendor types** | Fail closed, as in VeriNow. |

## 6. Counsel questions to clear

1. **Landlord/tenant and Fair Housing Act (FHA).** What nondiscrimination posture and documentation apply when program housing needs are funded through named landlords and property managers?
2. **State escrow / trust-account and money-transmitter boundary.** Do rent or deposit payments routed through donor-owned XRPL escrow raise state escrow, trust-account, or money-transmission questions, given VeriChar is software-only and never holds funds?
3. **IRS Form 1099-MISC / NEC.** Who, if anyone, has reporting responsibility for payments to landlords or trades vendors when VeriChar is software-only and never pays anyone?
4. **VAWA and DV-shelter confidentiality.** Do VAWA confidentiality rules and state privacy laws impose requirements beyond the existing `areaOnly` and sealed-location protections?
5. **HUD / CoC / ESG grant documentation.** Are VeriChar's invoices, confirmations, and exports compatible with HUD, CoC, and ESG recordkeeping requirements, and may they be described that way?
6. **Trade licensing.** Must trade-license or permit verification be a release condition for habitability repairs, and who verifies it?
7. **Charitable class.** Confirm program housing needs funded for named vendors fit the charitable-class and anti-earmarking rules.
8. **Naming and indexing.** Confirm the public name and URL before any page, nav link, or sitemap entry.

## 7. Scaffold footprint (proposed, not built)

Mirroring VeriCare and VeriNow, a Housing scaffold would add only net-new files: a static, noindex page, this outline's successor plan, a pure partner/vendor verification module, a dedicated fail-closed gate, and offline tests, plus the security-header hooks those scaffolds applied. No existing core file would change.
