# VeriNow Plan — Emergency Relief Branch of VeriChar (Scaffold, Pre-Launch)

> **Status (December 17, 2026): pre-launch scaffold on branch `feature/verinow-scaffold`, not merged, not deployed.**
> VeriNow is **fail-closed behind its own dedicated flag** until Brianne approves launch. XRPL Testnet only; Mainnet stays disabled. `verinow.html` carries `<meta name="robots" content="noindex, nofollow">` until Brianne approves public indexing.

Brianne's instruction (December 17, 2026): *"VeriNow. Emergency Relief branch. Just use core architecture. Swap parameters. Public officials, charities, FEMA and such, after scraping public records and their official government email, can apply for emergency relief. I.e. linemen. Debris removal. Temporary housing. Etc. Same exact core logic. Almost copy paste."* and *"Do not reinvent the wheel. Just scaffold. Like vericare"*.

Files on this branch (VeriNow mirrors the VeriCare scaffold footprint; no existing VeriCare or core VeriChar behavior changes):

| File | What it is |
| --- | --- |
| `verinow/verinow.html` | The VeriNow page, copied from `vericare/vericare.html`'s shell: 244px sticky desktop sidepanel + centered single-screen tab workspace (Overview, Eligible Applicants, Relief Categories, Applicant Verification, Delivery Proof & XRPL Safeguards), with the same mobile header, horizontal tab bar and slide-over drawer. Static, makes no API calls, collects nothing. |
| `verinow/VERINOW_PLAN.md` | This specification and handoff note. |
| `verinow/VERINOW_GTM_BRIEF.md` | Draft outreach brief. Outreach is not authorized. |
| `backend/src/verinowGates.js` | Net-new fail-closed gate: `VERINOW_CLOSED`, `evaluateVeriNowGate`, `VERINOW_COUNSEL_GATE_IDS`, `verinowMainnetBlockers`. Mirrors VeriCare's dedicated Veterinary door. Not wired in yet (see §4.6). |
| `backend/src/verinowVerification.js` | Net-new, pure applicant verification: `classifyApplicantKind`, `canApplicantRequestCategory`, `validateReliefApplicant`. Mirrors `vericareVerification.js`. Not wired in yet (see §4.6). |
| `backend/tests/verinowScaffold_test.js` | Offline `node:test` checks for the page and this plan. |
| `backend/tests/verinowGates_test.js` | Offline `node:test` checks for the gate and applicant verification. |
| `backend/scripts/update-page-security.js`, `render.yaml`, `render-static.yaml` | Same as VeriCare on `main` today: the `verinow/verinow.html` PAGES entry (hook 4.1, CSP + Permissions-Policy generated) and the `X-Robots-Tag` rules (hook 4.2), so the header checks stay green. |

Licensing follows the open-core split: `backend/` is BUSL-1.1 (`backend/LICENSE`); `verinow/verinow.html` and this plan are Apache-2.0 (root `LICENSE`).

---

## 1. Purpose: the same core, swapped parameters

VeriNow applies VeriChar's per-need, zero-custody XRPL escrow to emergency relief. A verified applicant lists a relief need and names the vendor, a donor locks a gift for that one need, the vendor delivers, the applicant confirms, and the vendor's own wallet releases the escrow. VeriChar never holds funds and never touches funds.

| Parameter | VeriChar core / VeriCare | VeriNow (Emergency Relief) |
| --- | --- | --- |
| Requester / confirmer | Charity (or care charity) | **Verified applicant**: public officials, emergency managers, FEMA, state / county / municipal emergency agencies, disaster-relief 501(c)(3) charities |
| Requester verification | Charity registry checks (IRS, OFAC, etc.) | **Public-record cross-check + official email verification** (§3.2) |
| What is funded | Goods, vendor services, care | **Relief categories** (§2): linemen and power restoration, debris removal, temporary housing / shelter, emergency supplies, emergency construction and skilled trades, related disaster-response vendor services |
| Paid party | Named vendor / provider | Named relief vendor (linemen crews, debris contractors, housing providers, suppliers) |
| Escrow, vault, proof, release | Plan v8 | **Unchanged** (§3.1) |
| Gate | VeriCare per-wing flags | Own `VERINOW_TESTNET` flag (§3.3) |

## 2. Relief categories

| Code | Category |
| --- | --- |
| `linemen_power_restoration` | Linemen and utility / power restoration |
| `debris_removal` | Debris removal |
| `temporary_housing_shelter` | Temporary housing / shelter |
| `emergency_supplies` | Emergency supplies (fuel, generators and similar) |
| `disaster_response_services` | Related disaster-response vendor services |
| `emergency_construction_skilled_trades` | Emergency construction and relevant skilled trades: roofing / tarping, electrical, plumbing, HVAC, carpentry / structural stabilization, heavy equipment / excavation |

Every verified applicant type may request every known category. Unknown categories fail closed.

## 3. Invariants, verification and the fail-closed gate

### 3.1 Non-negotiable protocol and custody invariants (unchanged core)

Figures checked against xrpl.org on December 12, 2026 (same figures as `vericare/VERICARE_PLAN.md` §2).

1. **Zero custody.** No one ever holds funds, and VeriChar can never touch funds. Each gift sits in the donor's own escrow on the XRP Ledger until it is finished or cancelled. VeriChar never co-signs and never holds keys.
2. **0% platform fee.** VeriChar charges 0%. The only costs are standard XRPL network transaction fees, which are **burned (destroyed) by the ledger**, not paid to anyone:
   - Base fee (reference transaction cost): **0.00001 XRP** (10 drops), e.g. `EscrowCreate`.
   - Conditional `EscrowFinish`: **~0.00035 XRP (~350 drops)** — xrpl.org: "330 drops of XRP plus another 10 drops for every 16 bytes in size of the preimage". A Plan v8 preimage is 32 bytes, so 330 + 2 × 10 = 350 drops. It is paid by the wallet that submits `EscrowFinish` (the vendor's own wallet). Source: <https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish>
   - Reserves (Mainnet, current): **1 XRP base reserve** per account, plus a **0.2 XRP owner reserve per open escrow** on the donor's (escrow owner's) account, freed when the escrow is finished or cancelled. Source: <https://xrpl.org/docs/concepts/accounts/reserves>
3. **No release-condition pool, ever.** Conditions and fulfillments are never pre-generated, pooled, or held by VeriChar.
4. **Plan v8 flow.**
   - The **donor's browser** creates a random 32-byte preimage and its `PREIMAGE-SHA-256` `Condition`, and **seals the fulfillment automatically into the vault**.
   - The vault is an **off-ledger cryptographic fulfillment vault**: an **AES-256-GCM** sealed envelope plus **2-of-2 encrypted key halves** (one to the vendor's release key, one to the applicant's key in the applicant's own account vault), published as the gift's release kit. It holds data, never funds. It is **not** an XRPL `SingleAssetVault` (**XLS-65**, not enabled on Mainnet). Nobody "unlocks the vault" for anyone else: each party opens only its own half on its own device, with the existing account vault and one-tap passkey or passcode flow.
   - The **vendor delivers** an itemized invoice, a live photo and GPS/photo metadata, and **the verified applicant confirms**; both halves are needed to open the fulfillment.
   - The vendor's release engine, or its **"Release now"** button, submits `EscrowFinish` **from the vendor's own wallet**, paying only the named vendor.
5. **Per-need escrow.** Each relief need keeps **its own escrow**, its own **unique non-zero `DestinationTag`**, and its own **`CancelAfter`**. After `CancelAfter`, anyone may submit `EscrowCancel` and the gift returns to the donor.
6. **Plain USD display.** Amounts are stored and shown as plain USD; the XRP conversion appears on hover (web) or tap (mobile).
7. **Render only.** VeriChar's static site and API run on Render (`render.yaml`). VeriNow adds no other hosting provider, configuration, or reference.

### 3.2 Applicant verification: public records + official email

`backend/src/verinowVerification.js` is pure (no I/O, no network; its only dependency is the shared `publicHttpsUrl.js` syntax check). Like `vericareVerification.js`, it validates the RESULTS handed to it by the public-record lookup, the email verification step, onboarding and OFAC screening (`screeningGate.js`), and fails closed on unknown applicant types, record sources, categories and fields. It does not itself scrape records or send email.

| Applicant type | Kind | Allowed public-record sources | Official email rule |
| --- | --- | --- | --- |
| `public_official`, `emergency_manager` | government | `fema_directory`, `state_emergency_management_directory`, `gov_public_roster`, `mil_public_roster`, `municipal_public_roster` | Verified address on a `.gov` or `.mil` domain |
| `fema_agency`, `state_emergency_agency`, `county_emergency_agency`, `municipal_emergency_agency` | government | same government sources | Verified address on a `.gov` or `.mil` domain |
| `relief_charity` | charity | `irs_exempt_organizations`, `public_charity_registry`; EIN, subsection code `03` (501(c)(3)), revocation cleared | Verified address on the organization's official domain (or a subdomain) **as listed in its registry record**, never a domain typed by the applicant |

Both checks are required, plus complete onboarding and clear OFAC / sanctions screening. Free personal mailboxes (gmail.com, yahoo.com, outlook.com, proton.me and similar) are never an official email. A government source cannot verify a charity, and a charity registry cannot verify a government applicant.

Functions: `classifyApplicantKind(applicantType)` → `'government' | 'charity' | null`; `canApplicantRequestCategory(applicantType, category)` → `{ allowed, kind, reason }`; `validateReliefApplicant(record, { now })` → `{ valid, kind, errors, requirements }`.

### 3.3 How the gate stays closed

- In the backend, `VERINOW_CLOSED` (`backend/src/verinowGates.js`) is a frozen constant (`emergencyRelief: false`). In `verinow.html`, `VERINOW_GATES` is a frozen constant (`relief: false, mainnet: false`). No query string, hash, storage value, or API response can open VeriNow. Every live action (`data-locked` buttons) is rendered `disabled` with `aria-disabled="true"` and re-disabled at load.
- The page makes no network calls, has no forms, and collects nothing.
- Gate behavior copies VeriCare's dedicated Veterinary door: on Testnet, **503 `verinow_disabled`** unless `VERINOW_TESTNET` is exactly `enabled`; on any other network, **403 `compliance_closed`**. It reads no vendor Testnet gate, no Care Vouchers flag and no VeriCare flag.
- On exactly `mainnet` it opens only when ALL hold: `VERINOW_CLOSED.emergencyRelief === true` (edited after Brianne's launch approval), `compliance.js CLOSED.mainnet === true`, Goods `ready_for_mainnet`, and every `VERINOW_COUNSEL_GATE_IDS` gate present and `verified_testnet`. Those counsel ids are not yet rows in `mainnetReadiness.js`, so VeriNow is closed on Mainnet by construction.

### 3.4 Counsel review before launch (open)

Emergency relief adds questions for licensed counsel: authority of public officials and agencies to request or direct charitable funds, disaster-relief charity solicitation rules, IRC §170 charitable class and anti-earmarking when the requester is a government body, and which official email domains count for agencies that do not use `.gov`. These map to `VERINOW_COUNSEL_GATE_IDS`.

### 3.5 Security-audit hardening (December 17, 2026, same branch)

Applied in `backend/src/verinowVerification.js`, with tests in `backend/tests/verinowGates_test.js`. The module is still not wired into any route.

- **Agency-bound government email.** A government applicant's `publicRecord.officialDomain` (from the public record or a counsel-approved per-agency allow-list, never typed by the applicant) is required and must be a `.gov` or `.mil` domain. The verified address must be on that domain or a subdomain of it (`official_email_agency_domain_mismatch` otherwise). Before this, any `.gov` / `.mil` mailbox could vouch for any agency.
- **Challenge-response proof.** `officialEmail.method` must be `challenge_response`: the applicant answered an outbound challenge sent to that mailbox. A `verified: true` flag alone is refused (`official_email_verification_method_insufficient`).
- **`.us` is never a government domain.** `.us` is an open commercial TLD, so `relief.us`, `city.il.us`, `ci.springfield.il.us` and `state.il.us` are all refused for government applicants unless counsel later approves a per-agency allow-list (open question 1). Non-ASCII and punycode (`xn--`) labels, trailing dots, IP literals, ports, display names, quoted local parts and multiple `@` signs are refused.
- **Charity official domain.** The registry domain must be one the organization controls: never a bare public suffix (`co.uk`), a shared-hosting or site-builder suffix (`github.io`, `wixsite.com`, ...), a free mailbox (including regional variants such as `yahoo.co.uk`, `pm.me`) or a disposable domain (`mailinator.com` and similar). An organization's own subdomain of a shared host (for example `relieforg.github.io`) is still accepted.
- **Public-record source URL.** An optional `publicRecord.sourceUrl` must pass the shared `publicHttpsUrl` check (https only; no credentials, port, IP literal, localhost or control characters) and be on an authoritative host for its source: `fema.gov` for `fema_directory`, `irs.gov` for `irs_exempt_organizations`, `.mil` for `mil_public_roster`, and `.gov` for the other government and charity-registry sources. A URL smuggled in as `recordId` is refused. Unknown nested fields in `publicRecord`, `officialEmail`, `onboarding` and `sanctionsScreening` fail closed.
- **Fresh OFAC screening.** `sanctionsScreening.screenedAt` must be strict ISO-8601 with a real calendar date, not in the future, and no older than `SCREENING_MAX_AGE_DAYS` (31, matching the 31-day credential expiration in `scheduledScreening.js`). An invalid `now` fails closed. Before this, a 2010 screening passed.
- **Still for wire-up:** the named relief vendor, any recipient organization and the disaster jurisdiction must go through the existing fail-closed screening gate (`screeningGate.js`) before a relief need is listed; this applicant validator covers the applicant only.

### 3.6 Emergency construction and skilled trades: compliance flags (counsel / operations)

Code-level: the category `emergency_construction_skilled_trades` is only a label; relief vendors still onboard through the existing vendor flow.

- **Contractor licensing.** Many states and municipalities license roofing, electrical, plumbing and HVAC contractors (and some license general contractors). Verify the vendor's license with the issuing state board before listing; unlicensed work can be illegal and can void insurance.
- **Insurance and bonding.** Require proof of general liability and workers' compensation coverage, and any bond the jurisdiction requires for public or disaster work.
- **Mechanic's-lien waivers.** Construction vendors can file mechanic's liens on improved property. Collect conditional / unconditional lien waivers with the itemized invoice as part of delivery proof, so a property owner is not left exposed after the vendor is paid.
- **Permits and inspections.** Emergency repairs may still need permits or post-work inspection; the delivery proof should record any required sign-off.
- **Emergency procurement.** When the applicant is a government body, its own emergency procurement rules (competitive bidding exceptions, emergency declarations) govern which vendors it may name. Counsel should confirm VeriChar does not take on a procurement role.
- **Pricing after disasters.** State price-gouging statutes often apply to repair and construction services during a declared emergency; consider a price check against the itemized invoice.

### 3.7 Counsel sign-off items (not decided by code)

- Public officials or agencies requesting donor-funded relief: government ethics and gift rules (5 CFR Part 2635 for federal employees; state and municipal gift bans), and whether an agency may solicit or accept private donations at all (federal miscellaneous receipts, 31 U.S.C. § 3302(b), and agency gift-acceptance authority).
- IRC § 170: a gift to a 501(c)(3) (§ 170(c)(3)) or to a state or political subdivision exclusively for public purposes (§ 170(c)(1)) differs from an earmarked gift for a named individual or household, which is not deductible. VeriNow copy must not promise deductibility.
- Charitable solicitation platforms: IL 225 ILCS 460 and CA AB 488 (Gov. Code §§ 12599.9, 12599.10), plus heightened state AG scrutiny of disaster-relief fraud.
- FinCEN FIN-2019-G001 and IL DACPA (205 ILCS 731): the non-custodial Plan v8 escrow is unchanged; VeriChar never holds relief funds or keys.
- FEMA / Stafford Act duplication of benefits (42 U.S.C. § 5155) and federal procurement rules when agencies coordinate private relief.
- Public records / FOIA and state sunshine laws: official requests from government applicants may become public records, so no donor personal data or sensitive victim information should be placed in them.

## 4. Integration hooks (clean handoff — NOT applied on this branch, except 4.1 and 4.2)

As with VeriCare on `main`, hooks 4.1 and 4.2 are applied so the header test stays green. Publishing the page (4.3) and any nav link (4.4) are NOT applied: `verinow.html` stays unpublished and noindex.

### 4.1 `backend/scripts/update-page-security.js` (PAGES entry) and the generated CSP — applied

```js
  { file: 'verinow/verinow.html', paths: ['/verinow', '/verinow.html', '/verinow/*'] },
```

```sh
node backend/scripts/update-page-security.js          # writes the /verinow CSP + Permissions-Policy rules into render.yaml and render-static.yaml
node backend/scripts/update-page-security.js --check
```

The generated CSP matches `vericare.html`: `script-src 'self' 'sha256-<hash of <script id="vc-verinow">>'`, `script-src-attr 'none'`, no `'unsafe-inline'` scripts, `connect-src 'self'`, `frame-src 'none'`, `frame-ancestors 'none'`. Permissions-Policy locks camera, microphone and geolocation.

### 4.2 `render.yaml` and `render-static.yaml` — `X-Robots-Tag` (hand-written, next to the VeriCare rules) — applied

```yaml
      # VeriNow (pre-launch, noindex): never indexed until Brianne approves (also <meta name="robots"> in verinow.html; not in sitemap.xml or llms.txt).
      - path: /verinow
        name: X-Robots-Tag
        value: noindex, nofollow, noarchive
      - path: /verinow.html
        name: X-Robots-Tag
        value: noindex, nofollow, noarchive
      - path: /verinow/*
        name: X-Robots-Tag
        value: noindex, nofollow, noarchive
```

### 4.3 `scripts/publish-static-site.sh` — copy to the Render static output (NOT applied)

```sh
# VeriNow (pre-launch, noindex): served at /verinow.html and /verinow (directory index).
cp "$root/verinow/verinow.html" "$dest/verinow.html"
mkdir -p "$dest/verinow"
cp "$root/verinow/verinow.html" "$dest/verinow/index.html"
```

### 4.4 Nav link (only when Brianne approves visibility) — NOT applied

Hub sidepanels (`enterprise.html`, `charity.html`, `vendor.html`), directly under `<a class="back" href="/index.html">← verichar.net</a>`:

```html
  <a class="back" href="/verinow">VeriNow · pre-launch</a>
```

Home page footer (`index.html`), after the `Hard questions` link:

```html
  <span aria-hidden="true">·</span>
  <a href="/verinow">VeriNow</a>
```

### 4.5 Indexing rule

**Keep `verinow.html` OUT of `sitemap.xml` and `llms.txt`** (and keep `robots.txt` unchanged) until Brianne approves public indexing. When she does: remove the `noindex, nofollow` meta and the `X-Robots-Tag` rules in the same change that adds the sitemap and llms.txt entries.

### 4.6 Wire-up hooks for `verinowGates.js` and `verinowVerification.js` (NOT applied on this branch)

1. **VeriNow routes** (added later, only when Brianne approves), reusing the existing need, escrow, delivery-proof and vendor routes rather than new ones:

   ```js
   const { evaluateVeriNowGate } = require('./verinowGates');
   const g = evaluateVeriNowGate(env, network);
   if (!g.allowed) return sendJson(response, g.code, { error: g.reason });
   ```

2. **Applicant onboarding** — call `validateReliefApplicant(record, { now: Date.now() })`, feeding it the public-record lookup result, the official-email verification result, onboarding status and the existing OFAC screening result; refuse unless `valid` is true. Call `canApplicantRequestCategory(applicantType, category)` wherever a relief need is listed.
3. **`backend/src/compliance.js`** — no edit is required.
4. **`render.yaml` / environment** — add nothing. `VERINOW_TESTNET` stays unset (closed) everywhere; set it to `enabled` only on a Testnet pilot service.

## 5. Open questions for Brianne and counsel

1. **Official domains.** Some state, county and municipal offices use `.us` or other domains instead of `.gov`. Today those fail closed; should counsel approve a per-agency allow-list?
2. **Public officials acting for a jurisdiction.** Confirm counsel's view of officials requesting relief funded by donors (see §3.4).
3. **Placement and naming.** Confirm the public name "VeriNow" and the `/verinow` URL before any nav link or sitemap entry.

## 6. Verification on this branch

- `node --test backend/tests/verinowScaffold_test.js backend/tests/verinowGates_test.js` — page structure (exactly one `<h1>`), applicants, relief categories, public-record + official-email verification, fail-closed gate, invariants, touch targets, overflow guards, hooks, and the zero-reference rule for the one hosting provider VeriChar does not use.
- CSP: the page keeps one inline script, no `on*=` attributes and no `style=""` attributes, so hook 4.1 pins it with a single SHA-256 hash.
- `git diff --name-only origin/main..HEAD` lists only the VeriNow files plus the three security-header files VeriCare also touched for hooks 4.1 and 4.2.
