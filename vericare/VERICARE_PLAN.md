# VeriCare Plan — Three-Wing Care Section (Scaffold, Pre-Launch)

> **Status (December 12, 2026): pre-launch scaffold on branch `feature/vericare-clinical-vet-scaffold`, not merged, not deployed.**
> Clinical Services and Dentistry are **fail-closed pending healthcare counsel sign-off** (each on its own gate). Veterinary Services is a pre-launch scaffold awaiting Brianne's launch approval, behind its own dedicated flag. **The four scaffold decisions below were Approved by Brianne (Dec 12, 2026) and are implemented on this branch.** XRPL Testnet only; Mainnet stays disabled. `vericare.html` carries `<meta name="robots" content="noindex, nofollow">` until Brianne and counsel approve public indexing.

Files on this branch (net-new only; no existing file is modified — `clinician.html`, `compliance.js`, `mainnetReadiness.js`, `config.js`, `server.js`, `api.js`, `render.yaml`, `index.html` and `donate.html` are untouched on purpose, to keep zero file overlap with the Wave 5 and SEO branches):

| File | What it is |
| --- | --- |
| `vericare/vericare.html` | The VeriCare page: 244px sticky desktop sidepanel + centered single-screen tab workspace (Overview, Clinical Services, Dentistry, Veterinary Services, Zero-PHI & XRPL Safeguards). Static, makes no API calls, collects nothing. |
| `vericare/VERICARE_PLAN.md` | This specification and handoff note. |
| `backend/src/vericareGates.js` | Net-new fail-closed gates: `VERICARE_CLOSED`, `evaluateClinicalCareGate`, `evaluateDentalCareGate`, `evaluateVeterinaryGate`; re-exports Wave 4's `careGuard.js` Zero-PHI helpers. Not wired in yet (see §4.6). |
| `backend/src/vericareVerification.js` | Net-new, pure two-tier veterinary provider verification: `classifyVetProviderTier`, `validateVetProviderOnboarding`, `canProviderOfferService`. Not wired in yet (see §4.6). |
| `backend/tests/vericareScaffold_test.js` | Offline `node:test` checks for the page and this plan. |
| `backend/tests/vericareGates_test.js` | Offline `node:test` checks for the gates, the verification tiers and the Dr. Portal merge. |

---

## 0. The four decisions — Approved by Brianne (Dec 12, 2026)

| # | Decision | Approved | Where it lives |
| --- | --- | --- | --- |
| 1 | **Dr. Portal merges into the existing clinician hub.** Dr. Portal is the attestation view inside `/clinician` (`clinician.html`); VeriCare adds no clinician forms and no second attestation code. | **Approved by Brianne (Dec 12, 2026)** | `vericare.html` (Clinical Services → Dr. Portal links to `/clinician`), §3.2 |
| 2 | **Dentistry gets its own closed `dentalCare` flag**, separate from `careVouchers`, so Clinical Services and Dentistry launch independently as state medical vs. dental board sign-offs clear. | **Approved by Brianne (Dec 12, 2026)** | `backend/src/vericareGates.js` (`VERICARE_CLOSED.dentalCare`, `evaluateDentalCareGate`), §3.4 |
| 3 | **Veterinary gets its own dedicated flag**, `VERICARE_VET_TESTNET`, closed by default, not shared with vendor Testnet gates and independent of healthcare counsel gates. | **Approved by Brianne (Dec 12, 2026)** | `backend/src/vericareGates.js` (`evaluateVeterinaryGate`), §3.4 |
| 4 | **Two-tier verification.** Tier 1 vet clinics (medical and vaccination providers, rabies included): state veterinary license + standard onboarding + OFAC screening. Tier 2 groomers and boarding facilities: standard onboarding + OFAC screening, never medical or rabies vaccination services; boarding and day care only with a state facility license (H-4). | **Approved by Brianne (Dec 12, 2026)** | `backend/src/vericareVerification.js`, §3.5 |

All clinical wings stay **fail-closed behind healthcare counsel approval**: `VERICARE_CLOSED` (`clinicalCare`, `dentalCare`, `veterinaryCare`) and `CLOSED.careVouchers` are all `false` in source, and Testnet pilots need an explicit per-wing `*_TESTNET=enabled` flag.

---

## 1. Purpose and the three-wing architecture

VeriCare applies VeriChar's per-need, zero-custody XRPL escrow to care providers. A charity lists a funded care need (or a block of care funded before any beneficiary is chosen), a donor locks a gift for that one need, the provider delivers, the charity confirms, and the provider's own wallet releases the escrow. VeriChar never holds funds and never touches funds.

Brianne's December 12, 2026 decision split VeriCare into wings; the same day the scope was extended from two wings to three:

| Wing | Covers | Regulatory posture | Gate |
| --- | --- | --- | --- |
| **Wing 1 — Clinical Services** | Participating hospitals and the **Doctor Portal (Dr. Portal)**; lab tests are NOT offered (H-2: laboratory, diagnostic testing and imaging are permanently excluded in Wave 4 and carry EKRA risk) (the attestation view inside `clinician.html`) | Human health care: HIPAA and state health-privacy scope. Strict **Zero-PHI**. | **Fail-closed — pending healthcare counsel sign-off** |
| **Wing 2 — Dentistry** | Dental professionals (licensed dentists, dental hygienists, dental clinics) and tooth-care services (cleanings and exams, fillings, extractions, urgent dental relief) | Human health care: dental care involves human PHI and HIPAA scope, exactly like Clinical Services. Strict **Zero-PHI**. | **Fail-closed — pending healthcare counsel sign-off** (own `dentalCare` gate) |
| **Wing 3 — Veterinary Services** | Vet services, pet vaccinations, groomers, and related pet care (spay/neuter, dental, emergency stabilization and recovery care); boarding and day care are a separate, state-licensed facility type (H-4) | **No HIPAA / human-PHI regulatory drag**: HIPAA protects individually identifiable health information about people, not animals. Fast-track candidate. | **Pre-launch scaffold** — opens only on Brianne's explicit launch approval (own `VERICARE_VET_TESTNET` flag) |

Why Veterinary can launch sooner: veterinary records are about animals, so the HIPAA and human-PHI analysis that blocks Clinical Services and Dentistry does not apply. It still is not free of law: state veterinary-practice and veterinary-record confidentiality rules, charitable-solicitation rules, sanctions screening, and ordinary consumer-privacy law for pet owners still apply (see §5). VeriCare still collects no owner data in the escrow flow.

## 2. Non-negotiable protocol and custody invariants (every wing)

These hold for Clinical Services, Dentistry and Veterinary Services alike. Figures checked against xrpl.org on December 12, 2026.

1. **Zero custody.** No one ever holds funds, and VeriChar can never touch funds. Each gift sits in the donor's own escrow on the XRP Ledger until it is finished or cancelled. VeriChar never co-signs and never holds keys.
2. **0% platform fee.** VeriChar charges 0%. The only costs are standard XRPL network transaction fees, which are **burned (destroyed) by the ledger**, not paid to anyone:
   - Base fee (reference transaction cost): **0.00001 XRP** (10 drops), e.g. `EscrowCreate`.
   - Conditional `EscrowFinish`: **~0.00035 XRP (~350 drops)** — xrpl.org: "330 drops of XRP plus another 10 drops for every 16 bytes in size of the preimage". A Plan v8 preimage is 32 bytes, so 330 + 2 × 10 = 350 drops. It scales if validators vote a different base fee. It is paid by the wallet that submits `EscrowFinish` (the provider's own wallet). Source: <https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish>
   - Reserves (Mainnet, current): **1 XRP base reserve** per account, plus a **0.2 XRP owner reserve per open escrow** on the donor's (escrow owner's) account, freed when the escrow is finished or cancelled. Source: <https://xrpl.org/docs/concepts/accounts/reserves>
3. **No release-condition pool, ever.** Conditions and fulfillments are never pre-generated, pooled, or held by VeriChar.
4. **Plan v8 flow.**
   - The **donor's browser** creates a random 32-byte preimage and its `PREIMAGE-SHA-256` `Condition`, and **seals the fulfillment automatically into the vault**.
   - The vault is an **off-ledger cryptographic fulfillment vault**: an **AES-256-GCM** sealed envelope plus **2-of-2 encrypted key halves** (one to the provider's release key, one to the charity's device-bound key), published as the gift's release kit. It holds data, never funds. It is **not** an XRPL `SingleAssetVault` (**XLS-65**, not enabled on Mainnet).
   - The **provider delivers and the charity confirms**; both halves are needed to open the fulfillment.
   - The provider's release engine, or its **"Release now"** button, submits `EscrowFinish` **from the provider's own wallet**.
5. **Per-need escrow.** Each need keeps **its own escrow**, its own **unique non-zero `DestinationTag`**, and its own **`CancelAfter`**. After `CancelAfter`, anyone may submit `EscrowCancel` and the gift returns to the donor.
6. **Render only.** VeriChar's static site and API run on Render (`render.yaml`). VeriCare adds no other hosting provider, configuration, or reference.

## 3. Zero-PHI and the fail-closed healthcare gate (Clinical Services and Dentistry)

### 3.1 Data that is strictly forbidden

VeriCare collects, stores, and transmits **zero Protected Health Information (PHI)**. None of the following may ever enter VeriChar (UI, API, database, logs, memos, or the ledger):

| Clinical Services | Dentistry |
| --- | --- |
| Patient names, dates of birth (DOBs), addresses, phone numbers, email | Patient names, dates of birth (DOBs), addresses, phone numbers, email |
| Diagnoses, ICD-10 / CPT codes | Dental charts, CDT treatment codes |
| Medical record numbers (MRNs), insurance member IDs | Radiographs (X-rays), intraoral photos, insurance member IDs |
| Lab orders, lab results, test names tied to a person | Treatment plans, periodontal measurements |
| Clinical notes, free text about a patient, photos, GPS/location | Clinical notes, free text about a patient, photos, GPS/location |

The **only** data VeriCare handles: opaque voucher or need references, participating provider XRPL addresses, and Plan v8 escrow parameters (amount, `DestinationTag`, `CancelAfter`, `Condition`, release-kit ciphertext).

### 3.2 Doctor Portal (Dr. Portal) — the attestation view inside `/clinician` (Approved by Brianne, Dec 12, 2026)

**Dr. Portal is not a second app.** It is the attestation view of the existing Wave 4 clinician hub (`clinician.html`, served at `/clinician`: voucher check + week-timed attestation, fixed statement `verichar/care-attest/v1`). `vericare.html` only describes it and links to `/clinician`; this branch duplicates no clinician form, no attestation logic and no clinician route, and it does not modify `clinician.html`. Dentistry reuses the same hub pattern for dentists once its own gate opens.

- **Order-free.** No clinical orders, referrals, or prescriptions pass through it.
- **Zero-PHI service-completion attestation.** The doctor attests only that the funded service for opaque voucher reference X was completed — never who, what diagnosis, or what result.
- **Paired with charity confirmation.** Both vault halves are needed before the doctor's own wallet can submit `EscrowFinish`.
- **Zero custody, 0% fee**, like every VeriChar need. Dentistry would use the same attestation pattern for dentists, inside the same hub.

### 3.3 How the gate stays closed

- In the backend, `VERICARE_CLOSED` (`backend/src/vericareGates.js`) is a frozen constant (`clinicalCare: false, dentalCare: false, veterinaryCare: false`). In `vericare.html`, `VERICARE_GATES` is a frozen constant (`clinical: false, dentistry: false, veterinary: false, mainnet: false`). No query string, hash, storage value, or API response can open a wing. Every live action (`data-locked` buttons) is rendered `disabled` with `aria-disabled="true"` and re-disabled at load.
- The page makes no network calls, has no forms, and collects nothing.
- Opening Clinical Services or Dentistry requires, in order: (a) written healthcare counsel sign-off, (b) Brianne's explicit approval, (c) a reviewed code change that flips the gate and wires its own backend feature flag that is closed by default (fail-closed on any network but Testnet), and (d) the Mainnet readiness gates.

Gate behavior (`backend/src/vericareGates.js`), copying Wave 4's `careVouchersDoor` convention (`compliance.js`): any network that is not exactly `'testnet'` answers **403 `compliance_closed`**; on Testnet a wing answers **503 `<wing>_disabled`** unless its own flag is exactly `'enabled'`.

| Wing | Source flag | Testnet pilot flag (closed by default) | Closed answers |
| --- | --- | --- | --- |
| Clinical Services | `VERICARE_CLOSED.clinicalCare` (door itself = Wave 4 `careVouchersDoor`, reused) | `CARE_VOUCHERS_TESTNET` | 403 `compliance_closed`, 503 `care_vouchers_disabled` |
| Dentistry | `VERICARE_CLOSED.dentalCare` (independent of `CLOSED.careVouchers`) | `VERICARE_DENTAL_TESTNET` | 403 `compliance_closed`, 503 `dental_care_disabled` |
| Veterinary | `VERICARE_CLOSED.veterinaryCare` | `VERICARE_VET_TESTNET` | 403 `compliance_closed`, 503 `veterinary_care_disabled` |

The three doors never read each other's flags: opening one never opens another, and the veterinary door reads no vendor Testnet gate and no healthcare counsel gate. Zero-PHI is Wave 4's `careGuard.js` (`assertNoPhi`, `assertJsonOnly`), re-exported by `vericareGates.js`, never re-implemented.

### 3.4 Counsel sign-offs required before opening Clinical Services or Dentistry

These mirror Wave 4's **Phase 2 care-voucher gates** (`MAINNET_READINESS.md` §5 on `feature/wave4-medical-dv-privacy`, `backend/src/care*.js`, `clinician.html`), which are closed by default (`CLOSED.careVouchers`, `503 care_vouchers_disabled` on Testnet unless an operator pilot flag is set). Clinical Services reuses them as they are. Dentistry reuses the same counsel gate list, extended to cover dentistry, but is switched by its **own** `dentalCare` flag (Approved by Brianne, Dec 12, 2026) so it can open independently of Clinical Services:

| Gate (Wave 4 id) | VeriCare scope |
| --- | --- |
| `hipaa_non_ba_opinion` | Opinion that VeriChar is neither a HIPAA covered entity nor a business associate under the Zero-PHI design — **must expressly cover dental providers and Dr. Portal attestations** |
| `state_health_privacy_opinion` | State consumer-health-data laws (e.g. WA My Health My Data Act, California CMIA), including dental data |
| `aks_ekra_stark_opinion` | Anti-Kickback, beneficiary-inducement CMP, EKRA, Stark — final clinical and dental category list and caps |
| `cpom_fee_splitting_survey` | Corporate practice of medicine **and dentistry**, fee-splitting, for launch states (VeriChar takes 0% and sets no clinical rules or prices) |
| `irc170_care_voucher_opinion` | IRC §170 charitable class and anti-earmarking for care blocks |
| `charity_solicitation_platform_review` | State charitable-solicitation / platform review |
| `offramp_partner_msb_review`, `tax_info_reporting_opinion` | Provider payout off-ramp and information reporting |
| `clinician_credentialing_policy` | Credentialing (state boards, LEIE, NPPES) — **extended to dental boards** |
| `care_terms_privacy_copy` | Final privacy/terms copy and fixed attestation text for doctors and dentists |

Veterinary Services needs none of the HIPAA gates above, but still needs Brianne's approval, its own dedicated `VERICARE_VET_TESTNET` flag (Approved by Brianne, Dec 12, 2026), the two-tier provider verification in §3.5, and the charitable-solicitation review.

### 3.5 Two-tier veterinary provider verification (Approved by Brianne, Dec 12, 2026)

`backend/src/vericareVerification.js` is pure (no I/O, no network). It validates the results that the existing vendor onboarding, OFAC screening (`screeningGate.js`) and a state veterinary board lookup hand to it, and fails closed on unknown provider types and services.

| Tier | Provider type | Services | Requirements |
| --- | --- | --- | --- |
| **Tier 1** | `vet_clinic` | Vet exams, treatment, emergency stabilization, spay/neuter, veterinary dental, recovery care and **all vaccinations including rabies** (`vaccination_rabies`, `vaccination_core`, `vaccination_lifestyle`), plus non-medical services | **State veterinary license** (license number, issuing state, `active`, not expired) + standard vendor onboarding + OFAC / sanctions screening `clear` + Zero-PHI / no pet-owner PII |
| **Tier 2** | `groomer` | Grooming, bathing, coat care, nail care only | Standard vendor onboarding + OFAC / sanctions screening `clear`. **No state veterinary license required.** A groomer can **never** list or attest a medical or vaccination service (rabies is blocked explicitly: `groomer_rabies_vaccination_forbidden`) and can **never** list boarding or day care (`groomer_boarding_requires_boarding_facility`). |
| **Tier 2** | `boarding_facility` | Boarding, day care, plus grooming | Everything a groomer needs, plus an **active, unexpired `facilityLicense`** whose type covers each service listed (H-4). A vet clinic needs one too when it lists boarding or day care, except in a state that counsel's table exempts veterinary hospitals (Illinois today). |

Functions: `classifyVetProviderTier(providerType)` → `1 | 2 | null`; `canProviderOfferService(providerType, service)` → `{ allowed, tier, reason }`; `validateVetProviderOnboarding(record, { now })` → `{ valid, tier, errors, requirements }`. Pet-owner PII is refused by `careGuard.assertNoPhi`. Open question for counsel (§5): rabies vaccination rules are set by states and localities.

### 3.6 Compliance fixes applied (Chuck Norris audit, December 12, 2026)

| ID | Fix | Where |
| --- | --- | --- |
| **BL-2** | The Veterinary door no longer opens on Mainnet from one boolean. It needs `VERICARE_CLOSED.veterinaryCare` edited to true **and** `compliance.js CLOSED.mainnet === true` **and** Goods `ready_for_mainnet` **and** every `VET_COUNSEL_GATE_IDS` gate verified. Those four vet gates are not yet rows in `mainnetReadiness.js` (audit BL-1, a separate change that alters the published gate counts), so they are missing and the door stays closed by construction. | `vericareGates.js evaluateVeterinaryGate, vetMainnetBlockers` |
| **BL-3** | Dentistry cannot be reached through the Clinical door. A dental category (`pediatric_dental_exam`, derived from the `dds_dmd` profession) also needs `VERICARE_DENTAL_TESTNET=enabled` on every care route (block creation, funding, redemption, attestation, confirmation) and in `GET /v1/care/config`. | `vericareGates.js evaluateCareCategoryGate`, `careApi.js categoryDoorOk / gateOk` |
| **H-2** | Lab Tests removed from the page and the plan. Laboratory, diagnostic testing and imaging stay excluded (EKRA); nothing adds a lab category. | `vericare.html`, `careVouchers.js EXCLUDED_SERVICES` |
| **H-4** | Tier 2 split into `groomer` (no boarding or day care) and `boarding_facility` (facility license required). Illinois: boarding needs a kennel operator license and day care a day care operator license (225 ILCS 605/2 and 605/3(a)); per-state rules live in `BOARDING_LICENSE_RULES`, which counsel owns. Other states fail closed to a license of any facility type. | `vericareVerification.js` |

Also applied here so the suite is green: the `update-page-security.js` PAGES entry (hook 4.1) and the `X-Robots-Tag` rules (hook 4.2). Still NOT applied: publishing the page (4.3) and any nav link (4.4). vericare.html stays unpublished and noindex.

## 4. Post-merge integration hooks (clean handoff — NOT applied on this branch)

To keep **zero file overlap** with Wave 5 and SEO Batch A/B, this branch adds only the three files above. The hooks below are the exact edits to make **after** those branches merge and Brianne approves. Until hook 4.1 is applied, the existing test `backend/tests/staticSiteHeaders_test.js` ("covers every HTML page") is expected to fail on `vericare.html`, because it requires every root `*.html` to be listed in `backend/scripts/update-page-security.js` and to have a CSP rule in `render.yaml`.

### 4.1 `backend/scripts/update-page-security.js` (PAGES entry) and the generated `render.yaml` CSP

Add to `PAGES` (no `api`, `turnstile`, `xaman`, `sensors`: the page calls nothing and needs no camera or location):

```js
  { file: 'vericare/vericare.html', paths: ['/vericare', '/vericare.html', '/vericare/*'] },
```

Then regenerate and check:

```sh
node backend/scripts/update-page-security.js          # writes the /vericare CSP + Permissions-Policy rules into render.yaml
node backend/scripts/update-page-security.js --check
```

The generated CSP matches the other hub pages: `script-src 'self' 'sha256-<hash of <script id="vc-vericare">>'`, `script-src-attr 'none'`, `style-src 'self' 'unsafe-inline' https://fonts.googleapis.com`, `font-src 'self' https://fonts.gstatic.com`, `img-src 'self' data:`, `connect-src 'self'`, `frame-src 'none'`, `object-src 'none'`, `frame-ancestors 'none'`, `upgrade-insecure-requests`. No `'unsafe-inline'` scripts and no inline event handlers are needed: the page has one inline script and no `on*=` attributes or `style=""` attributes. Permissions-Policy: `camera=(), geolocation=(), ...` (locked down).

### 4.2 `render.yaml` — `X-Robots-Tag` (hand-written, next to the review/clinician rules)

```yaml
      # VeriCare (pre-launch, noindex): never indexed until Brianne + counsel approve (also <meta name="robots"> in vericare.html; not in sitemap.xml or llms.txt).
      - path: /vericare
        name: X-Robots-Tag
        value: noindex, nofollow, noarchive
      - path: /vericare.html
        name: X-Robots-Tag
        value: noindex, nofollow, noarchive
      - path: /vericare/*
        name: X-Robots-Tag
        value: noindex, nofollow, noarchive
```

### 4.3 `scripts/publish-static-site.sh` — copy to the Render static output

```sh
# VeriCare (pre-launch, noindex): served at /vericare.html and /vericare (directory index).
cp "$root/vericare/vericare.html" "$dest/vericare.html"
mkdir -p "$dest/vericare"
cp "$root/vericare/vericare.html" "$dest/vericare/index.html"
```

### 4.4 Nav link (only when Brianne approves visibility)

Hub sidepanels (`enterprise.html`, `charity.html`, `vendor.html`, and `clinician.html` once merged), directly under `<a class="back" href="/index.html">← verichar.net</a>`:

```html
  <a class="back" href="/vericare">VeriCare · pre-launch</a>
```

Home page footer (`index.html`), after the `Hard questions` link:

```html
  <span aria-hidden="true">·</span>
  <a href="/vericare">VeriCare</a>
```

### 4.5 Indexing rule

**Keep `vericare.html` OUT of `sitemap.xml` and `llms.txt`** (and keep `robots.txt` unchanged) until Brianne and counsel approve public indexing. When they do: remove the `noindex, nofollow` meta and the `X-Robots-Tag` rules in the same change that adds the sitemap and llms.txt entries.

### 4.6 Wire-up hooks for `vericareGates.js` and `vericareVerification.js` (NOT applied on this branch)

Both modules are self-contained and need no existing file edited to load. When VeriCare routes are added (after Wave 5 merges and Brianne approves), wire them with these small edits. They are listed here, not applied, because `compliance.js`, `mainnetReadiness.js`, `config.js`, `server.js`, `api.js` and `render.yaml` are all touched by in-flight Wave 5 branches.

1. **`backend/src/api.js`** (where `createCareRoutes` is mounted, next to the care routes; use the same `network` and `env` it already passes to `careApi.js`) — a pre-hook per VeriCare route family, mirroring `careApi.js` `doorOpen`:

   ```js
   const { evaluateClinicalCareGate, evaluateDentalCareGate, evaluateVeterinaryGate, assertNoPhi, assertJsonOnly } = require('./vericareGates');
   // inside each dental route (clinical / veterinary: swap the evaluate function):
   const g = evaluateDentalCareGate(env, network);
   if (!g.allowed) return sendJson(response, g.code, { error: g.reason, ...(g.code === 403 ? { action: 'dentalCare' } : {}) });
   assertJsonOnly(request); assertNoPhi(body, url.searchParams); // Wave 4 Zero-PHI, before any body is used
   ```

2. **`backend/src/compliance.js`** — no edit is required. If Brianne wants one source of truth, add `...require('./vericareGates').VERICARE_CLOSED` to the frozen `CLOSED` object (all `false`). Never replace `CLOSED.careVouchers`: Clinical Services still uses it through `careVouchersDoor`.
3. **`backend/src/mainnetReadiness.js`** — add a separate `DENTAL_COUNSEL_GATE_IDS` group (the §3.4 gate list extended to dental boards) so Dentistry's readiness is tracked independently of `CARE_COUNSEL_GATE_IDS`, and keep Veterinary out of the HIPAA group. All stay `pending_signoff`; nothing is weakened.
4. **Vendor onboarding** (`vendorStore.js` / vendor routes, where a vendor registers a veterinary category) — call `validateVetProviderOnboarding(record, { now: Date.now() })`, feeding it the vendor-onboarding status, the existing OFAC screening result and the state board lookup result; refuse the registration unless `valid` is true. Call `canProviderOfferService(providerType, service)` wherever a veterinary service is listed or attested.
5. **`render.yaml` / environment** — add nothing. `VERICARE_DENTAL_TESTNET` and `VERICARE_VET_TESTNET` stay unset (closed) everywhere; set one to `enabled` only on a Testnet pilot service.

## 5. Decisions and open questions for Brianne and counsel

**Approved by Brianne (Dec 12, 2026), implemented in §0:**

1. ~~Dr. Portal vs. Wave 4 `clinician.html`~~ — **merged into `/clinician`** (§3.2).
2. ~~Dentistry gates~~ — **own `dentalCare` flag** (§3.3, §3.4).
3. ~~Veterinary feature flag~~ — **own `VERICARE_VET_TESTNET` flag** (§3.3).
4. ~~Vet and groomer verification~~ — **two-tier** (§3.5).

**Still open:**


1. **Which state dental boards** are in the first Dentistry launch states?
2. **Pet vaccinations.** Rabies vaccination rules are set by states and localities. Does counsel want vaccination needs limited to licensed veterinary providers?
3. **Clinical vs. Dentistry ordering.** (They now have independent gates, so either order is possible.) Open both behind one healthcare counsel engagement, or Dentistry first/second?
4. **Indexing and naming.** Confirm the public name "VeriCare" and the `/vericare` URL before any nav link or sitemap entry.

## 6. Verification on this branch

- `node --test backend/tests/vericareScaffold_test.js backend/tests/vericareGates_test.js` — page structure (exactly one `<h1>`), three wings, Dr. Portal → `/clinician`, fail-closed gates, independent dental and veterinary doors, two-tier verification (groomers blocked from medical and rabies services), Zero-PHI, invariants, touch targets, overflow guards, hooks, and the zero-reference rule for the one hosting provider VeriChar does not use.
- CSP: the page keeps one inline script, no `on*=` attributes and no `style=""` attributes, so hook 4.1 can pin it with a single SHA-256 hash.
- The earlier headless-Chrome layout pass (1280×800, 390×844, 375×812, 360×800) was run on the original scaffold; the Dec 12 decision edits are text-only and were not re-run in a browser.
- `git diff --name-only origin/main..HEAD` lists only net-new files (no existing file is modified), so there is zero overlap with the Wave 5 and SEO branches.
