# VeriChar.Net — Security Audit and Penetration Test Request for Proposal

**Document type:** Pre-engagement Request for Proposal (RFP) template. This is **not** an audit report, a penetration-test report, a certification, or a claim that any firm has been solicited or engaged.

**Prepared:** 1 December 2026 (America/Chicago)  
**Prepared by:** Brianne Salato — Founder & Architect, VeriChar.Net (solo founder; never a group project)  
**Code base:** `github.com/VeriCharXRPL/VeriChar.Net`, branch `main` at `a04c789` (merge of PR #78)  
**Contact:** [VeriChar@proton.me](mailto:VeriChar@proton.me) · [verichar.net](https://verichar.net) · [github.com/VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net)

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, VeriChar's own oracle uses each need's two release keys: one vendor key, one charity key. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper.


**No audit firm, tester, quote, or engagement is named or implied in this RFP.** Bracketed `[PLACEHOLDER]` fields in the email template are to be filled only when the founder actually selects a recipient. Nothing here has been sent.

This RFP is meant to be read together with the existing scope packet [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md), the unsigned key-ceremony protocol [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md), and the 1 December 2026 operational drill record [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md). If anything in this RFP and the scope packet ever conflict on a technical fact, prefer the scope packet and the live code, and flag the conflict in your proposal.

---

## Candid status (please read first)

| Fact | Current state |
| --- | --- |
| Network | **XRPL Testnet only.** `backend/src/config.js` refuses to start on any non-Testnet host. Testers must **never** send transactions to Mainnet. |
| Mainnet readiness | **`ready_for_mainnet: false`** — 8 of 34 gates verified (24 Core Goods + 10 Care Vouchers), **26 pending sign-off**, including `independent_security_audit` and `penetration_test` |
| Product doors | All four closed in source; endpoints answer **`403 compliance_closed`** |
| Mainnet API paths | **`404 network_unavailable`** |
| Signing seeds | No endpoint accepts or returns a seed. `POST /v1/networks/testnet/credentials` answers `405`. VeriChar does not hold production signer keys; **no key ceremony has been performed.** |
| Test suite | **1,714 passing / 0 failing** (1 skipped, 1,715 total across 418 suites) as of `35c378a` (`cd backend && npm ci && RUN_LIVE_TESTNET=1 npm test`, including live XRPL Testnet suites), plus **111 mobile tests passing** (`cd mobile && npm test`). Offline, without the live Testnet suites, `npm test` reports 1,685 passing / 0 failing (2 skipped). |
| Prior audit / pentest | **None started, performed, or completed. No firm is engaged.** |
| Public site | In development, Testnet only. No real donations and no Mainnet funds. |

A finished audit does not switch Mainnet on. Opening any product door, or enabling Mainnet, would be a deliberate, reviewed source change to `compliance.js` and `config.js` by the founder after every readiness gate is closed.

---

## 1. Purpose and requested engagement

VeriChar is requesting a written proposal for:

1. An **independent security review** of the protocol design and the open-source codebase (conditional escrow helpers, zero-custody fulfillment sealing, 2-of-2 release, vendor-verification gate, API and static frontend hardening); and
2. An **external penetration test** of the production Testnet surfaces `https://verichar.net`, `https://www.verichar.net`, and `https://api.verichar.net`, plus authorized review of this repository.

The two workstreams may be proposed as one engagement or as two sequenced phases (design/code review first, then a time-boxed test of the live surfaces). Gates `independent_security_audit` and `penetration_test` stay `pending_signoff` until the report exists, agreed findings are fixed or explicitly accepted, and a retest sign-off is delivered.

Testing starts only after a written engagement letter, signed by the tester and by Brianne Salato, that names the testers, source IP ranges, and window. The proposed rules of engagement in [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md) § 6 are the starting draft; they take effect only when that letter adopts them.

---

## 2. In-scope targets (exact)

Use this list, and the file-by-file map in [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md) §§ 1–5, as the statement of work. Hosting is Render (static site and API, plus Render Postgres) behind Cloudflare.

### 2.1 XRPL Testnet escrow helpers and 2-of-2 release-account path

- Conditional `EscrowCreate` / `EscrowFinish` / `EscrowCancel` with required `CancelAfter` and PREIMAGE-SHA-256 conditions (`backend/src/escrow.js`, `condition.js`, `escrowAutoCancel.js`).
- 2-of-2 `SignerListSet`, `asfDisableMaster`, exclusion of VeriChar operational addresses, and single-signer rejection (`tefBAD_QUORUM`) (`backend/src/multisig.js`).
- AES-256-GCM fulfillment sealing bound to the escrow, 2-of-2 GF(256) key split, and recovery that VeriChar must not be able to perform alone (`backend/src/fulfillmentCustody.js`).
- Two-tier vendor verification and the fail-closed unsigned `EscrowFinish` gate (`backend/src/vendorVerification.js`).
- Hash-only `verichar/*` audit memos and `assertNoSecretKeys` (`backend/src/auditMemo.js`).

No production signer has been engaged and no production signer key exists. Review the protocol and the Testnet helpers against [`KEY_CEREMONY_PROTOCOL.md`](KEY_CEREMONY_PROTOCOL.md); do not expect a live production release account.

### 2.2 Wallet-ownership proof and `DepositAuth` enforcement

- Off-ledger wallet-ownership challenge and verification (`backend/src/walletProof.js`): one-time nonce, short TTL, domain-bound challenge, public-key-to-address derivation.
- `DepositAuth`, classic and credential `DepositPreauth`, and Permissioned Domain checks (`backend/src/depositGating.js`, `credentialLifecycle.js`).

Live Testnet drill evidence (1 December 2026, `wss://testnet.xrpl-labs.com`; full record in [`OPS_DRILL_EVIDENCE_2026-12-01.md`](OPS_DRILL_EVIDENCE_2026-12-01.md) § 4; explorer `https://testnet.xrpl.org/transactions/<hash>`):

| Mechanic | Result | Transaction hash (validated ledger) |
| --- | --- | --- |
| Wallet-ownership proof | `valid: true`; address read at ledger 137399 | Off-ledger (challenge hash `142584a80000b9d89c43a476bcf0f861d4712f06b729b3cb6dd54d4e344eac76`) |
| Enable `asfDepositAuth` | `tesSUCCESS` | `CDFE8AD738533DBAA947BC23EF1E5FFCD480470CE4D58CEBCB27D7C1199931FF` (137401) |
| Unauthorized Payment | `tecNO_PERMISSION` | `F993D165A6B974FA327738073C816C8D9ED1ADE87547A855CC66F146A325FD1E` (137403) |
| `DepositPreauth` + authorized Payment | both `tesSUCCESS` | `8B68679DE54B0FAE2C821C51490B4DD8F9B75DA8DEF316D398B4FB80024CA961` (137405); `F67EA3D4157B037D10503ACFBEEE342D84559C57425FCF5E230C9942DEC2A107` (137407) |
| Donor `EscrowCreate` (5 XRP) | `tesSUCCESS` | `9DFA5C36B52B9E9179E9CBEAD5537404E77811C95204C3ADEEDC75054A604DFD` (137409) |
| Third-party `EscrowCancel` | `tesSUCCESS`; 5,000,000 drops returned to the donor only | `F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3` (137413) |

Testers may reproduce equivalent flows on **their own** Testnet accounts. Do not reuse or attempt to control the drill addresses.

### 2.3 HTTP security headers, CSP, and rate limiting

`backend/src/securityHeaders.js` and the wrapper in `backend/src/api.js`. Confirm the headers in scope-packet § 5 on every status code, including 4xx, 429, 500, and 204; confirm the sliding-window per-IP limiter (`429 rate_limited`, `Retry-After`, `CF-Connecting-IP` keying, not leftmost `X-Forwarded-For`); confirm the 16 KiB body cap and JSON depth cap (`400 invalid_json_depth`). Honest limit already disclosed: the limiter is in-memory and per instance.

### 2.4 Official OFAC SDN sync (`ofacDatasetSync.js`)

`backend/src/ofacDatasetSync.js`: HTTPS only, official U.S. Treasury hosts only, SHA-256 provenance, fail-closed on non-200 / empty / malformed data, and redirect pinning to Treasury hosts or Treasury's published-exports AWS GovCloud bucket. Live drill digest for `SDN_ADVANCED.XML` on 1 December 2026, 2:27:04 AM CST: SHA-256 `0d217ae9abb92aacaebb7d7f721f8a6a1fb3b4e167d9096d1aa3890d5106f04a` (129,071,029 bytes). Attempting to point the fetcher at a non-Treasury host should fail closed.

### 2.5 Waitlist / intake and Turnstile validation

`POST /v1/applications` and related validation (`backend/src/applicationData.js`, `applicationStore.js`): required `privacyConsent`, AES-256-GCM encryption of private fields, Cloudflare Turnstile verification, no real personal data to be submitted by testers (use obviously fake values). Data map: [`PRIVACY_DATA_MAP.md`](PRIVACY_DATA_MAP.md). If any other applicant's personal data becomes visible, **stop and report at once**.

### 2.6 Static frontend

`index.html` and `enterprise.html` as served at `https://verichar.net` and `https://verichar.net/enterprise` (plus `how-it-works.html`, whitepapers, and other static assets on the same origin). Review XSS, open redirects, dependency and third-party script risk (including Cloudflare Turnstile), clickjacking, and leakage of secrets or personal data in page source or browser storage. The Enterprise portal uses sandbox / fictional data only.

### 2.7 Out of scope

Render, Cloudflare, GitHub, and XRPL infrastructure themselves; Xaman, MoonPay, and Coinbase (VeriChar builds unsigned payloads and adapter descriptions only and calls none of them); social engineering; physical attacks; Mainnet (disabled in source); volumetric DDoS; any domain not listed above.

---

## 3. Non-custodial invariants the review must try to break

These are the properties VeriChar claims the code enforces. The review should attempt to falsify them, within the rules of engagement, and report any path that would let VeriChar — or an attacker who compromises only VeriChar's server, database, or environment — move, freeze, or release donor funds, obtain a signing seed, recover a fulfillment alone, write personal data or secrets on-chain, or open a closed product door without a source change.

The seven XRPL technical gates already marked `verified_testnet` (escrow, 2-of-2 disable-master, zero-custody fulfillment, DepositAuth, permissionless cancel, two-tier vendor verification, zero seed endpoints) and the API guardrails are listed in [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md) § 3. The threat model is in § 4 (compromised VeriChar server, compromised single oracle, malicious vendor, replay, header and IP spoofing, poisoned sanctions data). Honest limits already disclosed there should be confirmed, not assumed away: a valid signature proves who signed, not that they told the truth; anyone who holds a fulfillment can submit `EscrowFinish`; the in-memory rate limiter is not a DDoS defense.

---

## 4. Required deliverables

Proposals must commit to all of the following:

1. **Findings report.** A written report for each finding with a CVSS v3.1 (or successor) score **and** a qualitative severity (Critical / High / Medium / Low / Informational), affected component and file path, root-cause discussion, business impact in this non-custodial context, and a recommended fix.
2. **Reproduction package.** Clear, step-by-step reproduction sufficient for the founder to confirm and fix each finding on Testnet or in a local checkout. Include only the minimum proof required. Do not include live secrets, real personal data, or Mainnet activity. If a credential is discovered, stop, do not use it beyond proof, and report it within 24 hours.
3. **Retest and sign-off.** A scheduled retest window after VeriChar lands fixes, and a short written retest addendum that states, for each agreed finding, whether it is fixed, residual, or accepted with a documented exception.
4. **Publishable redacted executive summary.** A one-to-two-page summary that VeriChar may publish (site and repository) after the disclosure window, with exploitation detail removed, stating the review's scope, date, methodology at a high level, and residual risk. The full report remains confidential per the engagement letter.
5. **Scope and method statement.** Tools, test window, testers, IP ranges, and a clear list of what was out of scope or not tested (including anything blocked by the still-closed product doors or the absence of production oracle keys).
6. **Debrief.** A call with the founder to walk the findings.

Suggested disclosure clock, unless both sides agree otherwise (scope packet § 6.8): findings stay confidential until fixed or until 90 days after the report, whichever comes first. Critical findings are reported to Brianne Salato as soon as found, through the private channel named in the engagement letter.

---

## 5. Vendor screening questions

Please answer these in the proposal. They are selection questions, not a claim that any vendor has been shortlisted.

1. **XRPL / ledger experience.** Have you previously reviewed or tested applications that use native XRPL escrow, multi-signing (`SignerListSet`, `asfDisableMaster`), `DepositAuth`, or XLS-70 credentials? If not, what closest digital-asset or non-custodial work can you share (redacted is fine)?
2. **Team.** Named reviewers/testers, years of relevant experience, and whether any work will be subcontracted.
3. **Independence.** Any current or recent relationship with Ripple, listed XRPL infrastructure providers, or parties that might later bid to be a VeriChar vendor or pilot partner?
4. **Commercial terms.** Fixed-fee preferred. If time-and-materials is required, give a capped estimate, rate card, and what would trigger overages. Include the retest window in the price or price it as a clear option.
5. **Timeline.** Earliest start, estimated calendar duration for review, live test, report, and retest, and any blackout dates.
6. **Methodology.** Mapping to a recognized standard (for example OWASP ASVS / WSTG, a smart-contract or ledger-specific checklist, PTES) and how you will cover both the Node.js API and the ledger helpers.
7. **Rules of engagement.** Confirmation you can work inside [`SECURITY_AUDIT_SCOPE.md`](SECURITY_AUDIT_SCOPE.md) § 6, including Testnet-only ledger work, the 10 requests/second sustained-load ceiling unless a load window is agreed in writing, and no volumetric DDoS.
8. **Handling of secrets and personal data.** Your incident path if a key, token, or another applicant's data is encountered.
9. **Insurance and contracting.** Professional-liability / cyber insurance limits; governing law you can accept (Illinois preferred); and whether you can sign a short agreement that forbids Mainnet testing and forbids retaining a copy of any discovered secret.
10. **Deliverable samples.** A redacted sample executive summary and a redacted sample finding write-up from a prior engagement.
11. **Test suite use.** Willingness to run, and not to treat as complete coverage, the current **1,714-passing (0 failing, 1 skipped)** backend suite (`npm ci && RUN_LIVE_TESTNET=1 npm test`, including live XRPL Testnet suites) and **111 passing** mobile tests (`cd mobile && npm test`):

```sh
cd backend
npm ci
XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test
# optional live Testnet suites, tester-owned accounts only:
RUN_LIVE_TESTNET=1 XRPL_WS_URL=wss://testnet.xrpl-labs.com npm test
```

---

## 6. Ready-to-send RFP email (template only)

Replace every `[PLACEHOLDER]` before sending. **Do not send this message with placeholders intact. No recipient is selected in this repository.**

**From:** Brianne Salato — Founder & Architect, VeriChar.Net (`VeriChar@proton.me`)  
**To:** `[CONTACT_NAME]`, `[FIRM_NAME]` (`[CONTACT_EMAIL]`)  
**Subject:** RFP: independent security review and Testnet penetration test — VeriChar.Net (no firm engaged)

Dear `[CONTACT_NAME]`,

I am Brianne Salato, the solo founder and architect of VeriChar.Net, an open-source, non-custodial charitable-giving platform in development on the XRP Ledger Testnet. I am writing to request a written proposal for an independent security review of the protocol and codebase, and an external penetration test of verichar.net and api.verichar.net. No auditor or tester is currently engaged, and I am not claiming that any review has started.

The project is XRPL Testnet only. The live readiness endpoint reports `ready_for_mainnet: false` (8 of 34 gates verified, 26 pending). All four product doors are closed (`403 compliance_closed`). The backend test suite at commit `35c378a` has 1,714 passing tests (0 failing, 1 skipped via `cd backend && npm ci && RUN_LIVE_TESTNET=1 npm test`, including live XRPL Testnet suites), and the mobile suite has 111 passing tests. I am asking you to try to break the non-custodial invariants — in particular that VeriChar cannot move, freeze, or release donor funds or recover an escrow fulfillment alone — and to test the surfaces listed in the RFP.

The RFP, the detailed scope packet, the key-ceremony protocol (unsigned; no ceremony has been performed), and the 1 December 2026 Testnet drill record (wallet-ownership proof, DepositAuth, and a third-party permissionless EscrowCancel) are in the public repository:

- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/SECURITY_AUDIT_RFP.md
- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/SECURITY_AUDIT_SCOPE.md
- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/KEY_CEREMONY_PROTOCOL.md
- https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/OPS_DRILL_EVIDENCE_2026-12-01.md

Please include the deliverables listed in the RFP (CVSS-scored findings, reproduction sufficient to confirm and fix, retest sign-off, and a publishable redacted executive summary) and answers to the vendor screening questions (XRPL experience, fixed-fee vs. capped T&M, timeline, retest window, independence, and insurance). Testing would start only after a signed engagement letter naming testers, source IPs, and a window, and must stay on Testnet.

Thank you for considering this proposal. I am happy to schedule a short scoping call or to send a ZIP of the documents.

Brianne Salato  
Founder & Architect, VeriChar.Net  
VeriChar@proton.me  
https://verichar.net

---

*End of template. This file is an RFP prepared prior to any engagement. It is not a security certification and does not authorize testing until a signed engagement letter exists.*
