<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# Hard Questions, Straight Answers

**Known hurdles for verifiable charity on the XRP Ledger, and how VeriChar addresses each one.**

Brianne Salato — Founder and Architect, VeriChar.Net · December 5, 2026 · Draft · published at [verichar.net/hurdles](https://verichar.net/hurdles)

Anyone who looks hard at charity on a blockchain asks the same questions. This page states each one fairly and answers it from what VeriChar's code, tests, and documents actually show. Every answer carries a status label, so you can see what is built, what is waiting on someone else, and what is still open.

> **VeriChar is in development on XRPL Testnet.** No real donations or Mainnet funds are processed, and all four product doors (accept donations, mark a charity verified, issue tax receipts, submit ledger transactions) are closed in the code. This page is **not legal, tax, financial, or investment advice.**

## The short version

- **Nobody holds the money.** A donor locks a gift in a native XRP Ledger escrow from their own wallet. VeriChar never holds funds, keys, or the release secret, and never co-signs.
- **Proof comes before payment.** The vendor is paid only after two independent confirmations agree. If they do not, nothing is released and the donor's money returns after the escrow's expiry date.
- **Vendors are paid by completing the data.** The vendor gets paid only by submitting complete, matching order and delivery data, and can see the money locked on the public ledger before it ships.
- **VeriChar produces the records. You file them.** Auditable records built for tax and audit use go to donors, charities, and their accountants. VeriChar does not file with the IRS, does not issue tax receipts, and does not give tax advice.

## Status labels

| Label | Meaning |
|---|---|
| **Addressed by design** | The mechanism is built into the architecture and has been exercised on XRP Ledger Testnet or is a published design rule. |
| **Path defined, waiting on an external party** | The path is written down. The next step needs someone outside VeriChar: an auditor, a vendor or charity pilot partner, Ripple, an on-ramp, or a vendor. |
| **Open, under legal review** | This is a legal question. VeriChar makes no claim until qualified counsel has answered it in writing. |
| **Open design question** | Not decided yet. VeriChar says so rather than guessing. |

## At a glance

| Question | Status |
|---|---|
| [A blockchain can't see a package arrive. How does VeriChar verify delivery?](#last-mile-verification) | Addressed by design |
| [Nonprofits and vendors don't want to deal with crypto. Isn't that a barrier?](#crypto-friction) | Path defined, waiting on an external party |
| [What records does VeriChar produce for taxes and audits, and who files them?](#audit-ready-records) | Addressed by design |
| [Is a gift tax-deductible? What about "dominion and control"?](#tax-deductibility) | Open, under legal review |
| [Charities need unrestricted money for overhead. Doesn't item-by-item giving hurt them?](#restricted-giving-vs-overhead) | Addressed by design |
| [Why would a vendor go to the trouble of submitting all that data?](#vendor-incentive) | Addressed by design |
| [Is VeriChar a money transmitter or a custodian?](#money-transmitter) | Open, under legal review |
| [Does VeriChar need charitable-solicitation registration?](#charitable-solicitation) | Open, under legal review |
| [How does VeriChar keep fake charities out?](#fake-charities) | Addressed by design |
| [How does VeriChar keep sanctioned parties out?](#sanctions-screening) | Path defined, waiting on an external party |
| [Does anything personal go on the blockchain?](#privacy-on-chain) | Addressed by design |
| [Does VeriChar collect fingerprints or Face ID data when charities and vendors confirm?](#passkeys-and-biometrics) | Addressed by design |
| [What happens if the vendor never delivers, or fakes it?](#vendor-never-delivers) | Addressed by design |
| [Can donated money get stuck?](#funds-stuck) | Addressed by design |
| [How does VeriChar's own oracle work, and what if the vendor or charity colludes or gets hacked?](#who-are-the-oracles) | Addressed by design |
| [What if XRP's price moves while the money is locked?](#price-volatility) | Path defined, waiting on an external party |
| [Are small gifts practical?](#minimum-gift) | Open design question |
| [What does VeriChar cost, and how does it make money?](#business-model) | Addressed by design |
| [Is VeriChar live? Can I donate today?](#is-it-live) | Path defined, waiting on an external party |
| [What are VeriNow and VeriCare, and do they follow the same rules?](#verinow-and-vericare) | Path defined, waiting on an external party |
| [Has the code been independently audited?](#security-audit) | Path defined, waiting on an external party |
| [Can this scale beyond a handful of vendors?](#scale-vendor-onboarding) | Path defined, waiting on an external party |
| [How can I check any of this instead of taking VeriChar's word for it?](#verify-it-yourself) | Addressed by design |


## The four questions we hear most

<a id="last-mile-verification"></a>
### A blockchain can't see a package arrive. How does VeriChar verify delivery?

**Status: Addressed by design.**

**The concern.** A ledger only knows what it is told. If the proof of delivery is wrong or faked, the payment is wrong, and the "last mile" is where charity fraud actually happens.

That is correct, and VeriChar does not pretend otherwise. It does not release money on one party's word. A release needs **two independent confirmations**, and VeriChar operates neither of them.

- **Larger vendors (Tier 1).** The vendor provides a signed fulfillment attestation, and the charity provides a signed delivery confirmation.
- **Small and local vendors (Tier 2).** The vendor hashes its own delivery evidence (invoice, receipt, delivery confirmation) on its own device and signs the list of hashes with its XRPL wallet. The receiving charity, or an independent verifier, countersigns that the goods arrived. The raw files never leave the vendor.

Each statement is tied to one escrow, expires within 24 hours, and cannot be reused. If the two confirmations disagree, or never arrive, nothing is released and the donor's money returns after the escrow's expiry date. Each step leaves a hash-only record on the public ledger.

Human trust does not disappear. It shrinks: from "trust the charity with the whole gift" to "two separate parties would have to collude, and leave a public trail, to push a false delivery through."

**What is still open.** A valid signature proves who signed what. It does not prove the signer told the truth. No real-world proof-of-delivery pilot with a verified charity and a vendor has been signed off yet (see "How does VeriChar's own oracle work?" below), and invoice and delivery verification against real vendors is not live.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md), [Architectural Statement](ARCHITECTURAL_STATEMENT.md), [Mainnet readiness checklist](MAINNET_READINESS.md)

<a id="crypto-friction"></a>
### Nonprofits and vendors don't want to deal with crypto. Isn't that a barrier?

**Status: Path defined, waiting on an external party.**

**The concern.** Most charities and small vendors have no wallets, no exchange accounts, and no appetite for price swings. Requiring crypto limits who can take part.

VeriChar puts the crypto step on the party best placed to handle it, the donor, and keeps it away from the charity entirely.

- **Charities never touch crypto.** A charity lists a need and confirms delivery. The money goes from the donor's escrow straight to the vendor, so the charity never receives, holds, or spends the funds.
- **Donors can start from a card or bank account.** Through an on-ramp the donor chooses, funds arrive in the donor's own wallet, and the donor signs the escrow. Donors who already hold RLUSD or another XRPL token can convert inside their own wallet.
- **Vendors need an XRPL address to be paid.** This is the real friction, and VeriChar says so plainly. Today a vendor receives XRP, and VeriChar does not provide an off-ramp. The planned fix is paying vendors in RLUSD, a dollar stablecoin the ledger can escrow once Ripple's issuer setting allows it (see the price-swings question below).

**What is still open.** The card and bank adapters are built and tested on Testnet but are not switched on, and no partnership with MoonPay, Coinbase, or Xaman is claimed. Paying vendors in a stable currency waits on Ripple's RLUSD issuer. Real donations are closed in the code until counsel signs off.

*Where to check:* [Donation rails](DONATION_RAILS.md), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="audit-ready-records"></a>
### What records does VeriChar produce for taxes and audits, and who files them?

**Status: Addressed by design.**

**The concern.** Donors, charities, and corporate giving teams need paperwork that stands up to an auditor or the IRS. Someone has to produce it, and someone has to file it.

VeriChar produces the records. Donors, charities, and their accountants file them. **VeriChar does not submit anything to the IRS, does not issue tax receipts, is not a donor-advised fund, and does not claim to be a 501(c)(3).** The "issue a tax receipt" function is closed in the code and answers `403 compliance_closed`.

What the records contain, for each gift:

- the charity's name and EIN and the result of its check against IRS public records (Exempt Organizations Business Master File, Publication 78, and the automatic-revocation list),
- the itemized need, the named vendor, and the amount,
- the escrow creation, release, or cancellation transaction hashes and timestamps on the public ledger,
- the vendor's proof of delivery as confirmed under the two-tier rules, and the hash-only audit memo attached to the transaction, which commits to the off-chain record of that verification.

The Corporate & Enterprise Analytics Portal's **IRS & Compliance** tab shows each charity's IRS status and latest Form 990 year and builds an **IRS / board audit packet**: a structured CSV of every grant plus a JSON summary with transaction hashes, timestamps, EINs, verification tiers, IRS status, and the giving-policy hash. The charity, not VeriChar, issues the donor's acknowledgment. This is not tax advice, and it is not an IRS determination of anything.

**What is still open.** The export schema and portal are built and exercised against Testnet, sandbox, and imported data. They have not run against live donations, because there are none yet. Whether a particular record satisfies a particular filing requirement is for the donor's or charity's tax adviser.

*Where to check:* [Enterprise analytics portal](https://verichar.net/enterprise), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md), [Legal and audit briefing](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_AND_AUDIT_BRIEFING.md)

<a id="tax-deductibility"></a>
### Is a gift tax-deductible? What about "dominion and control"?

**Status: Open, under legal review.**

**The concern.** A gift generally has to be complete, with the donor giving up control, before it can be deducted. An escrow that can refund the donor after an expiry date raises the question of whether the gift is complete when the escrow is created, or only when the vendor is paid.

This is a real tax-law question, and VeriChar does not claim an answer.

What the design does: the charity decides the need, names the vendor and price, and confirms delivery. The money is paid to the vendor for that listed need and never passes through the charity or VeriChar. Needs are listed as organizational or program needs, not earmarks for named individuals, because earmarking can affect deductibility.

What the design does not do: decide when the gift is complete. VeriChar's current guidance in the white paper is that the charity's acknowledgment should reflect completed fulfillment, not merely the opening of an escrow. The completed-gift question (when does a gift count, what happens if the escrow cancels, does paying a vendor still count as a gift to a qualified charity) is the first question in the packet prepared for tax counsel.

Until a tax attorney has answered in writing, VeriChar makes no claim that any gift is deductible, real donations stay switched off in the code, and the charity's own tax adviser should decide what it tells donors.

**What is still open.** No legal opinion has been obtained and no counsel is engaged. VeriChar will not publish a deductibility claim before one exists.

*Where to check:* [Legal counsel packet](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_COUNSEL_OUTREACH_PACKET.md), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="restricted-giving-vs-overhead"></a>
### Charities need unrestricted money for overhead. Doesn't item-by-item giving hurt them?

**Status: Addressed by design.**

**The concern.** Nonprofits often say restricted gifts are hard to use and that operating costs are what they most need funded.

VeriChar does not try to replace every kind of giving. Unrestricted gifts and general operating support keep flowing through the channels charities already use. VeriChar is built for the other kind of gift: a specific, provable need, which is where donors tend to trust least and where verification adds the most.

A need is not limited to program supplies. The design allows **organizational needs** as well as program needs, so an operating cost with a named vendor and an itemized invoice can be listed. Payroll is the clear exception. There is no vendor delivery to prove, and VeriChar does not pretend otherwise.

**What is still open.** No charity has used this yet, and no charity partnership is claimed.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="vendor-incentive"></a>
### Why would a vendor go to the trouble of submitting all that data?

**Status: Addressed by design.**

**The concern.** Verification only works if vendors take part. If supplying order and delivery data is extra work with no payoff, vendors will skip it.

Because the data is how the vendor gets paid. The vendor is the only party a VeriChar gift can pay, and payment releases only after the vendor's order and delivery data is complete and matches the escrow. The party with the most to gain from complete paperwork is the party that has to produce it.

Three more things work in the vendor's favor:

- **The money is locked before the vendor ships.** The vendor can see on the public ledger that the funds exist and are payable only to it.
- **No chargebacks.** After the escrow is finished there is no card-style chargeback.
- **0% platform fee.** Vendors pay only the network fee to release, a fraction of a penny: about 0.00035 XRP (350 drops) for the conditional `EscrowFinish` with a 36-byte fulfillment, under xrpl.org's 10 drops × (33 + fulfillment bytes ÷ 16) before load scaling (0.00001 XRP for most other transactions). The XRP Ledger destroys (burns) the fee; it is not paid to VeriChar or anyone else.

**What is still open.** This is an incentive design, not a track record. No vendor has agreed to anything, and no vendor relationship is claimed. The first vendor integration is on the roadmap.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md), [Architectural Statement](ARCHITECTURAL_STATEMENT.md)


## Money, licensing, and the law

<a id="money-transmitter"></a>
### Is VeriChar a money transmitter or a custodian?

**Status: Open, under legal review.**

**The concern.** Companies that hold or move other people's money usually need licenses. A charity platform that does either takes on that burden.

VeriChar is designed so there is no money to hold. The donor creates the escrow from their own wallet, the destination is the vendor, and the ledger itself locks the funds. VeriChar never holds funds, private keys, or the release secret, never co-signs, and only prepares unsigned requests. The code rejects any escrow whose owner or destination is a VeriChar-controlled address, and no endpoint accepts or returns a signing seed.

The posture VeriChar asks counsel to test is that of a software provider whose users keep total independent control of the value, consistent with the approach in FinCEN guidance FIN-2019-G001 and with a software-only role under the Illinois Digital Assets and Consumer Protection Act (205 ILCS 731).

**What is still open.** Whether a regulator agrees depends on the final control model and is a question for fintech counsel. No opinion has been obtained, no counsel is engaged, and no license or exemption is claimed. The questions are public.

*Where to check:* [Legal counsel packet](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_COUNSEL_OUTREACH_PACKET.md), [Legal and audit briefing](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_AND_AUDIT_BRIEFING.md)

<a id="charitable-solicitation"></a>
### Does VeriChar need charitable-solicitation registration?

**Status: Open, under legal review.**

**The concern.** States regulate who may solicit gifts for charity, and some treat businesses that promote a charity's cause as fundraisers or commercial co-venturers, even without taking a fee.

That is an open legal question, starting with Illinois (the Solicitation for Charity Act, 225 ILCS 460, and the Charitable Trust Act, 760 ILCS 55) and then other states. VeriChar charges a 0% platform fee and never holds donated principal, but it does not assume that settles the registration question. Today no real gift is solicited or accepted.

**What is still open.** Counsel has not reviewed this. Which states to analyze first, and what would trigger registration, are in the packet prepared for counsel.

*Where to check:* [Legal counsel packet](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_COUNSEL_OUTREACH_PACKET.md)

<a id="fake-charities"></a>
### How does VeriChar keep fake charities out?

**Status: Addressed by design.**

**The concern.** Anyone can claim to be a charity. A platform that lists needs has to check who is really behind them.

Only verified 501(c)(3) organizations can list needs. The check reads official snapshots of the IRS Exempt Organizations Business Master File, IRS Publication 78, and the IRS automatic-revocation list, and it **fails closed**: a missing dataset, no match, a non-501(c)(3) subsection, or an active revocation makes the organization ineligible. Each snapshot is SHA-256 hashed so the decision can be reproduced. Passing organizations receive a short-lived on-ledger credential (31 days by default, 90 at most) that is revoked automatically when the check fails.

Gifts also pay a named vendor for a specific listed need, not the charity's bank account, so a fake charity would still need a real vendor to confirm a real delivery.

**What is still open.** The credential is VeriChar's dated statement about public records. It is not an IRS determination. Sign-off by counsel or a tax adviser on the verification process is still pending.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md), [Mainnet readiness checklist](MAINNET_READINESS.md)

<a id="sanctions-screening"></a>
### How does VeriChar keep sanctioned parties out?

**Status: Path defined, waiting on an external party.**

**The concern.** Charitable flows can be misused to move money to sanctioned people or addresses. Screening has to be real, current, and documented.

The U.S. Treasury's OFAC sanctions list (SDN) is downloaded from official Treasury hosts only, and each file's SHA-256 is recorded so a decision can be reproduced. Charities, vendors, and their wallets are checked for name, alias, and listed XRP address matches, including the comments file where OFAC can overflow a listed address. The check fails closed, and a possible match is held for human review. It is never published as a legal finding. The download and a report-only re-screening runner were exercised against live Treasury data on December 1, 2026.

**What is still open.** The scheduled production job is not created yet. IRS and SAM.gov downloads are automated (`npm run registry:sync`, `npm run sam:sync`), but no schedule runs them yet. Name matching is exact on normalized tokens, so it can miss spelling variants. Counsel has not reviewed the screening schedule or the record-retention period.

*Where to check:* [Incident response runbook](INCIDENT_RESPONSE_RUNBOOK.md), [Legal counsel packet](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/LEGAL_COUNSEL_OUTREACH_PACKET.md)

<a id="privacy-on-chain"></a>
### Does anything personal go on the blockchain?

**Status: Addressed by design.**

**The concern.** A public ledger is permanent. Putting names, tax IDs, or documents on it would be an irreversible privacy problem.

No. The audit memo VeriChar attaches to a transaction is hash-only: a code commit hash, a SHA-256 hash of a canonical off-chain record, and an event name. Personal data, keys, fulfillments, and preimages are never written on-chain, and nothing personal or secret is committed to the public code. Vendor evidence is hashed on the vendor's device and the raw files never leave it. Application fields collected on the waitlist are encrypted at rest with AES-256-GCM.

A draft Privacy Policy and Terms of Use are published at [verichar.net/privacy](https://verichar.net/privacy) and [verichar.net/terms](https://verichar.net/terms).

**What is still open.** The Privacy Policy and Terms are drafts pending legal review. No GDPR or CCPA review has been obtained, and the privacy readiness gate stays pending.

*Where to check:* [Privacy data map](PRIVACY_DATA_MAP.md), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="passkeys-and-biometrics"></a>
### Does VeriChar collect fingerprints or Face ID data when charities and vendors confirm?

**Status: Addressed by design.**

**The concern.** Biometric privacy laws, such as Illinois' Biometric Information Privacy Act (BIPA), put strict duties on anyone who collects fingerprints or face scans. A giving platform that collected them would carry that risk, and so would the charities and vendors using it.

No. The fingerprint or face check happens inside the person's own device, in the passkey's authenticator, and never leaves it. VeriChar never receives a fingerprint, a face scan, or any biometric template.

- **One tap, checked on the server.** A charity confirming a delivery, or a vendor submitting delivery proof, must prove "it's you" right before that step. With a passkey added in Account & Privacy Settings, one Face ID or fingerprint tap does it: a single `navigator.credentials.get()` call carries the server's one-time challenge (32 random bytes, valid for 2 minutes, bound to the account, the signed-in session, and the purpose, and deleted on the first attempt) together with the vault's WebAuthn PRF extension. The same tap opens the account vault on the device and returns a signed assertion for the server to check.
- **Verified with Node.js's built-in `node:crypto`, with no third-party WebAuthn library** (`backend/src/webauthn.js`). The server checks the challenge, the origin against an allow-list (cross-origin use is refused), the relying-party ID hash, that the user was both present and verified, and the signature over the authenticator data and the hash of the client data. Only ES256 and RS256 passkey keys are accepted, and their data is parsed strictly. The signature counter is updated compare-and-set, so a counter that goes backwards is refused.
- **What VeriChar stores.** Only the public half of each passkey (migration `024_webauthn_credentials.sql`): the credential ID, the public key, its algorithm, the signature counter, the authenticator model ID (AAGUID), the transports, the backup flags, an optional label, and timestamps. Never a biometric, a PRF output, a passcode, a vault key, or an attestation certificate.
- **A fresh unlock for every vendor delivery proof.** After the vendor page's fresh vault unlock, each proof needs its own fresh step-up, spent once: one check covers exactly one proof, so a replayed or parallel request is refused (`403 step_up_required`).
- **Passcode fallback.** The vault opens with your fingerprint or passkey (WebAuthn PRF), or the Vault Recovery Kit. The passcode is for sign-in only, on both the web and the mobile app. A device or browser without passkeys or PRF cannot create a vault; use a supported phone or browser. Adding a passkey itself needs a fresh passcode or 2-step check, so a stolen session alone cannot add one.

At the code level this keeps biometric data out of VeriChar's systems entirely: there is nothing biometric on VeriChar's side to collect, store, or share.

**What is still open.** Legal counsel has not yet reviewed this BIPA position, and counsel's sign-off governs the policy. Synced passkeys (iCloud Keychain, Google Password Manager) usually report a signature counter of 0, so cloned-authenticator detection works only for authenticators that count. Attestation is `none` or packed self-attestation with no authenticator allow-list, so VeriChar does not prove an authenticator's make or certification. Passkeys added before one-tap must be added again to get it, and live-device testing of the one-tap flow across browsers is still open.

*Where to check:* [Security policy](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/SECURITY.md), [Privacy data map](PRIVACY_DATA_MAP.md)


## Delivery, risk, and the ledger

<a id="vendor-never-delivers"></a>
### What happens if the vendor never delivers, or fakes it?

**Status: Addressed by design.**

**The concern.** If money is committed and the goods never arrive, the donor has been defrauded, and a faked delivery scan looks the same as a real one.

If the vendor never delivers, no proof arrives, nothing is released, and after the escrow's expiry date (`CancelAfter`, required on every escrow) **anyone** can submit the cancellation. The ledger returns 100% of the escrowed amount to the donor, never to the person who submitted the cancel and never to VeriChar. This was proven on Testnet on December 1, 2026: a third party cancelled an expired escrow and the full 5 XRP went back to the donor ([transaction](https://testnet.xrpl.org/transactions/F0CE46A884563E6BAD35BBAEB461908F8AB76D654ED75E054B7AA85056D99AA3)).

If someone tries to fake a delivery, one party's scan is not enough. Both confirmations must agree and must be tied to that one escrow. If they disagree, the escrow stays locked and the donor's money returns at expiry.

**What is still open.** Procedures for returns after a confirmed delivery and for disputed deliveries in production are still open design work. Two confirmations make a false release harder and publicly visible. They cannot make it impossible.

*Where to check:* [December 1, 2026 Testnet drill record](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/OPS_DRILL_EVIDENCE_2026-12-01.md), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="funds-stuck"></a>
### Can donated money get stuck?

**Status: Addressed by design.**

**The concern.** Funds locked in an escrow that never resolves would be worse than a failed gift.

No escrow can be created without an expiry date. When it passes, anyone can cancel the escrow and the full amount returns to the donor, with no action needed from VeriChar. An escrow-expiry watchdog that finds expired escrows on the validated ledger is built and tested on Testnet.

The tradeoff is that while an escrow is open, the money is committed. Nobody, including the donor, can spend it until delivery is confirmed or the expiry date passes. Each open escrow also counts toward the donor's XRP Ledger reserve until it is finished or cancelled.

**What is still open.** No external uptime monitor, alert routing, or on-call owner is in place yet. Anyone can still submit the cancel without VeriChar.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md), [Mainnet readiness checklist](MAINNET_READINESS.md)

<a id="who-are-the-oracles"></a>
### How does VeriChar's own oracle work, and what if the vendor or charity colludes or gets hacked?

**Status: Addressed by design.**

**The concern.** If the two parties that confirm delivery are compromised or secretly aligned, the safeguard fails.

Under Plan v8 the two parties who confirm a delivery are the people closest to it: the vendor who delivers and the charity that receives. There is no shared release account and no release-condition pool. Each need keeps its own escrow, gift tag (`DestinationTag`), and refund date (`CancelAfter`). The donor's own browser creates each gift's release condition and seals the fulfillment automatically into the vault, and the key that opens it is split in two (2-of-2): one half for the need's vendor, one half for the charity. VeriChar never holds a fulfillment, a readable key half, or any funds.

The vendor proves delivery with a live photo and live GPS location taken at drop-off, plus signed delivery metadata. The charity and the vendor each confirm delivery with their fingerprint or passcode. The charity reviews it and confirms receipt by sliding a green bar, followed right away by Face ID, fingerprint, or its passcode. Only then does the charity's half go to the vendor, whose own wallet finishes the escrow. Each half sits in an account-bound key vault encrypted on the user's device (zero-knowledge to VeriChar) and wrapped with hybrid ML-KEM-768 + P-256 post-quantum encryption. Charity, vendor, and enterprise accounts require a passcode and 2-step verification; donor giving stays frictionless. If a device is lost, or you want to use the web, the key stays encrypted in the account vault, so you sign in on the new device or in a browser and unlock it with your fingerprint or passkey, or the Vault Recovery Kit (see [If a device is lost, or you want to use the web](https://verichar.net/MAINNET_READINESS.md#if-a-device-is-lost-or-you-want-to-use-the-web)). One stolen device, one compromised server, or one party alone cannot release a gift, and if nobody confirms, the donor can reclaim the gift after the refund date.

**What is still open.** Plan v8 runs on XRP Ledger Testnet only. No independent security audit or penetration test has been completed, and a vendor and charity could still collude to report a false delivery; that would leave a signed photo, location, and confirmation trail. Optional Tier 1 signed fulfillment attestations and delivery confirmations are a roadmap item. No oracle partner is engaged or claimed.

*Where to check:* [Key ceremony protocol](KEY_CEREMONY_PROTOCOL.md), [Incident response runbook](INCIDENT_RESPONSE_RUNBOOK.md)

<a id="price-volatility"></a>
### What if XRP's price moves while the money is locked?

**Status: Path defined, waiting on an external party.**

**The concern.** A gift locked in a volatile asset can be worth more or less when it is released than when it was given.

Today the escrow holds native XRP, so the dollar value of a gift can move between the day it is locked and the day the vendor is paid. Donors who start from dollars convert to XRP in their own wallet just before they sign, through a conversion that is bounded by a maximum spend and a 5% slippage cap.

The fix is to keep the gift in RLUSD, Ripple's dollar stablecoin, for the whole lock. The XRP Ledger's token escrow feature (XLS-85) has been live on Mainnet since February 12, 2026. It only works for a token whose issuer allows trust-line locking, and **Ripple's RLUSD issuer has that setting off.** It was still off (`allowTrustLineLocking: false`) when checked against the validated Mainnet ledger on December 17, 2026 (ledger 109,056,442). VeriChar cannot change it. Once Ripple turns it on, and after VeriChar builds and tests issuer-flag checks, vendors can be paid in dollars with no price swing.

**What is still open.** VeriChar has not implemented token escrow yet. The timing of Ripple's setting is not VeriChar's to promise.

*Where to check:* [Donation rails](DONATION_RAILS.md), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="minimum-gift"></a>
### Are small gifts practical?

**Status: Open design question.**

**The concern.** Every on-ledger action has a cost. Very small gifts could be eaten by fees.

Network fees are fractions of a penny, so they are not the constraint. The constraint is the XRP Ledger's owner reserve: each open escrow counts toward the donor's reserve (about 0.2 XRP per object, subject to validator fee voting) until it is finished or cancelled. The reserve is held, not spent, but it sets a practical floor on gift size. VeriChar's design is to set a minimum gift size from measured costs instead of accepting gifts that cannot settle efficiently.

**What is still open.** The minimum gift size is not set.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)


## Status, scale, and how to check

<a id="business-model"></a>
### What does VeriChar cost, and how does it make money?

**Status: Addressed by design.**

**The concern.** A free platform has to be paid for somehow, and the answer can change how it treats donors, charities, and vendors.

Donors, charities, and vendors pay a **0% platform fee**. Only the network fee applies, a fraction of a penny: 0.00001 XRP for most transactions, such as a donor's `EscrowCreate`, and about 0.00035 XRP for the vendor's conditional `EscrowFinish`. The XRP Ledger destroys (burns) the fee; it is not paid to VeriChar or anyone else. VeriChar is designed to be paid by the optional tools around the giving trail: the Corporate & Enterprise Analytics Portal for audit-ready CSR and ESG reporting, and donations to VeriChar itself. A default percentage fee on vendor payouts and any pooling of donor funds were considered and rejected. Yield for Good remains a roadmap idea that would turn on only after a safety record and independent audit and legal sign-off, and VeriChar promises no yield.

**What is still open.** The portal is built and live at [verichar.net/enterprise](https://verichar.net/enterprise) with labeled sample data. No customers, bookings, or revenue are claimed.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md), [Enterprise analytics portal](https://verichar.net/enterprise)

<a id="is-it-live"></a>
### Is VeriChar live? Can I donate today?

**Status: Path defined, waiting on an external party.**

**The concern.** Many blockchain projects describe products that do not exist yet. People need to know what is real.

No. VeriChar runs on the XRP Ledger **Testnet**. No real donations or Mainnet funds are processed. Every Mainnet API path answers `404 network_unavailable`, and the four product doors (accept a donation, mark a charity verified, issue a tax receipt, submit a ledger transaction) are closed in the code.

The readiness checklist has 34 gates: 24 Core Goods gates and ten Phase 2 Care Voucher counsel gates. **8 of 34 are verified and 26 are pending sign-off** by people outside the code, covering security audit, key ceremony, penetration test, legal opinion, privacy review, sanctions cadence, monitoring, the own-oracle pilot, healthcare counsel for the care-voucher design, and founder sign-off. The checklist is served live at `api.verichar.net/v1/mainnet/readiness` and reports `ready_for_mainnet: false`. Turning Mainnet on takes a deliberate, reviewed change to the source code, never a setting.

**What is still open.** Every pending gate is listed by name in the readiness checklist.

*Where to check:* [Mainnet readiness checklist](MAINNET_READINESS.md), [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="verinow-and-vericare"></a>
### What are VeriNow and VeriCare, and do they follow the same rules?

**Status: Path defined, waiting on an external party.**

**The concern.** New product names can hide new risks. If emergency relief or care giving ran on different rules, the guarantees on this page would not carry over.

They are planned branches under the one VeriChar name, and they share one escrow core with the same rules. Nothing about custody, fees, or release changes.

- **VeriChar** is charitable giving for goods (Core Goods): a charity lists a need, a donor locks a gift for it, the vendor delivers, and the charity confirms.
- **VeriNow** is emergency relief, such as power-restoration crews, debris removal, temporary housing, and emergency supplies, requested by verified public agencies and disaster-relief charities. It is a pre-launch scaffold that is not merged or deployed.
- **VeriCare** is care giving in three wings: Clinical Services (participating hospitals and the Doctor Portal, which is the attestation view inside the clinician hub; lab and diagnostic testing is excluded), Dentistry, and Veterinary Services (vet care, pet vaccinations, and groomers). It is a pre-launch scaffold: its page is kept out of search engines and is not yet published. Clinical Services and Dentistry follow strict Zero-PHI rules (no patient health information is collected, stored, or sent) and stay closed until healthcare counsel signs off.

The shared core, for all three: zero custody (no one ever holds the funds, and VeriChar can never touch them), a 0% platform fee, proof before payment, and no release-condition pool, ever. Each need keeps its own escrow, its own unique non-zero `DestinationTag`, and its own `CancelAfter`. The donor's own browser makes the `PREIMAGE-SHA-256` condition and seals the fulfillment automatically into the vault, an off-ledger encrypted record that holds data, never money (it is not the XRP Ledger's `SingleAssetVault`, which is not enabled on Mainnet). The vendor delivers, the receiving party confirms, and the vendor's own wallet submits `EscrowFinish`.

**Both branches are fail-closed and Testnet-only.** Each VeriCare wing has its own gate, closed in the source code, that opens only for a Testnet pilot with its own flag; every Mainnet path stays closed. VeriNow is built the same way, with its own closed flag. Mainnet stays closed for everything until the readiness gates are signed off.

**What is still open.** VeriNow exists only on an unmerged branch. VeriCare's Clinical Services and Dentistry wait on healthcare counsel, and Veterinary Services waits on launch approval and its own counsel sign-offs before any Mainnet use. No hospital, care provider, or relief agency has agreed to take part.

*Where to check:* [VeriCare plan](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/vericare/VERICARE_PLAN.md), [Mainnet readiness checklist](MAINNET_READINESS.md)

<a id="security-audit"></a>
### Has the code been independently audited?

**Status: Path defined, waiting on an external party.**

**The concern.** Escrow and signing code that handles other people's money needs outside review before anyone should trust it.

Not yet. No independent security audit or penetration test has been started, and no auditor is engaged. An audit scope packet and an outreach template are written so an auditor can start from the real architecture. The backend has an automated test suite of **1,714 backend tests and 111 mobile tests passing** as of December 25, 2026, including live XRP Ledger Testnet checks. Tests are not a substitute for an independent audit, and VeriChar does not present them as one.

**What is still open.** The independent audit and the penetration test are both required before Mainnet and neither has begun.

*Where to check:* [Security audit scope](SECURITY_AUDIT_SCOPE.md), [Mainnet readiness checklist](MAINNET_READINESS.md)

<a id="scale-vendor-onboarding"></a>
### Can this scale beyond a handful of vendors?

**Status: Path defined, waiting on an external party.**

**The concern.** A model that needs custom work for every vendor will not reach the long tail of local suppliers where much of charity spending happens.

The two tiers are built for this. Large vendors that already have digital order and delivery data connect through Tier 1. A small vendor needs only an XRPL wallet and its own records through Tier 2: it hashes its invoice, receipt, and delivery confirmation on its own device and signs the hashes, and the charity countersigns. Vendors with public-record checks (state registration, SAM.gov, OFAC, domain, and wallet-ownership proof) can be marked VeriChar Verified by an automated, fail-closed check.

**What is still open.** Scale is unproven. No vendor relationship is claimed, and the first vendor integration is on the roadmap.

*Where to check:* [White paper (v0.9.3)](verichar-whitepaper-v0.9.3.md)

<a id="verify-it-yourself"></a>
### How can I check any of this instead of taking VeriChar's word for it?

**Status: Addressed by design.**

**The concern.** Claims about transparency should be checkable by the people they are made to.

The code is public and open-core: the backend is under the Business Source License 1.1, and everything else is under the Apache License 2.0 (see [LICENSING.md](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/LICENSING.md)). The test suite runs against the live Testnet. The readiness checklist is served by the API, so the numbers on this page can be compared to it. The December 1, 2026 drill lists the Testnet transaction hashes for the escrow, the blocked payment, and the third-party cancel, and every one can be looked up on a public explorer. The README lists what VeriChar explicitly does not claim.

**What is still open.** Testnet proves the mechanics, not production safety.

*Where to check:* [December 1, 2026 Testnet drill record](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/docs/OPS_DRILL_EVIDENCE_2026-12-01.md), [Mainnet readiness checklist](MAINNET_READINESS.md), [README](https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/README.md)

---

The backend test suite reports **1,714 backend tests and 111 mobile tests passing** as of December 25, 2026, run with `XRPL_WS_URL=wss://testnet.xrpl-labs.com RUN_LIVE_TESTNET=1 npm test`, including live XRP Ledger Testnet checks. That shows the mechanics work on Testnet. It is not a security audit, a legal opinion, or Mainnet certification.

This page invents no customers, partners, traction, or legal conclusions. If an answer here ever differs from the [white paper](verichar-whitepaper-v0.9.3.md) or the [Mainnet readiness checklist](MAINNET_READINESS.md), those documents and the live readiness API control, and this page will be corrected.

Questions or corrections: [VeriChar@proton.me](mailto:VeriChar@proton.me) · [@vericharonchain](https://x.com/vericharonchain) · [verichar.net](https://verichar.net)
