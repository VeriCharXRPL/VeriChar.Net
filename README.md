<p align="center"><img src="assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# VeriChar — Verifiable Charity On-Chain

**Proof Over Promises**

**Brianne Salato — Founder & Architect**

[verichar.net](https://verichar.net) · [Enterprise](https://verichar.net/enterprise) · [Charity](https://verichar.net/charity) · [Vendor](https://verichar.net/vendor) · [Donors · Give an item](https://verichar.net/donate) · [Whitepaper](https://verichar.net/verichar-whitepaper.html)

VeriChar is non-custodial charitable-giving infrastructure on the XRP Ledger (XRPL). A donor's gift is locked in a native XRPL conditional escrow that pays a vendor for a specific listed need. Funds release only after the invoice and proof of delivery check out, and they are refundable to the donor if that never happens. Charities never receive or hold the funds, and VeriChar never touches funds or holds keys or fulfillments.

**Status:** In development on XRPL Testnet (mainnet release gated on final readiness checks). Details: [MAINNET_READINESS.md](docs/MAINNET_READINESS.md) · Audit scope: [SECURITY_AUDIT_SCOPE.md](docs/SECURITY_AUDIT_SCOPE.md).

One zero-custody XRPL escrow and proof-of-delivery engine, built for **VeriChar** first, with folders here showing how the same core extends to **VeriNow** (emergency relief), **VeriCare** (care), and **VeriPro** (job connector)—all in development and not yet on verichar.net.

**Never Sell Data:** VeriChar — along with VeriNow, VeriCare, VeriPro, and any future subsidiary or pillar — will **never** sell, rent, trade, or broker user data to anyone. No data brokers, no ad networks, no exceptions.

### Verify on XRPL Testnet

A full donor-locked escrow and vendor release was recorded on XRPL Testnet on December 18, 2026. Anyone can inspect both transactions:

- `EscrowCreate` (donor wallet locks the gift): [`CA82AB16545311A2ECAD43A2ACA3D9336868E4D14D8EFF3BC0ABCB5F1FF92448`](https://testnet.xrpl.org/transactions/CA82AB16545311A2ECAD43A2ACA3D9336868E4D14D8EFF3BC0ABCB5F1FF92448), ledger 604841, `tesSUCCESS`
- `EscrowFinish` (vendor submits the fulfillment; funds settle to the vendor): [`9A2C3911B5A5FD9EE10C5B49B8C4E673C8AA3BECFF4F0B5DC2B14948F9AE1D87`](https://testnet.xrpl.org/transactions/9A2C3911B5A5FD9EE10C5B49B8C4E673C8AA3BECFF4F0B5DC2B14948F9AE1D87), ledger 604947, `tesSUCCESS`

Testnet XRP has no value, and these are not real donations.

**Official links:** [verichar.net](https://verichar.net) · [GitHub: VeriCharXRPL/VeriChar.Net](https://github.com/VeriCharXRPL/VeriChar.Net) · [X: @VeriCharOnChain](https://x.com/VeriCharOnChain) · [Hard questions, straight answers](https://verichar.net/hurdles) · [Whitepaper](https://verichar.net/verichar-whitepaper.html)

VeriChar is the umbrella for related services that reuse the same zero-custody escrow core. VeriChar (charitable giving) runs on XRPL Testnet. VeriNow (emergency and disaster relief) and VeriCare (care and medical) are in development.

## How it works

1. **A charity lists a need** (for example, a specific purchase from a specific vendor). Charities and vendors are screened against official public records: IRS EO BMF, Publication 78, IRS auto-revocation list, OFAC SDN, SAM.gov exclusions.
2. **The donor's browser makes the condition and seals the release kit.** It creates a random 32-byte preimage and its PREIMAGE-SHA-256 `Condition`, then seals the fulfillment into an off-ledger vault. The vault holds data, never funds. One key half is encrypted to the vendor; the other to the charity.
3. **The donor locks funds from their own wallet.** The donor signs an `EscrowCreate` (for example in Xaman) with the vendor as `Destination`, the need's own `DestinationTag`, the vault's `Condition`, and a mandatory `CancelAfter`. VeriChar only builds the unsigned request.
4. **Vendor delivers, charity confirms.** The vendor submits signed delivery proof (SHA-256 fingerprints only; files never leave the vendor), and the charity confirms receipt on its verified device.
5. **The vendor releases from their own wallet.** After the charity confirms and re-locks its half, the vendor recovers the fulfillment, checks it against the on-ledger `Condition`, and submits `EscrowFinish`. Funds settle directly to the vendor. VeriChar's server never sees the fulfillment and never submits.
6. **Refund.** If release never happens, anyone can submit `EscrowCancel` once `CancelAfter` has passed, and the XRP can only return to the donor.

VeriChar charges no platform fee. XRPL network fees are destroyed by the ledger and paid to no one, including VeriChar.

## Repository layout

```
.
├── web/                         Public site sources (published at the site root)
├── verinow/                     VeriNow — Verifiable Emergency Relief On-Chain (in development; not deployed)
├── vericare/                    VeriCare — Verifiable Care On-Chain (in development; not deployed)
├── veripro/                     VeriPro Job Connector (in development; not deployed)
├── assets/                      Logos, social cards, favicon, current white paper PDF
├── docs/                        Design, readiness, audit, and current white paper
├── archive/whitepapers/         Historical white paper drafts
├── backend/                     Node.js API, migrations, and tests
├── scripts/                     Static-site publish and page builders
├── render.yaml                  Render Blueprint (site + API)
├── SECURITY.md                  Security policy and disclosure
└── LICENSING.md                 Open-core license map
```

## Running locally

Requirements: Node.js 22 and, for the application workflow, PostgreSQL.

```sh
cd backend
npm ci
cp .env.example .env          # local only; .env is git-ignored
npm test                      # unit and integration tests
RUN_LIVE_TESTNET=1 npm test   # also runs live XRPL Testnet suites
npm start                     # API on http://localhost:3000
```

Database migrations run automatically at boot when `DATABASE_URL` is set, or manually with `npm run db:migrate`.

Publish the static site with `sh scripts/publish-static-site.sh`. The live URLs stay at the site root.

What this repository does not claim:

- Testnet CI passing is not Mainnet certification, a security audit, or a legal opinion.
- Invoice and delivery verification still depends on the vendor and the charity. Automatic checking in `backend/src/oracle.js` refuses every release.
- A VeriChar credential attests that public records matched on a dated snapshot. It is not an IRS determination.
- XRPL escrow does not remove charitable-solicitation, money-transmission, privacy, or tax obligations.

## Documentation

| Document | Purpose |
|---|---|
| [SECURITY.md](SECURITY.md) | Security policy, disclosure, threat model, reviewer checklist |
| [docs/SECURITY_AUDIT_SCOPE.md](docs/SECURITY_AUDIT_SCOPE.md) | Audit and penetration-test scope packet |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Control model, escrow, fulfillment sealing, credentials |
| [docs/API-DESIGN.md](docs/API-DESIGN.md) | HTTP API design |
| [docs/MAINNET_READINESS.md](docs/MAINNET_READINESS.md) | Gate checklist (`ready_for_mainnet: false`) |
| [docs/KEY_CEREMONY_PROTOCOL.md](docs/KEY_CEREMONY_PROTOCOL.md) | Key ceremony for vendor and charity release keys |
| [docs/INCIDENT_RESPONSE_RUNBOOK.md](docs/INCIDENT_RESPONSE_RUNBOOK.md) | Incident response (draft) |
| [docs/PRIVACY_DATA_MAP.md](docs/PRIVACY_DATA_MAP.md) | Personal data inventory |
| [docs/DONATION_RAILS.md](docs/DONATION_RAILS.md) | Wallet and on-ramp adapters (unsigned, zero custody) |
| [docs/LEGAL_AND_AUDIT_BRIEFING.md](docs/LEGAL_AND_AUDIT_BRIEFING.md) | Packet for counsel, auditors, and partners |
| [docs/HURDLES_AND_ANSWERS.md](docs/HURDLES_AND_ANSWERS.md) | Hard questions, straight answers. Web page: [verichar.net/hurdles](https://verichar.net/hurdles) |
| [docs/verichar-whitepaper-v0.9.3.md](docs/verichar-whitepaper-v0.9.3.md) | Current white paper draft. Formatted: [web page](https://verichar.net/verichar-whitepaper.html), [PDF](https://verichar.net/verichar-whitepaper-v0.9.3.pdf). Earlier drafts: [archive/whitepapers/](archive/whitepapers/) |

## Security

Please report suspected vulnerabilities privately to **VeriChar@proton.me**, or to **vericharonchain@outlook.com**. Do not open a public issue. The disclosure policy, threat model, and reviewer checklist are in [SECURITY.md](SECURITY.md).

## License

VeriChar is open-core: backend BUSL-1.1, docs and client Apache-2.0. The backend (`backend/`) is licensed under the [Business Source License 1.1](backend/LICENSE), which converts to Apache License 2.0 on 2029-12-13. The client-side crypto files `backend/src/releaseKit.js`, `backend/src/keyVault.js`, and `backend/src/vendor/verichar-pq.js` stay under Apache-2.0, as does everything outside `backend/`. See [LICENSING.md](LICENSING.md).

Founder: Brianne Salato — Founder & Architect · Contact: VeriChar@proton.me · vericharonchain@outlook.com
