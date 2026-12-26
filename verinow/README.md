# VeriNow — Verifiable Emergency Relief On-Chain

VeriNow applies VeriChar's zero-custody XRPL escrow and proof-of-delivery core to emergency relief. A verified applicant lists a relief need and names the vendor. A donor locks a gift for that one need. The vendor delivers, the applicant confirms, and the vendor's own wallet releases the escrow. Nobody holds the funds.

**Never Sell Data:** Like all of VeriChar, VeriNow (and every VeriChar pillar or future subsidiary) will never sell, rent, trade, or broker applicant, donor, or vendor data to anyone.

**Status:** In development. Not deployed to [verichar.net](https://verichar.net).

## In this folder

| File | What it is |
| --- | --- |
| [verinow.html](verinow.html) | The VeriNow page. Static, noindex, not published. |
| [VERINOW_PLAN.md](VERINOW_PLAN.md) | Specification, gates, and wire-up hooks. |
| [VERINOW_GTM_BRIEF.md](VERINOW_GTM_BRIEF.md) | Draft outreach brief for Brianne's review. Outreach is not authorized. |

## Shared backend

The gate and applicant checks stay in the shared backend. They are not wired into live routes yet.

- [`backend/src/verinowGates.js`](../backend/src/verinowGates.js)
- [`backend/src/verinowVerification.js`](../backend/src/verinowVerification.js)

Tests: [`backend/tests/verinowScaffold_test.js`](../backend/tests/verinowScaffold_test.js), [`backend/tests/verinowGates_test.js`](../backend/tests/verinowGates_test.js).
