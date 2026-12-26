# VeriCare — Verifiable Care On-Chain

VeriCare applies VeriChar's zero-custody XRPL escrow and proof-of-delivery core to care. A charity lists a funded care need, a donor locks a gift for that one need, the provider delivers, the charity confirms, and the provider's own wallet releases the escrow. Nobody holds the funds.

The page has three wings: Clinical Services, Dentistry, and Veterinary Services. Clinical Services and Dentistry stay closed until healthcare counsel signs off. Veterinary Services waits on its own launch approval.

**Never Sell Data:** Like all of VeriChar, VeriCare (and every VeriChar pillar or future subsidiary) will never sell, rent, trade, or broker charity, provider, clinician, or donor data to anyone — and it collects no patient or health information, ever.

**Status:** In development. Not deployed to [verichar.net](https://verichar.net).

## In this folder

| File | What it is |
| --- | --- |
| [vericare.html](vericare.html) | The VeriCare page. Static, noindex, not published. |
| [VERICARE_PLAN.md](VERICARE_PLAN.md) | Specification, the four approved decisions, and wire-up hooks. |

## Shared backend

The wing gates and veterinary verification stay in the shared backend. They are not wired into live VeriCare routes yet.

- [`backend/src/vericareGates.js`](../backend/src/vericareGates.js)
- [`backend/src/vericareVerification.js`](../backend/src/vericareVerification.js)

Tests: [`backend/tests/vericareScaffold_test.js`](../backend/tests/vericareScaffold_test.js), [`backend/tests/vericareGates_test.js`](../backend/tests/vericareGates_test.js).
