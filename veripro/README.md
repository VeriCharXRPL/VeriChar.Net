# VeriPro Job Connector — Instant payment upon verified completion, 0% platform fee.

VeriPro is a central searchable hub. It matches public-records-verified professionals, tradespeople, and suppliers to escrow-funded supply and service needs across VeriChar, VeriNow, and VeriCare.

A professional taps Accept. Only then does `EscrowCreate` lock funds directly to that professional's XRPL wallet.

## How it works

1. A need is listed and funded on the shared core used by VeriChar, VeriNow, and VeriCare.
2. VeriPro shows that need to professionals, tradespeople, and suppliers whose public records check out.
3. The matched party taps Accept.
4. The payer signs `EscrowCreate`. Funds lock on the XRP Ledger to the professional's own wallet. Nobody holds the funds.
5. The professional delivers. Proof of delivery is checked. Payment releases only after verified completion.

## Core rules

- **Zero custody.** No one holds funds. VeriChar never touches funds, keys, or fulfillments.
- **Same core engine.** XRPL conditional escrow plus proof of delivery. Each need keeps its own escrow, `DestinationTag`, and `CancelAfter`.
- **0% platform fee.** Instant payment upon verified completion. The only costs are XRPL network fees, which the ledger destroys.
- **Plain USD.** Amounts are shown in plain USD. The XRP equivalent appears on hover or tap.
- **Never sell data.** VeriPro — like VeriChar, VeriNow, VeriCare, and any future subsidiary — will never sell, rent, trade, or broker user, supplier, or professional data to anyone.

## Status

In development. Not deployed yet. Not on [verichar.net](https://verichar.net).

The shared backend stays in [`backend/`](../backend/). VeriPro has no separate backend of its own.
