<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>

# Donation Rails: Any Currency, Zero Custody

**Status: XRPL Testnet only. Adapter ready, partner keys pending. Live giving is closed** (`POST /v1/donations` returns `403 compliance_closed`).

VeriChar is a solo-founder project by Brianne Salato. This document explains, in plain English, how a donor could fund a verified need starting from almost any currency without VeriChar ever holding money or keys. It follows [whitepaper v0.9](../archive/whitepapers/verichar-whitepaper-v0.9.md) and the XRP Ledger documentation at [xrpl.org](https://xrpl.org). Code: `backend/src/donationRails.js`. Tests: `backend/tests/donationRails_test.js`.

## The flow

```
Card / bank / BTC / ETH / SOL / USDC          XRPL tokens already held (RLUSD, USD, EUR, ...)
            |                                              |
            v                                              |
  On-ramp (MoonPay, Coinbase Onramp)                       |
  delivers XRP to the DONOR'S OWN address                  |
            |                                              |
            +-------------------> Donor's own Xaman / XRPL wallet <---+
                                          |
              (optional) donor-signed cross-currency Payment to self,
              Paths from ripple_path_find, bounded by SendMax / DeliverMin
                                          |
                                          v
              Donor signs a conditional EscrowCreate (XRP) in Xaman,
              Destination = verified vendor, mandatory CancelAfter
                                          |
                 +------------------------+------------------------+
                 v                                                 v
   Independent verification -> EscrowFinish          No verification -> EscrowCancel
   pays the vendor                                    returns 100% to the donor
```

The only parties in the money path are the donor, the on-ramp the donor chose (for the fiat leg), the XRP Ledger, and the vendor. VeriChar is software that prepares unsigned requests and reads the public ledger.

## 1. Wallet: Xaman (formerly Xumm)

The donor installs [Xaman](https://xaman.app) and creates or imports a wallet on their own device. Keys never leave the device.

VeriChar's `buildXamanEscrowPayload` and `POST /v1/networks/testnet/xaman/escrow-payload` produce the body for Xaman's Platform API (`POST https://xumm.app/api/v1/platform/payload`, [Xaman docs](https://docs.xaman.dev/js-ts-sdk/sdk-syntax/xumm.payload/create)):

- `txjson`: an unsigned `EscrowCreate` with `Account` (the donor), `Destination` (the vendor), `Amount` in drops, a PREIMAGE-SHA-256 `Condition`, and a mandatory `CancelAfter`. It can also carry an optional `FinishAfter` and one hash-only `verichar/escrow-create` memo. It has no `Fee`, `Sequence`, signature, or `Fulfillment`. `NetworkID` is left out on purpose because xrpl.org says it must not be set on networks with ID 1024 or less, and Testnet is 1.
- `options`: `submit: true` (Xaman submits after the donor signs; VeriChar never submits), `expire`, `force_network: "TESTNET"`, and an optional https `return_url`.
- `custom_meta`: an optional identifier (no personal data), an instruction to the donor, and a blob stating `signed_by_verichar: false` and `custody: "none"`.

Any field named like a seed, secret, private key, mnemonic, secret numbers, preimage, fulfillment, or API secret is rejected with `400 secret_fields_not_accepted`, even when nested. VeriChar-controlled addresses (`VERICHAR_CONTROLLED_ADDRESSES_JSON`) can never own or receive a donor escrow.

To send these payloads to Xaman, an app needs a Xaman API key and secret held server-side. Those are app credentials, not wallet secrets. When `XAMAN_API_KEY` is not configured, the route reports `xaman_api_status: "adapter_ready_unconfigured"` and VeriChar posts nothing to Xaman; on VeriChar's live Testnet deployment, Xaman signing is configured and active.

## 2. Funding: MoonPay and Coinbase Onramp

`buildOnRampIntent` describes the funding step but never runs it. The rule is strict: `destination_wallet` must equal the donor's own XRPL address. It rejects a different address, a destination tag (which means a hosted, custodial account), and any VeriChar-controlled address.

- **MoonPay** ([widget parameters](https://dev.moonpay.com/widget/on-ramp/customization/parameters)): `currencyCode=xrp` and `walletAddress` = the donor's address. MoonPay requires an HMAC-SHA256 `signature` made server-side with the MoonPay secret key whenever `walletAddress` is prefilled, so the intent returns an unsigned query and `signature_required: true`. MoonPay's sandbox lists XRP Ledger Testnet and delivers only a fraction of the quoted amount.
- **Coinbase Onramp** ([reference](https://docs.cdp.coinbase.com/onramp/reference)): a single-use `sessionToken` from `POST https://api.developer.coinbase.com/onramp/v1/token` with `addresses: [{ address, blockchains }]` and the end user's `clientIp`, then `https://pay.coinbase.com/buy/select-asset?sessionToken=...`. The XRP network name has to be confirmed with Coinbase's Buy Options API before launch. Coinbase Onramp delivers on production networks, so this adapter stays unconfigured until VeriChar's Mainnet gates pass.

Without `MOONPAY_PUBLISHABLE_KEY` or `COINBASE_ONRAMP_APP_ID`, the status is `adapter_ready_unconfigured`. With a key, the status is `adapter_configured_pending_launch` and `live_checkout` stays `false`. VeriChar has no partnership with MoonPay, Coinbase, or Xaman. These providers run their own identity checks, limits, and fees, and the donor deals with them directly. VeriChar never receives the fiat or the crypto.

## 3. Conversion: XRPL path finding through XRP

From [xrpl.org Auto-Bridging](https://xrpl.org/docs/concepts/tokens/decentralized-exchange/autobridging): *"Auto-bridging happens automatically on any OfferCreate transaction. Payment transactions do not use auto-bridging by default, but path-finding can find paths that have the same effect."*

So VeriChar does not claim that every payment bridges by itself. It works like this:

1. `buildPathFindRequest` builds a [`ripple_path_find`](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/ripple_path_find) request, in both WebSocket and JSON-RPC form, from the donor's token (RLUSD, USD, EUR, or any 3-character or 40-hex currency code) to XRP in the donor's own wallet. It enforces the xrpl.org rules: `send_max` cannot be combined with `source_currencies`, at most 18 source currencies, and no path finding for XRP to XRP.
2. `summarizeBridgeQuote` turns the result into unsigned `Payment` templates with exact decimal math:
   - **Exact delivery** (the default): `Amount` is the target, and `SendMax` is the quoted source amount × (1 + slippage), rounded up to 15 significant digits. The donor can never spend more than `SendMax`.
   - **Bounded partial delivery** (opt-in): this adds `tfPartialPayment` and `DeliverMin` = target × (1 − slippage), rounded down. Receivers must read `delivered_amount` ([partial payments](https://xrpl.org/docs/concepts/payment-types/partial-payments)).
   - Slippage is capped at 5%.
3. The donor signs that Payment in their own wallet. It either delivers within its bounds in one validated ledger transaction or fails. It never half-executes.

Honest limits: quotes go stale, so refresh right before signing (or use `path_find`). Compare quotes from more than one independent server, as xrpl.org advises. Liquidity depends on open DEX and AMM order books on the network in use, and Testnet liquidity is thin and tells you nothing about price.

The optional `fetchTestnetPathQuote(client, params)` runs a live, read-only `ripple_path_find` on XRPL Testnet.

## 4. Escrow: XRP today, tokens later

- **XRP conditional escrow** is what VeriChar builds and tests today ([EscrowCreate](https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate)).
- **Token Escrow (XLS-85, `TokenEscrow` amendment)** is **enabled on XRPL Mainnet as of 2026-02-12** ([Known Amendments](https://xrpl.org/resources/known-amendments), [Escrow](https://xrpl.org/docs/concepts/payment-types/escrow)). It lets trust line tokens and MPTs be escrowed, but only if the issuer has the Allow Trust Line Locking flag on (trust line tokens) or Can Escrow plus Can Transfer (MPTs). The issuer can turn the trust line flag off later, and authorization and deep-freeze rules apply. **VeriChar has not implemented token escrow yet.** It will add it only after issuer-flag checks and tests. That is why the current flow converts to XRP before `EscrowCreate`.

## 5. Ripple Payments (formerly On-Demand Liquidity) vs. the open XRPL

| | Open XRPL (what VeriChar uses) | Ripple Payments / ODL |
| --- | --- | --- |
| What it is | Public ledger features: wallets, DEX and AMM liquidity, path finding through XRP, native escrow | Ripple's licensed, institutional cross-border payment service. XRP is a short-lived bridge between payout partners and local fiat rails ([Ripple docs](https://docs.ripple.com/products/payments-odl/introduction/concepts/using-on-demand-liquidity)) |
| Who uses it | Anyone with an XRPL wallet | Licensed financial institutions and payment companies under contract with Ripple |
| VeriChar status | Implemented and tested on Testnet | **Not integrated. VeriChar is not a Ripple Payments customer or partner** |

When VeriChar says funds move "instantly" toward a need, it means XRPL settlement: a validated ledger in a few seconds, inside the donor's own escrow. It does not mean Ripple's institutional service.

## API

```http
GET  /v1/donation-rails
POST /v1/networks/testnet/xaman/escrow-payload
```

See [API-DESIGN.md](API-DESIGN.md#non-custodial-donation-rails). `POST /v1/networks/mainnet/xaman/escrow-payload` returns `404 network_unavailable`.

## Evidence

`RUN_LIVE_TESTNET=1 node --test tests/donationRails_test.js` funds fresh Testnet wallets and runs these steps:

1. An issuer turns on `DefaultRipple` and issues USD to a donor, and a market maker posts a USD/XRP offer on the open DEX.
2. `fetchTestnetPathQuote` finds a USD to XRP path.
3. The donor signs the slippage-bounded self-Payment (`delivered_amount` is checked).
4. The donor signs the exact `txjson` from `buildXamanEscrowPayload`. The escrow is read back with `ledger_entry` and finished to the vendor with the fulfillment.

Test keys stand in for the donor's Xaman wallet. VeriChar code signs nothing.
