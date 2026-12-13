# VeriChar Companion (mobile) — M1 + M2

React Native + Expo (TypeScript) companion for **verified charities and vendors**. **Testnet only. Zero custody.**
Donations stay in the browser; this app collects no funds, holds no seed, key to funds or balance, and has no donor,
clinician or Care Voucher flow. Brief: `verichar-mobile-companion-mvp-brief.md` (Sections 1, 4, 5, 6 M0/M1).

## Fail-closed by construction
| Layer | What it enforces |
|---|---|
| `app.config.ts` (build / start time, **throws**) | `EXPO_PUBLIC_NETWORK === "testnet"`; `EXPO_PUBLIC_API_BASE_URL === "https://api.verichar.net"` (allowlisted local URL only with `APP_VARIANT=development`); donor / clinician / care-voucher flags cannot be enabled; iOS ATS `NSAllowsArbitraryLoads: false`; Android `usesCleartextTraffic: false` (true only for the dev-only local URL); `allowBackup: false`; production blocked until `VERICHAR_STORE_RELEASE_APPROVED=true` |
| `src/config/runtimeConfig.ts` | Same rules re-checked at app start (`assertTestnetRuntimeConfig`); no direct XRPL node access; flags are `false` constants; `seedStorageAllowed: false` |
| `src/security/scopeGuard.ts` | Only `charity` and `vendor`; explicit per-role route allowlist; `/v1/care/*`, `/v1/clinician/*`, donor, enterprise, admin, escrow-creating paths denied |
| `src/security/proofHash.ts` + `seedGuard.ts` | SHA-256 on-device, hash-only commitments; rejects raw bytes, data URIs, base64 images, EXIF keys, GPS (except the one consented block the API requires), seeds, mnemonics |
| `src/api/client.ts` | HTTPS only, no redirects, no cookies; scope + outbound guards on every call; refuses any response whose `network` is not `testnet` |
| `src/notifications/pushContract.ts` | Closed event list, fixed generic text, opaque `resource_id`; anything else is dropped |

> **GPS note.** The existing API *requires* a consented GPS fix and `photoMetadataSha256` on a proof or a charity confirmation
> (`backend/src/deliveryLocation.js`). The outbound guard therefore allows coordinates **only** inside that exact
> `location` block, on `POST /v1/deliveries/escrows/:id/proofs` and `POST /v1/charity/deliveries/:id/decision`, with the
> current consent version. Anywhere else GPS is rejected. Raw EXIF is hashed and discarded, never sent.

## Auth shapes (match the backend on `main`)
- `/v1/account/*`, `/v1/mobile/*`: `Authorization: Bearer vcas_<64 hex>` (account session, M2: email / phone code first, no Xaman; then passcode + 2-step; the Xaman account is linked once, later, only when a delivery or release needs it: `/v1/account/wallet/link/*`, return kind `link`)
- `/v1/charity/*`: `Authorization: Bearer vcs_<64 hex>` (charity portal session: EIN + Xaman)
- charity decision / signature finish / charity-half: **both** (`Bearer vcs_` + `X-VeriChar-Account-Session: vcas_`) and a fresh 5-minute step-up
- vendor proof, release queue, release-kit reads: public (the vendor's own Xaman signature is the auth)
- every Xaman start sends `client: 'mobile'`; the server builds `verichar://xaman/return?k=<kind>&r=<uuid>` (`backend/src/mobileReturn.js`). The app never sends a URL, and treats the link only as a hint (AppState resume + poll is the main path).

## M1 + M2 flows
- **M2 sign-in (both roles):** email or mobile number → 6-digit code → passcode (created here the first time, derived on the phone) → 2-step (turned on here the first time: authenticator app, or a different email / number; recovery codes shown once) → full session. "I already sign in with Xaman" stays as a secondary path for existing accounts.
- **Boot gate (fail-closed):** `/healthz` ok **and** `/v1/mainnet/readiness` `active_network === 'testnet'`, else a blocking screen. Permanent "Testnet only" badge.
- **Flow B, vendor proof:** VeriChar sign-in → payout account (linked once in Xaman; the account's linked address after that) → orders → files (hashed, deleted) → consent + live photo (hashed, deleted) + live location (sealed server-side, never shown) → sign in Xaman. No payout button: EscrowFinish stays on the vendor's release engine / computer.
- **Flow C, charity confirm:** VeriChar sign-in (email / phone, passcode, 2-step) → EIN + Xaman (charity sign-in; the first time, one more Xaman signature links that account) → deliveries → review → consent + photo + location → green slider → confirm it's you (server step-up) → Xaman → hand-off (verify vendor key, re-lock, upload).
- **Vault:** byte-identical copies of `keyVault.js` / `releaseKit.js` / `verichar-pq.js` in `src/crypto/shared/` (drift test). Optional Face ID / fingerprint is phone-only (`src/crypto/hardwareSlot.ts`); it never replaces the passcode + 2-step step-up.
- **Look and feel:** web tokens, fonts (Newsreader + Instrument Sans) and `logo-mark.png` from the live hubs (tests fail on drift). One centered card per step, ≥ 44 pt targets.

## Layout
```
app.config.ts  eas.json  tsconfig.json  index.ts
src/config src/boot src/security src/crypto src/api src/auth src/flows src/sheets src/state src/platform src/screens src/ui src/App.tsx
tests/   (offline, zero dependencies)
```

## Run the tests (no install needed)
```
cd mobile && npm test        # node --test on the pure TS guard modules; Node >= 22.18 (native type stripping)
```

## First-time setup (needs network; not done in the kickoff commit)
```
cd mobile && npm install && npx expo install --fix   # aligns Expo SDK 58 native module versions
npm run typecheck && npm test
npx eas-cli build --profile development --platform ios    # custom dev client; Expo Go will NOT work
```
Commit the generated `package-lock.json` (EAS needs it). `typescript` / `@types/*` ranges in `package.json` were not verified against SDK 58; let `expo install --fix` decide.

## EAS profiles (all Testnet, all `https://api.verichar.net`)
`development` and `preview`: internal distribution, dev client. `production`: store distribution, **blocked** in `app.config.ts`
until Brianne approves the store release (`VERICHAR_STORE_RELEASE_APPROVED` is pinned to `"false"` in `eas.json`). Mainnet is not
part of that approval: there is no Mainnet build of this app. There is no `submit` profile on purpose.

## Proposed identifiers (confirm — Open Decision)
iOS bundle ID / Android applicationId `net.verichar.companion` (+ `.dev`, `.preview`); URL scheme `verichar://` (Xaman return
`verichar://xaman/return?k=<kind>&r=<uuid>`, built server-side only). `associatedDomains` / `assetlinks.json` are intentionally **not** configured until the
`verichar.net` well-known files exist.

## Not in M1 / still to prove on devices
- Device runs: M0 tests T-0…T-15 (Xaman accepts the custom-scheme return URL; Return-button behaviour) and the K1–K12 crypto vectors on physical iOS + Android Hermes release builds (Node runs them in `tests/sharedCrypto.test.ts`).
- Dedicated Secure Enclave ECIES / StrongBox native module (M1 uses biometric-gated Keychain / Keystore via expo-secure-store).
- Screenshot blocking (Android FLAG_SECURE / iOS snapshot blur) on capture and confirm screens; push registration (M0 backend spec); unified email / phone sign-up (M2).
Secrets (APNs `.p8`, FCM service account, signing keys) never live in this repo; `.gitignore` blocks them.
