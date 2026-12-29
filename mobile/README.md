# VeriChar Companion (mobile) — M1 to M6

React Native + Expo (TypeScript) companion for **verified charities and vendors**. **Testnet only. Zero custody.**
Donations stay in the browser; this app collects no funds, holds no seed, key to funds or balance, and has no donor,
clinician or Care Voucher flow.

## Fail-closed by construction
| Layer | What it enforces |
|---|---|
| `app.config.ts` (build / start time, **throws**) | `EXPO_PUBLIC_NETWORK === "testnet"`; `EXPO_PUBLIC_API_BASE_URL === "https://api.verichar.net"` (allowlisted local URL only with `APP_VARIANT=development`); donor / clinician / care-voucher flags cannot be enabled; iOS ATS `NSAllowsArbitraryLoads: false`; Android `usesCleartextTraffic: false` (true only for the dev-only local URL); `allowBackup: false`; production blocked until `VERICHAR_STORE_RELEASE_APPROVED=true` |
| `src/config/runtimeConfig.ts` | Same rules re-checked at app start (`assertTestnetRuntimeConfig`); no direct XRPL node access; flags are `false` constants; `seedStorageAllowed: false` |
| `src/security/scopeGuard.ts` | Only `charity` and `vendor`; explicit per-role route allowlist; `/v1/care/*`, `/v1/clinician/*`, donor, enterprise, admin, escrow-creating paths denied |
| `src/security/proofHash.ts` + `seedGuard.ts` | SHA-256 on-device, hash-only commitments; rejects raw bytes, data URIs, base64 images, EXIF keys, GPS (except the one consented block the API requires), seeds, mnemonics |
| `src/api/client.ts` | HTTPS only, no redirects, no cookies; scope + outbound guards on every call; refuses any response whose `network` is not `testnet` |
| `src/notifications/pushContract.ts` | Closed event list, fixed generic text, opaque `resource_id`; anything else is dropped |
| `src/notifications/notificationIntent.ts` | A tapped push waits until every sign-in step is done (Vendor: Orders; Charity: Deliveries after the charity's own sign-in), is dropped when it is for the other role, malformed or older than 10 minutes, and then only picks the matching row of the signed-in list |
| `src/platform/privacyScreen.ts` | Screenshots / screen recording blocked (Android FLAG_SECURE, iOS app-switcher blur) on capture, confirm and hand-off screens |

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

## Shipped M1 to M6
- **M1:** Testnet boot gate, Xaman mobile return hook, vault parity, vendor proof + charity confirm flows; dollars outside checkout (`src/ui/money.ts`: a dollar amount only from a real server USD field, else "Invoice total pending"; never converted from XRP); screenshot blocking.
- **M2:** unified email / phone sign-in (code, passcode, 2-step), deferred one-time account linking.
- **M3:** direct APNs / FCM push (no relay): device registration after a full sign-in, sealed tokens, generic-text-only outbox + worker, mirrored contract (`backend/src/mobilePushContract.js`, drift-tested).
- **M4:** self-service account deletion in the app (Settings → Delete account) and on https://verichar.net/account; one-time codes stored server-side; email / phone sign-in can be added to a wallet-first account.
- **M5:** wallet-signed sign-in / reset / link challenges stored server-side (migration 022: survive restarts and multiple instances, single use); notification taps routed through the sign-in gate (above); backend HTTP tests prove each delivery step (proof sent, confirmed, problem reported, payout released) queues exactly its generic push with no names, amounts or addresses.
- **M6:** each need stores the charity's real dollar invoice total (migration 023, `amountUsd`); Orders, Deliveries and Confirm show it as plain dollars (`$250.00`), and tapping the amount toggles the need's exact settlement amount (`src/ui/Amount.tsx`, `money.ts` `amountView` / `toggleReveal`). No stored dollars → "Invoice total pending", nothing to tap. Never converted with a rate.

## M1 + M2 flows
- **M2 sign-in (both roles):** email or mobile number → 6-digit code → passcode (created here the first time, derived on the phone) → 2-step (turned on here the first time: authenticator app, or a different email / number; recovery codes shown once) → full session. "I already sign in with Xaman" stays as a secondary path for existing accounts.
- **Boot gate (fail-closed):** `/healthz` ok **and** `/v1/mainnet/readiness` `active_network === 'testnet'`, else a blocking screen. Permanent "Testnet only" badge.
- **Flow B, vendor proof:** VeriChar sign-in → payout account (linked once in Xaman; the account's linked address after that) → orders → files (hashed, deleted) → consent + live photo (hashed, deleted) + live location (sealed server-side, never shown) → sign in Xaman. No payout button: EscrowFinish stays on the vendor's release engine / computer.
- **Flow C, charity confirm:** VeriChar sign-in (email / phone, passcode, 2-step) → EIN + Xaman (charity sign-in; the first time, one more Xaman signature links that account) → deliveries → review → consent + photo + location → green slider → confirm it's you (server step-up) → Xaman → hand-off (verify vendor key, re-lock, upload).
- **Vault:** byte-identical copies of `keyVault.js` / `releaseKit.js` / `verichar-pq.js` in `src/crypto/shared/` (drift test). The vault opens with a passkey (WebAuthn PRF, Face ID / fingerprint) or the Vault Recovery Kit; the former phone-only Face ID / fingerprint slot (`src/crypto/hardwareSlot.ts`) no longer opens it. The passcode is for sign-in only, except that an older vault with a passcode slot may use it once to migrate. Opening the vault never replaces the passcode + 2-step step-up.
- **Look and feel:** web tokens, fonts (Instrument Sans) and `logo-mark.png` from the live hubs (tests fail on drift). One centered card per step, ≥ 44 pt targets.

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
`development`: internal distribution, dev client. `preview`: internal distribution, standalone Android APK (no dev client, so it installs and opens directly on a phone). `production`: store distribution, **blocked** in `app.config.ts`
until Brianne approves the store release (`VERICHAR_STORE_RELEASE_APPROVED` is pinned to `"false"` in `eas.json`). Mainnet is not
part of that approval: there is no Mainnet build of this app. There is no `submit` profile on purpose.

## Approved identifiers and store assets
iOS bundle ID / Android applicationId `net.verichar.companion` (VeriPro: `net.veripro.app`). Brianne approved the VeriChar icon and
navy splash screen on Dec 26, 2026: `assets/icon.png` (1024x1024, no alpha), `assets/adaptive-icon.png` (transparent foreground on
`#08182e`), and `assets/splash.png` (1284x2778). Android 12+ draws the splash as a centered icon on the background color, so
`assets/splash-icon.png` is the approved splash artwork (mark and wordmark) on transparency, padded for the Android safe circle.

## Proposed identifiers (confirm — Open Decision)
iOS bundle ID / Android applicationId `net.verichar.companion` (+ `.dev`, `.preview`); URL scheme `verichar://` (Xaman return
`verichar://xaman/return?k=<kind>&r=<uuid>`, built server-side only). `associatedDomains` / `assetlinks.json` are intentionally **not** configured until the
`verichar.net` well-known files exist.

## Still to do / to prove on devices
- Device runs: M0 tests T-0…T-15 (Xaman accepts the custom-scheme return URL; Return-button behaviour) and the K1–K12 crypto vectors on physical iOS + Android Hermes release builds (Node runs them in `tests/sharedCrypto.test.ts`).
- Native push link-up in the device build: `expo-notifications` is not in this app yet, so `src/notifications/nativeToken.ts` (device token) and `src/notifications/nativeTaps.ts` (tap listener) return null and registration is skipped (fail closed, nothing faked). Needs the iOS aps-environment entitlement, the Android Firebase config, and Apple Developer + Google Play / Firebase enrollment.
- Real dollar amounts on order / delivery rows: today's need, gift and proof records store only the XRP amount, so rows show "Invoice total pending". A stored USD invoice total needs a product decision (open question for Brianne) before any field is added.
- Dedicated Secure Enclave ECIES / StrongBox native module (M1 uses biometric-gated Keychain / Keystore via expo-secure-store).
Secrets (APNs `.p8`, FCM service account, signing keys) never live in this repo; `.gitignore` blocks them.
