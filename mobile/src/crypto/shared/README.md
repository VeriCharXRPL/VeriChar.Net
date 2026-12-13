# Shared VeriChar crypto (byte-identical copies, do not edit)

These three files are exact copies of the web/backend sources, so the phone opens the same vault and
re-locks the same release half as `charity.html` / `account.html`:

| Copy | Source of truth |
|---|---|
| `keyVault.js` | `backend/src/keyVault.js` (published as `/assets/verichar-key-vault.js`) |
| `releaseKit.js` | `backend/src/releaseKit.js` (published as `/assets/verichar-release-kit.js`) |
| `vendor/verichar-pq.js` | `backend/src/vendor/verichar-pq.js` (noble ML-KEM-768 bundle) |

`tests/sharedCrypto.test.ts` fails if any copy drifts from its source. To update: copy the file again, never edit here.
