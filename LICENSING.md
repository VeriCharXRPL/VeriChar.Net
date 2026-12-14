# Licensing

VeriChar uses an open-core license split. The source stays readable by auditors, charities, and the public; the backend is protected against being offered by others as a competing hosted service.

| Path | License | SPDX |
|---|---|---|
| `backend/` (the `backend/` directory, except the three client-side crypto files listed below) | Business Source License 1.1, converting to Apache License 2.0 on the Change Date | `BUSL-1.1` |
| `backend/src/releaseKit.js`, `backend/src/keyVault.js`, `backend/src/vendor/verichar-pq.js` (client-side crypto, excluded from the Licensed Work) | Apache License 2.0 | `Apache-2.0` |
| Everything outside `backend/` (web frontend `*.html`, `assets/`, `mobile/`, `docs/`, `scripts/`, `oracle-rules/`, `archive/`, root Markdown docs, whitepapers, configuration) | Apache License 2.0 | `Apache-2.0` |

- **Backend license text:** [`backend/LICENSE`](./backend/LICENSE). Licensor: Brianne Salato d/b/a VeriChar.
- **Change Date:** 2029-12-13. **Change License:** Apache License, Version 2.0. On the Change Date (or the fourth anniversary of first public distribution of a version, whichever comes first), that version of the backend becomes available under Apache-2.0.
- **Additional Use Grant (summary; `backend/LICENSE` controls):** production use of the backend is permitted, provided it does not include offering the backend to third parties as a hosted or managed service that competes with VeriChar's charitable escrow, vendor fulfillment, or enterprise ESG/CSR reporting services. Non-production use (development, testing, security review, audit, research) is always permitted.
- **Earlier versions stay Apache-2.0.** Every version of VeriChar published before the commit that introduced this split was released under the Apache License 2.0 and remains available under Apache-2.0. That grant cannot be withdrawn. BSL 1.1 applies only to the backend as of that commit and later commits.
- **Frontend, documentation, and client-side crypto stay Apache-2.0.** The root [`LICENSE`](./LICENSE) is unchanged.

## Client-side crypto that lives in `backend/`

Some client-side code is stored under `backend/` because one source file serves both the browser and the backend tests:

- `backend/src/releaseKit.js` is published to browsers as `/assets/verichar-release-kit.js`.
- `backend/src/keyVault.js` is published to browsers as `/assets/verichar-key-vault.js`.
- `backend/src/vendor/verichar-pq.js` is published to browsers as `/assets/verichar-pq.js`. It is a bundle of the MIT-licensed @noble libraries; see "Third-party code" below.

Byte-identical copies of these three files are also kept in `mobile/src/crypto/shared/`, which is outside `backend/`.

The Licensed Work definition in [`backend/LICENSE`](./backend/LICENSE) expressly excludes these three files, so they remain licensed under the Apache License 2.0, the same as their published browser copies and the mobile copies. The vendored @noble code inside `verichar-pq.js` keeps its MIT notice.

`backend/src/enterpriseCore.js` is part of the enterprise engine and stays under BSL 1.1, even though it is also copied verbatim into an inline script in `enterprise.html`.

## Third-party code

Third-party components keep their own licenses. `backend/src/vendor/verichar-pq.js` bundles @noble/post-quantum, @noble/curves, and @noble/hashes (MIT License, (c) Paul Miller) and keeps its MIT notice in the file header. `assets/qrcode-generator-1.4.4.js` keeps its MIT notice (c) Kazuhiko Arase. npm dependencies are not vendored and keep their upstream licenses (for example BSD-2-Clause, Apache-2.0, MIT, and ISC).
