# VeriChar oracle rule book

This folder holds the published rules VeriChar's oracle uses to check a vendor's proof of delivery and a charity's decision. Each version has two files:

- `<version>.json` is the source of truth, written as `JSON.stringify(book, null, 2)` plus a newline.
- `<version>.md` is a readable copy generated from the JSON. Do not edit it by hand.

The fingerprint of a version is the SHA-256 of the exact bytes of its JSON file. Anyone can recompute it:

```
sha256sum oracle-rules/1.0.0.json
```

## Status of 1.0.0

1.0.0 is a **draft for review**. VeriChar has not anchored it on any network, and it is not in force for any gift. A version is in force only after VeriChar's published log account anchors its fingerprint on the named network with a `verichar/oracle-rules` memo (a no-op `AccountSet`, see `backend/src/oracleMemo.js`). Anchors from any other account, including the live Testnet tests, are tests and carry no weight.

Rules marked pending (R10, R14, R35, R36, R37) wait on open decisions about the release model, party keys, and post-quantum libraries. Until they are built they fail closed, so no gift can pass the proof or release stage under this version. Where the rules depend on other open decisions, the draft uses the strictest setting: the invoice total must equal the listed total (Q8), and a disputed gift cannot be un-disputed (Q4).

## Implementation status on `feature/own-oracle-vendor-app` (note, not a rule change)

1.0.0.json and its generated 1.0.0.md are left byte-for-byte unchanged, so the published fingerprint stays `b419edf7…9a696`. This note records what the code does; it does not change any rule.

- Q1 is decided: the own-oracle model. The two release keys used by VeriChar's own oracle are the need's vendor key and the verified charity's device-bound key (non-extractable in the charity's browser, unlocked with a passkey or the Vault Recovery Kit). Since the December 2026 hardening pass, both keys must be signed by the party's XRPL wallet. The rule book JSON (and its generated `.md`) still lists R10 and R35 to R37 as "Not built yet" and Q9 (post-quantum) as open, although `c904805` implements them on Testnet; updating the JSON and regenerating it is a separate, reviewed change.
- R35, R36 and R37 are implemented on this branch outside the draft rules engine: R35 as the server gate on the charity half (`donorApi.js`, `releaseKit.checkCharityHalfShape`), R36 and R37 in the vendor's auto-release engine (`releaseEngine.js` uses `releaseKit.recoverFulfillmentAsVendor` and `releaseEscrow.releaseFromPackage`). R10 is enforced when a gift starts (the shares must be encrypted to that need's registered vendor and charity keys).
- The 1.0.0 draft still lists these rules as pending, so the draft engine (`oracleRules.js`) still fails them closed, and 1.0.0 is still not in force for any gift. Recording them as built requires a new version (1.0.1) with `supersedes: "1.0.0"`, and the engine checks for them. That bump is a decision for Brianne.

## Changing the rules

Rules never change silently. A change is a new version file with `supersedes` set to the version it replaces. A gift is always judged by the version in force when its proof was submitted, and every oracle memo names that version and its fingerprint.

## Checks

From `backend/`:

```
npm run oracle:rules            # validate every version and confirm each .md copy is current
npm run oracle:rules -- write   # regenerate the .md copies
npm run oracle:memo-sizes       # worst-case size of every schema v2 memo against the 1 KB limit
```

Both checks also run before `npm test`.

## Code

- `backend/src/oracleRuleBook.js`: load, validate, fingerprint, and render a version.
- `backend/src/oracleRules.js`: the rules engine, one pure function per built rule, and the rules report.
- `backend/src/oracleBundle.js`: evidence bundle v2 with SHA-256 and SHA3-256 file fingerprints.
- `backend/src/oracleMemo.js`: hash-only audit memos, schema v2, next to the unchanged schema v1 in `auditMemo.js`.

None of this is wired into the live site yet.
