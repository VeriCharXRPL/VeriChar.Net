# VeriChar Oracle Signer Key Ceremony Protocol

**Status on 30 November 2026: no key ceremony has been performed. No production oracle operator has been engaged, and no production signer key exists.** This is the protocol each independent signer would follow. The `key_ceremony_signer_custody` gate in [`MAINNET_READINESS.md`](MAINNET_READINESS.md) stays **Pending sign-off** until a ceremony like this one is actually carried out, witnessed, and logged for every signer.

VeriChar is a solo-founder project by Brianne Salato. Grounded in [`verichar-whitepaper-v0.9.md`](archive/whitepapers/verichar-whitepaper-v0.9.md): two independent oracles, neither operated by VeriChar, must both approve a release.

> **December 11, 2026 note.** This packet predates Plan v8. For donor gifts, the two oracles are now the need's vendor and its verified charity. The donor's browser makes the condition and seals the fulfillment, and the vendor's own wallet submits `EscrowFinish`. There is no release-condition pool. The December 2026 hardening pass added passcode + 2FA (mandatory for charity, vendor, and enterprise accounts, not required for donors to give), a zero-knowledge key vault, hybrid ML-KEM-768 + P-256 share wrapping, a Mainnet startup gate, and fail-closed screening. See README.md, ARCHITECTURE.md, SECURITY.md, and whitepaper v0.9.3. The 2-of-2 multisig release account described here remains a Testnet helper.

## 0. Non-negotiable rules

1. **VeriChar never holds a signer key.** Not a seed, not a private key, not a key share, not a backup, not "temporarily". VeriChar receives only each signer's **classic address and public key**.
2. **Each signer generates its own key on its own hardware**: an HSM, or a hardware wallet that supports XRPL (for example a Ledger device with the XRP app). Keys never exist on a networked general-purpose computer in plaintext.
3. **Two signers, two organizations.** The two signers of a release account must be independent of each other and of VeriChar. No person controls both.
4. **Nothing secret is written down in this log, in chat, in email, in git, or in any Render environment variable.** `assertNoSecretKeys` and `.gitignore` are backstops, not permission.
5. **Quorum is 2-of-2 and never lowered** (`DOUBLE_ORACLE_POLICY = { signerCount: 2, signerQuorum: 2, signerWeight: 1 }` in `backend/src/multisig.js`).

## 1. Roles

| Role | Who | Holds |
| --- | --- | --- |
| Signer A | Independent oracle operator 1 (for example, the vendor's order system operator) | Its own hardware key only |
| Signer B | Independent oracle operator 2 (for example, an independent delivery-feed operator) | Its own hardware key only |
| Release-account owner | Whoever funds and configures the release account before its master key is disabled (may be one of the signers) | The release account master key **until step 5 disables it** |
| Witness | At least one person independent of the signer being witnessed (counsel, auditor, or notary is preferred) | Nothing secret; signs the log |
| Recorder | Brianne Salato (VeriChar founder) or a delegate | Public addresses, public keys, and transaction hashes only |

## 2. Preparation (each signer, before the ceremony)

1. Buy the HSM or hardware wallet new from the manufacturer or an authorized reseller; keep the sealed box for the witness.
2. Prepare an offline backup method approved by the signer's own security policy (for example, a metal seed backup in a safe, or an HSM backup to a second HSM). The backup is the signer's responsibility, never VeriChar's.
3. Agree on the date, the witness, and a video-call or in-person setting where the witness can see the device but not any recovery phrase.

## 3. Ceremony steps (each signer, witnessed)

1. **Tamper check.** The witness inspects the sealed packaging; record the device model and the SHA-256 of the device serial number (not the serial itself).
2. **Firmware check.** Update to the manufacturer's current firmware using the manufacturer's official tool; record the firmware version.
3. **Generate the key on the device.** Choose `secp256k1` or `ed25519` (the device decides what it supports). The recovery phrase is shown only on the device screen. The witness confirms that the camera, if any, does not capture it.
4. **Back up** using the signer's offline method. The witness confirms a backup was made, never what it says.
5. **Export public information only.** Read the classic address (`r...`) and the public key (hex) from the device.
6. **Public-key verification.** The recorder confirms that the public key derives to the address, offline, for example:
   ```js
   const xrpl = require('xrpl');
   xrpl.deriveAddress(publicKeyHex) === classicAddress; // must be true
   ```
   and the signer signs a challenge with the device so the recorder can verify possession without receiving the key (the off-ledger wallet-proof flow in `backend/src/walletProof.js` is suitable: the device signs the exact challenge bytes; `verifyOwnershipProof` checks the signature and the address).
7. **Log it** (section 6) and have the signer and witness sign the log.

## 4. Configure the release account (both signers' public data required)

1. Fund the release account on the target network (Testnet first; Mainnet only after every gate is closed).
2. Build `SignerListSet` with `buildSignerListSetTx` (`backend/src/multisig.js`): `SignerQuorum: 2`, Signer A weight 1, Signer B weight 1, and every VeriChar operational address passed as `excludedAccounts` so the builder refuses to list it. The builder attaches a hash-only `verichar/signer-list-set` memo of addresses and weights.
3. The release-account owner signs and submits it (`submitSignerListSet`). Record the transaction hash.

## 5. Disable the master key

1. Submit `AccountSet` with `SetFlag: asfDisableMaster` (`disableMasterKey` in `backend/src/multisig.js`), signed by the master key, only after step 4 succeeded (the ledger refuses with `tecNO_ALTERNATIVE_KEY` otherwise).
2. Confirm no `RegularKey` is set on the account.
3. Record the transaction hash. From now on only Signer A and Signer B together can authorize anything from this account.

## 6. Verification after setup

1. Read the validated ledger with `fetchOracleAccountState` and evaluate it with `evaluateOracleAccountHealth` (`backend/src/monitoring.js`), passing the two expected signer addresses and `expectedQuorum: 2`. The result must be `severity: "ok"`: `lsfDisableMaster` set, no regular key, exactly one signer list, quorum 2, exact signer set, no single signer able to meet quorum.
2. Add the account to the scheduled watch config for `npm run monitor:watch` (`backend/src/runMonitoringWatch.js`) so any later drift (unexpected or missing signer, quorum change, master key re-enabled, regular key added) raises a `critical` alert.
3. Test a release on Testnet: one signer alone must be rejected (`tefBAD_QUORUM`); both together succeed (as in `backend/tests/multisig_custody_testnet_test.js`).
4. Add each signer's **public** key to `VENDOR_ORACLE_REGISTRY_JSON` with `independent_of_verichar: true`.
5. Publish the release-account address, the two signer addresses, and the setup transaction hashes in the public changelog.

## 7. Witness log template

Copy this template for each signer. Fill in public values only.

```text
VeriChar oracle signer key ceremony log
Ceremony ID:                 ______________________
Date and time (with zone):   ______________________
Network:                     XRPL Testnet / XRPL Mainnet (circle one)
Signer role:                 Signer A / Signer B (circle one)
Signer organization:         ______________________
Signer representative:       ______________________
Witness name and affiliation:______________________
Recorder:                    ______________________

Device model:                ______________________
SHA-256 of device serial:    ______________________
Packaging sealed on arrival: yes / no
Firmware version:            ______________________
Key algorithm:               secp256k1 / ed25519
Backup created (method only, no content): ______________________

Classic address (r...):      ______________________
Public key (hex):            ______________________
deriveAddress(public key) matches address: yes / no
Possession proof (challenge hash):          ______________________
Possession proof verified:   yes / no

Release account:             ______________________
SignerListSet tx hash:       ______________________
AccountSet asfDisableMaster tx hash: ______________________
evaluateOracleAccountHealth severity:  ok / warning / critical

Statement: No seed, private key, recovery phrase, or key share was disclosed to
VeriChar, the recorder, or the witness, or written in this log.

Signer signature: ____________________   Witness signature: ____________________
Recorder signature: __________________
```

## 8. Rotation and revocation

- **Planned rotation** (yearly, when an operator changes, or after any SEV-1): repeat sections 2 to 3 for the new signer, then follow [`INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md) section 4 ("Signer-list rotation and key ceremony recovery"): the replacement `SignerListSet` is multi-signed by the **current** 2-of-2 list.
- **Compromise**: follow `INCIDENT_RESPONSE_RUNBOOK.md` section 2 ("Oracle key compromise"): freeze releases, remove the oracle from `VENDOR_ORACLE_REGISTRY_JSON`, rotate the list with both current signers.
- **Lost key** (quorum can never be met again): the release account is retired, a new one is set up through this whole protocol, and its address is published. Donor funds are not stuck, because they sit in the donors' own escrows and return after `CancelAfter`.
- **Never** re-enable the master key and never set a regular key as a "recovery" shortcut; either would recreate a single key that could act alone. The drift monitor flags both as `critical`.

## References (xrpl.org)

- Multi-signing: <https://xrpl.org/docs/concepts/accounts/multi-signing>
- SignerListSet: <https://xrpl.org/docs/references/protocol/transactions/types/signerlistset>
- Disable master key pair: <https://xrpl.org/docs/tutorials/how-tos/manage-account-settings/disable-master-key-pair>
- AccountRoot flags (`lsfDisableMaster` = `0x00100000`): <https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/accountroot>
- Cryptographic keys: <https://xrpl.org/docs/concepts/accounts/cryptographic-keys>
