'use strict';
// Test helper: turn a legacy createVault() result (passcode slot) into a record that meets the
// Dec 28 2026 rule: at least one passkey (PRF) slot plus a Recovery Kit slot, and no passcode slot.
const Vault = require('../../src/keyVault');

async function compliantRecord(made, accountId, { credentialByte = 2 } = {}) {
  const withPrf = await Vault.addPrfSlot(made.record, {
    dek: made.dek, payload: made.payload, prfOutput: new Uint8Array(32).fill(1),
    credentialId: Buffer.alloc(16, credentialByte).toString('base64url'), prfSalt: Buffer.alloc(32, 3).toString('base64url'),
    rpId: 'verichar.net', accountId,
  });
  const kit = await Vault.addRecoverySlot(withPrf, { dek: made.dek, payload: made.payload, accountId });
  const migrated = await Vault.removePasscodeSlot(kit.record, { dek: made.dek, payload: made.payload, accountId });
  return Vault.sealAsNewVault(migrated, { dek: made.dek, payload: made.payload, accountId });
}

module.exports = { compliantRecord };
