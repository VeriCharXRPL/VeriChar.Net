/**
 * Phone-only "Face ID / fingerprint" unlock for the VeriChar vault (device_hardware, M0 crypto spec 2.3).
 *
 * Reuses keyVault.js as-is: on this phone we make a webauthn_prf-SHAPED slot with keyVault.addPrfSlot
 * (32 random bytes stand in for the PRF output), keep ONLY that slot plus its 32-byte secret on this
 * device, and open with keyVault.unlockWithPrf on a local copy of the server record. No new crypto.
 *
 * - Device-local ONLY: the slot and secret are never uploaded and never added to the server vault record
 *   (zero backend / shared-file change). The passcode slot stays the recovery path.
 * - Stored in the iOS Keychain / Android Keystore via expo-secure-store with requireAuthentication
 *   (biometric-gated, WHEN_PASSCODE_SET_THIS_DEVICE_ONLY, never synced or backed up). The biometric
 *   match stays inside the OS (Secure Enclave / TEE / StrongBox); VeriChar receives no biometric data (IL BIPA).
 *   A dedicated SE-ECIES / StrongBox native module (M0 target) can replace the store without changing callers.
 * - Cancelled, invalidated (new fingerprint enrolled, passcode removed), stale (vault re-keyed) or tampered
 *   slots return null and are removed: the user just types the passcode. Never a lock-out.
 * - Biometric unlock opens the vault locally; it does NOT satisfy the server's 5-minute step-up (Decision O-4).
 */
import Vault, { type VaultPayload, type VaultRecord } from './shared/keyVault.js';

export interface SecureSlotStore {
  isAvailable(): Promise<boolean>;
  set(key: string, value: string, prompt: string): Promise<void>;
  get(key: string, prompt: string): Promise<string | null>;
  remove(key: string): Promise<void>;
}
type Rand = (n: number) => Uint8Array;
const CONTEXT = 'verichar/device-hardware/v1';
const RP_ID = 'device.local.verichar'; // marks the slot as phone-only; never a real WebAuthn RP
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h: string) => Uint8Array.from((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));

export async function slotKey(accountId: string, sha256Hex: (b: Uint8Array) => Promise<string>): Promise<string> {
  return 'vc.hw.' + (await sha256Hex(new TextEncoder().encode(CONTEXT + '|' + accountId))).slice(0, 32);
}

export function createHardwareSlot(store: SecureSlotStore, sha256Hex: (b: Uint8Array) => Promise<string>, rand: Rand = (n) => crypto.getRandomValues(new Uint8Array(n))) {
  return {
    available: () => store.isAvailable(),
    /** Right after a passcode unlock on this phone (openVaultWithPasscode beforeWipe). */
    async enable(record: VaultRecord, accountId: string, dek: Uint8Array, payload: VaultPayload): Promise<void> {
      if (!(await store.isAvailable())) throw new Error('hardware_unlock_unavailable');
      const secret = rand(32);
      const credentialId = 'device-hardware-' + toHex(rand(8));
      try {
        const next = await Vault.addPrfSlot(record, { dek, payload, prfOutput: secret, credentialId, prfSalt: rand(32), rpId: RP_ID, accountId });
        const slot = next.slots.find((s) => (s as { credentialId?: string }).credentialId === credentialId);
        if (!slot) throw new Error('slot_missing');
        const value = JSON.stringify({ v: 1, context: CONTEXT, accountId, credentialId, secret: toHex(secret), slot });
        await store.set(await slotKey(accountId, sha256Hex), value, 'Turn on Face ID / fingerprint for VeriChar');
      } finally { Vault.wipe(secret); }
    },
    /** Opens the server record with the phone-only slot. Null = use the passcode instead. */
    async unlock(record: VaultRecord, accountId: string): Promise<{ payload: VaultPayload; dek: Uint8Array } | null> {
      const key = await slotKey(accountId, sha256Hex);
      let raw: string | null;
      try { raw = await store.get(key, 'Unlock VeriChar'); } catch { return null; }
      if (!raw) return null;
      let local: { v?: number; context?: string; accountId?: string; credentialId?: string; secret?: string; slot?: { kind?: string } };
      try { local = JSON.parse(raw); } catch { await store.remove(key); return null; }
      if (local.v !== 1 || local.context !== CONTEXT || local.accountId !== accountId || !local.credentialId || !/^[0-9a-f]{64}$/.test(local.secret ?? '') || local.slot?.kind !== 'webauthn_prf') { await store.remove(key); return null; }
      const secret = fromHex(local.secret!);
      try {
        const withLocal = { ...record, slots: [...record.slots.filter((s) => (s as { credentialId?: string }).credentialId !== local.credentialId), local.slot] } as VaultRecord;
        return await Vault.unlockWithPrf(withLocal, { prfOutput: secret, credentialId: local.credentialId!, accountId });
      } catch { await store.remove(key); return null; } finally { Vault.wipe(secret); }
    },
    async disable(accountId: string): Promise<void> { await store.remove(await slotKey(accountId, sha256Hex)); },
  };
}
