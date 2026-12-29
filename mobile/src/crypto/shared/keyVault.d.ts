/** Types for the byte-identical copy of backend/src/keyVault.js (UMD). Only what the app uses. */
export interface VaultKdf { salt: string; iterations: number }
export interface VaultRecord { kdf: VaultKdf; slots: { kind: string }[]; publicKeys: { keyId: string }; [k: string]: unknown }
export interface ReleaseKey { keyId: string; keyVersion: number; privateKeyJwk: JsonWebKey & { mlkem768?: string; mlkem768Seed?: string }; [k: string]: unknown }
export interface VaultKeyEntry { keyId: string; keyVersion: number; p256: { x: string; y: string; d: string }; mlKemSeed: string; [k: string]: unknown }
export interface VaultPayload { keys: VaultKeyEntry[]; [k: string]: unknown }
declare const Vault: {
  PBKDF2_ITERATIONS: number;
  MIN_PASSCODE_LENGTH: number;
  deriveSecrets(passcode: string, kdf: VaultKdf): Promise<{ vaultKey: CryptoKey; authVerifier: string }>;
  newKdf(iterations?: number): VaultKdf & { alg: 'PBKDF2'; hash: 'SHA-256'; hkdf: 'HKDF-SHA-256' };
  unlockWithPasscode(record: VaultRecord, passcode: string, opts: { accountId: string }): Promise<{ payload: VaultPayload; dek: Uint8Array; authVerifier: string }>;
  releaseKeyFor(payload: VaultPayload, keyId: string): ReleaseKey;
  currentKey(payload: VaultPayload): ReleaseKey;
  createVault(opts: { passcode: string; accountId: string; kdf?: VaultKdf }): Promise<{ record: VaultRecord; authVerifier: string; kdf: VaultKdf; dek: Uint8Array; payload: VaultPayload }>;
  unlockWithPrf(record: VaultRecord, opts: { prfOutput: Uint8Array; credentialId: string; accountId: string }): Promise<{ payload: VaultPayload; dek: Uint8Array }>;
  addPrfSlot(record: VaultRecord, opts: { dek: Uint8Array; payload: VaultPayload; prfOutput: Uint8Array; credentialId: string; prfSalt: Uint8Array | string; rpId: string; label?: string; accountId: string }): Promise<VaultRecord>;
  wipe(...buffers: unknown[]): void;
  hasPasscodeSlot(record: VaultRecord): boolean;
  createVaultForPasskey(opts: { accountId: string; kdf?: VaultKdf }): Promise<{ record: VaultRecord; dek: Uint8Array; payload: VaultPayload }>;
  sealAsNewVault(record: VaultRecord, opts: { dek: Uint8Array; payload: VaultPayload; accountId: string }): Promise<VaultRecord>;
  removePasscodeSlot(record: VaultRecord, opts: { dek: Uint8Array; payload: VaultPayload; accountId: string; targetVersion?: number }): Promise<VaultRecord>;
  unlockWithRecoveryKey(record: VaultRecord, recoveryKey: string, opts: { accountId: string }): Promise<{ payload: VaultPayload; dek: Uint8Array }>;
  addRecoverySlot(record: VaultRecord, opts: { dek: Uint8Array; payload: VaultPayload; accountId: string }): Promise<{ record: VaultRecord; recoveryKey: string; recoveryId: string }>;
  formatRecoveryKitText(opts: { accountId?: string; role?: string; recoveryId?: string; recoveryKey?: string; keyId?: string; createdAt?: string }): string;
};
export default Vault;
