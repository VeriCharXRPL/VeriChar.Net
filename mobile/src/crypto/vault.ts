/**
 * Phone vault: the SAME open / lock / re-lock as the web Charity Portal (charity.html openVault /
 * vaultReleaseKey / releaseFromDevice), using byte-identical copies of keyVault.js and releaseKit.js.
 *
 * - The passcode is derived on this phone (PBKDF2-SHA-256 600 000 + HKDF). Only authVerifier leaves.
 * - The DEK is wiped right after open (as the web does); the opened payload lives in memory only,
 *   until lockVault(), 30 minutes pass, the account session ends, or the app is backgrounded > 60 s.
 * - Before re-locking, the vendor's registered release key is verified (verifyPartyKeys, H2) and the
 *   re-lock fails closed with vendor_key_unverified. The web page does the same check (charity.html, UI spec D-7).
 * - No seed or XRPL signing key exists here. Signing happens only in the user's own Xaman.
 */
import Vault, { type VaultKdf, type VaultPayload, type VaultRecord } from './shared/keyVault.js';
import Kit, { type PartyKeyRecords, type ReleaseKitView } from './shared/releaseKit.js';

export class VaultError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.name = 'VaultError'; this.code = code; }
}

interface OpenVault { payload: VaultPayload; keyId: string; until: number; dek: Uint8Array | null }
let opened: OpenVault | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;

export const MIN_PASSCODE_LENGTH: number = Vault.MIN_PASSCODE_LENGTH;

/** First-time passcode (M2): fresh public KDF parameters + the authVerifier for POST /v1/account/passcode. */
export async function newPasscodeVerifier(passcode: string): Promise<{ authVerifier: string; kdf: ReturnType<typeof Vault.newKdf> }> {
  const kdf = Vault.newKdf();
  const { authVerifier } = await Vault.deriveSecrets(passcode, kdf);
  return { authVerifier, kdf };
}

/** authVerifier for POST /v1/account/passcode/verify. The vault key never leaves this function. */
export async function deriveAuthVerifier(passcode: string, kdf: VaultKdf): Promise<string> {
  const { authVerifier } = await Vault.deriveSecrets(passcode, kdf);
  return authVerifier;
}

/** Open with the passcode slot. Returns the authVerifier so one typed passcode also re-proves step-up. */
export async function openVaultWithPasscode(
  record: VaultRecord, passcode: string,
  opts: { accountId: string; sessionExpiresAt: string; beforeWipe?: (dek: Uint8Array, payload: VaultPayload) => Promise<void> },
): Promise<string> {
  let res: Awaited<ReturnType<typeof Vault.unlockWithPasscode>>;
  try { res = await Vault.unlockWithPasscode(record, passcode, { accountId: opts.accountId }); } catch { throw new VaultError('vault_unlock_failed'); }
  try {
    if (opts.beforeWipe) await opts.beforeWipe(res.dek, res.payload).catch(() => undefined); // optional Face ID enrolment; never blocks the unlock
    setOpen(res.payload, record.publicKeys.keyId, opts.sessionExpiresAt, res.dek);
    return res.authVerifier;
  } finally { Vault.wipe(res.dek); }
}

/** Used by the hardware slot: the DEK was unwrapped by Face ID / fingerprint on this phone. */
/** The DEK is kept in memory only while the vault is open, so Account & Security can add a passkey slot or a
 * Recovery Kit slot (as the web vault session does). lockVault() wipes it. */
export function setOpen(payload: VaultPayload, keyId: string, sessionExpiresAt: string, dek?: Uint8Array): void {
  lockVault();
  const sessionEnd = Date.parse(sessionExpiresAt);
  if (!Number.isFinite(sessionEnd) || sessionEnd <= Date.now()) throw new VaultError('session_expired');
  // Remembering the sign-in must not keep decrypted vault keys in memory beyond 30 minutes.
  const until = Math.min(sessionEnd, Date.now() + 30 * 60_000);
  opened = { payload, keyId, until, dek: dek ? new Uint8Array(dek) : null };
  timer = setTimeout(lockVault, until - Date.now());
}

export const isVaultOpen = (): boolean => opened !== null && opened.until > Date.now();

export function lockVault(): void {
  if (timer) clearTimeout(timer);
  timer = undefined;
  if (opened) {
    // best-effort: blank the private parts of every key entry ({ p256: { d }, mlKemSeed }, keyVault.js newKeyEntry)
    for (const k of opened.payload.keys ?? []) { const e = k as unknown as { p256?: { d?: string }; mlKemSeed?: string }; if (e.p256 && typeof e.p256 === 'object') e.p256.d = ''; if (typeof e.mlKemSeed === 'string') e.mlKemSeed = ''; }
  }
  if (opened?.dek) Vault.wipe(opened.dek);
  opened = null;
}

/** The open vault's DEK, or null when locked or opened without it. */
export function openVaultDek(): Uint8Array | null {
  return isVaultOpen() && opened?.dek ? opened.dek : null;
}
export function openVaultPayload(): VaultPayload | null {
  return isVaultOpen() && opened ? opened.payload : null;
}

/** Only the public parts of the open vault's current key, for release-key registration. */
export function openVaultPublicReleaseKey(): { publicKeyJwk: Record<string, unknown>; mlKemPublicKey: string } | null {
  if (!isVaultOpen() || !opened) return null;
  const payload = opened.payload;
  if (!Array.isArray(payload.keys) || payload.keys.length === 0) return null;
  const key = vaultReleaseKey(opened.keyId);
  if (!key) return null;
  const pub = key.publicKeyJwk as Record<string, unknown> | undefined;
  const mlKem = key.mlKemPublicKey;
  if (!pub || typeof pub.x !== 'string' || !pub.x || typeof pub.y !== 'string' || !pub.y || typeof mlKem !== 'string' || !mlKem) return null;
  return { publicKeyJwk: { crv: 'P-256', kty: 'EC', x: pub.x, y: pub.y }, mlKemPublicKey: mlKem };
}

/** The open vault's release key for a registered keyId, or null (web vaultReleaseKey). */
export function vaultReleaseKey(keyId: string) {
  if (!isVaultOpen()) return null;
  try { return Vault.releaseKeyFor(opened!.payload, keyId); } catch { return null; }
}

/**
 * Re-lock the charity's half of the release unlock to the vendor's verified key (C8).
 * keys = GET /v1/custody/needs/:needId/release-keys; need.vendorAddress = from the charity's own delivery list.
 */
export async function relockForVendor(input: { kit: ReleaseKitView; keys: PartyKeyRecords; need: { id: string; vendorAddress: string }; network: 'testnet' }): Promise<Record<string, unknown>> {
  if (input.network !== 'testnet') throw new VaultError('network_not_testnet');
  let verified: Awaited<ReturnType<typeof Kit.verifyPartyKeys>>;
  try { verified = await Kit.verifyPartyKeys(input.keys, { need: input.need, network: input.network }); } catch { throw new VaultError('vendor_key_unverified'); }
  const reg = input.keys.charity as { keyId?: string };
  if (!reg.keyId || reg.keyId !== verified.charity.keyId) throw new VaultError('vendor_key_unverified');
  if (!isVaultOpen()) throw new VaultError('vault_locked');
  const key = vaultReleaseKey(reg.keyId);
  if (!key) throw new VaultError('different_account');
  const vendor = input.keys.vendor as { publicKeyJwk: JsonWebKey; mlKemPublicKey?: string };
  return Kit.relockCharityHalf({ kit: input.kit, charityPrivateKeyJwk: key.privateKeyJwk, vendorKey: { publicKeyJwk: vendor.publicKeyJwk, mlKemPublicKey: vendor.mlKemPublicKey } });
}

/** Best-effort zeroing (JS cannot guarantee it). */
export const wipe = (...buffers: unknown[]): void => Vault.wipe(...buffers);
