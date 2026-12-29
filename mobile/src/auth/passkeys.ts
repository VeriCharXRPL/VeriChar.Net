/**
 * Server-verified passkeys on the phone. Uses react-native-passkeys, which follows
 * navigator.credentials get/create. The rpId comes from the server options and must be verichar.net.
 * Only the standard assertion / attestation fields are sent. Extension results stay on the device.
 */
import { Platform } from 'react-native';
import { create, get, isSupported } from 'react-native-passkeys';
import { ApiError, type ApiClient } from '../api/client.ts';
import { plain } from '../ui/copy.ts';
import Vault from '../crypto/shared/keyVault.js';

type Json = Record<string, unknown>;

function credentialForServer(cred: Json, kind: 'get' | 'create'): Json {
  const response = (cred.response && typeof cred.response === 'object' ? cred.response : {}) as Json;
  const id = typeof cred.id === 'string' ? cred.id : '';
  if (kind === 'get') {
    return {
      id,
      rawId: typeof cred.rawId === 'string' ? cred.rawId : id,
      type: 'public-key',
      response: {
        clientDataJSON: response.clientDataJSON,
        authenticatorData: response.authenticatorData,
        signature: response.signature,
        ...(typeof response.userHandle === 'string' ? { userHandle: response.userHandle } : {}),
      },
      clientExtensionResults: {},
    };
  }
  return {
    id,
    rawId: typeof cred.rawId === 'string' ? cred.rawId : id,
    type: 'public-key',
    response: {
      clientDataJSON: response.clientDataJSON,
      attestationObject: response.attestationObject,
    },
    clientExtensionResults: {},
  };
}

// iOS passkeys require an Apple Team ID in /.well-known/apple-app-site-association.
// Keep iOS passkeys disabled until an Apple Team ID is configured so users never hit an OS association dead end.
export const IOS_PASSKEYS_ASSOCIATED = false;

export function isIosPasskeysUnavailable(): boolean {
  return Platform.OS === 'ios' && !IOS_PASSKEYS_ASSOCIATED;
}

export function passkeysSupported(): boolean {
  if (isIosPasskeysUnavailable()) return false;
  try { return isSupported(); } catch { return false; }
}

export async function stepUpWithPasskey(api: ApiClient): Promise<{ ok: true } | { ok: false; message: string }> {
  if (!passkeysSupported()) return { ok: false, message: 'This phone cannot use a passkey. Open Account & Privacy Settings on the website.' };
  const options = await api.passkeyStepUpOptions();
  const pk = options.publicKey;
  const got = await get({
    challenge: pk.challenge,
    rpId: pk.rpId,
    timeout: pk.timeout,
    userVerification: 'required',
    allowCredentials: pk.allowCredentials,
  });
  if (!got) return { ok: false, message: 'The passkey prompt was cancelled. Account & Security is still locked.' };
  const verified = await api.passkeyStepUpVerify(options.challengeId, credentialForServer(got as unknown as Json, 'get'));
  if (!verified.steppedUp) return { ok: false, message: 'Could not confirm with your passkey.' };
  return { ok: true };
}

/**
 * The phone's passkey prompt failed or was closed (react-native-passkeys rejects, for example with code "Passkey Get").
 * Returns one of the existing passkey sentences, so the screen never falls back to the generic error.
 */
export function passkeyPromptFailureMessage(e: unknown): string {
  const text = e && typeof e === 'object'
    ? `${String((e as { code?: unknown }).code ?? '')} ${String((e as { message?: unknown }).message ?? '')}`
    : String(e ?? '');
  if (/cancel/i.test(text)) return 'The passkey prompt was cancelled. Account & Security is still locked.';
  return 'Could not confirm with your passkey.';
}

export async function registerPasskey(api: ApiClient): Promise<{ ok: true } | { ok: false; message: string }> {
  if (!passkeysSupported()) return { ok: false, message: 'This phone cannot use a passkey. Open Account & Privacy Settings on the website.' };
  const options = await api.passkeyRegisterOptions();
  const pk = options.publicKey;
  const created = await create({
    challenge: pk.challenge,
    rp: pk.rp,
    user: pk.user,
    pubKeyCredParams: pk.pubKeyCredParams,
    timeout: pk.timeout,
    attestation: pk.attestation,
    authenticatorSelection: {
      userVerification: 'required',
      residentKey: (['required', 'preferred', 'discouraged'] as const).includes(pk.authenticatorSelection?.residentKey as 'required')
        ? (pk.authenticatorSelection?.residentKey as 'required' | 'preferred' | 'discouraged')
        : undefined,
    },
    excludeCredentials: pk.excludeCredentials,
  });
  if (!created) return { ok: false, message: 'The passkey prompt was cancelled.' };
  await api.passkeyRegisterVerify(options.challengeId, credentialForServer(created as unknown as Json, 'create'));
  return { ok: true };
}

// ---------- account passkey opens the vault (WebAuthn PRF), same slot format as the website ----------
// react-native-passkeys 0.4.x takes and returns PRF values as base64url strings (W3C WebAuthn PRF extension).
// The PRF output stays on this phone: it opens the vault here and is wiped. It is never sent to VeriChar.

export const PASSKEY_RP_ID = 'verichar.net';

type PrfSlot = { kind: string; credentialId?: string; prfSalt?: string; rpId?: string };
type ExtResults = { prf?: { enabled?: boolean; results?: { first?: string } } };

const b64u = (b: Uint8Array) => {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const unb64u = (t: string) => {
  const s = atob(t.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((t.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
};

function prfResultOf(cred: Json): Uint8Array | null {
  const first = ((cred.clientExtensionResults ?? {}) as ExtResults).prf?.results?.first;
  if (typeof first !== 'string' || !first) return null;
  const out = unb64u(first);
  return out.length === 32 ? out : null;
}

/** User verification flag (UV, 0x04) in authenticatorData, as the website checks before using a PRF output. */
function userVerified(cred: Json): boolean {
  const data = (cred.response as Json | undefined)?.authenticatorData;
  if (typeof data !== 'string') return false;
  const bytes = unb64u(data);
  return bytes.length > 32 && (bytes[32]! & 0x04) !== 0;
}

export function vaultPasskeySlots(record: { slots: { kind: string }[] }): PrfSlot[] {
  return (record.slots as PrfSlot[]).filter((s) => s.kind === 'webauthn_prf' && s.rpId === PASSKEY_RP_ID && typeof s.credentialId === 'string' && typeof s.prfSalt === 'string');
}

export type PasskeyVaultOpen =
  | { ok: true; payload: import('../crypto/shared/keyVault.js').VaultPayload; dek: Uint8Array }
  | { ok: false; reason: 'no_passkey_in_vault' | 'unsupported' | 'cancelled' | 'failed' };

/** Open the vault with an account passkey: one get() with the PRF extension, then keyVault.unlockWithPrf. */
export async function unlockVaultWithAccountPasskey(record: import('../crypto/shared/keyVault.js').VaultRecord, accountId: string): Promise<PasskeyVaultOpen> {
  const slots = vaultPasskeySlots(record);
  if (!slots.length) return { ok: false, reason: 'no_passkey_in_vault' };
  if (!passkeysSupported()) return { ok: false, reason: 'unsupported' };
  const evalByCredential: Record<string, { first: string }> = {};
  for (const s of slots) evalByCredential[s.credentialId!] = { first: s.prfSalt! };
  const challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
  let got: Json | null;
  try {
    got = (await get({
      challenge,
      rpId: PASSKEY_RP_ID,
      timeout: 120000,
      userVerification: 'required',
      allowCredentials: slots.map((s) => ({ type: 'public-key' as const, id: s.credentialId! })),
      extensions: { prf: { evalByCredential } },
    })) as unknown as Json | null;
  } catch { return { ok: false, reason: 'cancelled' }; }
  if (!got) return { ok: false, reason: 'cancelled' };
  if (!userVerified(got)) return { ok: false, reason: 'failed' };
  const prfOutput = prfResultOf(got);
  if (!prfOutput) return { ok: false, reason: 'unsupported' };
  try {
    const credentialId = typeof got.rawId === 'string' ? got.rawId : String(got.id ?? '');
    const opened = await Vault.unlockWithPrf(record, { prfOutput, credentialId, accountId });
    return { ok: true, payload: opened.payload, dek: opened.dek };
  } catch { return { ok: false, reason: 'failed' }; } finally { Vault.wipe(prfOutput); }
}

export type PasskeyOneTapResult =
  | { ok: true; payload: import('../crypto/shared/keyVault.js').VaultPayload; dek: Uint8Array; steppedUp: boolean }
  | { ok: false; reason: 'no_server_passkey' | 'no_passkey_in_vault' | 'unsupported' | 'cancelled' | 'failed' };

/**
 * ONE Face ID / fingerprint prompt for both server step-up and vault unlock (matches web passkeyOneTap):
 * the server's one-time WebAuthn challenge and the vault's PRF extension ride the same get().
 * Only the standard WebAuthn assertion (with empty clientExtensionResults) is sent to VeriChar;
 * the PRF output stays on this phone and is wiped in finally.
 */
export async function passkeyStepUpAndUnlockVault(
  api: ApiClient,
  record: import('../crypto/shared/keyVault.js').VaultRecord,
  accountId: string,
): Promise<PasskeyOneTapResult> {
  const slots = vaultPasskeySlots(record);
  if (!slots.length) return { ok: false, reason: 'no_passkey_in_vault' };
  if (!passkeysSupported()) return { ok: false, reason: 'unsupported' };
  let options: Awaited<ReturnType<ApiClient['passkeyStepUpOptions']>>;
  try {
    options = await api.passkeyStepUpOptions();
  } catch {
    return { ok: false, reason: 'no_server_passkey' };
  }
  const pk = options.publicKey;
  const allowIds = new Set((pk.allowCredentials ?? []).map((c) => c.id));
  const matching = slots.filter((s) => allowIds.has(s.credentialId!));
  if (!matching.length) return { ok: false, reason: 'no_server_passkey' };
  const evalByCredential: Record<string, { first: string }> = {};
  for (const s of matching) evalByCredential[s.credentialId!] = { first: s.prfSalt! };
  let got: Json | null;
  try {
    got = (await get({
      challenge: pk.challenge,
      rpId: pk.rpId || PASSKEY_RP_ID,
      timeout: pk.timeout,
      userVerification: 'required',
      allowCredentials: (pk.allowCredentials ?? []).filter((c) => matching.some((s) => s.credentialId === c.id)),
      extensions: { prf: { evalByCredential } },
    })) as unknown as Json | null;
  } catch { return { ok: false, reason: 'cancelled' }; }
  if (!got) return { ok: false, reason: 'cancelled' };
  if (!userVerified(got)) return { ok: false, reason: 'failed' };
  const prfOutput = prfResultOf(got);
  if (!prfOutput) return { ok: false, reason: 'unsupported' };
  let opened: { payload: import('../crypto/shared/keyVault.js').VaultPayload; dek: Uint8Array };
  try {
    const credentialId = typeof got.rawId === 'string' ? got.rawId : String(got.id ?? '');
    opened = await Vault.unlockWithPrf(record, { prfOutput, credentialId, accountId });
  } catch { return { ok: false, reason: 'failed' }; } finally { Vault.wipe(prfOutput); }
  let steppedUp = false;
  try {
    const verified = await api.passkeyStepUpVerify(options.challengeId, credentialForServer(got, 'get'));
    steppedUp = Boolean(verified.steppedUp);
  } catch { steppedUp = false; }
  return { ok: true, payload: opened.payload, dek: opened.dek, steppedUp };
}

export type PasskeyAdded =
  | { ok: true; vaultSlot: boolean; oneTap: boolean; record?: import('../crypto/shared/keyVault.js').VaultRecord; prfMissing?: boolean }
  | { ok: false; message: string };

/**
 * "Add a passkey", like the website: register with the PRF extension and, when the vault is open, add a
 * vault PRF slot (credential ID + random salt + wrapped key) so this passkey opens the vault on any device
 * where it syncs. Without an open vault it only registers the passkey for server step-up.
 */
export async function addAccountPasskey(
  api: ApiClient,
  vault: { record: import('../crypto/shared/keyVault.js').VaultRecord; vaultVersion: number; dek: Uint8Array; payload: import('../crypto/shared/keyVault.js').VaultPayload; accountId: string } | null,
  opts: { deferSave?: boolean } = {},
): Promise<PasskeyAdded> {
  try {
    return await addAccountPasskeyInner(api, vault, opts);
  } catch (e) {
    if (e instanceof ApiError) return { ok: false, message: plain(e.code) === 'Something went wrong. Nothing was sent. Try again.' ? 'Could not add a passkey. Try again.' : plain(e.code) };
    return { ok: false, message: 'Could not add a passkey. Try again.' };
  }
}

async function addAccountPasskeyInner(
  api: ApiClient,
  vault: { record: import('../crypto/shared/keyVault.js').VaultRecord; vaultVersion: number; dek: Uint8Array; payload: import('../crypto/shared/keyVault.js').VaultPayload; accountId: string } | null,
  opts: { deferSave?: boolean } = {},
): Promise<PasskeyAdded> {
  if (!passkeysSupported()) return { ok: false, message: 'This phone cannot use a passkey. Open Account & Privacy Settings on the website.' };
  const options = await api.passkeyRegisterOptions();
  const pk = options.publicKey;
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const prfSalt = b64u(salt);
  Vault.wipe(salt);
  const isCancelledErr = (e: unknown): boolean => {
    if (!e || typeof e !== 'object') return false;
    const err = e as { message?: unknown; code?: unknown; name?: unknown };
    // iOS: react-native-passkeys UserCancelledException. WebAuthn: NotAllowedError / AbortError.
    if (err.code === 'ERR_USER_CANCELLED' || err.code === 'UserCancelled') return true;
    if (err.name === 'NotAllowedError' || err.name === 'AbortError' || err.name === 'UserCancelledException') return true;
    // Android: react-native-passkeys rejects with the code "Passkey Create" and puts its reason in the message.
    if (err.code === 'Passkey Create' && typeof err.message === 'string') {
      return err.message === 'UserCancelled' || /^DomError: (?:NotAllowedError|AbortError|NotAllowed|Abort) - /.test(err.message);
    }
    return false;
  };
  const baseCreateReq = {
    challenge: pk.challenge,
    rp: pk.rp,
    user: pk.user,
    pubKeyCredParams: pk.pubKeyCredParams,
    timeout: pk.timeout,
    attestation: pk.attestation,
    authenticatorSelection: {
      userVerification: 'required' as const,
      residentKey: (['required', 'preferred', 'discouraged'] as const).includes(pk.authenticatorSelection?.residentKey as 'required')
        ? (pk.authenticatorSelection?.residentKey as 'required' | 'preferred' | 'discouraged')
        : undefined,
    },
    excludeCredentials: pk.excludeCredentials,
  };
  const errText = (e: unknown): string => {
    if (!e || typeof e !== 'object') return String(e ?? '');
    const err = e as { message?: unknown; code?: unknown; name?: unknown };
    return `${String(err.code ?? '')} ${String(err.name ?? '')} ${String(err.message ?? '')}`;
  };
  // Android reports "this passkey is already on this phone" as InvalidStateError.
  const isAlreadyPresent = (e: unknown) => /InvalidStateError/i.test(errText(e));
  // Do not retry when this phone already has the passkey: a retry opens the provider sheet again.
  let created: Json | null;
  try {
    created = (await create(vault ? { ...baseCreateReq, extensions: { prf: { eval: { first: prfSalt } } } } : baseCreateReq)) as unknown as Json | null;
  } catch (e) {
    if (isCancelledErr(e)) return { ok: false, message: 'The passkey prompt was cancelled.' };
    if (vault && !isAlreadyPresent(e)) {
      // Some Android Credential Manager providers reject PRF on create(); retry without PRF so registration still succeeds.
      try {
        created = (await create(baseCreateReq)) as unknown as Json | null;
      } catch (retryErr) {
        return { ok: false, message: isCancelledErr(retryErr) ? 'The passkey prompt was cancelled.' : 'Could not add a passkey. Try again.' };
      }
    } else {
      return { ok: false, message: 'Could not add a passkey. Try again.' };
    }
  }
  if (!created) return { ok: false, message: 'The passkey prompt was cancelled.' };
  const credentialId = typeof created.rawId === 'string' ? created.rawId : String(created.id ?? '');

  let vaultSlot = false;
  let nextRecord: import('../crypto/shared/keyVault.js').VaultRecord | undefined;
  let prfMissing = false;
  if (vault) {
    // PRF is optional for registration. A provider that returns no PRF, or a PRF result this phone
    // cannot read, must not stop the new passkey from being saved on the server.
    // Do not open a second passkey prompt here: that second sheet is what switches providers.
    let prfOutput: Uint8Array | null = null;
    try { prfOutput = prfResultOf(created); } catch { prfOutput = null; }
    if (!prfOutput) prfMissing = true;
    if (prfOutput) {
      try {
        nextRecord = await Vault.addPrfSlot(vault.record, { dek: vault.dek, payload: vault.payload, prfOutput, credentialId, prfSalt, rpId: PASSKEY_RP_ID, accountId: vault.accountId });
        if (!opts.deferSave) await api.saveVault(nextRecord, vault.vaultVersion);
        vaultSlot = true;
      } catch {
        nextRecord = undefined;
        vaultSlot = false;
        prfMissing = true;
      } finally { Vault.wipe(prfOutput); }
    }
  }
  let oneTap = false;
  let verifyErr: unknown = null;
  try {
    await api.passkeyRegisterVerify(options.challengeId, credentialForServer(created, 'create'));
    oneTap = true;
  } catch (e) { oneTap = false; verifyErr = e; }
  if (!oneTap && !vaultSlot) {
    if (verifyErr instanceof ApiError && (verifyErr.code === 'step_up_required' || verifyErr.code === 'rate_limited' || verifyErr.code === 'account_session_required')) {
      return { ok: false, message: plain(verifyErr.code) };
    }
    return { ok: false, message: 'Could not add a passkey. Try again.' };
  }
  return { ok: true, vaultSlot, oneTap, record: nextRecord, prfMissing };
}
