/**
 * Server-verified passkeys on the phone. Uses react-native-passkeys, which follows
 * navigator.credentials get/create. The rpId comes from the server options and must be verichar.net.
 * Only the standard assertion / attestation fields are sent. Extension results stay on the device.
 */
import { Platform } from 'react-native';
import Constants from 'expo-constants';
import { create as nativeCreate, get as nativeGet, isSupported } from 'react-native-passkeys';
import { ApiError, type ApiClient, type SecurityStatus } from '../api/client.ts';
import { plain } from '../ui/copy.ts';
import Vault from '../crypto/shared/keyVault.js';
import { duringCredentialPrompt } from './credentialOperation.ts';

type Json = Record<string, unknown>;

// The build embeds APP_VARIANT in the Expo config. Only preview builds show passkey diagnostics.
const nativePromptDiagnostics = new WeakMap<object, string>();
const PASSKEY_DOM_ERRORS = [
  'Abort', 'Constraint', 'DataClone', 'Data', 'Encoding', 'HierarchyRequest', 'InUseAttribute', 'IndexSize',
  'InvalidAccess', 'InvalidCharacter', 'InvalidModification', 'InvalidNodeType', 'InvalidState', 'Namespace',
  'Network', 'NoModificationAllowed', 'NotAllowed', 'NotFound', 'NotReadable', 'NotSupported', 'Operation',
  'ReadOnly', 'Security', 'Syntax', 'Timeout', 'TransactionInactive', 'TypeMismatch', 'Unknown', 'Version',
  'WrongDocument',
];
const PASSKEY_ERROR_NAMES = new Set([
  'Error', 'DOMException', 'TypeError', 'RangeError', 'CodedError', 'CodedException',
  ...PASSKEY_DOM_ERRORS.map((n) => n + 'Error'),
  'UserCancelledException', 'NotConfiguredException', 'PendingPasskeyRequestException', 'NotSupportedException',
  'BiometricException', 'InvalidChallengeException', 'MissingUserIdException', 'InvalidUserIdException',
  'PasskeyRequestFailedException', 'PasskeyAuthorizationFailedException', 'InvalidPRFInputException',
  'UnknownException', 'InvalidLargeBlobWriteInputException',
]);
const PASSKEY_ERROR_CODES = new Set([
  'Passkey Get', 'Passkey Create', 'ERR_USER_CANCELLED', 'UserCancelled', 'ERR_UNKNOWN', 'ERR_UNEXPECTED', 'ERR_NOT_SUPPORTED',
]);
const ANDROID_PASSKEY_REASONS = new Map([
  ['UserCancelled', 'UserCancelledException'], ['Interrupted', 'InterruptedError'],
  ['NotConfigured', 'NotConfiguredException'], ['UnknownError', 'UnknownError'],
  ['NotSupported', 'NotSupportedError'], ['NoCredentials', 'NoCredentialsError'],
]);

function isPreviewBuild(): boolean {
  try { return Constants?.expoConfig?.extra?.variant === 'preview'; } catch { return false; }
}

/** Only recognized identifiers are returned, never the error message, tokens or PRF output. */
function previewPasskeyDetail(e: unknown): string {
  if (!isPreviewBuild()) return '';
  try {
    const err = e && typeof e === 'object' ? e as { name?: unknown; code?: unknown; message?: unknown } : {};
    let name = typeof err.name === 'string' && PASSKEY_ERROR_NAMES.has(err.name) ? err.name : 'Error';
    const code = typeof err.code === 'string'
      ? (PASSKEY_ERROR_CODES.has(err.code) || PASSKEY_ERROR_NAMES.has(err.code) ? err.code : 'Unknown')
      : typeof err.code === 'number' && Number.isSafeInteger(err.code) && err.code >= 0 && err.code <= 9999 ? String(err.code) : '';
    // Android uses one code for every failure; the library puts the exception type before the message text.
    if ((err.code === 'Passkey Get' || err.code === 'Passkey Create') && typeof err.message === 'string') {
      const message = err.message;
      const fixed = ANDROID_PASSKEY_REASONS.get(message);
      if (fixed) name = fixed;
      else if (message.startsWith('DomError: ')) {
        const type = message.slice('DomError: '.length).split(' - ', 1)[0]!;
        if (PASSKEY_DOM_ERRORS.includes(type)) name = type + 'Error';
        else if (type.endsWith('Error') && PASSKEY_DOM_ERRORS.includes(type.slice(0, -5))) name = type;
      }
    }
    return code ? ' (Code: ' + name + ' / ' + code + ')' : ' (Code: ' + name + ')';
  } catch {
    return ' (Code: Error)';
  }
}

async function trackPrompt<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await duringCredentialPrompt(call);
  } catch (e) {
    const detail = previewPasskeyDetail(e);
    if (detail) {
      if ((typeof e === 'object' && e !== null) || typeof e === 'function') nativePromptDiagnostics.set(e as object, detail);
    }
    throw e;
  }
}

export function promptDiagnostic(e: unknown): string {
  if (!isPreviewBuild() || e === null || (typeof e !== 'object' && typeof e !== 'function')) return '';
  return nativePromptDiagnostics.get(e as object) ?? '';
}

export function appendPasskeyDiagnostic(message: string, result: { diagnostic?: string }): string {
  return result.diagnostic ? message + result.diagnostic : message;
}

const create: typeof nativeCreate = (...args) => trackPrompt(() => nativeCreate(...args));
const get: typeof nativeGet = (...args) => trackPrompt(() => nativeGet(...args));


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

export type PasskeySignInResult =
  | { ok: true; token: string; expiresAt: string; status: SecurityStatus }
  | { ok: false; cancelled?: boolean; message: string };

/**
 * Signed-out one-tap passkey sign-in (discoverable credential, usernameless).
 * Creates a full, device-bound session on the server in one prompt.
 * Never throws on cancel, missing passkey, offline, or 5xx: returns { ok: false, message } so the screen can fall back cleanly.
 */
export async function signInWithPasskey(api: ApiClient): Promise<PasskeySignInResult> {
  if (!passkeysSupported()) {
    return { ok: false, message: 'This phone cannot use a passkey. Open Account & Privacy Settings on the website.' };
  }
  let options;
  try {
    options = await api.passkeySignInOptions();
  } catch (e) {
    if (e instanceof ApiError) return { ok: false, message: plain(e.code) };
    return { ok: false, message: 'Could not confirm with your passkey.' };
  }
  const pk = options.publicKey;
  if (!pk || pk.rpId !== PASSKEY_RP_ID) return { ok: false, message: 'Could not confirm with your passkey.' };
  let got;
  try {
    got = await get({
      challenge: pk.challenge,
      rpId: PASSKEY_RP_ID,
      timeout: pk.timeout,
      userVerification: 'required',
    });
  } catch (e) {
    const text = e && typeof e === 'object'
      ? `${String((e as { code?: unknown }).code ?? '')} ${String((e as { message?: unknown }).message ?? '')}`
      : String(e ?? '');
    const cancelled = /cancel/i.test(text);
    const message = cancelled
      ? 'The passkey prompt was cancelled.'
      : 'Could not confirm with your passkey.';
    return { ok: false, cancelled, message: message + promptDiagnostic(e) };
  }
  if (!got) return { ok: false, cancelled: true, message: 'The passkey prompt was cancelled.' };
  try {
    const verified = await api.passkeySignInVerify(options.challengeId, credentialForServer(got as unknown as Json, 'get'));
    if (!verified || !verified.signedIn || !verified.token || !verified.expiresAt) {
      return { ok: false, message: 'Could not confirm with your passkey.' };
    }
    return { ok: true, token: verified.token, expiresAt: verified.expiresAt, status: verified };
  } catch (e) {
    if (e instanceof ApiError) {
      if (e.code === 'passkey_signin_failed') return { ok: false, message: 'Could not confirm with your passkey.' };
      return { ok: false, message: plain(e.code) };
    }
    return { ok: false, message: 'Could not confirm with your passkey.' };
  }
}

export async function stepUpWithPasskey(api: ApiClient, grant?: import('../api/client.ts').StepUpGrant): Promise<{ ok: true } | { ok: false; message: string }> {
  if (!passkeysSupported()) return { ok: false, message: 'This phone cannot use a passkey. Open Account & Privacy Settings on the website.' };
  const options = await (grant ? api.passkeyStepUpOptions(grant) : api.passkeyStepUpOptions());
  const pk = options.publicKey;
  if (pk.rpId !== PASSKEY_RP_ID) return { ok: false, message: 'Could not confirm with your passkey.' };
  const got = await get({
    challenge: pk.challenge,
    rpId: PASSKEY_RP_ID,
    timeout: pk.timeout,
    userVerification: 'required',
    allowCredentials: pk.allowCredentials,
  });
  if (!got) return { ok: false, message: 'The passkey prompt was cancelled. Account & Security is still locked.' };
  const verified = await api.passkeyStepUpVerify(options.challengeId, credentialForServer(got as unknown as Json, 'get'), false, grant);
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
  const message = /cancel/i.test(text)
    ? 'The passkey prompt was cancelled. Account & Security is still locked.'
    : 'Could not confirm with your passkey.';
  return message + promptDiagnostic(e);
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
  | { ok: false; reason: 'no_passkey_in_vault' | 'unsupported' | 'cancelled' | 'failed'; diagnostic?: string };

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
  } catch (e) {
    const diagnostic = promptDiagnostic(e);
    return diagnostic ? { ok: false, reason: 'cancelled', diagnostic } : { ok: false, reason: 'cancelled' };
  }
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
  | { ok: false; reason: 'no_server_passkey' | 'no_passkey_in_vault' | 'unsupported' | 'cancelled' | 'failed'; diagnostic?: string };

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
  grant?: import('../api/client.ts').StepUpGrant,
): Promise<PasskeyOneTapResult> {
  const slots = vaultPasskeySlots(record);
  if (!slots.length) return { ok: false, reason: 'no_passkey_in_vault' };
  if (!passkeysSupported()) return { ok: false, reason: 'unsupported' };
  let options: Awaited<ReturnType<ApiClient['passkeyStepUpOptions']>>;
  try {
    options = await (grant ? api.passkeyStepUpOptions(grant) : api.passkeyStepUpOptions());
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
  } catch (e) {
    const diagnostic = promptDiagnostic(e);
    return diagnostic ? { ok: false, reason: 'cancelled', diagnostic } : { ok: false, reason: 'cancelled' };
  }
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
    const verified = await api.passkeyStepUpVerify(options.challengeId, credentialForServer(got, 'get'), false, grant);
    steppedUp = Boolean(verified.steppedUp);
  } catch { steppedUp = false; }
  return { ok: true, payload: opened.payload, dek: opened.dek, steppedUp };
}

type MobileVaultRecord = import('../crypto/shared/keyVault.js').VaultRecord;
type MobileVault = { vault: MobileVaultRecord; vaultVersion: number; opened?: { payload: import('../crypto/shared/keyVault.js').VaultPayload; dek: Uint8Array } };

export function isProtectedVault(e: unknown): boolean {
  return e instanceof ApiError && e.status === 403 && e.code === 'step_up_required'
    && Boolean((e.body as Json | null)?.vaultUnlock);
}

/** One user-verified passkey prompt retrieves the withheld vault and, when requested, unlocks it. */
export async function fetchProtectedVault(
  api: ApiClient,
  refused: unknown,
  accountId: string,
  decrypt = true,
  grant: import('../api/client.ts').StepUpGrant | null = { action: 'vault_open' },
): Promise<{ ok: true; value: MobileVault } | { ok: false; reason: 'cancelled' | 'failed' | 'unsupported'; diagnostic?: string; message: string }> {
  if (!isProtectedVault(refused)) throw refused;
  if (!passkeysSupported()) return { ok: false, reason: 'unsupported', message: 'This phone cannot use a passkey. Open Account & Privacy Settings on the website.' };
  const metadata = (refused as ApiError).body as { vaultUnlock: MobileVaultRecord };
  const options = await (grant ? api.passkeyStepUpOptions(grant) : api.passkeyStepUpOptions());
  const pk = options.publicKey;
  if (pk.rpId !== PASSKEY_RP_ID) return { ok: false, reason: 'failed', message: 'Could not confirm with your passkey.' };
  const allowed = new Set((pk.allowCredentials ?? []).map((c) => c.id));
  const slots = decrypt ? vaultPasskeySlots(metadata.vaultUnlock).filter((s) => allowed.has(s.credentialId!)) : [];
  const evalByCredential: Record<string, { first: string }> = {};
  for (const s of slots) evalByCredential[s.credentialId!] = { first: s.prfSalt! };
  const combined = slots.length > 0;
  let got: Json | null;
  try {
    got = (await get({
      challenge: pk.challenge,
      rpId: PASSKEY_RP_ID,
      timeout: pk.timeout,
      userVerification: 'required',
      allowCredentials: combined
        ? (pk.allowCredentials ?? []).filter((c) => slots.some((s) => s.credentialId === c.id))
        : pk.allowCredentials,
      ...(combined ? { extensions: { prf: { evalByCredential } } } : {}),
    })) as unknown as Json | null;
  } catch (e) {
    return { ok: false, reason: 'cancelled', diagnostic: promptDiagnostic(e), message: 'The passkey prompt was cancelled. Try again, or use your Vault Recovery Kit.' };
  }
  if (!got) return { ok: false, reason: 'cancelled', message: 'The passkey prompt was cancelled. Try again, or use your Vault Recovery Kit.' };
  if (!userVerified(got)) return { ok: false, reason: 'failed', message: 'Could not confirm with your passkey.' };
  const prfOutput = combined ? prfResultOf(got) : null;
  if (combined && !prfOutput) return { ok: false, reason: 'unsupported', message: 'Could not confirm with your passkey.' };
  try {
    const verified = await api.passkeyStepUpVerify(options.challengeId, credentialForServer(got, 'get'), true, grant ?? undefined);
    if (!verified.steppedUp || !verified.vault) return { ok: false, reason: 'failed', message: 'Could not confirm with your passkey.' };
    const value: MobileVault = { vault: verified.vault, vaultVersion: verified.vaultVersion! };
    if (prfOutput) {
      const credentialId = typeof got.rawId === 'string' ? got.rawId : String(got.id ?? '');
      try { value.opened = await Vault.unlockWithPrf(verified.vault, { prfOutput, credentialId, accountId }); }
      catch { return { ok: false, reason: 'failed', message: 'That passkey could not unlock your vault. Use your Vault Recovery Kit instead.' }; }
    }
    return { ok: true, value };
  } finally { if (prfOutput) Vault.wipe(prfOutput); }
}

export type PasskeyAlreadyRegistered = {
  ok: false;
  alreadyRegistered: true;
  message: string;
  credentialIds: string[];
  record?: import('../crypto/shared/keyVault.js').VaultRecord;
  code?: undefined;
};

export type PasskeyAdded =
  | { ok: true; vaultSlot: boolean; oneTap: boolean; record?: import('../crypto/shared/keyVault.js').VaultRecord; prfMissing?: boolean; alreadyRegistered?: undefined }
  | { ok: false; message: string; code?: string; alreadyRegistered?: undefined }
  | PasskeyAlreadyRegistered;

/**
 * The phone reported an existing passkey. That is not a registration: read this account's passkey list from the
 * server again, and continue only if one of the same credentials is still there.
 */
export async function confirmAlreadyRegisteredPasskey(
  api: ApiClient,
  existing: PasskeyAlreadyRegistered,
  accountId: string,
): Promise<{ vaultSlot: boolean } | null> {
  try {
    const transient = (e: unknown): boolean => {
      if (e instanceof ApiError) return e.status >= 500 || e.status === 408;
      const name = e && typeof e === 'object' ? (e as { name?: unknown }).name : undefined;
      return name === 'TypeError' || name === 'AbortError' || name === 'TimeoutError';
    };
    const readSecurity = async () => {
      try { return await api.getSecurity(); }
      catch (e) {
        if (!transient(e)) throw e;
        return await api.getSecurity();
      }
    };
    let serverIds: string[];
    try {
      const sec = await readSecurity() as SecurityStatus & { webauthn?: { credentials?: { credentialId: string }[] } };
      if (!sec || sec.account?.id !== accountId || !Array.isArray(sec.webauthn?.credentials)) return null;
      serverIds = sec.webauthn.credentials.map((c) => c.credentialId);
    } catch (e) {
      // The settings check may lapse while the phone's prompt is open. The step-up options still list this
      // signed-in account's server-verified passkeys.
      if (!(e instanceof ApiError) || (e.code !== 'step_up_required' && e.code !== 'passkey_step_up_required')) return null;
      const before = await api.getSession();
      if (before.account?.id !== accountId) return null;
      const options = await api.passkeyStepUpOptions();
      const after = await api.getSession();
      if (after.account?.id !== accountId || !Array.isArray(options.publicKey?.allowCredentials)) return null;
      serverIds = options.publicKey.allowCredentials.map((c) => c.id);
    }
    const confirmed = new Set(serverIds.filter((id) => typeof id === 'string' && id.length > 0 && existing.credentialIds.includes(id)));
    if (!confirmed.size) return null;
    const vaultSlot = Boolean(existing.record?.slots.some((s: { kind: string; credentialId?: string }) =>
      s.kind === 'webauthn_prf' && typeof s.credentialId === 'string' && confirmed.has(s.credentialId)));
    return { vaultSlot };
  } catch {
    return null;
  }
}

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
    if (e instanceof ApiError) return { ok: false, code: e.code, message: plain(e.code) === 'Something went wrong. Nothing was sent. Try again.' ? 'Could not add a passkey. Try again.' : plain(e.code) };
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
    if ((err.code === 'Passkey Create' || err.code === 'Passkey Get') && typeof err.message === 'string') {
      return err.message === 'UserCancelled' || /^DomError: (?:NotAllowedError|AbortError|NotAllowed|Abort) - /.test(err.message);
    }
    return false;
  };
  // Android Credential Manager reports "this account already has a passkey on this phone" as InvalidStateError
  // when the server's excludeCredentials lists a passkey the provider already holds.
  const isAlreadyPresentErr = (e: unknown): boolean => {
    if (!e || typeof e !== 'object') return false;
    const err = e as { message?: unknown; name?: unknown };
    if (err.name === 'InvalidStateError') return true;
    return typeof err.message === 'string' && (/^DomError: InvalidState(?:Error)? - /.test(err.message) || err.message === 'InvalidStateError');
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
  const existingIds = Array.isArray(pk.excludeCredentials)
    ? pk.excludeCredentials.map((c) => c.id).filter((id) => typeof id === 'string' && id.length > 0)
    : [];
  const isNoCredentialErr = (e: unknown): boolean => {
    if (!e || typeof e !== 'object') return false;
    const err = e as { message?: unknown };
    return typeof err.message === 'string' && (err.message === 'NoCredentials' || /^DomError: NotFound(?:Error)? - /.test(err.message));
  };
  /**
   * One passkey serves both roles. When this account already has a server passkey and the vault is open,
   * reuse that passkey: one get() with the PRF extension derives the vault slot for it. Google Password
   * Manager keeps one passkey per account on verichar.net, so a second create() collides with it.
   * Returns null when none of the existing passkeys is on this phone, so a new one can be created.
   */
  const reuseExistingPasskey = async (ids: string[] | null): Promise<PasskeyAdded | null> => {
    if (!vault) return null;
    const evalByCredential: Record<string, { first: string }> = {};
    for (const id of ids ?? []) evalByCredential[id] = { first: prfSalt };
    let got: Json | null;
    try {
      got = (await get({
        challenge: pk.challenge,
        rpId: pk.rp?.id || PASSKEY_RP_ID,
        timeout: pk.timeout,
        userVerification: 'required',
        ...(ids ? { allowCredentials: ids.map((id) => ({ type: 'public-key' as const, id })) } : {}),
        extensions: ids ? { prf: { evalByCredential } } : { prf: { eval: { first: prfSalt } } },
      })) as unknown as Json | null;
    } catch (e) {
      if (ids && isNoCredentialErr(e)) return null;
      if (ids && !isCancelledErr(e)) {
        // The existing passkey could not be used here. Let the caller confirm it with the server, as before.
        return {
          ok: false,
          alreadyRegistered: true,
          message: 'Could not add a passkey. Try again.',
          credentialIds: ids,
          ...(vault ? { record: vault.record } : {}),
        };
      }
      const message = isCancelledErr(e) || (e && typeof e === 'object' && (e as { message?: unknown }).message === 'UserCancelled')
        ? 'The passkey prompt was cancelled.' : 'Could not add a passkey. Try again.';
      return { ok: false, message: message + promptDiagnostic(e) };
    }
    if (!got) return { ok: false, message: 'The passkey prompt was cancelled.' };
    const credentialId = typeof got.rawId === 'string' ? got.rawId : String(got.id ?? '');
    if (ids && !ids.includes(credentialId)) return { ok: false, message: 'Could not add a passkey. Try again.' };
    if (!ids) {
      // Discoverable lookup: only a passkey of this same account may be reused.
      const handle = (got.response as Json | undefined)?.userHandle;
      if (typeof handle !== 'string' || !handle || handle !== pk.user?.id) return { ok: false, message: 'Could not add a passkey. Try again.' };
    }
    if (!userVerified(got)) return { ok: false, message: 'Could not add a passkey. Try again.' };
    let prfOutput: Uint8Array | null = null;
    try { prfOutput = prfResultOf(got); } catch { prfOutput = null; }
    if (!prfOutput) return { ok: true, vaultSlot: false, oneTap: true, prfMissing: true };
    try {
      const nextRecord = await Vault.addPrfSlot(vault.record, { dek: vault.dek, payload: vault.payload, prfOutput, credentialId, prfSalt, rpId: PASSKEY_RP_ID, accountId: vault.accountId });
      if (!opts.deferSave) await api.saveVault(nextRecord, vault.vaultVersion);
      return { ok: true, vaultSlot: true, oneTap: true, record: nextRecord, prfMissing: false };
    } catch {
      return { ok: true, vaultSlot: false, oneTap: true, prfMissing: true };
    } finally { Vault.wipe(prfOutput); }
  };
  if (vault && existingIds.length > 0) {
    const reused = await reuseExistingPasskey(existingIds);
    if (reused) return reused;
  }
  // One passkey prompt per tap. A failed prompt is never retried automatically.
  let created: Json | null;
  try {
    created = (await create(vault ? { ...baseCreateReq, extensions: { prf: { eval: { first: prfSalt } } } } : baseCreateReq)) as unknown as Json | null;
  } catch (e) {
    if (isAlreadyPresentErr(e) && Array.isArray(pk.excludeCredentials) && pk.excludeCredentials.length > 0) {
      // The phone holds an existing passkey. Nothing new was registered; the caller confirms it with the server.
      return {
        ok: false,
        alreadyRegistered: true,
        message: 'Could not add a passkey. Try again.',
        credentialIds: pk.excludeCredentials.map((c) => c.id),
        ...(vault ? { record: vault.record } : {}),
      };
    }
    const message = isCancelledErr(e) ? 'The passkey prompt was cancelled.' : 'Could not add a passkey. Try again.';
    return { ok: false, message: message + promptDiagnostic(e) };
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
  // "Passkey added" only when the server verified and stored the new passkey. A vault PRF slot alone is not that.
  if (!oneTap) {
    if (verifyErr instanceof ApiError && (verifyErr.code === 'step_up_required' || verifyErr.code === 'passkey_step_up_required' || verifyErr.code === 'rate_limited' || verifyErr.code === 'account_session_required')) {
      return { ok: false, code: verifyErr.code, message: plain(verifyErr.code) };
    }
    return { ok: false, message: 'Could not add a passkey. Try again.' };
  }
  return { ok: true, vaultSlot, oneTap, record: nextRecord, prfMissing };
}
