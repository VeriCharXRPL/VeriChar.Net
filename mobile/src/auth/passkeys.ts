/**
 * Server-verified passkeys on the phone. Uses react-native-passkeys, which follows
 * navigator.credentials get/create. The rpId comes from the server options and must be verichar.net.
 * Only the standard assertion / attestation fields are sent. Extension results stay on the device.
 */
import { create, get, isSupported } from 'react-native-passkeys';
import type { ApiClient } from '../api/client.ts';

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

export function passkeysSupported(): boolean {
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
