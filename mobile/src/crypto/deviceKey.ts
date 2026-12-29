/**
 * Device-bound P-256 keypair for Companion DPoP-style session proof-of-possession.
 *
 * - Generates an ECDSA P-256 keypair via Web Crypto (crypto.subtle, installed by
 *   react-native-quick-crypto on Hermes and native in Node 22).
 * - Persists the key material only inside hardware-backed device-only storage
 *   (Android Keystore / iOS Keychain, WHEN_UNLOCKED_THIS_DEVICE_ONLY, never synced or backed up).
 * - Imports the runtime signing handle with extractable: false so nothing outside this module
 *   can read private key material. Only the public JWK and per-request ES256 signatures leave.
 * - A future dedicated StrongBox / Secure Enclave native signing module can replace DeviceKeyStore
 *   without changing any caller.
 */

export interface DeviceKeyStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface PublicEcJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

export interface DeviceProofInput {
  method: string;
  path: string;
  /** API origin (scheme + host) the request goes to; htu is this origin plus the path (RFC 9449 section 4.2). */
  apiOrigin?: string;
  accessToken?: string;
  nowMs?: number;
}

const STORAGE_KEY = 'vc.deviceKey.v1';
const DPOP_TYP = 'verichar-dpop+jwt';
const DPOP_ALG = 'ES256';

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function jsonToBase64Url(obj: unknown): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return bytesToBase64Url(new Uint8Array(digest));
}

function normalizeProofPath(rawPath: string): string {
  const p = rawPath.split('?')[0]!.split('#')[0]!;
  return p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p;
}

function proofHtu(apiOrigin: string | undefined, path: string): string {
  const p = normalizeProofPath(path);
  if (!apiOrigin) return p;
  let origin = apiOrigin;
  try { origin = new URL(apiOrigin).origin; } catch { origin = apiOrigin.replace(/\/+$/, ''); }
  return origin + p;
}

function randomJti(): string {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

interface LoadedKey {
  signingKey: CryptoKey;
  publicJwk: PublicEcJwk;
  thumbprint: string;
}

async function thumbprintOf(pub: PublicEcJwk): Promise<string> {
  return sha256Base64Url(JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y }));
}

export function createDeviceKeyManager(store: DeviceKeyStore) {
  let cached: LoadedKey | null = null;
  let pendingLoad: Promise<LoadedKey> | null = null;

  async function loadOrCreate(): Promise<LoadedKey> {
    if (cached) return cached;
    if (pendingLoad) return pendingLoad;
    pendingLoad = (async () => {
      try {
        const raw = await store.get(STORAGE_KEY);
        if (raw) {
          try {
            const parsed = JSON.parse(raw) as { v?: number; jwk?: JsonWebKey };
            const jwk = parsed?.jwk;
            if (parsed?.v === 1 && jwk?.kty === 'EC' && jwk.crv === 'P-256'
                && typeof jwk.x === 'string' && typeof jwk.y === 'string' && typeof jwk.d === 'string') {
              const signingKey = await crypto.subtle.importKey(
                'jwk',
                jwk,
                { name: 'ECDSA', namedCurve: 'P-256' },
                false, // non-exportable runtime handle
                ['sign'],
              );
              const publicJwk: PublicEcJwk = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
              cached = { signingKey, publicJwk, thumbprint: await thumbprintOf(publicJwk) };
              return cached;
            }
          } catch {
            await store.remove(STORAGE_KEY).catch(() => undefined);
          }
        }
        const pair = await crypto.subtle.generateKey(
          { name: 'ECDSA', namedCurve: 'P-256' },
          true,
          ['sign', 'verify'],
        );
        const exported = await crypto.subtle.exportKey('jwk', pair.privateKey);
        if (exported.kty !== 'EC' || exported.crv !== 'P-256' || !exported.x || !exported.y || !exported.d) {
          throw new Error('device_key_generation_failed');
        }
        await store.set(STORAGE_KEY, JSON.stringify({ v: 1, jwk: exported }));
        // Re-import as non-exportable for all subsequent runtime signing.
        const signingKey = await crypto.subtle.importKey(
          'jwk',
          exported,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['sign'],
        );
        const publicJwk: PublicEcJwk = { kty: 'EC', crv: 'P-256', x: exported.x, y: exported.y };
        cached = { signingKey, publicJwk, thumbprint: await thumbprintOf(publicJwk) };
        return cached;
      } finally {
        pendingLoad = null;
      }
    })();
    return pendingLoad;
  }

  return {
    async getPublicJwk(): Promise<PublicEcJwk> {
      const k = await loadOrCreate();
      return { ...k.publicJwk };
    },
    async getThumbprint(): Promise<string> {
      const k = await loadOrCreate();
      return k.thumbprint;
    },
    async signProof(input: DeviceProofInput): Promise<string> {
      const k = await loadOrCreate();
      const headerB64 = jsonToBase64Url({ typ: DPOP_TYP, alg: DPOP_ALG, jwk: k.publicJwk });
      const payload: Record<string, unknown> = {
        jti: randomJti(),
        htm: input.method.toUpperCase(),
        htu: proofHtu(input.apiOrigin, input.path),
        iat: Math.floor((input.nowMs ?? Date.now()) / 1000),
      };
      if (input.accessToken) payload.ath = await sha256Base64Url(input.accessToken);
      const payloadB64 = jsonToBase64Url(payload);
      const signingInput = new TextEncoder().encode(headerB64 + '.' + payloadB64);
      const sigBuf = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        k.signingKey,
        signingInput,
      );
      const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));
      return headerB64 + '.' + payloadB64 + '.' + sigB64;
    },
    async clear(): Promise<void> {
      cached = null;
      pendingLoad = null;
      await store.remove(STORAGE_KEY);
    },
  };
}
