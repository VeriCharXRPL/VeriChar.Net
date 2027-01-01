/**
 * Hash-only delivery-proof posture (brief findings 1 and 2).
 *
 *  - Files never leave the device. The app hashes capture bytes locally (SHA-256) and keeps / sends ONLY the
 *    fingerprint: stripToCommitment() drops every other field of a capture, assertSafeOutbound() rejects raw
 *    bytes, data URIs, base64 images, EXIF-like keys and seeds in ANY outbound body.
 *  - The backend REQUIRES, for a proof or a charity confirmation, a consented GPS fix and photoMetadataSha256
 *    (deliveryLocation.js). That ONE block is the only place coordinates may appear, only in the exact shape the
 *    API accepts, only on the two routes that take it, and only with the current consent version. Everywhere
 *    else GPS is rejected. The raw EXIF block is hashed and discarded; it is never transmitted or stored.
 */
import { SeedGuardError, assertNoSeedString, isForbiddenKeyName } from './seedGuard.ts';

export const CONSENT_VERSION = 'verichar/location-photo-consent/v1' as const;
export const EVIDENCE_KINDS = ['invoice', 'receipt', 'photo', 'carrier_tracking', 'signed_delivery_note'] as const;
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];

export type Sha256Fn = (bytes: Uint8Array) => Promise<Uint8Array | ArrayBuffer>;
let provider: Sha256Fn | undefined;
/** The app registers an expo-crypto digest at startup; tests use WebCrypto (Node 22 has it globally). */
export function setSha256Provider(fn: Sha256Fn | undefined): void { provider = fn; }

export class ProofError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = 'ProofError';
    this.code = code;
  }
}

const toHex = (buf: Uint8Array | ArrayBuffer): string => Array.from(buf instanceof Uint8Array ? buf : new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  if (!(bytes instanceof Uint8Array)) throw new ProofError('bytes_required');
  const fn: Sha256Fn | undefined = provider ?? (globalThis.crypto?.subtle
    ? (b) => globalThis.crypto.subtle.digest('SHA-256', b as BufferSource)
    : undefined);
  if (!fn) throw new ProofError('sha256_provider_missing', 'No SHA-256 provider registered.');
  return toHex(await fn(bytes));
}

export interface EvidenceCommitment { readonly kind: EvidenceKind; readonly sha256: string }
export interface RawCapture { kind: EvidenceKind; bytes: Uint8Array; [extra: string]: unknown }

/** Hash a capture and return ONLY { kind, sha256 }. Photo bytes, EXIF, GPS, file names and URIs are dropped. */
export async function stripToCommitment(capture: RawCapture): Promise<EvidenceCommitment> {
  if (!(EVIDENCE_KINDS as readonly string[]).includes(capture.kind)) throw new ProofError('evidence_kind_invalid');
  return Object.freeze({ kind: capture.kind, sha256: await sha256Hex(capture.bytes) });
}

/** Canonical JSON (sorted keys) so the same metadata always hashes the same. */
function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  const o = v as Record<string, unknown>;
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
}
/** photoMetadataSha256: hash of the capture's metadata block. The raw block is NOT retained or returned. */
export async function hashPhotoMetadata(metadata: Record<string, unknown>): Promise<string> {
  return sha256Hex(new TextEncoder().encode(canonical(metadata)));
}

export interface GpsFix { latitude: number; longitude: number; accuracyMeters: number; capturedAt: string }
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** The exact { consent, gps, photoMetadataSha256 } block the API accepts (deliveryLocation.js). */
export function buildLocationBlock(input: { consentAcceptedAt: string; gps: GpsFix; photoMetadataSha256: string }) {
  const { gps } = input;
  const num = (v: unknown, lo: number, hi: number) => typeof v === 'number' && Number.isFinite(v) && v >= lo && v <= hi;
  if (!ISO.test(input.consentAcceptedAt)) throw new ProofError('location_consent_required');
  if (!num(gps.latitude, -90, 90) || !num(gps.longitude, -180, 180) || !num(gps.accuracyMeters, 0, 10_000) || gps.accuracyMeters === 0 || !ISO.test(gps.capturedAt)) throw new ProofError('gps_required');
  if (!HEX64.test(input.photoMetadataSha256)) throw new ProofError('photo_metadata_required');
  return {
    consent: { granted: true as const, version: CONSENT_VERSION, acceptedAt: input.consentAcceptedAt },
    gps: { latitude: gps.latitude, longitude: gps.longitude, accuracyMeters: gps.accuracyMeters, capturedAt: gps.capturedAt },
    photoMetadataSha256: input.photoMetadataSha256,
  };
}

// ---------------------------------------------------------------- outbound guard

const LOCATION_ROUTES = [
  { method: 'POST', re: /^\/v1\/deliveries\/escrows\/[0-9a-f-]{36}\/proofs$/i },
  { method: 'POST', re: /^\/v1\/charity\/deliveries\/[0-9a-f-]{36}\/decision$/i },
];
const RAW_KEYS = /^(photo|image|file|bytes|base64|blob|data|uri|fileuri|exif|exifdata|metadata|rawmetadata|thumbnail|gps|geo|geolocation|location|coords|coordinates|lat|lng|lon|latitude|longitude|altitude|gpslatitude|gpslongitude|gpsaltitude|position)$/i;
const DATA_URI = /^data:/i;
const IMAGE_B64 = /^(\/9j\/|iVBORw0KGgo|R0lGOD|UklGR|AAAAIGZ0eXA|AAAAGGZ0eXA)/; // JPEG, PNG, GIF, WEBP, HEIC/MP4 headers
const MAX_STRING = 4096;
const MAX_DEPTH = 8;

function isLocationRoute(method: string, path: string): boolean {
  return LOCATION_ROUTES.some((r) => r.method === method && r.re.test(path));
}

function scan(value: unknown, path: string, depth: number, allowLocationAt: string | null, webauthnRoute = false): void {
  if (depth > MAX_DEPTH) throw new ProofError('payload_too_deep', path);
  if (value === null || value === undefined || typeof value === 'boolean' || typeof value === 'number') return;
  if (typeof value === 'string') {
    if (value.length > MAX_STRING) throw new ProofError('raw_bytes_forbidden', path);
    if (DATA_URI.test(value) || IMAGE_B64.test(value)) throw new ProofError('raw_photo_forbidden', path);
    try { assertNoSeedString(value, path); } catch (e) { if (e instanceof SeedGuardError) throw new ProofError(e.code, path); throw e; }
    return;
  }
  if (typeof value === 'object') {
    if (value instanceof Uint8Array || value instanceof ArrayBuffer || ArrayBuffer.isView(value)) throw new ProofError('raw_bytes_forbidden', path);
    if (typeof Blob !== 'undefined' && value instanceof Blob) throw new ProofError('raw_bytes_forbidden', path);
    if (Array.isArray(value)) { value.forEach((v, i) => scan(v, `${path}[${i}]`, depth + 1, null, webauthnRoute)); return; }
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const p = path ? `${path}.${k}` : k;
      // Standard WebAuthn response fields, only at credential.response on the passkey register/verify and step-up/verify routes.
      const webauthnField = webauthnRoute && path === 'credential.response' && WEBAUTHN_RESPONSE_KEYS.has(k);
      if (isForbiddenKeyName(k) && !webauthnField) throw new ProofError('forbidden_field', p);
      if (path === '' && k === 'location' && allowLocationAt === 'location') { assertLocationBlock(v); continue; }
      if (RAW_KEYS.test(k)) throw new ProofError(/gps|geo|lat|lng|lon|coord|position|location|altitude/i.test(k) ? 'gps_forbidden' : 'raw_photo_forbidden', p);
      scan(v, p, depth + 1, null, webauthnRoute);
    }
  }
}

/** The only place coordinates may travel: the exact consented block, exact keys, current consent version. */
function assertLocationBlock(v: unknown): void {
  const o = v as { consent?: Record<string, unknown>; gps?: Record<string, unknown>; photoMetadataSha256?: unknown } | null;
  const exact = (x: unknown, keys: string[]) => !!x && typeof x === 'object' && !Array.isArray(x) && Object.keys(x as object).sort().join() === [...keys].sort().join();
  if (!exact(o, ['consent', 'gps', 'photoMetadataSha256'])) throw new ProofError('location_invalid', 'location');
  if (!exact(o!.consent, ['granted', 'version', 'acceptedAt']) || o!.consent!.granted !== true || o!.consent!.version !== CONSENT_VERSION) throw new ProofError('location_consent_required', 'location.consent');
  if (!exact(o!.gps, ['latitude', 'longitude', 'accuracyMeters', 'capturedAt'])) throw new ProofError('gps_required', 'location.gps');
  if (typeof o!.photoMetadataSha256 !== 'string' || !HEX64.test(o!.photoMetadataSha256)) throw new ProofError('photo_metadata_required', 'location.photoMetadataSha256');
}

/** Throws ProofError unless the body is safe to send to `method path`. Call on EVERY outbound JSON body. */
const WEBAUTHN_ROUTES = /^\/v1\/account\/security\/webauthn\/(register|step-up|signin)\/verify$/i;
const WEBAUTHN_RESPONSE_KEYS = new Set(['attestationObject', 'clientDataJSON', 'authenticatorData', 'signature', 'userHandle']);

export function assertSafeOutbound(method: string, path: string, body: unknown): void {
  if (body === undefined) return;
  const m = method.toUpperCase();
  scan(body, '', 0, isLocationRoute(m, path) ? 'location' : null, m === 'POST' && WEBAUTHN_ROUTES.test(path));
}
