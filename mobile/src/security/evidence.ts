/**
 * Hash-only evidence on the phone (UI spec 2.1 B1/B2, 3.4). The file is read, hashed with SHA-256 and DELETED in a
 * finally block, whatever happens. Only {kind, sha256} leaves this module. No gallery save, no EXIF, no thumbnail,
 * no file name. GPS is read only after consent, foreground only, and is never shown or stored.
 */
import { CONSENT_VERSION, hashPhotoMetadata, sha256Hex, ProofError, type EvidenceCommitment, type EvidenceKind, type GpsFix } from './proofHash.ts';

export interface CaptureFile { uri: string; type?: string; size?: number; width?: number; height?: number; lastModified?: number }
export interface FileIO { readBytes(uri: string): Promise<Uint8Array>; remove(uri: string): void | Promise<void> }

export const MAX_EVIDENCE = 16;
export const INVOICE_KINDS = ['invoice'] as const;
export const DELIVERY_KINDS = ['receipt', 'photo', 'carrier_tracking', 'signed_delivery_note'] as const;

/** Hash a picked / captured file, then delete it. Returns only the commitment. */
export async function hashFileThenDelete(io: FileIO, file: CaptureFile, kind: EvidenceKind): Promise<EvidenceCommitment> {
  let bytes: Uint8Array | null = null;
  try {
    bytes = await io.readBytes(file.uri);
    return Object.freeze({ kind, sha256: await sha256Hex(bytes) });
  } finally {
    if (bytes) bytes.fill(0);
    try { await io.remove(file.uri); } catch { /* already gone */ }
  }
}

/**
 * Live photo for the drop-off / receipt check: file hash + photoMetadataSha256 over the web's metadata shape
 * ({v:1,fileSha256,type,size,lastModified,width,height}), then delete. EXIF is never requested (exif:false).
 */
export async function hashLivePhotoThenDelete(io: FileIO, file: CaptureFile): Promise<{ commitment: EvidenceCommitment; photoMetadataSha256: string }> {
  const commitment = await hashFileThenDelete(io, file, 'photo');
  const photoMetadataSha256 = await hashPhotoMetadata({ v: 1, fileSha256: commitment.sha256, type: file.type ?? 'image/jpeg', size: file.size ?? 0, lastModified: file.lastModified ?? 0, width: file.width ?? 0, height: file.height ?? 0 });
  return { commitment, photoMetadataSha256 };
}

/** Evidence rule from deliveryConfirmation.js / vendorVerification.js: one invoice + one delivery record, max 16. */
export function evidenceProblem(items: readonly EvidenceCommitment[]): string | null {
  if (!items.length) return 'Add the invoice and one delivery record.';
  if (items.length > MAX_EVIDENCE) return 'Up to 16 files.';
  if (!items.some((i) => i.kind === 'invoice')) return 'Add the invoice (required).';
  if (!items.some((i) => (DELIVERY_KINDS as readonly string[]).includes(i.kind))) return 'Add one delivery record (receipt, photo, tracking or signed note).';
  return null;
}

/** Normalise an expo-location reading to exactly what the API accepts; reject bad accuracy. */
export function toGpsFix(p: { coords: { latitude: number; longitude: number; accuracy: number | null }; timestamp: number }): GpsFix {
  const acc = p.coords.accuracy;
  if (acc === null || !(acc > 0) || acc > 10_000) throw new ProofError('gps_required');
  return { latitude: p.coords.latitude, longitude: p.coords.longitude, accuracyMeters: Math.round(acc * 10) / 10, capturedAt: new Date(p.timestamp).toISOString().replace(/\.\d{3}Z$/, 'Z') };
}

/** Same wording as the web hubs (vendor.html:420, charity.html:1489); the phone deletes the photo right after hashing. */
export const CONSENT_TEXT = {
  vendor: { title: 'I agree to share my live location (GPS) and the delivery photo’s details to verify this delivery.', note: 'Required. The photo is deleted from this phone right after it is checked. Your live location and the photo’s details go with your proof encrypted and kept private: never shown to donors, the public, or on shelter pages.' },
  charity: { title: 'I agree to share my location and photo details to check this delivery.', note: 'Required. The photo is deleted from this phone right after it is checked. They are encrypted and kept private: never shown on your public page, to donors, or on shelter pages.' },
} as const;
export { CONSENT_VERSION };
