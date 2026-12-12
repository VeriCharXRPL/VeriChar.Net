'use strict';

/**
 * Mandatory GPS / photo-metadata consent and PRIVATE location evidence for delivery proofs
 * (vendor) and delivery confirmations (charity receipt), December 2026.
 *
 * Each submission must carry:
 *   location: {
 *     consent: { granted: true, version: 'verichar/location-photo-consent/v1', acceptedAt: ISO },
 *     gps: { latitude, longitude, accuracyMeters, capturedAt: ISO },
 *     photoMetadataSha256: 64 hex   (SHA-256 of the photo's metadata block, hashed on the device)
 *   }
 * Missing or false consent, a wrong consent version, or missing / out-of-range GPS or photo
 * metadata is refused with 400 and a plain-language message.
 *
 * Privacy: the coordinates, accuracy, capture time and photo-metadata hash are sealed with
 * AES-256-GCM under the deployment's APPLICATION_DATA_KEY before they are stored, in their own
 * table (migration 014), NEVER inside the proof bundle, a signed statement, an audit memo, or
 * the XRP Ledger, and no public, charity, donor, need, or shelter serializer reads them. Only the
 * consent version and time are kept readable, as the consent record. Without the data key the
 * submission fails closed (503 location_privacy_unavailable) rather than storing plaintext.
 * Domestic-violence shelters (area-only charities) are protected the same way: nothing here can
 * reveal a delivery location.
 */

const { randomUUID } = require('node:crypto');
const { encryptPrivateData, decryptPrivateData, getApplicationDataKey } = require('./applicationData');

const CONSENT_VERSION = 'verichar/location-photo-consent/v1';
const ROLES = Object.freeze(['vendor', 'charity']);
const MAX_CAPTURE_AGE_MS = 30 * 86_400_000;
const MAX_FUTURE_SKEW_MS = 5 * 60_000;
const MAX_ACCURACY_METERS = 10_000;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const HEX64 = /^[0-9a-f]{64}$/;

const MESSAGES = Object.freeze({
  location_consent_required: 'Explicit consent to record GPS location and photo metadata is required (consent.granted = true, current consent version).',
  gps_required: 'GPS location is required: latitude, longitude, accuracyMeters and capturedAt (ISO time) from this device.',
  photo_metadata_required: 'The photo metadata fingerprint (photoMetadataSha256, 64 hex) is required.',
  location_invalid: 'The location field must be an object with consent, gps and photoMetadataSha256 only.',
});

class LocationEvidenceError extends Error {
  constructor(code) {
    super(MESSAGES[code] || code);
    this.code = code;
  }
}

const exact = (o, keys) => o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).every((k) => keys.includes(k));
function isoTime(v, nowMs) {
  if (typeof v !== 'string' || !ISO_RE.test(v)) return null;
  const t = Date.parse(v);
  if (!Number.isFinite(t) || t > nowMs + MAX_FUTURE_SKEW_MS || t < nowMs - MAX_CAPTURE_AGE_MS) return null;
  return new Date(t).toISOString();
}

/**
 * Validate a submission's location block. Throws LocationEvidenceError (400) or returns the
 * normalized { consent, evidence } (evidence is what gets sealed).
 */
function parseLocationEvidence(location, { nowMs = Date.now() } = {}) {
  if (location === undefined || location === null) throw new LocationEvidenceError('location_consent_required');
  if (!exact(location, ['consent', 'gps', 'photoMetadataSha256'])) throw new LocationEvidenceError('location_invalid');
  const c = location.consent;
  if (!exact(c, ['granted', 'version', 'acceptedAt']) || c.granted !== true || c.version !== CONSENT_VERSION) {
    throw new LocationEvidenceError('location_consent_required');
  }
  const acceptedAt = isoTime(c.acceptedAt, nowMs);
  if (!acceptedAt) throw new LocationEvidenceError('location_consent_required');
  const g = location.gps;
  if (!exact(g, ['latitude', 'longitude', 'accuracyMeters', 'capturedAt'])) throw new LocationEvidenceError('gps_required');
  const num = (v, lo, hi) => typeof v === 'number' && Number.isFinite(v) && v >= lo && v <= hi;
  if (!num(g.latitude, -90, 90) || !num(g.longitude, -180, 180) || !num(g.accuracyMeters, 0, MAX_ACCURACY_METERS) || g.accuracyMeters === 0) {
    throw new LocationEvidenceError('gps_required');
  }
  const capturedAt = isoTime(g.capturedAt, nowMs);
  if (!capturedAt) throw new LocationEvidenceError('gps_required');
  const photo = typeof location.photoMetadataSha256 === 'string' ? location.photoMetadataSha256.toLowerCase() : '';
  if (!HEX64.test(photo)) throw new LocationEvidenceError('photo_metadata_required');
  return {
    consent: { version: CONSENT_VERSION, acceptedAt },
    evidence: {
      latitude: g.latitude, longitude: g.longitude, accuracyMeters: g.accuracyMeters, capturedAt, photoMetadataSha256: photo,
    },
  };
}

/** The private record to store: consent readable, everything else sealed. Throws if no key. */
function sealLocationEvidence(parsed, { role, proofId, signatureRequestId = null, dataKey, nowMs = Date.now() }) {
  if (!ROLES.includes(role)) throw new Error('invalid location role');
  const key = getApplicationDataKey(dataKey);
  const sealed = encryptPrivateData({ role, proofId, ...parsed.evidence }, key);
  return {
    id: randomUUID(),
    proofId,
    signatureRequestId,
    role,
    consentVersion: parsed.consent.version,
    consentAcceptedAt: parsed.consent.acceptedAt,
    sealed: { data: sealed.data.toString('base64'), nonce: sealed.nonce.toString('base64'), authTag: sealed.authTag.toString('base64') },
    recordedAt: new Date(nowMs).toISOString(),
  };
}

/** For an authorized internal reader only (incident review); never wired to a public route. */
function openLocationEvidence(record, dataKey) {
  return decryptPrivateData({
    private_data: Buffer.from(record.sealed.data, 'base64'),
    private_nonce: Buffer.from(record.sealed.nonce, 'base64'),
    private_auth_tag: Buffer.from(record.sealed.authTag, 'base64'),
  }, getApplicationDataKey(dataKey));
}

module.exports = {
  CONSENT_VERSION, MESSAGES, LocationEvidenceError, parseLocationEvidence, sealLocationEvidence, openLocationEvidence,
};
