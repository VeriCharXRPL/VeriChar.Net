'use strict';

/**
 * DPoP-style proof-of-possession verification for device-bound mobile sessions (RFC 9449 pattern).
 *
 * The Companion app stores a P-256 keypair as a device-only, OS-encrypted SecureStore blob
 * (WHEN_UNLOCKED_THIS_DEVICE_ONLY; exportable at rest and not hardware-bound yet) and signs every
 * authenticated request with a compact
 * JWS in the X-VeriChar-Device-Proof header:
 *   header:  { typ: 'verichar-dpop+jwt', alg: 'ES256', jwk: { kty: 'EC', crv: 'P-256', x, y } }
 *   payload: { jti, htm, htu, iat, ath? }
 *   sig:     ES256 (ECDSA P-256 / SHA-256, IEEE P1363 64-byte raw r||s)
 *
 * Only public keys and RFC 7638 JWK thumbprints (jkt) ever reach the server.
 */

const { createHash, createPublicKey, timingSafeEqual, verify } = require('crypto');

const DPOP_HEADER = 'x-verichar-device-proof';
const DPOP_TYP = 'verichar-dpop+jwt';
const DPOP_ALG = 'ES256';
const DPOP_MAX_SKEW_SEC = 60;
const DPOP_NONCE_TTL_MS = 150_000;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const JTI_RE = /^[A-Za-z0-9_-]{16,128}$/;

function decodeB64UrlJson(segment) {
  if (typeof segment !== 'string' || !segment || !B64URL_RE.test(segment)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function canonicalPublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  const keys = Object.keys(jwk);
  if (keys.length !== 4) return null;
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return null;
  if (!B64URL_RE.test(jwk.x) || !B64URL_RE.test(jwk.y)) return null;
  if (Buffer.from(jwk.x, 'base64url').length !== 32) return null;
  if (Buffer.from(jwk.y, 'base64url').length !== 32) return null;
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** RFC 7638 JWK thumbprint (SHA-256 base64url of canonical JSON with sorted members). */
function jwkThumbprint(jwk) {
  const canon = canonicalPublicJwk(jwk);
  if (!canon) return null;
  const json = JSON.stringify({ crv: canon.crv, kty: canon.kty, x: canon.x, y: canon.y });
  return createHash('sha256').update(json, 'utf8').digest('base64url');
}

function accessTokenHashFromHex(tokenSha256Hex) {
  if (typeof tokenSha256Hex !== 'string' || !/^[0-9a-f]{64}$/i.test(tokenSha256Hex)) return null;
  return Buffer.from(tokenSha256Hex, 'hex').toString('base64url');
}

function normalizeProofPath(rawUrl) {
  try {
    const p = new URL(rawUrl || '/', 'http://localhost').pathname;
    return p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p;
  } catch {
    return '';
  }
}

function constantTimeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

/**
 * Cryptographically verifies a compact DPoP-style proof header.
 * Replay protection (consuming (jkt, jti)) is enforced by the caller via the store.
 */
/** scheme://host[:port] of a configured public API origin, or null when it is not a bare origin. */
function normalizeApiOrigin(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (u.username || u.password || (u.pathname !== '/' && u.pathname !== '') || u.search || u.hash) return null;
    return u.origin;
  } catch {
    return null;
  }
}

const DEFAULT_PUBLIC_API_ORIGIN = 'https://api.verichar.net';

function verifyDeviceProof(proofHeader, { method, url, accessTokenSha256Hex = null, expectedJkt = null, nowMs = Date.now(), publicApiOrigin = DEFAULT_PUBLIC_API_ORIGIN, allowMissingAth = false }) {
  if (typeof proofHeader !== 'string' || proofHeader.length === 0 || proofHeader.length > 2048) {
    return { ok: false, reason: 'proof_malformed' };
  }
  const parts = proofHeader.trim().split('.');
  if (parts.length !== 3) return { ok: false, reason: 'proof_malformed' };
  const [headerB64, payloadB64, sigB64] = parts;
  if (!B64URL_RE.test(sigB64)) return { ok: false, reason: 'proof_malformed' };

  const header = decodeB64UrlJson(headerB64);
  const payload = decodeB64UrlJson(payloadB64);
  if (!header || !payload) return { ok: false, reason: 'proof_malformed' };
  if (header.typ !== DPOP_TYP || header.alg !== DPOP_ALG) return { ok: false, reason: 'proof_header_invalid' };

  const jwk = canonicalPublicJwk(header.jwk);
  if (!jwk) return { ok: false, reason: 'proof_jwk_invalid' };
  const jkt = jwkThumbprint(jwk);
  if (expectedJkt && !constantTimeEqualStr(jkt, expectedJkt)) {
    return { ok: false, reason: 'device_key_mismatch' };
  }

  if (typeof payload.jti !== 'string' || !JTI_RE.test(payload.jti)) {
    return { ok: false, reason: 'proof_jti_invalid' };
  }
  if (typeof payload.htm !== 'string' || payload.htm !== String(method || '').toUpperCase()) {
    return { ok: false, reason: 'proof_method_mismatch' };
  }
  // RFC 9449 section 4.2: htu is the full HTTP URI (scheme, host, path) without query or fragment.
  const expectedPath = normalizeProofPath(url);
  const origin = normalizeApiOrigin(publicApiOrigin);
  if (typeof payload.htu !== 'string' || !expectedPath || !origin || payload.htu !== origin + expectedPath) {
    return { ok: false, reason: 'proof_path_mismatch' };
  }
  if (typeof payload.iat !== 'number' || !Number.isInteger(payload.iat)) {
    return { ok: false, reason: 'proof_iat_invalid' };
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (Math.abs(nowSec - payload.iat) > DPOP_MAX_SKEW_SEC) {
    return { ok: false, reason: 'proof_expired' };
  }

  if (accessTokenSha256Hex && !(allowMissingAth && payload.ath === undefined)) {
    const expectedAth = accessTokenHashFromHex(accessTokenSha256Hex);
    if (!expectedAth || !constantTimeEqualStr(payload.ath, expectedAth)) {
      return { ok: false, reason: 'proof_ath_mismatch' };
    }
  } else if (payload.ath !== undefined) {
    return { ok: false, reason: 'proof_ath_unexpected' };
  }

  const sigBytes = Buffer.from(sigB64, 'base64url');
  if (sigBytes.length !== 64) return { ok: false, reason: 'proof_signature_invalid' };

  let pubKey;
  try {
    pubKey = createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    return { ok: false, reason: 'proof_jwk_invalid' };
  }

  const signingInput = Buffer.from(headerB64 + '.' + payloadB64, 'ascii');
  let valid = false;
  try {
    valid = verify('sha256', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBytes);
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: 'proof_signature_invalid' };

  return { ok: true, jkt, jwk, jti: payload.jti, iat: payload.iat };
}

module.exports = {
  DPOP_HEADER,
  DPOP_TYP,
  DPOP_ALG,
  DPOP_MAX_SKEW_SEC,
  DPOP_NONCE_TTL_MS,
  canonicalPublicJwk,
  jwkThumbprint,
  accessTokenHashFromHex,
  normalizeProofPath,
  normalizeApiOrigin,
  DEFAULT_PUBLIC_API_ORIGIN,
  verifyDeviceProof,
};
