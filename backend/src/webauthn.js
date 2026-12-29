'use strict';

/**
 * Server-side WebAuthn (passkey) verification for account step-up, on node:crypto only.
 *
 * What it checks (W3C WebAuthn Level 2/3, sections 7.1 and 7.2):
 *   clientDataJSON  type (webauthn.create | webauthn.get), the server's challenge (constant time, via
 *                   its SHA-256), origin in the configured allow-list, crossOrigin never true
 *   authenticatorData  rpIdHash = SHA-256(rpId) (constant time), UP (bit 0) and UV (bit 2) both set,
 *                   attested credential data on registration, extensions consumed exactly, no trailing bytes
 *   attestationObject  fmt 'none' (empty attStmt) or 'packed' SELF attestation (no x5c), whose signature is
 *                   checked with the credential key; the credential id and COSE key come only from authData
 *   COSE keys       ES256 (-7, EC2 P-256) and RS256 (-257, RSA >= 2048 bits); nothing else is accepted
 *   signature       over authenticatorData || SHA-256(clientDataJSON) with the stored SPKI public key
 *   signCount       if stored > 0 or new > 0, new must be greater (rollback / clone refused); 0 -> 0 is
 *                   allowed for synced passkeys (iCloud Keychain, Google Password Manager)
 *
 * BIPA: the biometric check happens inside the authenticator; nothing biometric reaches VeriChar. Only the
 * credential id, the public key (SPKI DER, base64url), its algorithm, the signature counter, the AAGUID and
 * the backup flags are ever kept. Never a PRF output, passcode, vault key, or attestation certificate.
 */

const { createHash, createPublicKey, timingSafeEqual, verify: cryptoVerify } = require('node:crypto');

const ALG_ES256 = -7;
const ALG_RS256 = -257;
const SUPPORTED_ALGS = Object.freeze([ALG_ES256, ALG_RS256]);
const MAX_CLIENT_DATA_BYTES = 4096;
const MAX_ATTESTATION_BYTES = 16384;
const MAX_AUTH_DATA_BYTES = 4096;
const MAX_SIGNATURE_BYTES = 1024;
const MAX_CREDENTIAL_ID_BYTES = 1023;
const MIN_CREDENTIAL_ID_BYTES = 16;
const TRANSPORTS = Object.freeze(['usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card']);
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;
const FLAG_ED = 0x80;

class WebAuthnError extends Error {
  constructor(reason) { super(reason); this.name = 'WebAuthnError'; this.reason = reason; }
}
const fail = (reason) => { throw new WebAuthnError(reason); };

const B64U_RE = /^[A-Za-z0-9_-]*$/;
/** Strict base64url (no padding) -> Buffer, bounded. */
function fromB64u(value, { max, min = 1, reason = 'malformed' } = {}) {
  if (typeof value !== 'string' || !B64U_RE.test(value) || value.length % 4 === 1) fail(reason);
  const buf = Buffer.from(value, 'base64url');
  if (buf.toString('base64url') !== value || buf.length < min || buf.length > max) fail(reason);
  return buf;
}
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (buf) => createHash('sha256').update(buf).digest();
const safeEqual = (a, b) => a.length === b.length && timingSafeEqual(a, b);

// ---------- CBOR (RFC 8949): the subset WebAuthn uses, strict and bounds-checked ----------
const CBOR_MAX_DEPTH = 8;
const CBOR_MAX_ITEMS = 64;
function decodeCborItem(buf, offset, depth) {
  if (depth > CBOR_MAX_DEPTH) fail('cbor_too_deep');
  if (offset >= buf.length) fail('cbor_truncated');
  const initial = buf[offset];
  const major = initial >> 5;
  const info = initial & 0x1f;
  let pos = offset + 1;
  let arg;
  if (info < 24) arg = info;
  else if (info === 24) { if (pos + 1 > buf.length) fail('cbor_truncated'); arg = buf[pos]; pos += 1; }
  else if (info === 25) { if (pos + 2 > buf.length) fail('cbor_truncated'); arg = buf.readUInt16BE(pos); pos += 2; }
  else if (info === 26) { if (pos + 4 > buf.length) fail('cbor_truncated'); arg = buf.readUInt32BE(pos); pos += 4; }
  else if (info === 27) {
    if (pos + 8 > buf.length) fail('cbor_truncated');
    const big = buf.readBigUInt64BE(pos); pos += 8;
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) fail('cbor_int_too_large');
    arg = Number(big);
  } else fail('cbor_indefinite_or_reserved'); // 28-31: reserved / indefinite length: refused
  switch (major) {
    case 0: return { value: arg, offset: pos };
    case 1: return { value: -1 - arg, offset: pos };
    case 2: case 3: {
      if (pos + arg > buf.length) fail('cbor_truncated');
      const bytes = buf.subarray(pos, pos + arg);
      if (major === 2) return { value: Buffer.from(bytes), offset: pos + arg };
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      return { value: text, offset: pos + arg };
    }
    case 4: {
      if (arg > CBOR_MAX_ITEMS) fail('cbor_too_many_items');
      const out = [];
      for (let i = 0; i < arg; i += 1) { const it = decodeCborItem(buf, pos, depth + 1); out.push(it.value); pos = it.offset; }
      return { value: out, offset: pos };
    }
    case 5: {
      if (arg > CBOR_MAX_ITEMS) fail('cbor_too_many_items');
      const map = new Map();
      for (let i = 0; i < arg; i += 1) {
        const k = decodeCborItem(buf, pos, depth + 1);
        if (typeof k.value !== 'number' && typeof k.value !== 'string') fail('cbor_bad_map_key');
        if (map.has(k.value)) fail('cbor_duplicate_key');
        const v = decodeCborItem(buf, k.offset, depth + 1);
        map.set(k.value, v.value); pos = v.offset;
      }
      return { value: map, offset: pos };
    }
    case 7:
      if (info === 20) return { value: false, offset: pos };
      if (info === 21) return { value: true, offset: pos };
      if (info === 22) return { value: null, offset: pos };
      return fail('cbor_unsupported_simple'); // floats, undefined, other simple values
    default: return fail('cbor_unsupported_major'); // 6: tags
  }
}
/** Decode one CBOR item; with exact=true, refuse trailing bytes. Returns { value, offset }. */
function decodeCbor(buf, { exact = true, offset = 0 } = {}) {
  const out = decodeCborItem(buf, offset, 0);
  if (exact && out.offset !== buf.length) fail('cbor_trailing_bytes');
  return out;
}

// ---------- COSE public keys -> node:crypto KeyObject ----------
/** COSE_Key (RFC 9052/9053) map -> { alg, key: KeyObject, spki: Buffer }. ES256 and RS256 only. */
function coseToPublicKey(cose) {
  if (!(cose instanceof Map)) fail('cose_malformed');
  const kty = cose.get(1);
  const alg = cose.get(3);
  if (!SUPPORTED_ALGS.includes(alg)) fail('algorithm_unsupported');
  let jwk;
  if (alg === ALG_ES256) {
    const crv = cose.get(-1); const x = cose.get(-2); const y = cose.get(-3);
    if (kty !== 2 || crv !== 1 || !Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) fail('cose_malformed');
    jwk = { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) };
  } else {
    const n = cose.get(-1); const e = cose.get(-2);
    if (kty !== 3 || !Buffer.isBuffer(n) || !Buffer.isBuffer(e) || n.length < 256 || n.length > 512 || e.length < 1 || e.length > 8) fail('cose_malformed');
    jwk = { kty: 'RSA', n: b64u(n), e: b64u(e) };
  }
  let key;
  try { key = createPublicKey({ key: jwk, format: 'jwk' }); } catch { return fail('cose_malformed'); } // also rejects off-curve points
  if (alg === ALG_RS256 && key.asymmetricKeyDetails.modulusLength < 2048) fail('rsa_key_too_small');
  return { alg, key, spki: key.export({ type: 'spki', format: 'der' }) };
}
/** A stored SPKI (base64url DER) back to a KeyObject of the expected algorithm. */
function storedPublicKey(spkiB64u, alg) {
  let key;
  try { key = createPublicKey({ key: fromB64u(spkiB64u, { max: 1100 }), format: 'der', type: 'spki' }); } catch { return fail('stored_key_invalid'); }
  if (alg === ALG_ES256 && !(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1')) fail('stored_key_invalid');
  if (alg === ALG_RS256 && !(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048)) fail('stored_key_invalid');
  if (!SUPPORTED_ALGS.includes(alg)) fail('algorithm_unsupported');
  return key;
}

// ---------- authenticatorData ----------
/** Parse authenticatorData strictly. Returns flags, signCount and (with AT) the attested credential. */
function parseAuthData(buf, { requireAttested = false } = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 37 || buf.length > MAX_AUTH_DATA_BYTES) fail('auth_data_malformed');
  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  const signCount = buf.readUInt32BE(33);
  let pos = 37;
  let attested = null;
  if (flags & FLAG_AT) {
    if (pos + 18 > buf.length) fail('auth_data_malformed');
    const aaguid = buf.subarray(pos, pos + 16); pos += 16;
    const idLen = buf.readUInt16BE(pos); pos += 2;
    if (idLen < MIN_CREDENTIAL_ID_BYTES || idLen > MAX_CREDENTIAL_ID_BYTES || pos + idLen > buf.length) fail('auth_data_malformed');
    const credentialId = Buffer.from(buf.subarray(pos, pos + idLen)); pos += idLen;
    const cose = decodeCbor(buf, { exact: false, offset: pos });
    pos = cose.offset;
    attested = { aaguid: Buffer.from(aaguid).toString('hex'), credentialId, cose: cose.value };
  } else if (requireAttested) fail('attested_credential_missing');
  let extensions = null;
  if (flags & FLAG_ED) {
    const ext = decodeCbor(buf, { exact: false, offset: pos });
    if (!(ext.value instanceof Map)) fail('auth_data_malformed');
    extensions = ext.value; pos = ext.offset;
  }
  if (pos !== buf.length) fail('auth_data_trailing_bytes');
  return {
    rpIdHash, flags, signCount, attested, extensions,
    userPresent: Boolean(flags & FLAG_UP), userVerified: Boolean(flags & FLAG_UV),
    backupEligible: Boolean(flags & FLAG_BE), backedUp: Boolean(flags & FLAG_BS),
  };
}

// ---------- config ----------
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);
/**
 * Validate the relying party: rpId is a registrable host, every origin is https:// on rpId or a
 * subdomain (http://localhost only when allowLocalhost and not production / Mainnet). Throws
 * WebAuthnError('webauthn_misconfigured'): the routes then answer 503 (fail closed).
 */
const ANDROID_ORIGIN_RE = /^android:apk-key-hash:[A-Za-z0-9_-]{43}$/;
// The preview Android build is for Testnet only; Mainnet never accepts its signing key.
const TESTNET_PREVIEW_ANDROID_ORIGIN = 'android:apk-key-hash:GyyYjfDmFtHU8ZH8CXQnu-DAA5xyJnKoLXPN5HXssvw';

function previewAndroidAllowed(env = process.env) {
  const { NETWORK, resolveNetwork } = require('./config');
  if (NETWORK !== 'testnet') return false;
  try {
    return resolveNetwork(env).name === 'testnet';
  } catch {
    return false; // Mainnet without its enable flag, or an unknown network
  }
}
function normalizeConfig({ rpId, origins, androidOrigins = [], allowLocalhost = false, rpName = 'VeriChar' } = {}) {
  if (typeof rpId !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(rpId) || rpId.startsWith('.') || rpId.endsWith('.')) fail('webauthn_misconfigured');
  const local = LOCAL_HOSTS.has(rpId);
  if (local && !allowLocalhost) fail('webauthn_misconfigured');
  if (!local && (!rpId.includes('.') || /^[0-9.]+$/.test(rpId))) fail('webauthn_misconfigured');
  if (!Array.isArray(origins) || origins.length < 1 || origins.length > 8) fail('webauthn_misconfigured');
  const list = origins.map((o) => {
    let u;
    try { u = new URL(o); } catch { return fail('webauthn_misconfigured'); }
    if (u.origin !== o) fail('webauthn_misconfigured'); // no path, query, credentials or trailing slash
    const hostOk = u.hostname === rpId || u.hostname.endsWith('.' + rpId);
    if (!hostOk) fail('webauthn_misconfigured');
    if (u.protocol === 'https:') return o;
    if (u.protocol === 'http:' && allowLocalhost && LOCAL_HOSTS.has(u.hostname)) return o;
    return fail('webauthn_misconfigured');
  });
  if (!Array.isArray(androidOrigins) || androidOrigins.length > 8) fail('webauthn_misconfigured');
  const androidList = androidOrigins.map((o) => {
    if (typeof o !== 'string' || !ANDROID_ORIGIN_RE.test(o)) fail('webauthn_misconfigured');
    return o;
  });
  return Object.freeze({ rpId, rpName, origins: Object.freeze(list), androidOrigins: Object.freeze(androidList), rpIdHash: sha256(Buffer.from(rpId, 'utf8')) });
}

// ---------- ceremonies ----------
/** Shared clientDataJSON checks. challengeHash: Buffer SHA-256 of the challenge bytes the server issued. */
function checkClientData(clientDataB64u, { type, challengeHash, config }) {
  const raw = fromB64u(clientDataB64u, { max: MAX_CLIENT_DATA_BYTES, reason: 'client_data_malformed' });
  let cd;
  try { cd = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)); } catch { return fail('client_data_malformed'); }
  if (!cd || typeof cd !== 'object' || Array.isArray(cd)) fail('client_data_malformed');
  if (cd.type !== type) fail('client_data_type_mismatch');
  if (typeof cd.challenge !== 'string') fail('challenge_mismatch');
  let got;
  try { got = fromB64u(cd.challenge, { max: 64, min: 16, reason: 'challenge_mismatch' }); } catch { return fail('challenge_mismatch'); }
  if (!safeEqual(sha256(got), challengeHash)) fail('challenge_mismatch');
  const configuredAndroid = Array.isArray(config.androidOrigins) ? config.androidOrigins : [];
  const allowedAndroid = previewAndroidAllowed()
    ? configuredAndroid
    : configuredAndroid.filter((o) => o !== TESTNET_PREVIEW_ANDROID_ORIGIN);
  if (typeof cd.origin !== 'string' || (!config.origins.includes(cd.origin) && !allowedAndroid.includes(cd.origin))) fail('origin_mismatch');
  if (cd.crossOrigin === true) fail('cross_origin');
  if (cd.topOrigin !== undefined) fail('cross_origin');
  return { raw, hash: sha256(raw) };
}
function checkFlags(ad, config) {
  if (!safeEqual(ad.rpIdHash, config.rpIdHash)) fail('rp_id_mismatch');
  if (!ad.userPresent) fail('user_not_present');
  if (!ad.userVerified) fail('user_not_verified');
}
function verifySignature(alg, key, data, signature) {
  const ok = alg === ALG_ES256
    ? cryptoVerify('sha256', data, { key, dsaEncoding: 'der' }, signature)
    : cryptoVerify('sha256', data, key, signature);
  if (!ok) fail('bad_signature');
}

/**
 * Registration (navigator.credentials.create). credential = { id, rawId?, type, response: {
 * clientDataJSON, attestationObject, transports?, publicKey? (SPKI, getPublicKey()), publicKeyAlgorithm? } }
 * Returns the record to store: { credentialId, publicKeySpki, algorithm, signCount, aaguid, transports,
 * backupEligible, backedUp }.
 */
function verifyRegistration(credential, { challengeHash, config }) {
  if (!credential || typeof credential !== 'object' || credential.type !== 'public-key' || !credential.response || typeof credential.response !== 'object') fail('malformed');
  const r = credential.response;
  const idBytes = fromB64u(credential.id, { max: MAX_CREDENTIAL_ID_BYTES, min: MIN_CREDENTIAL_ID_BYTES, reason: 'credential_id_malformed' });
  if (credential.rawId !== undefined && credential.rawId !== credential.id) fail('credential_id_mismatch');
  const cd = checkClientData(r.clientDataJSON, { type: 'webauthn.create', challengeHash, config });
  const att = decodeCbor(fromB64u(r.attestationObject, { max: MAX_ATTESTATION_BYTES, reason: 'attestation_malformed' })).value;
  if (!(att instanceof Map) || typeof att.get('fmt') !== 'string' || !(att.get('attStmt') instanceof Map) || !Buffer.isBuffer(att.get('authData'))) fail('attestation_malformed');
  const authDataRaw = att.get('authData');
  const ad = parseAuthData(authDataRaw, { requireAttested: true });
  checkFlags(ad, config);
  if (!safeEqual(ad.attested.credentialId, idBytes)) fail('credential_id_mismatch');
  const pub = coseToPublicKey(ad.attested.cose);
  const fmt = att.get('fmt');
  const stmt = att.get('attStmt');
  if (fmt === 'none') {
    if (stmt.size !== 0) fail('attestation_malformed');
  } else if (fmt === 'packed') {
    // Self attestation only: signed by the credential key itself. Certificate chains (x5c) are not
    // trusted here (no AAGUID allow-list), so they are refused rather than silently ignored.
    if (stmt.has('x5c') || stmt.has('ecdaaKeyId')) fail('attestation_format_unsupported');
    if (stmt.get('alg') !== pub.alg || !Buffer.isBuffer(stmt.get('sig')) || stmt.get('sig').length > MAX_SIGNATURE_BYTES) fail('attestation_malformed');
    verifySignature(pub.alg, pub.key, Buffer.concat([authDataRaw, cd.hash]), stmt.get('sig'));
  } else fail('attestation_format_unsupported');
  // A client-supplied SPKI (getPublicKey()) is never trusted on its own: it must be the attested key.
  if (r.publicKey !== undefined && r.publicKey !== null) {
    const spki = fromB64u(r.publicKey, { max: 1100, reason: 'public_key_mismatch' });
    if (!safeEqual(spki, pub.spki)) fail('public_key_mismatch');
  }
  if (r.publicKeyAlgorithm !== undefined && r.publicKeyAlgorithm !== null && r.publicKeyAlgorithm !== pub.alg) fail('public_key_mismatch');
  const transports = Array.isArray(r.transports) ? [...new Set(r.transports.filter((t) => TRANSPORTS.includes(t)))].slice(0, TRANSPORTS.length) : [];
  return {
    credentialId: b64u(idBytes), publicKeySpki: b64u(pub.spki), algorithm: pub.alg, signCount: ad.signCount,
    aaguid: ad.attested.aaguid, transports, backupEligible: ad.backupEligible, backedUp: ad.backedUp,
  };
}

/**
 * Assertion (navigator.credentials.get) for a stored credential { credentialId, publicKeySpki,
 * algorithm, signCount }. credential = { id, rawId?, type, response: { clientDataJSON,
 * authenticatorData, signature, userHandle? } }. Returns { signCount, backedUp }.
 */
function verifyAssertion(credential, { challengeHash, config, stored }) {
  if (!credential || typeof credential !== 'object' || credential.type !== 'public-key' || !credential.response || typeof credential.response !== 'object') fail('malformed');
  if (!stored || credential.id !== stored.credentialId) fail('unknown_credential');
  if (credential.rawId !== undefined && credential.rawId !== credential.id) fail('credential_id_mismatch');
  const r = credential.response;
  const cd = checkClientData(r.clientDataJSON, { type: 'webauthn.get', challengeHash, config });
  const authDataRaw = fromB64u(r.authenticatorData, { max: MAX_AUTH_DATA_BYTES, min: 37, reason: 'auth_data_malformed' });
  const ad = parseAuthData(authDataRaw);
  if (ad.attested) fail('auth_data_malformed'); // assertions never carry attested credential data
  checkFlags(ad, config);
  const signature = fromB64u(r.signature, { max: MAX_SIGNATURE_BYTES, reason: 'bad_signature' });
  verifySignature(stored.algorithm, storedPublicKey(stored.publicKeySpki, stored.algorithm), Buffer.concat([authDataRaw, cd.hash]), signature);
  const prev = Number(stored.signCount) || 0;
  if ((prev > 0 || ad.signCount > 0) && ad.signCount <= prev) fail('counter_rollback');
  return { signCount: ad.signCount, backedUp: ad.backedUp };
}

module.exports = {
  ALG_ES256, ALG_RS256, SUPPORTED_ALGS, TRANSPORTS, WebAuthnError,
  decodeCbor, coseToPublicKey, storedPublicKey, parseAuthData, normalizeConfig, verifyRegistration, verifyAssertion,
  fromB64u, b64u, sha256, checkClientData, TESTNET_PREVIEW_ANDROID_ORIGIN, previewAndroidAllowed,
};
