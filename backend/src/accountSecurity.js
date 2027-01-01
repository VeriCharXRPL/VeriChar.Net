'use strict';

/**
 * Account security primitives (server side), December 2026 hardening pass. Pure functions,
 * Node crypto only, no I/O. Used by accountSecurityApi.js for every role: vendors, charities,
 * enterprise, donors, and (Phase 2, Testnet) licensed clinicians.
 *
 * ZERO CUSTODY / ZERO KNOWLEDGE (and Illinois BIPA, 740 ILCS 14):
 *   - The server never receives a passcode, a plaintext key, a vault data-encryption key, a
 *     WebAuthn PRF output or any biometric data. The browser derives two DOMAIN-SEPARATED
 *     values from the passcode (PBKDF2-SHA-256, 600,000 iterations, then HKDF-SHA-256):
 *     vaultKey (wraps the vault key; never leaves the device) and authVerifier (sent here).
 *     The server stores only scrypt(authVerifier) (hashVerifier below), so even a database
 *     leak does not give the vault key, and the verifier cannot be turned back into it.
 *   - Face ID / fingerprint run inside the user's own authenticator (WebAuthn,
 *     attestation 'none', user verification required). VeriChar receives no biometric
 *     identifier, template, attestation object or authenticator data; the vault record only
 *     holds a WebAuthn credential id and the PRF salt (validateVaultRecord refuses anything
 *     else, and FORBIDDEN_FIELD names are rejected anywhere in a request).
 *
 * Second factor (mandatory for every account):
 *   - TOTP (RFC 6238 / RFC 4226): HMAC-SHA-1, 6 digits, 30-second step, +/-1 step window,
 *     replay protection (a step is accepted once: totp_last_step), otpauth:// provisioning
 *     URI, secret encrypted at rest (AES-256-GCM under a key derived from
 *     APPLICATION_DATA_KEY with HKDF and its own label), 10 single-use recovery codes stored
 *     as HMAC-SHA-256.
 *   - Email and SMS codes: 6 digits from the CSPRNG (crypto.randomInt), 10-minute TTL,
 *     stored only as HMAC-SHA-256, at most 5 attempts per code, rate limited per account.
 */

const { createCipheriv, createDecipheriv, createHmac, createPublicKey, hkdfSync, randomBytes, randomInt, scrypt, timingSafeEqual } = require('node:crypto');
const { keyIdFor } = require('./partyKeys');
const { promisify } = require('node:util');

// Async scrypt (libuv thread pool), so concurrent passcode checks never block the event loop.
const scryptAsync = promisify(scrypt);

const ACCOUNT_ROLES = Object.freeze(['vendor', 'charity', 'enterprise', 'donor', 'clinician']);
// Mandatory passcode + 2-step verification (when ACCOUNT_SECURITY_ENFORCED=true, and always on
// Mainnet) applies to these roles. Donor giving stays frictionless: a donor account is optional.
// Clinicians (Phase 2 care vouchers) are gated like vendors, and every care route requires the
// full session regardless of ACCOUNT_SECURITY_ENFORCED (careApi.js). Their payee account
// defaults to the 'bank_offramp' payout preference (their own licensed provider; no crypto
// handling needed) and their release key lives in the hybrid ML-KEM-768 + P-256 key vault.
const GATED_ROLES = Object.freeze(['charity', 'vendor', 'enterprise', 'clinician']);
const secondFactorRequired = (role) => GATED_ROLES.includes(role);
const SECOND_FACTORS = Object.freeze(['totp', 'email', 'sms']);
const CLASSIC_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
const B64U_RE = /^[A-Za-z0-9_-]*$/;
const b64uLen = (n) => Math.floor(n / 3) * 4 + [0, 2, 3][n % 3];

const PBKDF2_MIN_ITERATIONS = 600_000;
const PBKDF2_MAX_ITERATIONS = 10_000_000;
const ARGON2ID_MIN_MEMORY_KIB = 19_456;
const ARGON2ID_MAX_MEMORY_KIB = 262_144;
const ARGON2ID_MIN_ITERATIONS = 2;
const ARGON2ID_MAX_ITERATIONS = 10;
const ARGON2ID_MAX_PARALLELISM = 4;
const OTP_TTL_MS = 10 * 60_000;
const OTP_MAX_ATTEMPTS = 5;
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const TOTP_WINDOW = 1;
const RECOVERY_CODE_COUNT = 10;
const PASSCODE_MAX_FAILURES = 5;
const PASSCODE_DELAY_START_FAILURES = 5;
const PASSCODE_DELAY_SCHEDULE_MS = Object.freeze([60_000, 5 * 60_000, 15 * 60_000]);
const PASSCODE_HARD_LOCK_FAILURES = 10;
const PASSCODE_LOCKOUT_POLICY = Object.freeze({
  delayStart: PASSCODE_DELAY_START_FAILURES,
  delayScheduleMs: PASSCODE_DELAY_SCHEDULE_MS,
  hardLockFailures: PASSCODE_HARD_LOCK_FAILURES,
});
const PASSCODE_LOCK_MS = 15 * 60_000;
const SCRYPT = Object.freeze({ N: 16384, r: 8, p: 1, keyLen: 32 });
const MAX_PRF_SLOTS = 5;
const MAX_VAULT_CIPHERTEXT_CHARS = 9000;

/**
 * Field names that must never reach VeriChar's servers, anywhere in a request body: raw
 * passcodes, private or secret keys, seeds, vault keys, PRF outputs, and biometric data or
 * WebAuthn attestation/assertion internals.
 */
const FORBIDDEN_FIELD = /^(passcode|password|passphrase|pin|newpasscode|oldpasscode|currentpasscode|privatekey|private_key|privatekeyjwk|secretkey|secret_key|seed|mnemonic|d|dek|vaultkey|kek|wrappingkey|prfoutput|prfresult|prfsecret|plaintext|mlkemseed|mlkem768seed|recoverykey|recovery_key|recoverysecret|recovery_secret|recovery-key|recoverykit|recovery_kit|recoveryphrase|recovery_phrase|biometric.*|.*biometric|fingerprinttemplate|fingerprintimage|faceid|facetemplate|faceimage|template|attestationobject|attestation|clientdatajson|authenticatordata|userhandle)$/i;

class AccountSecurityError extends Error {
  constructor(code, status = 400) {
    super(code);
    this.name = 'AccountSecurityError';
    this.code = code;
    this.status = status;
  }
}

/** Every forbidden field path in a value (deep). */
function findForbiddenFields(value, path = '', out = [], depth = 0) {
  if (depth > 12 || value === null || typeof value !== 'object') return out;
  if (Array.isArray(value)) {
    value.forEach((v, i) => findForbiddenFields(v, path + '[' + i + ']', out, depth + 1));
    return out;
  }
  for (const key of Object.keys(value)) {
    const p = path ? path + '.' + key : key;
    if (FORBIDDEN_FIELD.test(key)) out.push(p);
    findForbiddenFields(value[key], p, out, depth + 1);
  }
  return out;
}

/** Throw forbidden_field when a request carries anything VeriChar must never hold. */
function assertZeroKnowledgeBody(body) {
  const found = findForbiddenFields(body);
  if (found.length) {
    const e = new AccountSecurityError('forbidden_field');
    e.fields = found;
    throw e;
  }
}

const isB64u = (v, bytes) => typeof v === 'string' && B64U_RE.test(v) && v.length === b64uLen(bytes);
const isB64uRange = (v, min, max) => typeof v === 'string' && B64U_RE.test(v) && v.length >= min && v.length <= max && v.length % 4 !== 1;
const exactKeys = (o, required, optional = []) => o && typeof o === 'object' && !Array.isArray(o)
  && required.every((k) => Object.prototype.hasOwnProperty.call(o, k))
  && Object.keys(o).every((k) => required.includes(k) || optional.includes(k));
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

function normalizeRole(role) {
  if (!ACCOUNT_ROLES.includes(role)) throw new AccountSecurityError('invalid_role');
  return role;
}
function normalizeAddress(address) {
  if (typeof address !== 'string' || !CLASSIC_RE.test(address)) throw new AccountSecurityError('invalid_address');
  return address;
}

/** Client KDF parameters for the passcode (public; the salt is random per account). Supports Argon2id (default) and legacy PBKDF2-SHA-256. */
function validateKdf(kdf) {
  if (!kdf || typeof kdf !== 'object' || Array.isArray(kdf)) throw new AccountSecurityError('invalid_kdf');
  if (kdf.alg === 'Argon2id') {
    if (!exactKeys(kdf, ['alg', 'v', 'm', 't', 'p', 'salt', 'hkdf'])) throw new AccountSecurityError('invalid_kdf');
    if (kdf.v !== 19 || kdf.hkdf !== 'HKDF-SHA-256') throw new AccountSecurityError('invalid_kdf');
    const okMem = Number.isInteger(kdf.m) && kdf.m >= ARGON2ID_MIN_MEMORY_KIB && kdf.m <= ARGON2ID_MAX_MEMORY_KIB;
    const okTime = Number.isInteger(kdf.t) && ((kdf.t >= ARGON2ID_MIN_ITERATIONS && kdf.t <= ARGON2ID_MAX_ITERATIONS) || (kdf.m >= 47_104 && kdf.t >= 1 && kdf.t <= ARGON2ID_MAX_ITERATIONS));
    const okPar = Number.isInteger(kdf.p) && kdf.p >= 1 && kdf.p <= ARGON2ID_MAX_PARALLELISM;
    if (!okMem || !okTime || !okPar) throw new AccountSecurityError('kdf_too_weak');
    if (!isB64u(kdf.salt, 16)) throw new AccountSecurityError('invalid_kdf');
    return { alg: 'Argon2id', v: 19, m: kdf.m, t: kdf.t, p: kdf.p, hkdf: 'HKDF-SHA-256', salt: kdf.salt };
  }
  if (!exactKeys(kdf, ['alg', 'hash', 'iterations', 'salt', 'hkdf'])) throw new AccountSecurityError('invalid_kdf');
  if (kdf.alg !== 'PBKDF2' || kdf.hash !== 'SHA-256' || kdf.hkdf !== 'HKDF-SHA-256') throw new AccountSecurityError('invalid_kdf');
  if (!Number.isInteger(kdf.iterations) || kdf.iterations < PBKDF2_MIN_ITERATIONS || kdf.iterations > PBKDF2_MAX_ITERATIONS) throw new AccountSecurityError('kdf_too_weak');
  if (!isB64u(kdf.salt, 16)) throw new AccountSecurityError('invalid_kdf');
  return { alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations: kdf.iterations, salt: kdf.salt };
}

/** The client's authVerifier: 32 bytes base64url (HKDF output, never the passcode). */
function validateAuthVerifier(v) {
  if (!isB64u(v, 32)) throw new AccountSecurityError('invalid_auth_verifier');
  return v;
}

/**
 * Strict schema of the client-encrypted key vault (ciphertext + public metadata; client-side
 * PBKDF2-SHA-256 + HKDF-SHA-256, not the OPAQUE PAKE protocol) (all base64url, no plaintext):
 * { v: 1, alg: 'AES-256-GCM', vaultVersion, keyVersion, iv, ciphertext, tag, kdf,
 *   slots: [{ kind: 'passcode', iv, wrappedDek, tag }, { kind: 'webauthn_prf', iv, wrappedDek,
 *   tag, credentialId, prfSalt, rpId, label?, createdAt? }...],
 *   publicKeys: { keyId, p256: { crv, kty, x, y }, mlKem768 }, createdAt?, updatedAt? }
 */
function validateVaultRecord(record) {
  assertZeroKnowledgeBody(record);
  const bad = (why) => { throw new AccountSecurityError('invalid_vault_record:' + why); };
  if (!exactKeys(record, ['v', 'alg', 'vaultVersion', 'keyVersion', 'iv', 'ciphertext', 'tag', 'kdf', 'slots', 'publicKeys'], ['createdAt', 'updatedAt'])) bad('fields');
  if (record.v !== 1 || record.alg !== 'AES-256-GCM') bad('version');
  if (!Number.isInteger(record.vaultVersion) || record.vaultVersion < 1 || record.vaultVersion > 1_000_000) bad('vaultVersion');
  if (!Number.isInteger(record.keyVersion) || record.keyVersion < 1 || record.keyVersion > 10_000) bad('keyVersion');
  if (!isB64u(record.iv, 12) || !isB64u(record.tag, 16)) bad('iv');
  if (!isB64uRange(record.ciphertext, 22, MAX_VAULT_CIPHERTEXT_CHARS)) bad('ciphertext');
  try { validateKdf(record.kdf); } catch { bad('kdf'); }
  if (!Array.isArray(record.slots) || record.slots.length < 1 || record.slots.length > 2 + MAX_PRF_SLOTS) bad('slots');
  // Brianne's rule (Dec 28 2026): the vault opens ONLY with a passkey (WebAuthn PRF) or the Vault
  // Recovery Kit. Every vault save must have at least one PRF slot plus a recovery slot, and no
  // passcode slot. Legacy records that still carry a passcode slot stay readable (reads do not
  // re-validate), but they can only be re-saved after the client migrates them.
  const passcodeSlots = record.slots.filter((s) => s && s.kind === 'passcode');
  if (passcodeSlots.length !== 0) bad('passcode_slot_not_allowed');
  const recoverySlots = record.slots.filter((s) => s && s.kind === 'recovery');
  if (recoverySlots.length > 1) bad('duplicate_recovery_slot');
  if (recoverySlots.length !== 1) bad('recovery_slot_required');
  const prfSlots = record.slots.filter((s) => s && s.kind === 'webauthn_prf');
  if (prfSlots.length > MAX_PRF_SLOTS) bad('too_many_prf_slots');
  if (prfSlots.length < 1) bad('prf_slot_required');
  const credentialIds = new Set();
  for (const slot of record.slots) {
    if (!slot || typeof slot !== 'object') bad('slot');
    if (slot.kind === 'passcode') {
      if (!exactKeys(slot, ['kind', 'iv', 'wrappedDek', 'tag'])) bad('passcode_slot');
    } else if (slot.kind === 'webauthn_prf') {
      if (!exactKeys(slot, ['kind', 'iv', 'wrappedDek', 'tag', 'credentialId', 'prfSalt', 'rpId'], ['label', 'createdAt'])) bad('prf_slot');
      if (!isB64uRange(slot.credentialId, 16, 1366) || !isB64u(slot.prfSalt, 32)) bad('prf_slot');
      if (typeof slot.rpId !== 'string' || !HOST_RE.test(slot.rpId)) bad('prf_slot');
      if (slot.label !== undefined && (typeof slot.label !== 'string' || slot.label.length > 64 || /[<>]/.test(slot.label))) bad('prf_slot');
      if (slot.createdAt !== undefined && (typeof slot.createdAt !== 'string' || !ISO_RE.test(slot.createdAt))) bad('prf_slot');
      if (credentialIds.has(slot.credentialId)) bad('duplicate_credential');
      credentialIds.add(slot.credentialId);
    } else if (slot.kind === 'recovery') {
      if (!exactKeys(slot, ['kind', 'id', 'recoverySalt', 'iv', 'wrappedDek', 'tag'], ['createdAt'])) bad('recovery_slot');
      if (typeof slot.id !== 'string' || !/^[0-9a-f]{16}$/.test(slot.id)) bad('recovery_slot');
      if (!isB64u(slot.recoverySalt, 16)) bad('recovery_slot');
      if (slot.createdAt !== undefined && (typeof slot.createdAt !== 'string' || !ISO_RE.test(slot.createdAt))) bad('recovery_slot');
    } else bad('slot_kind');
    if (!isB64u(slot.iv, 12) || !isB64u(slot.wrappedDek, 32) || !isB64u(slot.tag, 16)) bad('slot_wrap');
  }
  const pk = record.publicKeys;
  if (!exactKeys(pk, ['keyId', 'p256', 'mlKem768'])) bad('publicKeys');
  if (typeof pk.keyId !== 'string' || !/^[0-9a-f]{64}$/.test(pk.keyId)) bad('keyId');
  if (!exactKeys(pk.p256, ['crv', 'kty', 'x', 'y']) || pk.p256.crv !== 'P-256' || pk.p256.kty !== 'EC' || !isB64u(pk.p256.x, 32) || !isB64u(pk.p256.y, 32)) bad('p256');
  try {
    createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: pk.p256.x, y: pk.p256.y }, format: 'jwk' });
  } catch {
    bad('p256');
  }
  if (!isB64u(pk.mlKem768, 1184)) bad('mlKem768');
  if (pk.keyId !== keyIdFor(pk.p256, pk.mlKem768)) bad('keyId');
  for (const k of ['createdAt', 'updatedAt']) if (record[k] !== undefined && (typeof record[k] !== 'string' || !ISO_RE.test(record[k]))) bad(k);
  return JSON.parse(JSON.stringify(record));
}

// ---------- passcode verifier ----------
const SCRYPT_MAXMEM = 256 * 1024 * 1024;
const VERIFIER_PEPPER_LABEL = 'verichar/verifier-pepper/v1\u0000';

/**
 * Resolve optional server-side verifier pepper (VAULT_VERIFIER_PEPPER, 32 bytes as 64 hex chars,
 * stored outside Postgres so a database dump alone cannot be offline brute-forced).
 * Returns Buffer when configured, null when unset; throws 500 if set to a malformed value.
 */
function resolveVerifierPepper(pepper) {
  const raw = pepper !== undefined ? pepper : process.env.VAULT_VERIFIER_PEPPER;
  if (raw === undefined || raw === null || raw === '') return null;
  if (Buffer.isBuffer(raw)) {
    if (raw.length !== 32) throw new AccountSecurityError('invalid_verifier_pepper', 500);
    return raw;
  }
  if (typeof raw !== 'string' || !/^[0-9a-fA-F]{64}$/.test(raw.trim())) {
    throw new AccountSecurityError('invalid_verifier_pepper', 500);
  }
  return Buffer.from(raw.trim(), 'hex');
}
function pepperVerifierBytes(authVerifier, pepperBuf) {
  return createHmac('sha256', pepperBuf)
    .update(VERIFIER_PEPPER_LABEL, 'utf8')
    .update(Buffer.from(authVerifier, 'base64url'))
    .digest();
}

/**
 * Async: resolves to 'scrypt-peppered$v1$N$r$p$salt$hash' when VAULT_VERIFIER_PEPPER is configured,
 * or 'scrypt$N$r$p$salt$hash' when unconfigured (Testnet/local dev). Never stores the raw verifier.
 */
async function hashVerifier(authVerifier, { pepper } = {}) {
  const valid = validateAuthVerifier(authVerifier);
  const pepperBuf = resolveVerifierPepper(pepper);
  const salt = randomBytes(16);
  const input = pepperBuf ? pepperVerifierBytes(valid, pepperBuf) : Buffer.from(valid, 'base64url');
  const hash = await scryptAsync(input, salt, SCRYPT.keyLen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, maxmem: SCRYPT_MAXMEM });
  if (pepperBuf) {
    return ['scrypt-peppered', 'v1', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('hex'), hash.toString('hex')].join('$');
  }
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('hex'), hash.toString('hex')].join('$');
}
/** Async, constant-time compare. Supports both peppered ('scrypt-peppered$v1$...') and legacy ('scrypt$...') hashes. */
async function verifierMatches(authVerifier, stored, { pepper } = {}) {
  if (typeof stored !== 'string' || !isB64u(authVerifier, 32)) return false;
  const parts = stored.split('$');
  let peppered = false;
  let nIdx = 1;
  if (parts.length === 7 && parts[0] === 'scrypt-peppered' && parts[1] === 'v1') {
    peppered = true;
    nIdx = 2;
  } else if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const [N, r, p] = parts.slice(nIdx, nIdx + 3).map(Number);
  if (!Number.isInteger(N) || N < 2 || N > 1 << 20 || !Number.isInteger(r) || r < 1 || r > 16 || !Number.isInteger(p) || p < 1 || p > 4) return false;
  let input;
  if (peppered) {
    const pepperBuf = resolveVerifierPepper(pepper);
    if (!pepperBuf) return false; // fail closed: cannot verify a peppered hash without the server pepper
    input = pepperVerifierBytes(authVerifier, pepperBuf);
  } else {
    input = Buffer.from(authVerifier, 'base64url');
  }
  const saltHex = parts[nIdx + 3];
  const hashHex = parts[nIdx + 4];
  const expected = Buffer.from(hashHex, 'hex');
  const got = await scryptAsync(input, Buffer.from(saltHex, 'hex'), expected.length, { N, r, p, maxmem: SCRYPT_MAXMEM });
  return got.length === expected.length && timingSafeEqual(got, expected);
}
/** True when a server pepper is configured and the stored verifier is still the legacy unpeppered format. */
function verifierNeedsPepperUpgrade(stored, { pepper } = {}) {
  return typeof stored === 'string' && stored.startsWith('scrypt$') && resolveVerifierPepper(pepper) !== null;
}

// ---------- at-rest encryption of second-factor secrets ----------
function deriveAccountSecurityKey(applicationDataKey) {
  if (!Buffer.isBuffer(applicationDataKey) || applicationDataKey.length !== 32) throw new AccountSecurityError('account_security_key_missing', 503);
  return Buffer.from(hkdfSync('sha256', applicationDataKey, Buffer.from('verichar/account-security'), Buffer.from('v1 second-factor secrets'), 32));
}
function sealSecret(key, plaintext, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  c.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([c.update(Buffer.from(plaintext, 'utf8')), c.final()]);
  return { v: 1, iv: iv.toString('hex'), ct: ct.toString('hex'), tag: c.getAuthTag().toString('hex') };
}
/**
 * Open a sealed secret. key is one 32-byte key or, during an APPLICATION_DATA_KEY rotation, a list
 * [current, previous]: each is tried in order and the first failure (current key) is reported if
 * none authenticates. Sealing (sealSecret) always takes the single current key.
 */
function openSecret(key, sealed, aad) {
  if (!sealed || sealed.v !== 1) throw new AccountSecurityError('sealed_secret_invalid', 500);
  const keys = Array.isArray(key) ? key : [key];
  let firstError;
  // AES-GCM tags are always 16 bytes; refuse truncated tags before trying any key.
  if (typeof sealed.tag !== 'string' || !/^[0-9a-fA-F]{32}$/.test(sealed.tag)) throw new AccountSecurityError('sealed_secret_invalid', 500);
  for (const candidate of keys) {
    try {
      const d = createDecipheriv('aes-256-gcm', candidate, Buffer.from(sealed.iv, 'hex'), { authTagLength: 16 });
      d.setAAD(Buffer.from(aad, 'utf8'));
      d.setAuthTag(Buffer.from(sealed.tag, 'hex'));
      return Buffer.concat([d.update(Buffer.from(sealed.ct, 'hex')), d.final()]).toString('utf8');
    } catch (error) {
      if (firstError === undefined) firstError = error;
    }
  }
  throw firstError;
}
const keyedHash = (key, label, value) => createHmac('sha256', key).update(label + '\u0000' + value).digest('hex');
function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || !/^[0-9a-f]+$/.test(a) || !/^[0-9a-f]+$/.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

// ---------- TOTP (RFC 6238) ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0; let value = 0; let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/=+$/, '');
  if (!/^[A-Z2-7]+$/.test(clean)) throw new AccountSecurityError('invalid_totp_secret');
  let bits = 0; let value = 0; const out = [];
  for (const ch of clean) {
    value = (value << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function generateTotpSecret() {
  return base32Encode(randomBytes(20)); // 160 bits, the RFC 4226 recommended length
}
/** HOTP value for a counter (RFC 4226 dynamic truncation). */
function hotp(secretBuf, counter, digits = TOTP_DIGITS) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', secretBuf).update(msg).digest();
  const off = h[h.length - 1] & 15;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % (10 ** digits)).padStart(digits, '0');
}
const totpStep = (nowMs) => Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);
function totpCode(secretB32, nowMs, digits = TOTP_DIGITS) {
  return hotp(base32Decode(secretB32), totpStep(nowMs), digits);
}
/**
 * Check a TOTP code: +/-1 step, and only a step later than lastStep (replay protection).
 * @returns {{ ok: boolean, step?: number, reason?: string }}
 */
function verifyTotp(secretB32, code, { nowMs = Date.now(), lastStep = null } = {}) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return { ok: false, reason: 'invalid_code' };
  const secret = base32Decode(secretB32);
  const current = totpStep(nowMs);
  for (let w = -TOTP_WINDOW; w <= TOTP_WINDOW; w += 1) {
    const step = current + w;
    const expected = hotp(secret, step);
    if (timingSafeEqual(Buffer.from(expected), Buffer.from(code))) {
      if (lastStep !== null && lastStep !== undefined && step <= Number(lastStep)) return { ok: false, reason: 'code_already_used' };
      return { ok: true, step };
    }
  }
  return { ok: false, reason: 'invalid_code' };
}
function otpauthUri({ secret, role, address, issuer = 'VeriChar' }) {
  // An email / phone-first account has no linked address yet: the label then names only the role.
  const who = typeof address === 'string' && address ? ' ' + address.slice(0, 6) + '…' + address.slice(-4) : ' account';
  const label = encodeURIComponent(issuer + ':' + role + who);
  const q = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: String(TOTP_DIGITS), period: String(TOTP_STEP_SECONDS) });
  return 'otpauth://totp/' + label + '?' + q.toString();
}

// ---------- email / SMS one-time codes and recovery codes ----------
const generateOtp = () => String(randomInt(0, 1_000_000)).padStart(6, '0');
function generateRecoveryCodes(n = RECOVERY_CODE_COUNT) {
  const out = [];
  for (let i = 0; i < n; i += 1) {
    const raw = base32Encode(randomBytes(10)).toLowerCase(); // 80 bits
    out.push(raw.slice(0, 4) + '-' + raw.slice(4, 8) + '-' + raw.slice(8, 12) + '-' + raw.slice(12, 16));
  }
  return out;
}
const normalizeRecoveryCode = (code) => String(code || '').toLowerCase().replace(/[^a-z2-7]/g, '');

function normalizeEmailAddress(value) {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (email.length < 6 || email.length > 254 || !/^[^\s@<>()",;:]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(email)) throw new AccountSecurityError('invalid_email');
  return email;
}
function normalizePhone(value) {
  const phone = typeof value === 'string' ? value.replace(/[\s().-]/g, '') : '';
  if (!/^\+[1-9]\d{7,14}$/.test(phone)) throw new AccountSecurityError('invalid_phone');
  return phone;
}
const maskEmail = (e) => e.replace(/^(.).*(@.*)$/, '$1…$2');
const maskPhone = (p) => p.slice(0, 2) + '…' + p.slice(-2);

/**
 * SMS provider adapter. SMS_PROVIDER:
 *   (unset) | 'disabled'  SMS codes are off (the method answers 503 sms_unavailable)
 *   'twilio'             Twilio Messages API (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM)
 *   'log'                local development only (refused when NODE_ENV=production or RENDER)
 * Tests pass their own { name, send } object. Production never "pretends" to send: an
 * unconfigured or failing provider fails closed (no code is accepted that was not sent).
 */
function createSmsSender(env = process.env, { fetchImpl = fetch, log = console.log } = {}) {
  const provider = (env.SMS_PROVIDER || '').trim().toLowerCase();
  if (!provider || provider === 'disabled') return null;
  if (provider === 'log') {
    if (env.NODE_ENV === 'production' || env.RENDER) throw new Error('SMS_PROVIDER=log is for local development only.');
    return { name: 'log', async send({ to }) { log('[sms:log] code issued (to ' + maskPhone(to) + ')'); } };
  }
  if (provider === 'twilio') {
    const sid = (env.TWILIO_ACCOUNT_SID || '').trim();
    const token = (env.TWILIO_AUTH_TOKEN || '').trim();
    const from = (env.TWILIO_FROM || '').trim();
    if (!/^AC[0-9a-f]{32}$/.test(sid) || !token || !/^\+[1-9]\d{7,14}$/.test(from)) {
      throw new Error('SMS_PROVIDER=twilio needs TWILIO_ACCOUNT_SID (AC + 32 hex), TWILIO_AUTH_TOKEN and TWILIO_FROM (E.164).');
    }
    const COUNTRY_PATTERNS = {
      US: /^\+1[2-9]\d{9}$/,
      CA: /^\+1[2-9]\d{9}$/,
      GB: /^\+44\d{9,10}$/,
      AU: /^\+61\d{9}$/,
      NZ: /^\+64\d{8,10}$/,
      IE: /^\+353\d{8,9}$/,
      DE: /^\+49\d{7,13}$/,
      FR: /^\+33\d{9}$/,
    };
    const allowedCountries = String(env.SMS_ALLOWED_COUNTRIES || 'US')
      .split(',').map((c) => c.trim().toUpperCase()).filter(Boolean);
    if (!allowedCountries.length || allowedCountries.some((c) => !COUNTRY_PATTERNS[c])) {
      throw new Error('SMS_ALLOWED_COUNTRIES contains an unsupported country code.');
    }
    const rawCap = env.SMS_DAILY_CAP !== undefined && env.SMS_DAILY_CAP !== '' ? Number(env.SMS_DAILY_CAP) : 200;
    if (!Number.isInteger(rawCap) || rawCap < 1 || rawCap > 100000) {
      throw new Error('SMS_DAILY_CAP must be a positive integer.');
    }
    let dayKey = '';
    let dayCount = 0;
    return {
      name: 'twilio',
      async send({ to, text }) {
        if (typeof to !== 'string' || !allowedCountries.some((c) => COUNTRY_PATTERNS[c].test(to))) {
          throw new AccountSecurityError('sms_country_not_allowed', 403);
        }
        const today = new Date().toISOString().slice(0, 10);
        if (today !== dayKey) { dayKey = today; dayCount = 0; }
        if (dayCount >= rawCap) {
          throw new AccountSecurityError('sms_daily_cap_reached', 429);
        }
        dayCount += 1;
        let response;
        try {
          response = await fetchImpl('https://api.twilio.com/2010-04-01/Accounts/' + sid + '/Messages.json', {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + Buffer.from(sid + ':' + token).toString('base64') },
            body: new URLSearchParams({ To: to, From: from, Body: text }).toString(),
            signal: AbortSignal.timeout(8000),
          });
        } catch {
          throw new AccountSecurityError('sms_send_failed', 503);
        }
        if (!response.ok) throw new AccountSecurityError('sms_send_failed', 503);
      },
    };
  }
  throw new Error('Unknown SMS_PROVIDER "' + provider + '". Use disabled, twilio, or log.');
}

module.exports = {
  ACCOUNT_ROLES, GATED_ROLES, secondFactorRequired, SECOND_FACTORS, FORBIDDEN_FIELD, PBKDF2_MIN_ITERATIONS, OTP_TTL_MS, OTP_MAX_ATTEMPTS, TOTP_STEP_SECONDS,
  RECOVERY_CODE_COUNT, PASSCODE_MAX_FAILURES, PASSCODE_LOCK_MS, PASSCODE_DELAY_START_FAILURES, PASSCODE_DELAY_SCHEDULE_MS, PASSCODE_HARD_LOCK_FAILURES, PASSCODE_LOCKOUT_POLICY, MAX_PRF_SLOTS,
  AccountSecurityError, findForbiddenFields, assertZeroKnowledgeBody, normalizeRole, normalizeAddress, validateKdf,
  ARGON2ID_MIN_MEMORY_KIB, ARGON2ID_MIN_ITERATIONS, validateAuthVerifier, validateVaultRecord, resolveVerifierPepper, hashVerifier, verifierMatches, verifierNeedsPepperUpgrade, deriveAccountSecurityKey, sealSecret, openSecret,
  keyedHash, safeEqualHex, base32Encode, base32Decode, generateTotpSecret, hotp, totpStep, totpCode, verifyTotp, otpauthUri,
  generateOtp, generateRecoveryCodes, normalizeRecoveryCode, normalizeEmailAddress, normalizePhone, maskEmail, maskPhone,
  createSmsSender,
};
