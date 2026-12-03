'use strict';

/**
 * Cryptographic wallet-ownership proof (off-ledger, no transaction, no fee).
 *
 * VeriChar issues a short-lived challenge bound to one classic XRPL address, one EIN,
 * one relying domain, and a random nonce. The wallet signs the exact challenge bytes
 * with its key pair. VeriChar verifies, using only public data, that
 *   1. the public key derives to the challenged address, and
 *   2. the signature over the exact bytes is valid for that public key, and
 *   3. the challenge has not expired.
 * No secret ever leaves the wallet, and the audit output holds only hashes.
 *
 * Checked against xrpl.org:
 * - Key pairs, secp256k1 and Ed25519, public keys are public, secrets never shared:
 *   https://xrpl.org/docs/concepts/accounts/cryptographic-keys
 * - Address = base58(0x00 + RIPEMD160(SHA-256(public key)) + checksum); Ed25519 keys are
 *   prefixed 0xED (33 bytes); the hash is one-way, so a public key can be checked
 *   against an address: https://xrpl.org/docs/concepts/accounts/addresses
 * Implementation: xrpl.js `deriveAddress` and `verifyKeypairSignature` (Ripple's
 * ripple-keypairs `deriveAddress` / `verify`). `signOwnershipChallenge` uses the same
 * ripple-keypairs instance xrpl.js loads, so no new dependency is added.
 *
 * Honest limits: the proof shows control of the key pair whose address is the account's
 * master address. An account that signs only with a regular key or a signer list (or has
 * disabled its master key) cannot prove ownership this way. This verifier is stateless;
 * single use is enforced by the API: `/v1/wallet-proof/challenge` records each nonce it
 * issues, and `/v1/wallet-proof/verify` consumes it once (walletProofNonces.js). Any other
 * caller of verifyOwnershipProof must store each nonce and accept it once.
 */

const { createHash, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { normalizeEin } = require('./irsRegistry');

// The exact ripple-keypairs copy that xrpl.js itself uses (Ripple's reference library).
const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));

const PROOF_VERSION = 1;
const PROOF_HEADER = 'VeriChar wallet-ownership proof v1';
const DEFAULT_DOMAIN = 'verichar.net';
const DEFAULT_TTL_SECONDS = 300;
const MIN_TTL_SECONDS = 30;
const MAX_TTL_SECONDS = 3600;
const CLOCK_SKEW_MS = 60 * 1000;
const NONCE_RE = /^[0-9a-f]{32,128}$/;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const FIELDS = ['domain', 'address', 'ein', 'nonce', 'issuedAt', 'expiresAt'];

const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');

/** Validate and return the challenge in canonical form, or throw. */
function normalizeChallenge(challenge) {
  if (!challenge || typeof challenge !== 'object') throw new Error('challenge is required');
  if (challenge.v !== PROOF_VERSION) throw new Error('unsupported challenge version');
  const extra = Object.keys(challenge).filter((key) => key !== 'v' && !FIELDS.includes(key));
  if (extra.length > 0) throw new Error('challenge has unexpected fields');
  const { domain, address, ein, nonce, issuedAt, expiresAt } = challenge;
  if (typeof domain !== 'string' || !DOMAIN_RE.test(domain)) throw new Error('domain must be a lowercase hostname');
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) {
    throw new Error('address must be a classic XRPL address');
  }
  if (normalizeEin(ein) !== ein) throw new Error('ein must be 9 digits');
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) throw new Error('nonce must be 16-64 bytes of lowercase hex');
  for (const [field, value] of [['issuedAt', issuedAt], ['expiresAt', expiresAt]]) {
    if (typeof value !== 'string' || !ISO_RE.test(value) || new Date(value).toISOString() !== value) {
      throw new Error(`${field} must be an ISO 8601 UTC timestamp`);
    }
  }
  const ttlMs = Date.parse(expiresAt) - Date.parse(issuedAt);
  if (ttlMs < MIN_TTL_SECONDS * 1000 || ttlMs > MAX_TTL_SECONDS * 1000) {
    throw new Error(`challenge lifetime must be ${MIN_TTL_SECONDS}-${MAX_TTL_SECONDS} seconds`);
  }
  return { v: PROOF_VERSION, domain, address, ein, nonce, issuedAt, expiresAt };
}

/**
 * Exact text the wallet signs. Domain-separated by its header line and bound to every
 * field. Each value is validated first, so no value can contain a line break.
 */
function challengeMessage(challenge) {
  const c = normalizeChallenge(challenge);
  return [PROOF_HEADER, ...FIELDS.map((field) => `${field}: ${c[field]}`)].join('\n');
}

/** Uppercase hex of the UTF-8 challenge bytes (the input to sign / verify). */
function challengeMessageHex(challenge) {
  return Buffer.from(challengeMessage(challenge), 'utf8').toString('hex').toUpperCase();
}

/** SHA-256 of the exact signed bytes. Safe to publish; reveals nothing about the EIN. */
function challengeHash(challenge) {
  return sha256Hex(Buffer.from(challengeMessage(challenge), 'utf8'));
}

/**
 * @param {{ address: string, ein: string, domain?: string, nonce?: string,
 *   ttlSeconds?: number, nowMs?: number }} opts
 */
function createOwnershipChallenge({
  address,
  ein,
  domain = DEFAULT_DOMAIN,
  nonce = randomBytes(32).toString('hex'),
  ttlSeconds = DEFAULT_TTL_SECONDS,
  nowMs = Date.now(),
} = {}) {
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS) {
    throw new Error(`ttlSeconds must be an integer from ${MIN_TTL_SECONDS} to ${MAX_TTL_SECONDS}`);
  }
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new Error('nowMs must be a millisecond timestamp');
  const issuedMs = Math.floor(nowMs / 1000) * 1000;
  return normalizeChallenge({
    v: PROOF_VERSION,
    domain: typeof domain === 'string' ? domain.trim().toLowerCase() : domain,
    address,
    ein: normalizeEin(ein),
    nonce: typeof nonce === 'string' ? nonce.toLowerCase() : nonce,
    issuedAt: new Date(issuedMs).toISOString(),
    expiresAt: new Date(issuedMs + ttlSeconds * 1000).toISOString(),
  });
}

/**
 * Sign the exact challenge bytes with the wallet's key pair (reference / tests; a real
 * user signs in their own wallet). Refuses a wallet whose address is not the challenge's.
 * @returns {{ publicKey: string, signature: string }}
 */
function signOwnershipChallenge(challenge, wallet) {
  const c = normalizeChallenge(challenge);
  if (!wallet || typeof wallet.privateKey !== 'string' || typeof wallet.publicKey !== 'string') {
    throw new Error('wallet with a key pair is required');
  }
  if (xrpl.deriveAddress(wallet.publicKey) !== c.address) {
    throw new Error('wallet key pair does not derive to the challenge address');
  }
  return {
    publicKey: wallet.publicKey.toUpperCase(),
    signature: keypairs.sign(challengeMessageHex(c), wallet.privateKey).toUpperCase(),
  };
}

function isPublicKeyHex(publicKey) {
  return typeof publicKey === 'string' && /^(02|03|ED)[0-9A-F]{64}$/i.test(publicKey);
}

/**
 * @param {{ challenge: object, publicKey: string, signature: string, nowMs?: number }} opts
 * @returns {{ valid: boolean, address: string|null, publicKeyHash: string|null,
 *   challengeHash: string|null, reason: string|null }}
 *   reason codes: malformed_challenge, malformed_public_key, malformed_signature,
 *   not_yet_valid, expired, address_mismatch, bad_signature. Holds no EIN, key or secret.
 */
function verifyOwnershipProof({ challenge, publicKey, signature, nowMs = Date.now() } = {}) {
  let c;
  try {
    c = normalizeChallenge(challenge);
  } catch {
    return { valid: false, address: null, publicKeyHash: null, challengeHash: null, reason: 'malformed_challenge' };
  }
  const out = (reason, publicKeyHash = null) => ({
    valid: reason === null,
    address: c.address,
    publicKeyHash,
    challengeHash: challengeHash(c),
    reason,
  });
  if (!isPublicKeyHex(publicKey)) return out('malformed_public_key');
  const pkHash = sha256Hex(Buffer.from(publicKey, 'hex'));
  if (typeof signature !== 'string' || !/^([0-9A-F]{2}){8,72}$/i.test(signature)) {
    return out('malformed_signature', pkHash);
  }
  if (!Number.isSafeInteger(nowMs)) throw new Error('nowMs must be a millisecond timestamp');
  if (nowMs + CLOCK_SKEW_MS < Date.parse(c.issuedAt)) return out('not_yet_valid', pkHash);
  if (nowMs > Date.parse(c.expiresAt)) return out('expired', pkHash);
  let derived;
  try {
    derived = xrpl.deriveAddress(publicKey.toUpperCase());
  } catch {
    return out('malformed_public_key');
  }
  if (derived !== c.address) return out('address_mismatch', pkHash);
  let ok = false;
  try {
    ok = xrpl.verifyKeypairSignature(challengeMessageHex(c), signature.toUpperCase(), publicKey.toUpperCase());
  } catch {
    ok = false;
  }
  return out(ok ? null : 'bad_signature', pkHash);
}

/** Hash-only data for a `verichar/proof` audit memo (no EIN, no key, no address). */
function ownershipProofAuditData(result) {
  if (!result || result.valid !== true) throw new Error('only a valid proof can be recorded');
  return { kind: 'wallet-ownership', v: PROOF_VERSION, challengeHash: result.challengeHash, publicKeyHash: result.publicKeyHash };
}

module.exports = {
  PROOF_VERSION,
  PROOF_HEADER,
  DEFAULT_DOMAIN,
  DEFAULT_TTL_SECONDS,
  createOwnershipChallenge,
  challengeMessage,
  challengeMessageHex,
  challengeHash,
  signOwnershipChallenge,
  isPublicKeyHex,
  verifyOwnershipProof,
  ownershipProofAuditData,
};
