'use strict';

/**
 * Own-oracle party statements (Q1; oracle-rules R10, R35). Pure functions, no I/O.
 *
 * In VeriChar's own oracle, each need has two release keys, held by its two parties: the VENDOR (the escrow Destination) and the
 * CHARITY (its linked wallet). Each makes a P-256 release key pair on its own machine
 * (npm run oracle:keys -- keygen) and registers only the PUBLIC key for a need, with a
 * statement signed by its XRPL account:
 *
 *   key statement  { kind: "verichar/release-key", v: 1, network: "testnet", needId, role,
 *                    address, keyId }
 *   charity half   { kind: "verichar/charity-half", v: 1, network: "testnet", condition,
 *                    address, halfHash }
 *
 * The signed bytes are the UTF-8 canonical JSON (sorted keys, no whitespace) of the
 * statement, hex-encoded, signed with the account's master key pair. Anyone can check a
 * statement from public data: the public key derives to the address and the signature is
 * valid (xrpl.org: https://xrpl.org/docs/concepts/accounts/cryptographic-keys,
 * https://xrpl.org/docs/concepts/accounts/addresses). Implementation: xrpl.js
 * deriveAddress / verifyKeypairSignature and the ripple-keypairs copy xrpl.js loads (same
 * as walletProof.js). A statement names one need (or one gift condition) and one key, so
 * replaying it can only register the same thing again; the stores write each once.
 *
 * Honest limit: accounts that sign only with a regular key or a signer list cannot make
 * these statements (same limit as walletProof.js).
 */

const { NETWORK } = require('./config');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { canonicalize, publicJwk, mlKemPublicKeyOf, ROLES, CONDITION_RE } = require('./releaseKit');

const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PUBLIC_KEY_RE = /^(02|03|ED)[0-9A-F]{64}$/;
const SIGNATURE_RE = /^([0-9A-F]{2}){8,72}$/;

const sha256Hex = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

/**
 * Fingerprint of a release public key (same value as releaseKit.keyIdOf). With an
 * ML-KEM-768 public key (hybrid key, FIPS 203) the fingerprint commits to both keys, so the
 * XRPL-signed key statement below covers the post-quantum key too.
 */
function keyIdFor(jwk, mlKemPublicKey) {
  if (mlKemPublicKey === undefined || mlKemPublicKey === null) return sha256Hex(canonicalize(publicJwk(jwk)));
  return sha256Hex(canonicalize({ ...publicJwk(jwk), mlkem768: mlKemPublicKeyOf(mlKemPublicKey) }));
}

function keyStatement({ needId, role, address, publicKeyJwk, mlKemPublicKey }) {
  const n = typeof needId === 'string' ? needId.toLowerCase() : '';
  if (!UUID_RE.test(n)) throw new Error('needId must be a UUID');
  if (!ROLES.includes(role)) throw new Error('role must be vendor or charity');
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) throw new Error('address must be a classic XRPL address');
  return { address, keyId: keyIdFor(publicKeyJwk, mlKemPublicKey), kind: 'verichar/release-key', needId: n, network: NETWORK, role, v: 1 };
}

/** Hash of a re-locked charity half, as the charity signs it. */
function halfHash(half) {
  return sha256Hex(canonicalize(half));
}

function charityHalfStatement({ condition, address, half }) {
  const c = typeof condition === 'string' ? condition.toUpperCase() : '';
  if (!CONDITION_RE.test(c)) throw new Error('condition must be a PREIMAGE-SHA-256 condition');
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) throw new Error('address must be a classic XRPL address');
  return { address, condition: c, halfHash: halfHash(half), kind: 'verichar/charity-half', network: NETWORK, v: 1 };
}

const messageHex = (statement) => Buffer.from(canonicalize(statement), 'utf8').toString('hex').toUpperCase();

/** Sign a statement with an xrpl.js Wallet (run on the party's own machine). */
function signStatement(statement, wallet) {
  if (!wallet || typeof wallet.privateKey !== 'string' || typeof wallet.publicKey !== 'string') throw new Error('wallet with a key pair is required');
  if (xrpl.deriveAddress(wallet.publicKey) !== statement.address) throw new Error('wallet does not derive to the statement address');
  return { publicKey: wallet.publicKey.toUpperCase(), signature: keypairs.sign(messageHex(statement), wallet.privateKey).toUpperCase() };
}

/**
 * Check a signed statement. @returns {string|null} null when valid, else a reason code:
 * malformed_public_key, malformed_signature, address_mismatch, bad_signature
 */
function verifyStatement(statement, { publicKey, signature } = {}) {
  const pk = typeof publicKey === 'string' ? publicKey.toUpperCase() : '';
  const sig = typeof signature === 'string' ? signature.toUpperCase() : '';
  if (!PUBLIC_KEY_RE.test(pk)) return 'malformed_public_key';
  if (!SIGNATURE_RE.test(sig)) return 'malformed_signature';
  let derived;
  try {
    derived = xrpl.deriveAddress(pk);
  } catch {
    return 'malformed_public_key';
  }
  if (derived !== statement.address) return 'address_mismatch';
  try {
    return xrpl.verifyKeypairSignature(messageHex(statement), sig, pk) ? null : 'bad_signature';
  } catch {
    return 'bad_signature';
  }
}

const BACKUP_ROLES = Object.freeze(['vendor_backup', 'charity_backup']);

/**
 * Authorization statement signed by a party's XRPL account binding a backup-officer
 * release public key to a specific need and role. Prevents backup key forgery or swapping.
 */
function backupKeyStatement({ needId, role, address, publicKeyJwk, mlKemPublicKey, officerLabel = null }) {
  const n = typeof needId === 'string' ? needId.toLowerCase() : '';
  if (!UUID_RE.test(n)) throw new Error('needId must be a UUID');
  if (!BACKUP_ROLES.includes(role)) throw new Error('role must be vendor_backup or charity_backup');
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) throw new Error('address must be a classic XRPL address');
  const label = typeof officerLabel === 'string' && officerLabel.trim() ? officerLabel.trim().slice(0, 64) : null;
  return {
    address,
    keyId: keyIdFor(publicKeyJwk, mlKemPublicKey),
    kind: 'verichar/backup-release-key',
    needId: n,
    network: NETWORK,
    ...(label ? { officerLabel: label } : {}),
    role,
    v: 1,
  };
}

/**
 * Verify a backup-officer key's XRPL signature binding.
 * @returns {string|null} null when valid, else a reason code.
 */
function verifyBackupKeyBinding({ needId, role, address, backupKey } = {}) {
  if (!backupKey || typeof backupKey !== 'object') return 'backup_key_invalid';
  if (typeof backupKey.publicKey !== 'string' || typeof backupKey.signature !== 'string') {
    return 'backup_key_signature_missing';
  }
  let statement;
  try {
    statement = backupKeyStatement({
      needId,
      role,
      address,
      publicKeyJwk: backupKey.publicKeyJwk,
      mlKemPublicKey: backupKey.mlKemPublicKey,
      officerLabel: backupKey.officerLabel,
    });
  } catch {
    return 'backup_key_statement_invalid';
  }
  if (backupKey.keyId !== undefined && backupKey.keyId !== statement.keyId) {
    return 'backup_key_id_mismatch';
  }
  if (backupKey.role !== undefined && backupKey.role !== role) {
    return 'backup_key_role_mismatch';
  }
  return verifyStatement(statement, { publicKey: backupKey.publicKey, signature: backupKey.signature });
}

/*
 * Algorithm labels for registered release keys (crypto agility). They are stored nowhere and
 * signed by nobody: they are read off the registered public key and its attestation, so the
 * statement a party signs in Xaman or with its wallet stays byte-identical (v1). A future
 * post-quantum signature scheme gets its own label here without changing existing records.
 */
const KEY_STATEMENT_VERSION = 1;
const RELEASE_KEY_ALGS = Object.freeze({
  classical: 'ECDH-ES-P256+HKDF-SHA256+A256GCM', // share v2
  hybrid: 'ECDH-ES-P256+ML-KEM-768+HKDF-SHA256+A256GCM', // share v3
});
const XRPL_SIGNATURE_ALG = 'xrpl-account-signature'; // secp256k1 or Ed25519 master key, or a Xaman SignIn memo

/**
 * Algorithm and version labels for one registered release key record.
 * @returns {{ statementVersion: number, shareVersion: 2|3, keyAlg: string, signatureAlg: string|null }}
 */
function releaseKeyAlgorithms(record) {
  const hybrid = Boolean(record && typeof record.mlKemPublicKey === 'string' && record.mlKemPublicKey.length > 0);
  const signed = Boolean(record) && record.attestation !== 'charity_wallet_session';
  return {
    statementVersion: KEY_STATEMENT_VERSION,
    shareVersion: hybrid ? 3 : 2,
    keyAlg: hybrid ? RELEASE_KEY_ALGS.hybrid : RELEASE_KEY_ALGS.classical,
    signatureAlg: signed ? XRPL_SIGNATURE_ALG : null,
  };
}

module.exports = {
  BACKUP_ROLES,
  keyIdFor,
  keyStatement,
  backupKeyStatement,
  verifyBackupKeyBinding,
  charityHalfStatement,
  halfHash,
  messageHex,
  signStatement,
  verifyStatement,
  KEY_STATEMENT_VERSION,
  RELEASE_KEY_ALGS,
  releaseKeyAlgorithms,
};
