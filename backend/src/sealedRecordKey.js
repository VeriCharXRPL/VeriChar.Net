'use strict';

/**
 * Key id and version for server-sealed records (AES-256-GCM under APPLICATION_DATA_KEY or an
 * HKDF subkey of it).
 *
 * New sealed bytes start with a short header: magic "VCK", a format version, and an 8-byte
 * key id. The key id is a one-way fingerprint of the sealing key (HMAC-SHA-256 under a fixed
 * label, truncated), so it names the key without revealing anything about it. Records written
 * before this header existed have no header and are still read by trying the current key and
 * then the previous key, exactly as before.
 *
 * The header is authenticated: it is appended to the record's AES-GCM additional data, so a
 * changed key id or version makes decryption fail.
 */

const { createHmac } = require('node:crypto');

const MAGIC = Buffer.from('VCK', 'ascii');
const SEALED_RECORD_VERSION = 1;
const KEY_ID_BYTES = 8;
const HEADER_BYTES = MAGIC.length + 1 + KEY_ID_BYTES;
const KEY_ID_LABEL = 'verichar sealed record key id v1';

/** 8-byte key id of a 32-byte sealing key. */
function sealedKeyId(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('sealed record key must be 32 bytes');
  return createHmac('sha256', key).update(KEY_ID_LABEL, 'utf8').digest().subarray(0, KEY_ID_BYTES);
}

function headerFor(key) {
  return Buffer.concat([MAGIC, Buffer.from([SEALED_RECORD_VERSION]), sealedKeyId(key)]);
}

/** Put the key id header in front of freshly sealed bytes. */
function withKeyHeader(key, sealed) {
  return Buffer.concat([headerFor(key), sealed]);
}

/**
 * Read the header of stored sealed bytes.
 * @returns {{ version: number, keyId: Buffer, body: Buffer, header: Buffer } | null} null for a
 *   record written before key ids (or with an unknown version, which is then tried as legacy)
 */
function readKeyHeader(stored) {
  if (!Buffer.isBuffer(stored) || stored.length < HEADER_BYTES) return null;
  if (!stored.subarray(0, MAGIC.length).equals(MAGIC)) return null;
  const version = stored[MAGIC.length];
  if (version !== SEALED_RECORD_VERSION) return null;
  return {
    version,
    keyId: stored.subarray(MAGIC.length + 1, HEADER_BYTES),
    body: stored.subarray(HEADER_BYTES),
    header: stored.subarray(0, HEADER_BYTES),
  };
}

const joinAad = (aad, header) => (aad ? Buffer.concat([Buffer.from(aad), header]) : Buffer.from(header));

/**
 * Open sealed bytes that may or may not carry a key header.
 * `candidates` are [{ key, open(body, aad) }] in order: current key first, then previous.
 * `open` decrypts and authenticates the body with the given AAD and throws on failure.
 * Legacy records (no header) are opened with the original AAD.
 */
function openSealedBytes(stored, aad, candidates) {
  const parsed = readKeyHeader(stored);
  if (parsed) {
    // Try the key the header names first, then the others, so a mislabeled header never hides a readable record.
    const named = candidates.filter((c) => c.key && sealedKeyId(c.key).equals(parsed.keyId));
    const rest = candidates.filter((c) => !named.includes(c));
    const aadWithHeader = joinAad(aad, parsed.header);
    for (const c of [...named, ...rest]) {
      if (!c.key) continue;
      try { return { plaintext: c.open(parsed.body, aadWithHeader), key: c.key, version: parsed.version, keyId: parsed.keyId.toString('hex') }; } catch { /* next key */ }
    }
    // A legacy record can start with the magic bytes by chance; fall through and try it as legacy.
  }
  for (const c of candidates) {
    if (!c.key) continue;
    try { return { plaintext: c.open(stored, aad), key: c.key, version: null, keyId: null }; } catch { /* next key */ }
  }
  return null;
}

module.exports = {
  SEALED_RECORD_VERSION,
  HEADER_BYTES,
  sealedKeyId,
  headerFor,
  withKeyHeader,
  readKeyHeader,
  joinAad,
  openSealedBytes,
};
