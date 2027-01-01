'use strict';

const { createCipheriv, createDecipheriv, hkdfSync, randomBytes, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const { withKeyHeader, openSealedBytes, sealedKeyId, HEADER_BYTES } = require('./sealedRecordKey');

const APPLICATION_KINDS = new Set(['charity', 'vendor', 'enterprise', 'donor']);
const VENDOR_TIERS = new Set(['oracle_integrated', 'proof_of_delivery']);

const HEX_KEY_RE = /^[a-fA-F0-9]{64}$/;
const PREVIOUS_KEY_FORMAT_ERROR = 'APPLICATION_DATA_KEY_PREVIOUS must be 32 bytes encoded as 64 hexadecimal characters.';

function getApplicationDataKey(value = process.env.APPLICATION_DATA_KEY) {
  if (typeof value !== 'string' || !HEX_KEY_RE.test(value)) {
    throw new Error('APPLICATION_DATA_KEY must be 32 bytes encoded as 64 hexadecimal characters.');
  }
  return Buffer.from(value, 'hex');
}

/**
 * Key rotation (zero custody). APPLICATION_DATA_KEY is always the CURRENT key: every write (AES-GCM
 * seal, blind index, HMAC) uses it. APPLICATION_DATA_KEY_PREVIOUS is optional and READ-ONLY: it is
 * only tried when something fails to authenticate under the current key, or (for blind indexes)
 * looked up next to the current one, so rows written before a rotation stay readable until they are
 * re-sealed. Unset, empty, or whitespace-only means "no previous key". A set value must be 64 hex
 * characters (or a 32-byte Buffer) AND differ from the current key; anything else throws (fail
 * closed). Errors never contain key material.
 * @param {string|Buffer|Uint8Array|null|undefined} value  previous key (default: env APPLICATION_DATA_KEY_PREVIOUS)
 * @param {string|Buffer|Uint8Array|undefined} currentKey  current key to compare with (default: env APPLICATION_DATA_KEY)
 * @returns {Buffer|null}
 */
function getPreviousApplicationDataKey(value = process.env.APPLICATION_DATA_KEY_PREVIOUS, currentKey = process.env.APPLICATION_DATA_KEY) {
  if (value === undefined || value === null) return null;
  let previous;
  if (typeof value === 'string') {
    if (value.trim() === '') return null;
    if (!HEX_KEY_RE.test(value)) throw new Error(PREVIOUS_KEY_FORMAT_ERROR);
    previous = Buffer.from(value, 'hex');
  } else if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new Error(PREVIOUS_KEY_FORMAT_ERROR);
    previous = Buffer.from(value);
  } else {
    throw new Error(PREVIOUS_KEY_FORMAT_ERROR);
  }
  let current = null;
  if (typeof currentKey === 'string' && HEX_KEY_RE.test(currentKey)) current = Buffer.from(currentKey, 'hex');
  else if (currentKey instanceof Uint8Array && currentKey.length === 32) current = Buffer.from(currentKey);
  if (current && timingSafeEqual(previous, current)) throw new Error('APPLICATION_DATA_KEY_PREVIOUS must differ from APPLICATION_DATA_KEY.');
  return previous;
}

/**
 * The current key plus the optional previous key, both validated.
 * @returns {{ current: Buffer, previous: Buffer|null }}
 */
function getApplicationDataKeys(currentValue = process.env.APPLICATION_DATA_KEY, previousValue = process.env.APPLICATION_DATA_KEY_PREVIOUS) {
  const current = Buffer.isBuffer(currentValue) && currentValue.length === 32 ? currentValue : getApplicationDataKey(currentValue);
  return { current, previous: getPreviousApplicationDataKey(previousValue, current) };
}

const AUTH_TAG_BYTES = 16;
const NONCE_BYTES = 12;
// Format version 2: HKDF-SHA-256 subkey, AAD bound to the row (or to a fixed unbound label).
const BOUND_SEAL_VERSION = 2;
const PRIVATE_DATA_INFO = 'verichar application private data v1';
const UNBOUND_PRIVATE_DATA_INFO = 'verichar application private data v1 unbound';
const UNBOUND_AAD = Buffer.from('verichar application private data unbound v1', 'utf8');
const SEAL_MAGIC = Buffer.from('VCK', 'ascii');
// Legacy version 1 and no-header records are not read from this time on.
const LEGACY_PRIVATE_DATA_UNTIL_MS = Date.parse('2027-03-31T00:00:00Z');

/** HKDF-SHA-256 subkey of APPLICATION_DATA_KEY. Row values and non-row values use different keys. */
function derivePrivateDataKey(master, bound) {
  const info = bound ? PRIVATE_DATA_INFO : UNBOUND_PRIVATE_DATA_INFO;
  return Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), info, 32));
}

function headerV2(subkey) {
  return Buffer.concat([SEAL_MAGIC, Buffer.from([BOUND_SEAL_VERSION]), sealedKeyId(subkey)]);
}

/** Header of a version 2 record, or null. */
function readV2Header(stored) {
  if (!Buffer.isBuffer(stored) || stored.length < HEADER_BYTES) return null;
  if (!stored.subarray(0, 3).equals(SEAL_MAGIC) || stored[3] !== BOUND_SEAL_VERSION) return null;
  return { header: stored.subarray(0, HEADER_BYTES), body: stored.subarray(HEADER_BYTES), keyId: stored.subarray(4, HEADER_BYTES) };
}

/**
 * Row binding for an applications row: { table: 'applications', id, kind }.
 * Accepts a binding or a row ({ id, kind }). Returns null when id or kind is missing.
 */
function rowBinding(binding) {
  if (!binding || typeof binding !== 'object') return null;
  const { id, kind } = binding;
  if (id === undefined || id === null || id === '' || typeof kind !== 'string' || kind === '') return null;
  if (binding.table !== undefined && binding.table !== 'applications') return null;
  return Buffer.from(JSON.stringify({ table: 'applications', id: String(id).toLowerCase(), kind }), 'utf8');
}

/**
 * Context of a sealed record on open: the row binding, or null for a non-row value.
 * A record that names only part of a row (or another table) is refused.
 */
function openBinding(record) {
  const bound = rowBinding(record);
  if (bound) return bound;
  const has = (field) => record[field] !== undefined;
  if (has('id') || has('kind') || has('table')) throw new Error('private_data_binding_invalid');
  return null;
}

function assertAuthTag(tag) {
  if (!(tag instanceof Uint8Array) || tag.length !== AUTH_TAG_BYTES) throw new Error('private_data_auth_tag_invalid');
}

/**
 * Seal private data. New seals use the HKDF-SHA-256 subkey of the current key labeled
 * "verichar application private data v1" and a version 2 key id header.
 *
 * binding: the applications row the data is stored in ({ id, kind }). When given, the AAD is the
 * row binding { table: 'applications', id, kind } plus the header, so the sealed fields cannot be
 * copied onto another row. Without a binding (sealed values stored outside applications, such as
 * Xaman request scopes, reviewer notes and location evidence) a separate subkey labeled
 * "verichar application private data v1 unbound" is used, with a fixed unbound label plus the
 * header as AAD.
 */
function encryptPrivateData(value, key = getApplicationDataKey(), binding = null) {
  const master = Buffer.isBuffer(key) && key.length === 32 ? key : getApplicationDataKey(key);
  const bound = binding === null || binding === undefined ? null : rowBinding(binding);
  if (binding !== null && binding !== undefined && !bound) throw new Error('private_data_binding_invalid');
  const subkey = derivePrivateDataKey(master, Boolean(bound));
  const header = headerV2(subkey);
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', subkey, nonce, { authTagLength: AUTH_TAG_BYTES });
  cipher.setAAD(Buffer.concat([bound || UNBOUND_AAD, header]));
  const data = Buffer.concat([
    cipher.update(JSON.stringify(value), 'utf8'),
    cipher.final(),
  ]);
  return { data: Buffer.concat([header, data]), nonce, authTag: cipher.getAuthTag() };
}

/** Legacy open: raw APPLICATION_DATA_KEY, AAD = key id header (or none before headers existed). */
function openAesGcm(record, key, body = record.private_data, aad = null) {
  assertAuthTag(record.private_auth_tag);
  const decipher = createDecipheriv('aes-256-gcm', key, record.private_nonce, { authTagLength: AUTH_TAG_BYTES });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(record.private_auth_tag);
  return Buffer.concat([
    decipher.update(body),
    decipher.final(),
  ]).toString('utf8');
}

function openV2(record, subkey, body, aadPrefix) {
  const decipher = createDecipheriv('aes-256-gcm', subkey, record.private_nonce, { authTagLength: AUTH_TAG_BYTES });
  decipher.setAAD(aadPrefix);
  decipher.setAuthTag(record.private_auth_tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
}

/**
 * Decrypt with the current key; when that fails authentication, retry with the previous key (see
 * getPreviousApplicationDataKey). previousKey: undefined = env APPLICATION_DATA_KEY_PREVIOUS,
 * null = no fallback. A misconfigured previous key throws even if the current key would work.
 *
 * Version 2 records (new format) open only under the HKDF subkey for the caller's context.
 * A record that carries the row's id and kind opens only with that row binding and the row key.
 * A record without id and kind opens only with the unbound label and the separate unbound key.
 * Records written before version 2
 * (version 1 header, or no header) use the legacy raw key and header-only AAD.
 * @returns {{ value: any, usedPrevious: boolean }}
 */
function decryptPrivateDataWithKeyInfo(record, key = getApplicationDataKey(), previousKey) {
  const previous = getPreviousApplicationDataKey(previousKey, key);
  assertAuthTag(record.private_auth_tag);
  const stored = Buffer.from(record.private_data);
  const v2 = readV2Header(stored);
  if (v2) {
    const masters = [key, previous].filter((k) => k);
    const bound = openBinding(record);
    const aad = Buffer.concat([bound || UNBOUND_AAD, v2.header]);
    for (const master of masters) {
      const subkey = derivePrivateDataKey(master, Boolean(bound));
      let plaintext;
      try {
        plaintext = openV2(record, subkey, v2.body, aad);
      } catch { continue; /* next key */ }
      return { value: JSON.parse(plaintext), usedPrevious: master === previous && master !== key };
    }
    // A legacy record can start with these bytes by chance; try it as legacy below.
  }
  if (!(Date.now() < LEGACY_PRIVATE_DATA_UNTIL_MS)) {
    throw new Error('private_data_legacy_format_expired');
  }
  // Records with a key id header and records written before it (no header) are both read;
  // the current key is tried first, then the previous key.
  const opened = openSealedBytes(stored, null, [
    { key, open: (body, aad) => openAesGcm(record, key, body, aad) },
    { key: previous, open: (body, aad) => openAesGcm(record, previous, body, aad) },
  ]);
  if (!opened) {
    // Same error as before for a record that does not authenticate.
    openAesGcm(record, key);
  }
  const usedPrevious = Boolean(previous) && opened.key === previous;
  return { value: JSON.parse(opened.plaintext), usedPrevious };
}

function decryptPrivateData(record, key = getApplicationDataKey(), previousKey) {
  return decryptPrivateDataWithKeyInfo(record, key, previousKey).value;
}

function requiredText(value, field, maxLength) {
  if (typeof value !== 'string') throw new Error(`invalid_${field}`);
  const normalized = value.trim();
  if (!normalized || normalized.length > maxLength) {
    throw new Error(`invalid_${field}`);
  }
  return normalized;
}

function validateApplication(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('invalid_application');
  }
  if (input.privacyConsent !== true) throw new Error('invalid_privacy_consent');

  const kind = input.kind;
  if (!APPLICATION_KINDS.has(kind)) throw new Error('invalid_kind');
  if ('publicListing' in input && typeof input.publicListing !== 'boolean') {
    throw new Error('invalid_public_listing');
  }
  if (kind === 'charity' && input.publicSummary !== undefined && typeof input.publicSummary !== 'string') {
    throw new Error('invalid_public_summary');
  }

  let organizationName = '';
  if (kind === 'donor') {
    if (input.organizationName !== undefined && input.organizationName !== null && input.organizationName !== '') {
      organizationName = requiredText(input.organizationName, 'organization_name', 160);
    }
  } else {
    organizationName = requiredText(input.organizationName, 'organization_name', 160);
  }
  const contactName = requiredText(input.contactName, 'contact_name', 120);
  const contactEmail = requiredText(input.contactEmail, 'contact_email', 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail)) {
    throw new Error('invalid_contact_email');
  }

  let website = '';
  if (kind !== 'donor' && input.website) {
    if (typeof input.website !== 'string' || input.website.length > 2048) {
      throw new Error('invalid_website');
    }
    let parsed;
    try {
      parsed = new URL(input.website);
    } catch {
      throw new Error('invalid_website');
    }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
      throw new Error('invalid_website');
    }
    website = parsed.href;
  }

  let xrplAccount = null;
  // The waitlist only asks charities and vendors for an XRPL account.
  if ((kind === 'charity' || kind === 'vendor') && input.xrplAccount) {
    if (typeof input.xrplAccount !== 'string' || !xrpl.isValidClassicAddress(input.xrplAccount)) {
      throw new Error('invalid_xrpl_account');
    }
    xrplAccount = input.xrplAccount;
  }

  let taxId = '';
  if (kind === 'charity') {
    if (typeof input.taxId !== 'string' || !/^\d{2}-?\d{7}$/.test(input.taxId.trim())) {
      throw new Error('invalid_tax_id');
    }
    taxId = input.taxId.trim().replace('-', '');
  }

  let vendorTier = null;
  if (input.vendorTier !== undefined && input.vendorTier !== null && input.vendorTier !== '') {
    if (kind !== 'vendor' || typeof input.vendorTier !== 'string' || !VENDOR_TIERS.has(input.vendorTier)) {
      throw new Error('invalid_vendor_tier');
    }
    vendorTier = input.vendorTier;
  }

  const publicListing = input.publicListing === true;
  if (publicListing && kind !== 'charity') {
    throw new Error('invalid_public_listing');
  }

  let publicSummary = '';
  if (publicListing) {
    publicSummary = requiredText(input.publicSummary, 'public_summary', 500);
  } else if (kind === 'charity' && typeof input.publicSummary === 'string') {
    publicSummary = input.publicSummary.trim().slice(0, 500);
  }

  return {
    kind,
    publicName: '',
    publicSummary: '',
    xrplAccount: null,
    publicListing,
    privateData: {
      organizationName,
      contactName,
      contactEmail,
      website,
      taxId,
      xrplAccount,
      publicSummary,
      ...(kind === 'vendor' ? { vendorTier } : {}),
    },
  };
}

module.exports = {
  APPLICATION_KINDS,
  VENDOR_TIERS,
  decryptPrivateData,
  decryptPrivateDataWithKeyInfo,
  encryptPrivateData,
  getApplicationDataKey,
  getApplicationDataKeys,
  getPreviousApplicationDataKey,
  validateApplication,
};
