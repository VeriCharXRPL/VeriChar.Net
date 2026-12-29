'use strict';

const { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const { withKeyHeader, openSealedBytes } = require('./sealedRecordKey');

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

/**
 * Seal private data under the current key. The stored bytes carry the key id header
 * (sealedRecordKey.js), authenticated as additional data.
 */
function encryptPrivateData(value, key = getApplicationDataKey()) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const header = withKeyHeader(key, Buffer.alloc(0));
  cipher.setAAD(header);
  const data = Buffer.concat([
    cipher.update(JSON.stringify(value), 'utf8'),
    cipher.final(),
  ]);
  return { data: Buffer.concat([header, data]), nonce, authTag: cipher.getAuthTag() };
}

function openAesGcm(record, key, body = record.private_data, aad = null) {
  const decipher = createDecipheriv('aes-256-gcm', key, record.private_nonce);
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(record.private_auth_tag);
  return Buffer.concat([
    decipher.update(body),
    decipher.final(),
  ]).toString('utf8');
}

/**
 * Decrypt with the current key; when that fails authentication, retry with the previous key (see
 * getPreviousApplicationDataKey). previousKey: undefined = env APPLICATION_DATA_KEY_PREVIOUS,
 * null = no fallback. A misconfigured previous key throws even if the current key would work.
 * @returns {{ value: any, usedPrevious: boolean }}  usedPrevious = the row still needs re-encrypting
 */
function decryptPrivateDataWithKeyInfo(record, key = getApplicationDataKey(), previousKey) {
  const previous = getPreviousApplicationDataKey(previousKey, key);
  // Records with a key id header and records written before it (no header) are both read;
  // the current key is tried first, then the previous key.
  const opened = openSealedBytes(Buffer.from(record.private_data), null, [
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
