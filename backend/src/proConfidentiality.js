'use strict';

const { createHash, createHmac, hkdfSync, timingSafeEqual } = require('node:crypto');
const { getApplicationDataKey, getApplicationDataKeys } = require('./applicationData');

const CONFIDENTIALITY_TEXT = "Keep protected charities safe\n\nSome charities on VeriChar protect people whose safety depends on staying hidden. When you accept a protected need, you'll see who the charity is and where to deliver.\n\nBy tapping I agree, you promise:\n• I will never share a protected charity's name, location, or address, or anything I learn about the people it serves. That covers posts, photos, reviews, maps, check-ins, and conversations.\n• I will use these details only to fulfill the need I accepted.\n• This promise never expires, even after I stop using VeriPro.\n\nIf you break this promise, VeriChar may remove you from VeriPro and revoke your verification.\n\nNothing here stops you from reporting a crime, or from answering a court order or law enforcement when the law requires it.\n\nConfidentiality acknowledgment v1 · December 31, 2026";

const sha256 = (text) => createHash('sha256').update(String(text), 'utf8').digest('hex');

const CURRENT_AGREEMENT = Object.freeze({
  version: '1',
  effectiveDate: '2026-12-31',
  text: CONFIDENTIALITY_TEXT,
  textSha256: sha256(CONFIDENTIALITY_TEXT),
});

function isCurrentAcceptance(record, memberId, agreement = CURRENT_AGREEMENT) {
  return Boolean(record && memberId
    && String(record.memberId) === String(memberId)
    && record.version === agreement.version
    && record.textSha256 === agreement.textSha256
    && typeof record.text === 'string'
    && sha256(record.text) === record.textSha256);
}

const xrpl = require('xrpl');
const { sealedKeyId } = require('./sealedRecordKey');

function normalizeConfidentialityAddress(account) {
  if (typeof account !== 'string') throw new TypeError('invalid_wallet_address');
  const value = account.trim();
  if (xrpl.isValidClassicAddress(value)) return value;
  if (xrpl.isValidXAddress(value)) {
    try { return xrpl.xAddressToClassicAddress(value).classicAddress; } catch { /* rejected below */ }
  }
  throw new TypeError('invalid_wallet_address');
}

// Domain-separated key derived from the existing server-side application data key.
function confidentialityFingerprintRecord(account, applicationKey) {
  const address = normalizeConfidentialityAddress(account);
  const master = applicationKey === undefined ? getApplicationDataKey()
    : Buffer.isBuffer(applicationKey) && applicationKey.length === 32 ? applicationKey
      : getApplicationDataKey(applicationKey);
  const key = Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), 'verichar deleted pro confidentiality v1', 64));
  return {
    fingerprint: createHmac('sha512', key).update(address, 'utf8').digest('hex'),
    keyId: sealedKeyId(master).toString('hex'),
  };
}

function confidentialityFingerprint(account, applicationKey) {
  return confidentialityFingerprintRecord(account, applicationKey).fingerprint;
}

function confidentialityFingerprintRecords(account) {
  const address = normalizeConfidentialityAddress(account);
  const { current, previous } = getApplicationDataKeys();
  const retired = String(process.env.APPLICATION_DATA_KEY_RETIRED || '')
    .split(',').map((key) => key.trim()).filter(Boolean).map((key) => {
      if (!/^[a-fA-F0-9]{64}$/.test(key)) {
        throw new Error('APPLICATION_DATA_KEY_RETIRED must be a comma-separated list of 32-byte keys encoded as 64 hexadecimal characters.');
      }
      return Buffer.from(key, 'hex');
    });
  const records = [current, previous, ...retired].filter(Boolean)
    .map((key) => confidentialityFingerprintRecord(address, key));
  return [...new Map(records.map((r) => [r.keyId, r])).values()];
}

function confidentialityFingerprints(account) {
  return confidentialityFingerprintRecords(account).map((r) => r.fingerprint);
}

function matchesConfidentialityFingerprint(record, candidates) {
  return candidates.some((c) => (record.keyId == null || record.keyId === c.keyId)
    && sameFingerprint(c.fingerprint, record.fingerprint));
}

function sameFingerprint(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

module.exports = { CURRENT_AGREEMENT, isCurrentAcceptance, sha256, confidentialityFingerprint, confidentialityFingerprints, sameFingerprint, normalizeConfidentialityAddress,
  confidentialityFingerprintRecord, confidentialityFingerprintRecords, matchesConfidentialityFingerprint };
