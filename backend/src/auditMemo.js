'use strict';

/**
 * VeriChar on-chain audit memos (hashes only, no PII).
 *
 * XRPL rules checked against:
 * - https://xrpl.org/docs/references/protocol/transactions/common-fields
 *   Memos is a common field on every transaction. Each item is { Memo: { MemoType?,
 *   MemoData?, MemoFormat? } }. MemoType and MemoFormat are hex encodings of
 *   URL-safe characters (RFC 3986). MemoData is arbitrary hex. The entire Memos
 *   field is limited to 1 KB when serialized in binary format.
 * - EscrowCreate / EscrowFinish / EscrowCancel, CredentialCreate /
 *   CredentialAccept / CredentialDelete, and PermissionedDomainSet all say they use the common
 *   fields in addition to their type-specific fields, so they accept Memos:
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel
 *   https://xrpl.org/docs/references/protocol/transactions/types/credentialcreate
 *   https://xrpl.org/docs/references/protocol/transactions/types/credentialaccept
 *   https://xrpl.org/docs/references/protocol/transactions/types/credentialdelete
 *   https://xrpl.org/docs/references/protocol/transactions/types/permissioneddomainset
 *   SignerListSet and AccountSet also use the common fields (multisig release account):
 *   https://xrpl.org/docs/references/protocol/transactions/types/signerlistset
 *   DepositPreauth also uses the common fields (credential deposit gating):
 *   https://xrpl.org/docs/references/protocol/transactions/types/depositpreauth
 *   vendor-oracle-attestation / vendor-pod-verified ride on EscrowFinish (two-tier
 *   vendor verification, vendorVerification.js); still hashes only.
 * - Hex encoding uses xrpl.convertStringToHex / convertHexToString (UTF-8).
 *   Serialized size is measured with xrpl.encode, the binary format in
 *   https://xrpl.org/docs/references/protocol/binary-format
 * - Ledger lookup uses the tx method (api_version 2):
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/transaction-methods/tx
 */

const { createHash, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');

const SCHEMA_VERSION = 1;
const MEMO_FORMAT = 'application/json';
const MEMO_TYPE_PREFIX = 'verichar/';
const MAX_MEMOS_SERIALIZED_BYTES = 1024;

// From xrpl.org Transaction Common Fields: characters allowed in MemoType and MemoFormat.
const URL_ALLOWED_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%";
const URL_ALLOWED_SET = new Set(URL_ALLOWED_CHARS);

const ALLOWED_EVENTS = Object.freeze([
  'page',
  'verification',
  'escrow-create',
  'escrow-finish',
  'escrow-cancel',
  'credential-issue',
  'credential-accept',
  'credential-delete',
  'permissioned-domain-set',
  'proof',
  'signer-list-set',
  'account-set',
  'deposit-preauth',
  'vendor-oracle-attestation',
  'vendor-pod-verified',
]);

const SECRET_DATA_KEYS = new Set([
  'fulfillment',
  'preimage',
  'seed',
  'secret',
  'privatekey',
  'private_key',
  'familyseed',
  'family_seed',
  'sealingkey',
  'sealing_key',
  'keyshare',
  'keyshares',
  'key_shares',
]);

// Official example addresses from xrpl.org common-fields / escrow docs, used only
// as dummy accounts when measuring serialized Memos size with xrpl.encode.
const SIZE_CHECK_ACCOUNT = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';
const SIZE_CHECK_DESTINATION = 'r3kmLJN5D28dHuH8vZNUZpMC43pEHpaocV';

function canonicalize(value) {
  if (value === null) return 'null';

  const type = typeof value;
  if (type === 'string' || type === 'boolean') return JSON.stringify(value);
  if (type === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('canonical JSON cannot include non-finite numbers');
    }
    return JSON.stringify(value);
  }
  if (type !== 'object') {
    throw new Error(`canonical JSON cannot include ${type}`);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(',')}]`;
  }

  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('canonical JSON only accepts plain objects and arrays');
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new Error('canonical JSON cannot include symbol keys');
  }

  const keys = Object.keys(value).sort();
  const parts = keys.map((key) => {
    if (value[key] === undefined) {
      throw new Error(`canonical JSON cannot include undefined at key ${key}`);
    }
    return `${JSON.stringify(key)}:${canonicalize(value[key])}`;
  });
  return `{${parts.join(',')}}`;
}

function hashCanonical(value) {
  return createHash('sha256').update(canonicalize(value), 'utf8').digest('hex');
}

function assertNoSecretKeys(value, path = 'data') {
  if (value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertNoSecretKeys(item, `${path}[${index}]`));
    return;
  }
  for (const key of Object.keys(value)) {
    if (SECRET_DATA_KEYS.has(key.toLowerCase())) {
      throw new Error(`audit data must not include secret field ${path}.${key}`);
    }
    assertNoSecretKeys(value[key], `${path}.${key}`);
  }
}

function normalizeCodeHash(codeHash) {
  if (typeof codeHash !== 'string' || !/^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(codeHash)) {
    throw new Error('codeHash must be a 40- or 64-character hexadecimal commit hash');
  }
  return codeHash.toLowerCase();
}

function isUrlAllowed(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  for (const character of text) {
    if (!URL_ALLOWED_SET.has(character)) return false;
  }
  return true;
}

function assertUrlSafe(text, field) {
  if (!isUrlAllowed(text)) {
    throw new Error(`${field} must contain only URL-allowed characters as defined by xrpl.org`);
  }
}

function hexEncodeUtf8(text) {
  return xrpl.convertStringToHex(text);
}

function hexDecodeUtf8(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error('memo field must be even-length hexadecimal');
  }
  return xrpl.convertHexToString(hex);
}

function equalHexOrText(left, right) {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Serialized size of the Memos field in bytes, including its field ID, using
 * xrpl.encode (XRPL canonical binary format). The official limit is 1 KB.
 */
function serializedMemosSize(memos) {
  const base = {
    TransactionType: 'Payment',
    Account: SIZE_CHECK_ACCOUNT,
    Destination: SIZE_CHECK_DESTINATION,
    Amount: '1',
    Fee: '10',
    Sequence: 1,
    SigningPubKey: '',
  };
  const without = xrpl.encode(base);
  const withMemos = xrpl.encode({ ...base, Memos: memos });
  return (withMemos.length - without.length) / 2;
}

function assertMemosSizeLimit(memos) {
  const size = serializedMemosSize(memos);
  if (size > MAX_MEMOS_SERIALIZED_BYTES) {
    throw new Error(
      `Memos serialized size ${size} exceeds the 1 KB limit from xrpl.org (${MAX_MEMOS_SERIALIZED_BYTES} bytes)`
    );
  }
  return size;
}

function buildMemoPayload({ event, data, codeHash }) {
  if (!ALLOWED_EVENTS.includes(event)) {
    throw new Error(`unsupported audit event: ${event}`);
  }
  if (data === undefined) {
    throw new Error('audit data is required so a hash can be written on-chain');
  }
  assertNoSecretKeys(data);
  const payload = {
    codeHash: normalizeCodeHash(codeHash),
    dataHash: hashCanonical(data),
    event,
    v: SCHEMA_VERSION,
  };
  return payload;
}

/**
 * Build a single XRPL Memo object for a VeriChar audit event.
 * Only hashes go on-chain. `data` itself is never placed in MemoData.
 */
function buildAuditMemo({ event, data, codeHash } = {}) {
  const memoType = `${MEMO_TYPE_PREFIX}${event}`;
  assertUrlSafe(memoType, 'MemoType');
  assertUrlSafe(MEMO_FORMAT, 'MemoFormat');

  const payload = buildMemoPayload({ event, data, codeHash });
  const memoDataJson = canonicalize(payload);
  const memo = {
    Memo: {
      MemoData: hexEncodeUtf8(memoDataJson),
      MemoFormat: hexEncodeUtf8(MEMO_FORMAT),
      MemoType: hexEncodeUtf8(memoType),
    },
  };
  assertMemosSizeLimit([memo]);
  return memo;
}

/**
 * Attach a VeriChar audit memo to a transaction if `audit` is provided.
 * Backward compatible: omitted / null / undefined leaves the tx unchanged.
 * `event` is set by the caller (the transaction builder) so the type stays consistent.
 */
function attachAuditMemo(tx, audit, event) {
  if (audit == null) return tx;
  if (typeof audit !== 'object' || Array.isArray(audit)) {
    throw new Error('audit must be { codeHash, data } or omitted');
  }
  const memo = buildAuditMemo({
    event,
    data: audit.data,
    codeHash: audit.codeHash,
  });
  if (tx.Memos) {
    throw new Error('transaction already has Memos; VeriChar attaches at most one audit memo');
  }
  const memos = [memo];
  assertMemosSizeLimit(memos);
  return { ...tx, Memos: memos };
}

function unwrapMemo(entry) {
  if (!entry || typeof entry !== 'object') {
    throw new Error('memo entry is missing');
  }
  return entry.Memo ? entry.Memo : entry;
}

function decodeAuditMemo(memoEntry) {
  const memo = unwrapMemo(memoEntry);
  const memoType = hexDecodeUtf8(memo.MemoType);
  const memoFormat = hexDecodeUtf8(memo.MemoFormat);
  const memoData = hexDecodeUtf8(memo.MemoData);

  if (!equalHexOrText(memoFormat, MEMO_FORMAT)) {
    throw new Error(`unexpected MemoFormat: ${memoFormat}`);
  }
  if (!memoType.startsWith(MEMO_TYPE_PREFIX)) {
    throw new Error(`unexpected MemoType: ${memoType}`);
  }

  let payload;
  try {
    payload = JSON.parse(memoData);
  } catch {
    throw new Error('MemoData is not JSON');
  }

  if (
    !payload
    || typeof payload !== 'object'
    || Array.isArray(payload)
    || payload.v !== SCHEMA_VERSION
    || !ALLOWED_EVENTS.includes(payload.event)
    || memoType !== `${MEMO_TYPE_PREFIX}${payload.event}`
    || typeof payload.dataHash !== 'string'
    || !/^[a-f0-9]{64}$/.test(payload.dataHash)
    || typeof payload.codeHash !== 'string'
    || !/^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(payload.codeHash)
  ) {
    throw new Error('MemoData is not a valid VeriChar audit payload');
  }

  const extraKeys = Object.keys(payload).filter(
    (key) => !['v', 'event', 'dataHash', 'codeHash'].includes(key)
  );
  if (extraKeys.length) {
    throw new Error('MemoData contains unexpected fields');
  }

  return {
    memoType,
    memoFormat,
    payload,
    memoData,
  };
}

function findVeriCharMemo(memos) {
  if (!Array.isArray(memos) || memos.length === 0) {
    throw new Error('transaction has no Memos');
  }
  const matches = memos.filter((entry) => {
    try {
      const type = hexDecodeUtf8(unwrapMemo(entry).MemoType || '');
      return type.startsWith(MEMO_TYPE_PREFIX);
    } catch {
      return false;
    }
  });
  if (matches.length !== 1) {
    throw new Error('transaction does not contain exactly one VeriChar audit memo');
  }
  return decodeAuditMemo(matches[0]);
}

function extractMemos(txResult) {
  const candidates = [
    txResult?.Memos,
    txResult?.tx_json?.Memos,
    txResult?.result?.Memos,
    txResult?.result?.tx_json?.Memos,
    txResult?.transaction?.Memos,
  ];
  for (const memos of candidates) {
    if (Array.isArray(memos)) return memos;
  }
  return null;
}

function extractTxHash(txResult) {
  return (
    txResult?.hash
    || txResult?.result?.hash
    || txResult?.tx_json?.hash
    || txResult?.result?.tx_json?.hash
    || null
  );
}

/**
 * Recompute the data hash and (optionally) check event and codeHash.
 */
function verifyAuditMemo(memoOrMemos, { data, codeHash, event } = {}) {
  const decoded = Array.isArray(memoOrMemos)
    ? findVeriCharMemo(memoOrMemos)
    : decodeAuditMemo(memoOrMemos);

  const reasons = [];
  if (event != null && decoded.payload.event !== event) {
    reasons.push('event mismatch');
  }
  if (data !== undefined) {
    const expected = hashCanonical(data);
    const a = Buffer.from(expected, 'hex');
    const b = Buffer.from(decoded.payload.dataHash, 'hex');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      reasons.push('dataHash mismatch');
    }
  }
  if (codeHash != null) {
    const expected = normalizeCodeHash(codeHash);
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(decoded.payload.codeHash, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      reasons.push('codeHash mismatch');
    }
  }

  return {
    valid: reasons.length === 0,
    reasons,
    decoded,
  };
}

/**
 * Look up a validated transaction by hash (tx command, api_version 2) and
 * verify its VeriChar audit memo. Fails closed: a result that is not from a
 * validated ledger is never reported as valid (xrpl.org, Finality of Results:
 * only `validated: true` is final), and carries reason `transaction_not_validated`.
 */
async function fetchAndVerifyAuditMemo(client, hash, expected = {}) {
  if (!hash || typeof hash !== 'string') {
    throw new Error('transaction hash is required');
  }
  const response = await client.request({
    command: 'tx',
    transaction: hash,
    binary: false,
    api_version: 2,
  });
  const memos = extractMemos(response);
  if (!memos) {
    throw new Error('tx lookup did not return Memos');
  }
  const verification = verifyAuditMemo(memos, expected);
  const validated = response.result.validated === true;
  const reasons = validated ? verification.reasons : [...verification.reasons, 'transaction_not_validated'];
  return {
    ...verification,
    valid: verification.valid && validated,
    reasons,
    hash: response.result.hash || hash,
    validated,
    memos,
    tx: response.result,
  };
}

module.exports = {
  SCHEMA_VERSION,
  MEMO_FORMAT,
  MEMO_TYPE_PREFIX,
  MAX_MEMOS_SERIALIZED_BYTES,
  ALLOWED_EVENTS,
  URL_ALLOWED_CHARS,
  isUrlAllowed,
  canonicalize,
  hashCanonical,
  assertNoSecretKeys,
  hexEncodeUtf8,
  hexDecodeUtf8,
  serializedMemosSize,
  assertMemosSizeLimit,
  buildAuditMemo,
  attachAuditMemo,
  decodeAuditMemo,
  findVeriCharMemo,
  extractMemos,
  extractTxHash,
  verifyAuditMemo,
  fetchAndVerifyAuditMemo,
};
