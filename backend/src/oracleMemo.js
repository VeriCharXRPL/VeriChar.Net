'use strict';

/**
 * VeriChar oracle audit memos, schema v2 (design section 4.2). Hashes and public ids only.
 *
 * Schema v1 (auditMemo.js) is unchanged and keeps working: it carries { v: 1, event,
 * dataHash, codeHash } and its decoder rejects any other field, so it rejects v2. This
 * module adds v2 next to it. decodeAnyAuditMemo accepts both.
 *
 * Every v2 memo is one XRPL Memo:
 *   MemoType   = hex of "verichar/<event>"   (URL-allowed characters only)
 *   MemoFormat = hex of "application/json"
 *   MemoData   = hex of canonical JSON (sorted keys, no spaces)
 * Common fields: v (2), event, rules (rule book version), rulesHash (SHA-256 of the rule
 * book file), code (git commit of the code that wrote the memo). Gift fields name the
 * gift tag (the escrow's DestinationTag), so the tag is the search key for the record.
 *
 * XRPL rules followed (xrpl.org, checked December 10, 2026):
 * - Transaction Common Fields, Memos: MemoType and MemoFormat "should only consist of"
 *   URL-allowed characters; MemoData is arbitrary hex; "The Memos field is limited to no
 *   more than 1 KB in size (when serialized in binary format)."
 *   https://xrpl.org/docs/references/protocol/transactions/common-fields
 * - AccountSet with no options: "If none of these options are provided, then the
 *   AccountSet transaction has no effect (beyond destroying the transaction cost)."
 *   https://xrpl.org/docs/references/protocol/transactions/types/accountset
 * - DestinationTag is a UInt32:
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * - Only validated results are final:
 *   https://xrpl.org/docs/concepts/transactions/finality-of-results
 * - Size is measured with xrpl.encode (binary format), as auditMemo.serializedMemosSize does:
 *   https://xrpl.org/docs/references/protocol/binary-format
 *
 * CLI (run before the test suite by "pretest"):
 *   node src/oracleMemo.js   prints the worst-case Memos size of every event and fails if any is over 1 KB
 */

const xrpl = require('xrpl');
const {
  MEMO_FORMAT,
  MEMO_TYPE_PREFIX,
  MAX_MEMOS_SERIALIZED_BYTES,
  canonicalize,
  assertNoSecretKeys,
  hexEncodeUtf8,
  hexDecodeUtf8,
  isUrlAllowed,
  serializedMemosSize,
  decodeAuditMemo,
  extractMemos,
} = require('./auditMemo');
const { DISPUTE_REASONS } = require('./deliveryStatements');

const SCHEMA_VERSION_V2 = 2;
const COMMON_FIELDS = Object.freeze(['v', 'event', 'rules', 'rulesHash', 'code']);
const EVENT_FIELDS = Object.freeze({
  'oracle-rules': Object.freeze([]),
  'oracle-key': Object.freeze(['role', 'addr', 'keyFp', 'stmt']),
  'oracle-proof': Object.freeze(['tag', 'need', 'escrow', 'bundle', 'stmt']),
  'oracle-check': Object.freeze(['tag', 'need', 'escrow', 'bundle', 'result', 'report']),
  'oracle-decision': Object.freeze(['tag', 'need', 'escrow', 'bundle', 'decision', 'reason', 'stmt']),
  'oracle-release': Object.freeze(['tag', 'need', 'escrow', 'bundle', 'report', 'decision']),
  'oracle-refund': Object.freeze(['tag', 'need', 'escrow', 'cause']),
});
const EVENTS_V2 = Object.freeze(Object.keys(EVENT_FIELDS));
// The transaction each event rides on (design section 4.2).
const EVENT_TRANSACTION = Object.freeze({
  'oracle-rules': 'AccountSet',
  'oracle-key': 'AccountSet',
  'oracle-proof': 'AccountSet',
  'oracle-check': 'AccountSet',
  'oracle-decision': 'AccountSet',
  'oracle-release': 'EscrowFinish',
  'oracle-refund': 'EscrowCancel',
});
const REFUND_CAUSES = Object.freeze(['dispute', 'no_proof', 'expired']);
const ROLES = Object.freeze(['vendor', 'charity']);
const UINT32_MAX = 4294967295;
const HEX64 = /^[0-9a-f]{64}$/;
const CODE_RE = /^[0-9a-f]{40}$|^[0-9a-f]{64}$/;
const VERSION_RE = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ESCROW_RE = /^(r[1-9A-HJ-NP-Za-km-z]{24,34}):([1-9]\d{0,9})$/;
// AccountSet fields that change account settings. A rules anchor must carry none of them.
const ACCOUNT_SET_OPTION_FIELDS = Object.freeze([
  'ClearFlag', 'SetFlag', 'Domain', 'EmailHash', 'MessageKey', 'TransferRate', 'TickSize', 'NFTokenMinter', 'WalletLocator', 'WalletSize',
]);
// XRPL universal transaction flag tfFullyCanonicalSig (0x80000000) does not alter account settings.
const TF_FULLY_CANONICAL_SIG = 0x80000000;

class OracleMemoError extends Error {
  constructor(message) {
    super(message);
    this.name = 'OracleMemoError';
  }
}
const bad = (message) => { throw new OracleMemoError(message); };

const isUInt32 = (n) => Number.isInteger(n) && n >= 0 && n <= UINT32_MAX;
function isEscrowId(text) {
  if (typeof text !== 'string') return false;
  const m = ESCROW_RE.exec(text);
  if (!m || !xrpl.isValidClassicAddress(m[1])) return false;
  const seq = Number(m[2]);
  return seq >= 1 && seq <= UINT32_MAX;
}

const FIELD_CHECKS = Object.freeze({
  rules: (v) => typeof v === 'string' && VERSION_RE.test(v),
  rulesHash: (v) => typeof v === 'string' && HEX64.test(v),
  code: (v) => typeof v === 'string' && CODE_RE.test(v),
  tag: isUInt32,
  need: (v) => typeof v === 'string' && UUID_RE.test(v),
  escrow: isEscrowId,
  bundle: (v) => typeof v === 'string' && HEX64.test(v),
  stmt: (v) => typeof v === 'string' && HEX64.test(v),
  report: (v) => typeof v === 'string' && HEX64.test(v),
  result: (v) => v === 'pass' || v === 'fail',
  reason: (v) => v === 'none' || DISPUTE_REASONS.includes(v),
  cause: (v) => REFUND_CAUSES.includes(v),
  role: (v) => ROLES.includes(v),
  addr: (v) => typeof v === 'string' && xrpl.isValidClassicAddress(v),
  keyFp: (v) => typeof v === 'string' && HEX64.test(v),
});

function checkDecisionField(event, payload) {
  if (event === 'oracle-decision') {
    if (payload.decision !== 'confirm' && payload.decision !== 'dispute') return 'decision must be confirm or dispute';
    if (payload.decision === 'confirm' && payload.reason !== 'none') return 'a confirm carries reason none';
    if (payload.decision === 'dispute' && payload.reason === 'none') return 'a dispute needs a reason code';
  }
  if (event === 'oracle-release' && !(typeof payload.decision === 'string' && HEX64.test(payload.decision))) {
    return 'decision on a release is the SHA-256 of the charity confirm statement';
  }
  return null;
}

/** Strictly validate a v2 payload object. Returns the payload or throws OracleMemoError. */
function validatePayloadV2(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) bad('MemoData is not an object');
  if (payload.v !== SCHEMA_VERSION_V2) bad('not a schema v2 payload');
  if (!EVENTS_V2.includes(payload.event)) bad('unsupported v2 event: ' + payload.event);
  const expected = [...COMMON_FIELDS, ...EVENT_FIELDS[payload.event]].sort();
  const actual = Object.keys(payload).sort();
  if (actual.join(',') !== expected.join(',')) bad('v2 ' + payload.event + ' needs exactly the fields ' + expected.join(', '));
  for (const key of actual) {
    if (key === 'v' || key === 'event' || key === 'decision') continue;
    if (!FIELD_CHECKS[key](payload[key])) bad('invalid v2 field ' + key);
  }
  const decisionProblem = checkDecisionField(payload.event, payload);
  if (decisionProblem) bad(decisionProblem);
  assertNoSecretKeys(payload, 'memo');
  return payload;
}

/** Encode a payload as one Memo object, without semantic checks (used for size bounds). */
function encodeMemoV2Unchecked(payload) {
  return {
    Memo: {
      MemoData: hexEncodeUtf8(canonicalize(payload)),
      MemoFormat: hexEncodeUtf8(MEMO_FORMAT),
      MemoType: hexEncodeUtf8(MEMO_TYPE_PREFIX + payload.event),
    },
  };
}

/**
 * Build one v2 oracle Memo. Fields are strictly checked, the payload is canonical JSON,
 * and the whole Memos field is measured with xrpl.encode against the 1 KB limit.
 * @param {{ event: string, rules: string, rulesHash: string, code: string } & object} input
 */
function buildOracleMemo(input = {}) {
  if (!input || typeof input !== 'object') bad('memo input is required');
  const { event } = input;
  if (!EVENTS_V2.includes(event)) bad('unsupported v2 event: ' + event);
  const payload = { v: SCHEMA_VERSION_V2, event };
  for (const key of [...COMMON_FIELDS.slice(2), ...EVENT_FIELDS[event]]) payload[key] = input[key];
  const extra = Object.keys(input).filter((k) => k !== 'event' && !(k in payload));
  if (extra.length) bad('unexpected memo fields: ' + extra.join(', '));
  if (typeof payload.code === 'string') payload.code = payload.code.toLowerCase();
  validatePayloadV2(payload);
  const memoType = MEMO_TYPE_PREFIX + event;
  if (!isUrlAllowed(memoType) || !isUrlAllowed(MEMO_FORMAT)) bad('MemoType and MemoFormat must use URL-allowed characters');
  const memo = encodeMemoV2Unchecked(payload);
  const size = serializedMemosSize([memo]);
  if (size > MAX_MEMOS_SERIALIZED_BYTES) bad('Memos serialized size ' + size + ' exceeds the 1 KB limit');
  return memo;
}

const unwrap = (entry) => {
  if (!entry || typeof entry !== 'object') bad('memo entry is missing');
  return entry.Memo ? entry.Memo : entry;
};

/** Strictly decode a v2 oracle memo. Throws on anything else, including v1. */
function decodeOracleMemo(entry) {
  const memo = unwrap(entry);
  const memoType = hexDecodeUtf8(memo.MemoType);
  const memoFormat = hexDecodeUtf8(memo.MemoFormat);
  const memoData = hexDecodeUtf8(memo.MemoData);
  if (memoFormat !== MEMO_FORMAT) bad('unexpected MemoFormat: ' + memoFormat);
  if (!memoType.startsWith(MEMO_TYPE_PREFIX)) bad('unexpected MemoType: ' + memoType);
  let payload;
  try {
    payload = JSON.parse(memoData);
  } catch {
    bad('MemoData is not JSON');
  }
  validatePayloadV2(payload);
  if (memoType !== MEMO_TYPE_PREFIX + payload.event) bad('MemoType does not match the event');
  if (canonicalize(payload) !== memoData) bad('MemoData is not canonical JSON');
  return { schema: 2, memoType, memoFormat, payload, memoData };
}

/** Decode a VeriChar memo of either schema: v1 (auditMemo.js) or v2 (this module). */
function decodeAnyAuditMemo(entry) {
  const memo = unwrap(entry);
  let v;
  try {
    v = JSON.parse(hexDecodeUtf8(memo.MemoData)).v;
  } catch {
    bad('MemoData is not JSON');
  }
  if (v === 1) return { schema: 1, ...decodeAuditMemo(entry) };
  if (v === SCHEMA_VERSION_V2) return decodeOracleMemo(entry);
  bad('unknown VeriChar memo schema');
}

/** Exactly one VeriChar memo in a Memos array, decoded with either schema. */
function findAnyVeriCharMemo(memos) {
  if (!Array.isArray(memos) || memos.length === 0) bad('transaction has no Memos');
  const matches = memos.filter((entry) => {
    try {
      return hexDecodeUtf8(unwrap(entry).MemoType || '').startsWith(MEMO_TYPE_PREFIX);
    } catch {
      return false;
    }
  });
  if (matches.length !== 1) bad('transaction does not contain exactly one VeriChar memo');
  return decodeAnyAuditMemo(matches[0]);
}

/** Compare a decoded v2 memo with expected field values. */
function verifyOracleMemo(memoOrMemos, expected = {}) {
  const decoded = Array.isArray(memoOrMemos) ? findAnyVeriCharMemo(memoOrMemos) : decodeAnyAuditMemo(memoOrMemos);
  const reasons = [];
  if (decoded.schema !== 2) reasons.push('not_schema_v2');
  for (const [key, value] of Object.entries(expected)) {
    if (decoded.payload[key] !== value) reasons.push(key + ' mismatch');
  }
  return { valid: reasons.length === 0, reasons, decoded };
}

/**
 * An unsigned AccountSet with no options and one oracle memo: the way VeriChar's log
 * account writes a timestamped record for off-ledger steps without moving money or
 * changing any account setting. The caller autofills Fee and Sequence and signs.
 */
function buildOracleAnchorTx({ account, memo }) {
  if (typeof account !== 'string' || !xrpl.isValidClassicAddress(account)) bad('account must be a classic address');
  const decoded = decodeOracleMemo(memo);
  if (EVENT_TRANSACTION[decoded.payload.event] !== 'AccountSet') bad(decoded.payload.event + ' does not ride on AccountSet');
  const tx = { TransactionType: 'AccountSet', Account: account, Memos: [memo] };
  assertNoOpAccountSet(tx);
  return tx;
}

function assertNoOpAccountSet(tx) {
  if (tx.TransactionType !== 'AccountSet') bad('not an AccountSet');
  const options = ACCOUNT_SET_OPTION_FIELDS.filter((k) => tx[k] !== undefined);
  if (options.length) bad('an anchor AccountSet must not set ' + options.join(', '));
  // Unsigned 32-bit mask: tfFullyCanonicalSig (0x80000000) is the only flag an anchor may carry,
  // whether a client reports it as 2147483648 or as the signed value -2147483648.
  if (tx.Flags !== undefined && (((tx.Flags >>> 0) & ~TF_FULLY_CANONICAL_SIG) >>> 0) !== 0) {
    bad('an anchor AccountSet must not set Flags');
  }
  return true;
}

/**
 * Look up a transaction by hash (tx, api_version 2) and verify its v2 oracle memo.
 * Fails closed: valid only if the result is in a validated ledger, succeeded, and is
 * the transaction type the event rides on (and, for anchors, a no-op AccountSet).
 */
async function fetchAndVerifyOracleMemo(client, hash, expected = {}, { expectedAccount = null } = {}) {
  if (typeof hash !== 'string' || !/^[0-9A-Fa-f]{64}$/.test(hash)) bad('transaction hash is required');
  const response = await client.request({ command: 'tx', transaction: hash, binary: false, api_version: 2 });
  const memos = extractMemos(response);
  if (!memos) bad('tx lookup did not return Memos');
  const verification = verifyOracleMemo(memos, expected);
  const result = response.result || {};
  const tx = result.tx_json || result;
  const reasons = [...verification.reasons];
  if (result.validated !== true) reasons.push('transaction_not_validated');
  if (result.meta?.TransactionResult !== 'tesSUCCESS') reasons.push('transaction_not_successful');
  if (expectedAccount && tx.Account !== expectedAccount) reasons.push('wrong_account');
  const event = verification.decoded.payload.event;
  if (EVENT_TRANSACTION[event] && tx.TransactionType !== EVENT_TRANSACTION[event]) reasons.push('wrong_transaction_type');
  if (tx.TransactionType === 'AccountSet') {
    try {
      assertNoOpAccountSet(tx);
    } catch {
      reasons.push('anchor_changes_account_settings');
    }
  }
  return {
    valid: reasons.length === 0,
    reasons,
    decoded: verification.decoded,
    hash: result.hash || hash,
    validated: result.validated === true,
    account: tx.Account,
    ledgerIndex: result.ledger_index ?? null,
    tx,
  };
}

// ---------------------------------------------------------------- worst-case sizes

// Longest possible value for each field (design section 4.2 measures these). An XRPL
// classic address is 25 to 35 characters (https://xrpl.org/docs/concepts/accounts/addresses),
// so 35 characters is used even though real addresses are rarely that long.
const LONGEST_ADDRESS = 'r' + 'z'.repeat(34);
const LONGEST_DISPUTE_REASON = [...DISPUTE_REASONS].sort((a, b) => b.length - a.length)[0];
const LONGEST_CAUSE = [...REFUND_CAUSES].sort((a, b) => b.length - a.length)[0];
const LONGEST_VALUES = Object.freeze({
  rules: '999.999.999',
  rulesHash: 'f'.repeat(64),
  code: 'f'.repeat(64),
  tag: UINT32_MAX,
  need: 'ffffffff-ffff-4fff-bfff-ffffffffffff',
  escrow: LONGEST_ADDRESS + ':' + UINT32_MAX,
  bundle: 'f'.repeat(64),
  stmt: 'f'.repeat(64),
  report: 'f'.repeat(64),
  result: 'pass',
  reason: LONGEST_DISPUTE_REASON,
  cause: LONGEST_CAUSE,
  role: 'charity',
  addr: LONGEST_ADDRESS,
  keyFp: 'f'.repeat(64),
});

/** Worst-case serialized Memos size, in bytes, for each v2 event. */
function worstCaseMemoSizes() {
  const sizes = {};
  for (const event of EVENTS_V2) {
    const payload = { v: SCHEMA_VERSION_V2, event };
    for (const key of [...COMMON_FIELDS.slice(2), ...EVENT_FIELDS[event]]) payload[key] = LONGEST_VALUES[key];
    if (event === 'oracle-decision') payload.decision = 'dispute';
    if (event === 'oracle-release') payload.decision = 'f'.repeat(64);
    sizes[event] = serializedMemosSize([encodeMemoV2Unchecked(payload)]);
  }
  return sizes;
}

/** Throws if any event could exceed the 1 KB Memos limit. */
function assertWorstCaseMemoSizes() {
  const sizes = worstCaseMemoSizes();
  for (const [event, size] of Object.entries(sizes)) {
    if (size > MAX_MEMOS_SERIALIZED_BYTES) bad('v2 ' + event + ' can reach ' + size + ' bytes, over the 1 KB Memos limit');
  }
  return sizes;
}

// Checked when the module loads, so a schema change that could overflow 1 KB cannot ship.
assertWorstCaseMemoSizes();

if (require.main === module) {
  try {
    const sizes = assertWorstCaseMemoSizes();
    for (const [event, size] of Object.entries(sizes)) {
      console.log(('verichar/' + event).padEnd(26) + String(size).padStart(5) + ' bytes (limit ' + MAX_MEMOS_SERIALIZED_BYTES + ')');
    }
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}

module.exports = {
  SCHEMA_VERSION_V2,
  COMMON_FIELDS,
  EVENT_FIELDS,
  EVENTS_V2,
  EVENT_TRANSACTION,
  REFUND_CAUSES,
  LONGEST_VALUES,
  OracleMemoError,
  validatePayloadV2,
  buildOracleMemo,
  decodeOracleMemo,
  decodeAnyAuditMemo,
  findAnyVeriCharMemo,
  verifyOracleMemo,
  buildOracleAnchorTx,
  TF_FULLY_CANONICAL_SIG,
  assertNoOpAccountSet,
  fetchAndVerifyOracleMemo,
  worstCaseMemoSizes,
  assertWorstCaseMemoSizes,
};
