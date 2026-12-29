'use strict';

/**
 * Signed delivery statements for the Tier 2 (proof-of-delivery) path. Pure; no I/O.
 *
 * The Tier 2 model (vendorVerification.js) needs two signatures over one evidence
 * bundle: the vendor's, then the receiving charity's countersignature. Xaman signs
 * transactions, not raw text, so a person signing on a phone cannot produce the raw
 * key-pair signature that verifyPodBundle originally expected. A statement closes
 * that gap without weakening anything: it is plain text that names the bundle hash
 * (and, for the charity, the exact countersignature message hash), signed either
 *
 *   - `xrpl_signin_memo`: inside an off-ledger Xaman SignIn whose only memo is the
 *     statement (never submitted, no fee, no XRP needed), or
 *   - `verichar_statement_v1`: as a raw Ed25519/secp256k1 signature over the
 *     statement's UTF-8 bytes (the manual path, e.g. `npm run statement:sign`).
 *
 * Both are checked with xrpl.js only (decode + verifySignature, or
 * verifyKeypairSignature), and the signing key must derive to the expected classic
 * address (master key), as in walletProof.js and xamanSignIn.js.
 *
 * Statements carry hashes, XRPL addresses, a need id, times, and a nonce. No names,
 * contact details, files, or tracking numbers.
 */

const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { verifySignedMemoBlob } = require('./xamanSignIn');

const VENDOR_STATEMENT_HEADER = 'VeriChar vendor delivery statement v1';
const DECISION_STATEMENT_HEADER = 'VeriChar charity delivery decision v1';
const FORMAT_XAMAN = 'xrpl_signin_memo';
const FORMAT_RAW = 'verichar_statement_v1';
const STATEMENT_MEMO_TYPE = 'verichar/statement';
const DECISIONS = Object.freeze(['confirm', 'dispute']);
const DISPUTE_REASONS = Object.freeze(['not_delivered', 'incomplete', 'wrong_items', 'damaged', 'not_as_invoiced', 'other']);

const VENDOR_FIELDS = Object.freeze([
  'need_id', 'escrow_owner', 'escrow_sequence', 'bundle_hash', 'vendor_address', 'issued_at', 'nonce',
]);
const DECISION_FIELDS = Object.freeze([
  'decision', 'need_id', 'escrow_owner', 'escrow_sequence', 'condition', 'bundle_hash',
  'countersign_sha256', 'receiver_address', 'reason', 'issued_at', 'nonce',
]);
const CLOSING = Object.freeze({
  vendor: 'I delivered these goods. The file fingerprints above match my invoice and delivery records. Signing sends nothing and costs nothing.',
  confirm: 'We received these goods as invoiced. This confirms delivery for this gift only. Signing sends nothing and costs nothing.',
  dispute: 'We have not received these goods as invoiced. Pause this gift. Signing sends nothing and costs nothing.',
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{64}$/;
const CONDITION_RE = /^[0-9A-F]{78}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SIGNATURE_RE = /^([0-9A-F]{2}){8,72}$/i;
const PUBLIC_KEY_RE = /^(02|03|ED)[0-9A-F]{64}$/i;
const MAX_STATEMENT_BYTES = 900; // the whole memo must stay within XRPL's 1 KB Memos limit

class StatementError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'StatementError';
    this.reason = reason;
  }
}
const fail = (reason) => { throw new StatementError(reason); };
const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
const toHex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();

function checkCommon(f) {
  if (typeof f.need_id !== 'string' || !UUID_RE.test(f.need_id)) fail('invalid_need_id');
  if (typeof f.escrow_owner !== 'string' || !xrpl.isValidClassicAddress(f.escrow_owner)) fail('invalid_escrow_owner');
  const seq = Number(f.escrow_sequence);
  if (!Number.isInteger(seq) || seq < 1 || seq > 4294967295 || String(seq) !== String(f.escrow_sequence)) fail('invalid_escrow_sequence');
  if (typeof f.bundle_hash !== 'string' || !HEX64.test(f.bundle_hash)) fail('invalid_bundle_hash');
  if (typeof f.issued_at !== 'string' || !ISO_RE.test(f.issued_at) || new Date(f.issued_at).toISOString() !== f.issued_at) fail('invalid_issued_at');
  if (typeof f.nonce !== 'string' || !NONCE_RE.test(f.nonce)) fail('invalid_nonce');
}

function render(header, fields, values, closing) {
  const text = [header, ...fields.map((k) => `${k}: ${values[k]}`), closing].join('\n');
  if (Buffer.byteLength(text, 'utf8') > MAX_STATEMENT_BYTES) fail('statement_too_long');
  return text;
}

/** The text a vendor signs to stand behind one evidence bundle. */
function buildVendorStatement(input) {
  const f = { ...input, escrow_sequence: String(input.escrow_sequence) };
  checkCommon(f);
  if (typeof f.vendor_address !== 'string' || !xrpl.isValidClassicAddress(f.vendor_address)) fail('invalid_vendor_address');
  return render(VENDOR_STATEMENT_HEADER, VENDOR_FIELDS, f, CLOSING.vendor);
}

/** The text a charity signs to confirm or dispute one vendor-signed bundle. */
function buildDecisionStatement(input) {
  const f = { ...input, escrow_sequence: String(input.escrow_sequence) };
  checkCommon(f);
  if (!DECISIONS.includes(f.decision)) fail('invalid_decision');
  if (typeof f.condition !== 'string' || !CONDITION_RE.test(f.condition)) fail('invalid_condition');
  if (typeof f.countersign_sha256 !== 'string' || !HEX64.test(f.countersign_sha256)) fail('invalid_countersign_hash');
  if (typeof f.receiver_address !== 'string' || !xrpl.isValidClassicAddress(f.receiver_address)) fail('invalid_receiver_address');
  if (f.decision === 'confirm') {
    if (f.reason !== undefined && f.reason !== 'none') fail('invalid_reason');
    f.reason = 'none';
  } else if (!DISPUTE_REASONS.includes(f.reason)) {
    fail('invalid_reason');
  }
  return render(DECISION_STATEMENT_HEADER, DECISION_FIELDS, f, CLOSING[f.decision]);
}

/**
 * Strictly parse a statement produced by the builders above. Returns
 * { kind: 'vendor'|'decision', fields } or throws StatementError. Re-rendering the
 * parsed fields must reproduce the input byte for byte.
 */
function parseStatement(text) {
  if (typeof text !== 'string' || text.length === 0 || Buffer.byteLength(text, 'utf8') > MAX_STATEMENT_BYTES) fail('malformed_statement');
  const lines = text.split('\n');
  let kind;
  let fields;
  if (lines[0] === VENDOR_STATEMENT_HEADER) {
    kind = 'vendor';
    fields = VENDOR_FIELDS;
  } else if (lines[0] === DECISION_STATEMENT_HEADER) {
    kind = 'decision';
    fields = DECISION_FIELDS;
  } else {
    fail('unknown_statement');
  }
  if (lines.length !== fields.length + 2) fail('malformed_statement');
  const values = {};
  fields.forEach((key, i) => {
    const line = lines[i + 1];
    const prefix = `${key}: `;
    if (!line.startsWith(prefix)) fail('malformed_statement');
    values[key] = line.slice(prefix.length);
  });
  const rebuilt = kind === 'vendor' ? buildVendorStatement(values) : buildDecisionStatement(values);
  if (rebuilt !== text) fail('malformed_statement');
  return { kind, fields: { ...values, escrow_sequence: Number(values.escrow_sequence) } };
}

/**
 * Check a signed statement. `signature` is
 *   { format: 'xrpl_signin_memo', statement, signed_tx } or
 *   { format: 'verichar_statement_v1', statement, public_key, signature }.
 * @returns {{ valid: boolean, reason: string|null, address?: string, publicKey?: string,
 *   signature?: string, publicKeyHash?: string }}
 */
const STATEMENT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function verifyStatementSignature(signature, { statement, address, payloadUuid } = {}) {
  const invalid = (reason) => ({ valid: false, reason });
  if (!signature || typeof signature !== 'object' || Array.isArray(signature)) return invalid('malformed_signature');
  if (typeof statement !== 'string' || signature.statement !== statement) return invalid('statement_mismatch');
  if (signature.format === FORMAT_XAMAN) {
    const keys = Object.keys(signature).sort().join(',');
    if (keys !== 'format,signed_tx,statement' && keys !== 'format,payload_uuid,signed_tx,statement') return invalid('malformed_signature');
    let boundUuid = payloadUuid;
    if (signature.payload_uuid !== undefined) {
      if (typeof signature.payload_uuid !== 'string' || !STATEMENT_UUID_RE.test(signature.payload_uuid)) return invalid('malformed_signature');
      if (boundUuid !== undefined && boundUuid !== null && String(boundUuid).toLowerCase() !== signature.payload_uuid.toLowerCase()) {
        return invalid('statement_mismatch');
      }
      boundUuid = signature.payload_uuid;
    }
    const checked = verifySignedMemoBlob(signature.signed_tx, { message: statement, payloadUuid: boundUuid });
    if (!checked.valid) return invalid(checked.reason === 'challenge_mismatch' ? 'statement_mismatch' : 'bad_signature');
    if (address !== undefined && checked.address !== address) return invalid('signer_mismatch');
    return checked;
  }
  if (signature.format === FORMAT_RAW) {
    const keys = Object.keys(signature).sort().join(',');
    if (keys !== 'format,public_key,signature,statement') return invalid('malformed_signature');
    const { public_key: publicKey, signature: sig } = signature;
    if (typeof publicKey !== 'string' || !PUBLIC_KEY_RE.test(publicKey)) return invalid('malformed_signature');
    if (typeof sig !== 'string' || !SIGNATURE_RE.test(sig)) return invalid('malformed_signature');
    let derived;
    try {
      derived = xrpl.deriveAddress(publicKey.toUpperCase());
    } catch {
      return invalid('malformed_signature');
    }
    if (address !== undefined && derived !== address) return invalid('signer_mismatch');
    let ok = false;
    try {
      ok = xrpl.verifyKeypairSignature(toHex(statement), sig.toUpperCase(), publicKey.toUpperCase()) === true;
    } catch {
      ok = false;
    }
    if (!ok) return invalid('bad_signature');
    return {
      valid: true,
      reason: null,
      address: derived,
      publicKey: publicKey.toUpperCase(),
      signature: sig.toUpperCase(),
      publicKeyHash: sha256Hex(Buffer.from(publicKey, 'hex')),
    };
  }
  return invalid('unsupported_signature_format');
}

module.exports = {
  VENDOR_STATEMENT_HEADER,
  DECISION_STATEMENT_HEADER,
  FORMAT_XAMAN,
  FORMAT_RAW,
  STATEMENT_MEMO_TYPE,
  DECISIONS,
  DISPUTE_REASONS,
  MAX_STATEMENT_BYTES,
  StatementError,
  buildVendorStatement,
  buildDecisionStatement,
  parseStatement,
  verifyStatementSignature,
};
