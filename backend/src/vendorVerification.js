'use strict';

/**
 * Two-tier vendor verification and a fail-closed escrow release gate. Stateless.
 *
 * Whitepaper v0.9: the donor's own conditional escrow (PREIMAGE-SHA-256, mandatory
 * CancelAfter) pays the vendor only after two independent confirmations, neither by
 * VeriChar. The vendor tracks already collected at intake (applicationData.js
 * VENDOR_TIERS) map to the two ways those confirmations arrive:
 *
 *   Tier 1 `oracle_integrated` (large vendors with digitized order and delivery data):
 *     signed fulfillment attestations from registered oracle keys. By default BOTH
 *     roles are required, each from a different registered key of VeriChar's own oracle:
 *     `vendor_fulfillment` (signed fulfillment attestation from the vendor's fulfillment system) and
 *     `delivery_confirmation` (signed delivery confirmation bound to the escrow under Plan v8).
 *   Tier 2 `proof_of_delivery` (small vendors): a proof-of-delivery bundle of SHA-256
 *     evidence hashes (receipt, photo, carrier tracking, ...) signed by the vendor's
 *     wallet key (it must derive to the escrow Destination) AND countersigned by the
 *     receiving charity's wallet key or an independent verifier's key.
 *
 * Every signed payload is domain-separated (its own header line), bound to one escrow
 * (escrow_owner, escrow_sequence, condition), time-boxed (issued_at / expires_at), and
 * carries a nonce. Only hashes are ever signed or recorded: no names, addresses of
 * people, photos, receipts, or tracking numbers. Vendor-agnostic: any vendor or oracle
 * that can sign with an Ed25519 or secp256k1 key can take part; nothing is tied to one
 * company's API.
 *
 * The gate returns an UNSIGNED EscrowFinish plus a hash-only audit memo. It never signs,
 * never accepts or stores a seed, and never holds the fulfillment: the fulfillment stays
 * sealed (fulfillmentCustody.js v3 envelope, made on the donor's device) until the vendor's
 * own release engine opens it with the vendor share and the charity's re-locked half
 * (Plan v8, releaseEngine.js) and adds it locally before signing.
 *
 * Checked against xrpl.org:
 * - Key pairs (secp256k1 and Ed25519, 0xED prefix) and address derivation:
 *   https://xrpl.org/docs/concepts/accounts/cryptographic-keys
 *   https://xrpl.org/docs/concepts/accounts/addresses
 * - EscrowFinish: Owner, OfferSequence (UInt32), Condition and Fulfillment (hex blobs);
 *   any account may submit it; it fails before FinishAfter or after CancelAfter; cost
 *   with a fulfillment is reference_fee x (33 + fulfillment_bytes / 16):
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * - Escrow ledger entry (Account, Destination, Condition, CancelAfter, FinishAfter) and
 *   ledger_entry { escrow: { owner, seq } }:
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/escrow
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/ledger-methods/ledger_entry
 * - Times are seconds since the Ripple Epoch (2000-01-01T00:00:00Z):
 *   https://xrpl.org/docs/references/protocol/data-types/basic-data-types#specifying-time
 * - Memos (hex MemoType/MemoFormat/MemoData, 1 KB limit) via auditMemo.js.
 *
 * Honest limits: a valid signature proves which key signed which bytes, not that the
 * signer told the truth. Replay protection across calls needs the caller to keep the
 * returned hashes (pass them back as `seen`); within the ledger, an escrow can be
 * finished only once and every payload is bound to exactly one escrow.
 */

const { createHash, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { validateFulfillment, isPreimageSha256Condition } = require('./condition');
const { escrowFinishFeeDrops } = require('./escrow');
const { buildAuditMemo, canonicalize } = require('./auditMemo');
const { isPublicKeyHex } = require('./walletProof');
const { VENDOR_TIERS } = require('./applicationData');
const statements = require('./deliveryStatements');

// Same ripple-keypairs copy xrpl.js uses (as in walletProof.js). Used only by the
// reference signing helpers below (tests / the signer's own machine).
const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));
const { toXrplTime } = require('./xrplEpoch');

const VERSION = 1;
const ORACLE_HEADER = 'VeriChar vendor oracle attestation v1';
const POD_HEADER = 'VeriChar vendor proof-of-delivery v1';
const POD_COUNTERSIGN_HEADER = 'VeriChar vendor proof-of-delivery countersignature v1';

const TIER_ORACLE = 'oracle_integrated';
const TIER_POD = 'proof_of_delivery';
const ORACLE_ROLES = Object.freeze(['vendor_fulfillment', 'delivery_confirmation']);
const DEFAULT_REQUIRED_ORACLE_ROLES = ORACLE_ROLES;
const RECEIVER_ROLES = Object.freeze(['charity', 'independent_verifier']);
const EVIDENCE_KINDS = Object.freeze(['receipt', 'photo', 'carrier_tracking', 'invoice', 'signed_delivery_note', 'other']);

const MAX_EVIDENCE = 16;
const MAX_ATTESTATIONS = 4;
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 24 * 60 * 60;
const DEFAULT_TTL_SECONDS = 60 * 60;
const CLOCK_SKEW_MS = 60 * 1000;
// Refuse to prepare an EscrowFinish this close to CancelAfter: the ledger rejects
// EscrowFinish once CancelAfter is before the last closed ledger's close time.
const CANCEL_AFTER_MARGIN_SECONDS = 30;
// A 32-byte preimage gives a 36-byte PREIMAGE-SHA-256 fulfillment (condition.js).
const STANDARD_FULFILLMENT_BYTES = 36;
const MAX_UINT32 = 4294967295;

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{32,128}$/;
const ORACLE_ID_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const SIGNATURE_RE = /^([0-9A-F]{2}){8,72}$/i;

const ORACLE_FIELDS = Object.freeze([
  'oracle_id', 'role', 'escrow_owner', 'escrow_sequence', 'condition',
  'order_ref_hash', 'delivered_at', 'issued_at', 'expires_at', 'nonce',
]);
const POD_FIELDS = Object.freeze([
  'escrow_owner', 'escrow_sequence', 'condition', 'vendor_address', 'receiver_address',
  'receiver_role', 'delivered_at', 'issued_at', 'expires_at', 'nonce',
]);

const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
const toHex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();

class VendorVerificationError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'VendorVerificationError';
    this.reason = reason;
  }
}
const fail = (reason) => { throw new VendorVerificationError(reason); };

function assertPlainObject(value, reason) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(reason);
}

function assertExactKeys(value, allowed, reason) {
  if (Object.keys(value).some((key) => !allowed.includes(key))) fail(reason);
}

function assertIso(value, reason) {
  if (typeof value !== 'string' || !ISO_RE.test(value) || new Date(value).toISOString() !== value) fail(reason);
}

/** Validate and canonicalize the escrow binding shared by both tiers. */
function normalizeEscrowBinding({ escrow_owner, escrow_sequence, condition } = {}) {
  if (typeof escrow_owner !== 'string' || !xrpl.isValidClassicAddress(escrow_owner)) fail('invalid_escrow_owner');
  if (!Number.isInteger(escrow_sequence) || escrow_sequence < 1 || escrow_sequence > MAX_UINT32) {
    fail('invalid_escrow_sequence');
  }
  if (!isPreimageSha256Condition(condition)) fail('invalid_condition');
  return { escrow_owner, escrow_sequence, condition: condition.toUpperCase() };
}

function normalizeWindow({ delivered_at, issued_at, expires_at }) {
  assertIso(delivered_at, 'invalid_delivered_at');
  assertIso(issued_at, 'invalid_issued_at');
  assertIso(expires_at, 'invalid_expires_at');
  const ttl = Date.parse(expires_at) - Date.parse(issued_at);
  if (ttl < MIN_TTL_SECONDS * 1000 || ttl > MAX_TTL_SECONDS * 1000) fail('invalid_lifetime');
  if (Date.parse(delivered_at) > Date.parse(issued_at) + CLOCK_SKEW_MS) fail('delivered_after_issued');
  return { delivered_at, issued_at, expires_at };
}

function makeWindow({ deliveredAt, ttlSeconds = DEFAULT_TTL_SECONDS, nowMs = Date.now() }) {
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS) {
    throw new Error(`ttlSeconds must be an integer from ${MIN_TTL_SECONDS} to ${MAX_TTL_SECONDS}`);
  }
  const issuedMs = Math.floor(nowMs / 1000) * 1000;
  return {
    delivered_at: new Date(deliveredAt == null ? issuedMs : Date.parse(deliveredAt)).toISOString(),
    issued_at: new Date(issuedMs).toISOString(),
    expires_at: new Date(issuedMs + ttlSeconds * 1000).toISOString(),
  };
}

function checkWindow(payload, nowMs) {
  if (!Number.isSafeInteger(nowMs)) throw new Error('nowMs must be a millisecond timestamp');
  if (nowMs + CLOCK_SKEW_MS < Date.parse(payload.issued_at)) return 'not_yet_valid';
  if (nowMs > Date.parse(payload.expires_at)) return 'expired';
  if (Date.parse(payload.delivered_at) > nowMs + CLOCK_SKEW_MS) return 'delivered_in_future';
  return null;
}

function isSeen(seen, hash) {
  if (!seen) return false;
  if (typeof seen === 'function') return seen(hash) === true;
  if (typeof seen.has === 'function') return seen.has(hash);
  return false;
}

function verifySignature(messageHex, signature, publicKey) {
  try {
    return xrpl.verifyKeypairSignature(messageHex, signature.toUpperCase(), publicKey.toUpperCase());
  } catch {
    return false;
  }
}

function signWith(messageHex, keypair) {
  if (!keypair || typeof keypair.privateKey !== 'string' || typeof keypair.publicKey !== 'string') {
    throw new Error('a key pair is required');
  }
  return {
    public_key: keypair.publicKey.toUpperCase(),
    signature: keypairs.sign(messageHex, keypair.privateKey).toUpperCase(),
  };
}

function bindingMatches(payload, escrow) {
  return payload.escrow_owner === escrow.owner
    && payload.escrow_sequence === escrow.sequence
    && payload.condition === escrow.condition;
}

// ---------------------------------------------------------------- Tier 1: oracle

function normalizeOracleAttestation(attestation) {
  assertPlainObject(attestation, 'malformed_attestation');
  if (attestation.v !== VERSION || attestation.tier !== TIER_ORACLE) fail('unsupported_attestation_version');
  assertExactKeys(attestation, ['v', 'tier', ...ORACLE_FIELDS], 'unexpected_attestation_fields');
  const { oracle_id, role, order_ref_hash, nonce } = attestation;
  if (typeof oracle_id !== 'string' || !ORACLE_ID_RE.test(oracle_id)) fail('invalid_oracle_id');
  if (!ORACLE_ROLES.includes(role)) fail('invalid_oracle_role');
  if (typeof order_ref_hash !== 'string' || !SHA256_RE.test(order_ref_hash)) fail('invalid_order_ref_hash');
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) fail('invalid_nonce');
  return {
    v: VERSION,
    tier: TIER_ORACLE,
    oracle_id,
    role,
    ...normalizeEscrowBinding(attestation),
    order_ref_hash,
    ...normalizeWindow(attestation),
    nonce,
  };
}

/** Exact text an oracle signs: header line + one `field: value` line per field. */
function oracleAttestationMessage(attestation) {
  const a = normalizeOracleAttestation(attestation);
  return [ORACLE_HEADER, ...ORACLE_FIELDS.map((field) => `${field}: ${a[field]}`)].join('\n');
}

function oracleAttestationHash(attestation) {
  return sha256Hex(Buffer.from(oracleAttestationMessage(attestation), 'utf8'));
}

/**
 * Build an attestation. `orderRefHash` is the SHA-256 (hex) of the vendor's own order
 * reference; the reference itself never leaves the vendor.
 */
function createOracleAttestation({
  oracleId, role, escrowOwner, escrowSequence, condition, orderRefHash,
  deliveredAt, ttlSeconds, nowMs, nonce = randomBytes(32).toString('hex'),
} = {}) {
  return normalizeOracleAttestation({
    v: VERSION,
    tier: TIER_ORACLE,
    oracle_id: oracleId,
    role,
    escrow_owner: escrowOwner,
    escrow_sequence: escrowSequence,
    condition: typeof condition === 'string' ? condition.toUpperCase() : condition,
    order_ref_hash: typeof orderRefHash === 'string' ? orderRefHash.toLowerCase() : orderRefHash,
    ...makeWindow({ deliveredAt, ttlSeconds, nowMs }),
    nonce,
  });
}

/** Reference signer (tests, or the oracle's own machine). */
function signOracleAttestation(attestation, keypair) {
  const a = normalizeOracleAttestation(attestation);
  return { attestation: a, ...signWith(toHex(oracleAttestationMessage(a)), keypair) };
}

/**
 * Registry of oracle PUBLIC keys. Each record must declare that the oracle is not
 * operated by VeriChar (whitepaper v0.9).
 * @param {Array<{ oracle_id: string, role: string, public_key: string, independent_of_verichar: true }>} records
 */
function normalizeOracleRegistry(records = []) {
  if (!Array.isArray(records)) throw new Error('oracle registry must be an array');
  const byId = new Map();
  const keys = new Set();
  for (const record of records) {
    if (
      !record || typeof record !== 'object'
      || typeof record.oracle_id !== 'string' || !ORACLE_ID_RE.test(record.oracle_id)
      || !ORACLE_ROLES.includes(record.role)
      || !isPublicKeyHex(record.public_key)
      || record.independent_of_verichar !== true
    ) {
      throw new Error('oracle registry entries need oracle_id, role, public_key, and independent_of_verichar: true');
    }
    const publicKey = record.public_key.toUpperCase();
    if (byId.has(record.oracle_id) || keys.has(publicKey)) {
      throw new Error('oracle registry contains a duplicate oracle_id or public_key');
    }
    keys.add(publicKey);
    byId.set(record.oracle_id, Object.freeze({ oracle_id: record.oracle_id, role: record.role, public_key: publicKey }));
  }
  return byId;
}

/**
 * Verify one signed attestation against a registry and (optionally) an escrow.
 * @returns {{ valid: boolean, reason: string|null, oracle_id: string|null, role: string|null,
 *   order_ref_hash: string|null, attestation_hash: string|null, public_key_hash: string|null }}
 */
function verifyOracleAttestation(signed, { registry, escrow, nowMs = Date.now(), seen } = {}) {
  const empty = { oracle_id: null, role: null, order_ref_hash: null, attestation_hash: null, public_key_hash: null };
  if (!signed || typeof signed !== 'object') return { valid: false, reason: 'malformed_attestation', ...empty };
  let a;
  try {
    a = normalizeOracleAttestation(signed.attestation);
  } catch (error) {
    return { valid: false, reason: error.reason || 'malformed_attestation', ...empty };
  }
  const base = {
    oracle_id: a.oracle_id,
    role: a.role,
    order_ref_hash: a.order_ref_hash,
    attestation_hash: oracleAttestationHash(a),
    public_key_hash: null,
  };
  const out = (reason) => ({ valid: reason === null, reason, ...base });
  const { public_key: publicKey, signature } = signed;
  if (!isPublicKeyHex(publicKey)) return out('malformed_public_key');
  base.public_key_hash = sha256Hex(Buffer.from(publicKey, 'hex'));
  if (typeof signature !== 'string' || !SIGNATURE_RE.test(signature)) return out('malformed_signature');

  const reg = registry instanceof Map ? registry : normalizeOracleRegistry(registry || []);
  const entry = reg.get(a.oracle_id);
  if (!entry) return out('oracle_not_registered');
  if (entry.public_key !== publicKey.toUpperCase()) return out('oracle_key_mismatch');
  if (entry.role !== a.role) return out('oracle_role_mismatch');

  const timeReason = checkWindow(a, nowMs);
  if (timeReason) return out(timeReason);
  if (escrow && !bindingMatches(a, escrow)) return out('escrow_mismatch');
  if (isSeen(seen, base.attestation_hash)) return out('replayed');
  if (!verifySignature(toHex(oracleAttestationMessage(a)), signature, publicKey)) return out('bad_signature');
  return out(null);
}

/**
 * Tier 1 decision: every attestation valid, every required role covered, distinct
 * registered oracle ids and keys of VeriChar's own oracle, and all of them about the
 * same order.
 */
function verifyOracleTier(attestations, { registry, escrow, nowMs, seen, requiredRoles = DEFAULT_REQUIRED_ORACLE_ROLES } = {}) {
  if (!Array.isArray(attestations) || attestations.length === 0) {
    return { valid: false, reason: 'missing_attestations', results: [] };
  }
  if (attestations.length > MAX_ATTESTATIONS) return { valid: false, reason: 'too_many_attestations', results: [] };
  const results = attestations.map((signed) => verifyOracleAttestation(signed, { registry, escrow, nowMs, seen }));
  const firstBad = results.find((r) => !r.valid);
  if (firstBad) return { valid: false, reason: firstBad.reason, results };
  const ids = new Set(results.map((r) => r.oracle_id));
  const keys = new Set(results.map((r) => r.public_key_hash));
  const hashes = new Set(results.map((r) => r.attestation_hash));
  if (ids.size !== results.length || keys.size !== results.length || hashes.size !== results.length) {
    return { valid: false, reason: 'duplicate_oracle', results };
  }
  const roles = new Set(results.map((r) => r.role));
  if (!requiredRoles.every((role) => roles.has(role))) return { valid: false, reason: 'missing_required_oracle_role', results };
  if (new Set(results.map((r) => r.order_ref_hash)).size !== 1) return { valid: false, reason: 'order_ref_mismatch', results };
  return { valid: true, reason: null, results };
}

/** Hash-only audit data for a `verichar/vendor-oracle-attestation` memo. */
function oracleAttestationAuditData(tierResult, escrow) {
  if (!tierResult || tierResult.valid !== true) throw new Error('only a valid Tier 1 result can be recorded');
  return {
    attestationHashes: tierResult.results.map((r) => r.attestation_hash).sort(),
    condition: escrow.condition,
    escrowOwner: escrow.owner,
    escrowSequence: escrow.sequence,
    kind: 'vendor-oracle-attestation',
    oracleKeyHashes: tierResult.results.map((r) => r.public_key_hash).sort(),
    orderRefHash: tierResult.results[0].order_ref_hash,
    tier: TIER_ORACLE,
    v: VERSION,
  };
}

// ---------------------------------------------------------------- Tier 2: proof of delivery

function normalizeEvidence(evidence) {
  if (!Array.isArray(evidence) || evidence.length === 0) fail('missing_evidence');
  if (evidence.length > MAX_EVIDENCE) fail('too_much_evidence');
  const seenHashes = new Set();
  const out = evidence.map((item) => {
    assertPlainObject(item, 'invalid_evidence');
    assertExactKeys(item, ['kind', 'sha256'], 'invalid_evidence');
    if (!EVIDENCE_KINDS.includes(item.kind)) fail('invalid_evidence_kind');
    if (typeof item.sha256 !== 'string' || !SHA256_RE.test(item.sha256)) fail('invalid_evidence_hash');
    if (seenHashes.has(item.sha256)) fail('duplicate_evidence_hash');
    seenHashes.add(item.sha256);
    return { kind: item.kind, sha256: item.sha256 };
  });
  return out.sort((x, y) => (x.kind + x.sha256 < y.kind + y.sha256 ? -1 : 1));
}

function normalizePodBundle(bundle) {
  assertPlainObject(bundle, 'malformed_bundle');
  if (bundle.v !== VERSION || bundle.tier !== TIER_POD) fail('unsupported_bundle_version');
  assertExactKeys(bundle, ['v', 'tier', ...POD_FIELDS, 'evidence_hashes'], 'unexpected_bundle_fields');
  const { vendor_address, receiver_address, receiver_role, nonce } = bundle;
  if (typeof vendor_address !== 'string' || !xrpl.isValidClassicAddress(vendor_address)) fail('invalid_vendor_address');
  if (typeof receiver_address !== 'string' || !xrpl.isValidClassicAddress(receiver_address)) fail('invalid_receiver_address');
  if (!RECEIVER_ROLES.includes(receiver_role)) fail('invalid_receiver_role');
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) fail('invalid_nonce');
  const binding = normalizeEscrowBinding(bundle);
  if (vendor_address === receiver_address) fail('receiver_not_independent');
  if (receiver_address === binding.escrow_owner || vendor_address === binding.escrow_owner) fail('receiver_not_independent');
  return {
    v: VERSION,
    tier: TIER_POD,
    ...binding,
    vendor_address,
    receiver_address,
    receiver_role,
    ...normalizeWindow(bundle),
    nonce,
    evidence_hashes: normalizeEvidence(bundle.evidence_hashes),
  };
}

/** Exact text the vendor signs. Evidence lines are sorted, so order does not matter. */
function podBundleMessage(bundle) {
  const b = normalizePodBundle(bundle);
  return [
    POD_HEADER,
    ...POD_FIELDS.map((field) => `${field}: ${b[field]}`),
    ...b.evidence_hashes.map((e) => `evidence: ${e.kind} ${e.sha256}`),
  ].join('\n');
}

function podBundleHash(bundle) {
  return sha256Hex(Buffer.from(podBundleMessage(bundle), 'utf8'));
}

/**
 * Exact text the receiver countersigns: the bundle hash plus the vendor's public key
 * and signature hash, so the receiver confirms THIS vendor-signed claim.
 */
function podCountersignMessage(bundle, vendorSignature) {
  const b = normalizePodBundle(bundle);
  if (!vendorSignature || !isPublicKeyHex(vendorSignature.public_key)
    || typeof vendorSignature.signature !== 'string' || !SIGNATURE_RE.test(vendorSignature.signature)) {
    fail('malformed_vendor_signature');
  }
  return [
    POD_COUNTERSIGN_HEADER,
    `bundle_hash: ${podBundleHash(b)}`,
    `vendor_public_key: ${vendorSignature.public_key.toUpperCase()}`,
    `vendor_signature_hash: ${sha256Hex(Buffer.from(vendorSignature.signature, 'hex'))}`,
    `receiver_address: ${b.receiver_address}`,
    `receiver_role: ${b.receiver_role}`,
  ].join('\n');
}

function createPodBundle({
  escrowOwner, escrowSequence, condition, vendorAddress, receiverAddress,
  receiverRole = 'charity', evidenceHashes, deliveredAt, ttlSeconds, nowMs,
  nonce = randomBytes(32).toString('hex'),
} = {}) {
  return normalizePodBundle({
    v: VERSION,
    tier: TIER_POD,
    escrow_owner: escrowOwner,
    escrow_sequence: escrowSequence,
    condition: typeof condition === 'string' ? condition.toUpperCase() : condition,
    vendor_address: vendorAddress,
    receiver_address: receiverAddress,
    receiver_role: receiverRole,
    ...makeWindow({ deliveredAt, ttlSeconds, nowMs }),
    nonce,
    evidence_hashes: evidenceHashes,
  });
}

/** Reference signer for the vendor (tests, or the vendor's own wallet). */
function signPodBundleAsVendor(bundle, wallet) {
  const b = normalizePodBundle(bundle);
  if (!wallet || xrpl.deriveAddress(wallet.publicKey) !== b.vendor_address) {
    throw new Error('vendor key pair does not derive to vendor_address');
  }
  return signWith(toHex(podBundleMessage(b)), wallet);
}

/** Reference countersigner for the receiving charity or independent verifier. */
function countersignPodBundle(bundle, vendorSignature, wallet) {
  const b = normalizePodBundle(bundle);
  if (!wallet || xrpl.deriveAddress(wallet.publicKey) !== b.receiver_address) {
    throw new Error('receiver key pair does not derive to receiver_address');
  }
  return signWith(toHex(podCountersignMessage(b, vendorSignature)), wallet);
}

function addressSet(list) {
  if (list instanceof Set) return list;
  if (!Array.isArray(list)) return new Set();
  return new Set(list.filter((a) => typeof a === 'string' && xrpl.isValidClassicAddress(a)));
}

/**
 * Verify a Tier 2 bundle: both signatures, both keys derive to the named addresses,
 * the receiver is trusted (verified charity or independent verifier), the vendor is the
 * escrow Destination, and the bundle is bound to this escrow and still fresh.
 *
 * Signatures come in two shapes:
 *   - raw (original): vendor { public_key, signature } over podBundleMessage, receiver
 *     { public_key, signature } over podCountersignMessage;
 *   - signed statement (deliveryStatements.js), { format, statement, ... }: the vendor
 *     statement names this bundle_hash; the charity's decision statement must say
 *     `decision: confirm` and name sha256(podCountersignMessage) for THIS vendor
 *     signature. Statements can be signed in Xaman (off-ledger SignIn memo) or raw.
 * Either way the same bytes are bound; only the envelope differs.
 */
function verifyPodBundle(
  { bundle, vendor_signature: vendorSig, receiver_signature: receiverSig } = {},
  { escrow, trustedReceivers, nowMs = Date.now(), seen } = {}
) {
  const empty = { bundle_hash: null, evidence_root: null, vendor_key_hash: null, receiver_key_hash: null };
  let b;
  try {
    b = normalizePodBundle(bundle);
  } catch (error) {
    return { valid: false, reason: error.reason || 'malformed_bundle', ...empty };
  }
  const base = {
    bundle_hash: podBundleHash(b),
    evidence_root: sha256Hex(canonicalize(b.evidence_hashes)),
    vendor_key_hash: null,
    receiver_key_hash: null,
  };
  const out = (reason) => ({ valid: reason === null, reason, ...base });
  const isStatement = (sig) => Boolean(sig && typeof sig === 'object' && typeof sig.format === 'string');
  const sameEscrow = (f) => f.escrow_owner === b.escrow_owner && f.escrow_sequence === b.escrow_sequence;

  // ---- shape checks (no crypto yet)
  let vendorStatement = null;
  if (isStatement(vendorSig)) {
    try {
      vendorStatement = statements.parseStatement(vendorSig.statement);
    } catch {
      return out('malformed_vendor_signature');
    }
    if (vendorStatement.kind !== 'vendor') return out('malformed_vendor_signature');
  } else {
    if (!vendorSig || !isPublicKeyHex(vendorSig.public_key)) return out('malformed_vendor_signature');
    base.vendor_key_hash = sha256Hex(Buffer.from(vendorSig.public_key, 'hex'));
    if (typeof vendorSig.signature !== 'string' || !SIGNATURE_RE.test(vendorSig.signature)) return out('malformed_vendor_signature');
  }
  if (!receiverSig) return out('missing_receiver_countersignature');
  let decision = null;
  if (isStatement(receiverSig)) {
    try {
      decision = statements.parseStatement(receiverSig.statement);
    } catch {
      return out('malformed_receiver_signature');
    }
    if (decision.kind !== 'decision') return out('malformed_receiver_signature');
  } else {
    if (!isPublicKeyHex(receiverSig.public_key)
      || typeof receiverSig.signature !== 'string' || !SIGNATURE_RE.test(receiverSig.signature)) {
      return out('malformed_receiver_signature');
    }
    base.receiver_key_hash = sha256Hex(Buffer.from(receiverSig.public_key, 'hex'));
  }

  // ---- binding, freshness, trust
  const timeReason = checkWindow(b, nowMs);
  if (timeReason) return out(timeReason);
  if (escrow && !bindingMatches(b, escrow)) return out('escrow_mismatch');
  if (escrow && escrow.destination && escrow.destination !== b.vendor_address) return out('vendor_not_escrow_destination');
  if (!addressSet(trustedReceivers).has(b.receiver_address)) return out('receiver_not_trusted');
  if (isSeen(seen, base.bundle_hash)) return out('replayed');

  // ---- vendor signature
  let vendorKey; // { public_key, signature } that the countersignature message names
  if (vendorStatement) {
    const f = vendorStatement.fields;
    if (f.bundle_hash !== base.bundle_hash || f.vendor_address !== b.vendor_address || !sameEscrow(f)) {
      return out('vendor_statement_mismatch');
    }
    const checked = statements.verifyStatementSignature(vendorSig, { statement: vendorSig.statement, address: b.vendor_address });
    if (!checked.valid) return out(checked.reason === 'signer_mismatch' ? 'vendor_key_mismatch' : 'bad_vendor_signature');
    base.vendor_key_hash = checked.publicKeyHash;
    vendorKey = { public_key: checked.publicKey, signature: checked.signature };
  } else {
    let vendorAddress;
    try {
      vendorAddress = xrpl.deriveAddress(vendorSig.public_key.toUpperCase());
    } catch {
      return out('malformed_public_key');
    }
    if (vendorAddress !== b.vendor_address) return out('vendor_key_mismatch');
    if (!verifySignature(toHex(podBundleMessage(b)), vendorSig.signature, vendorSig.public_key)) {
      return out('bad_vendor_signature');
    }
    vendorKey = vendorSig;
  }

  // ---- receiver countersignature
  const countersignMessage = podCountersignMessage(b, vendorKey);
  if (decision) {
    const f = decision.fields;
    if (f.decision !== 'confirm') return out('receiver_disputed');
    if (f.bundle_hash !== base.bundle_hash || f.receiver_address !== b.receiver_address || !sameEscrow(f)
      || f.condition !== b.condition || f.countersign_sha256 !== sha256Hex(Buffer.from(countersignMessage, 'utf8'))) {
      return out('receiver_statement_mismatch');
    }
    const checked = statements.verifyStatementSignature(receiverSig, { statement: receiverSig.statement, address: b.receiver_address });
    if (!checked.valid) return out(checked.reason === 'signer_mismatch' ? 'receiver_key_mismatch' : 'bad_receiver_signature');
    base.receiver_key_hash = checked.publicKeyHash;
  } else {
    let receiverAddress;
    try {
      receiverAddress = xrpl.deriveAddress(receiverSig.public_key.toUpperCase());
    } catch {
      return out('malformed_public_key');
    }
    if (receiverAddress !== b.receiver_address) return out('receiver_key_mismatch');
    if (!verifySignature(toHex(countersignMessage), receiverSig.signature, receiverSig.public_key)) {
      return out('bad_receiver_signature');
    }
  }
  return out(null);
}

/** sha256 of the exact countersignature text for this bundle and vendor signature. */
function podCountersignHash(bundle, vendorSignature) {
  let vendorKey = vendorSignature;
  if (vendorSignature && typeof vendorSignature.format === 'string') {
    const b = normalizePodBundle(bundle);
    const checked = statements.verifyStatementSignature(vendorSignature, { statement: vendorSignature.statement, address: b.vendor_address });
    if (!checked.valid) fail('bad_vendor_signature');
    vendorKey = { public_key: checked.publicKey, signature: checked.signature };
  }
  return sha256Hex(Buffer.from(podCountersignMessage(bundle, vendorKey), 'utf8'));
}

/** Hash-only audit data for a `verichar/vendor-pod-verified` memo. */
function podAuditData(result, escrow) {
  if (!result || result.valid !== true) throw new Error('only a valid Tier 2 result can be recorded');
  return {
    bundleHash: result.bundle_hash,
    condition: escrow.condition,
    escrowOwner: escrow.owner,
    escrowSequence: escrow.sequence,
    evidenceRoot: result.evidence_root,
    kind: 'vendor-pod-verified',
    receiverKeyHash: result.receiver_key_hash,
    tier: TIER_POD,
    v: VERSION,
    vendorKeyHash: result.vendor_key_hash,
  };
}

// ---------------------------------------------------------------- escrow facts

/**
 * Normalize escrow facts. Times are Ripple-epoch seconds as stored on the Escrow entry.
 * @param {{ owner: string, sequence: number, condition: string, destination?: string,
 *   cancel_after?: number, finish_after?: number }} escrow
 */
function normalizeEscrowFacts(escrow) {
  assertPlainObject(escrow, 'missing_escrow');
  const { owner, sequence, condition, destination, cancel_after: cancelAfter, finish_after: finishAfter, destination_tag: destinationTag } = escrow;
  const binding = normalizeEscrowBinding({ escrow_owner: owner, escrow_sequence: sequence, condition });
  if (destination !== undefined && (typeof destination !== 'string' || !xrpl.isValidClassicAddress(destination))) {
    fail('invalid_escrow_destination');
  }
  for (const [value, reason] of [[cancelAfter, 'invalid_cancel_after'], [finishAfter, 'invalid_finish_after'], [destinationTag, 'invalid_destination_tag']]) {
    if (value !== undefined && (!Number.isInteger(value) || value < 0 || value > MAX_UINT32)) fail(reason);
  }
  const facts = { owner: binding.escrow_owner, sequence: binding.escrow_sequence, condition: binding.condition };
  if (destination !== undefined) facts.destination = destination;
  if (cancelAfter !== undefined) facts.cancel_after = cancelAfter;
  if (finishAfter !== undefined) facts.finish_after = finishAfter;
  if (destinationTag !== undefined) facts.destination_tag = destinationTag;
  return facts;
}

/**
 * Read the escrow from the validated ledger (ledger_entry escrow { owner, seq }).
 * @returns {Promise<object|null>} normalized facts, or null if it does not exist.
 */
async function fetchEscrowFacts(client, { owner, sequence }) {
  let response;
  try {
    response = await client.request({
      command: 'ledger_entry',
      escrow: { owner, seq: sequence },
      ledger_index: 'validated',
      api_version: 2,
    });
  } catch (error) {
    if (error?.data?.error === 'entryNotFound' || /entryNotFound/.test(error?.message || '')) return null;
    throw error;
  }
  const node = response.result.node;
  if (!node || node.LedgerEntryType !== 'Escrow' || node.Account !== owner) return null;
  if (typeof node.Condition !== 'string') fail('escrow_has_no_condition');
  return normalizeEscrowFacts({
    owner: node.Account,
    sequence,
    condition: node.Condition,
    destination: node.Destination,
    cancel_after: node.CancelAfter,
    finish_after: node.FinishAfter,
    destination_tag: node.DestinationTag,
  });
}

function checkEscrowTiming(escrow, nowMs) {
  const now = toXrplTime(nowMs);
  if (escrow.cancel_after === undefined) return 'escrow_missing_cancel_after';
  if (now + CANCEL_AFTER_MARGIN_SECONDS >= escrow.cancel_after) return 'escrow_expired';
  if (escrow.finish_after !== undefined && now < escrow.finish_after) return 'escrow_not_yet_finishable';
  return null;
}

// ---------------------------------------------------------------- unified gate

/**
 * Fail-closed release gate for either vendor tier. Returns an unsigned EscrowFinish with
 * a hash-only audit memo only when every check passes. Never signs; never takes a seed.
 *
 * @param {object} input
 * @param {'oracle_integrated'|'proof_of_delivery'} input.tier
 * @param {object} input.proof - Tier 1: { attestations: [...] }; Tier 2: { bundle, vendor_signature, receiver_signature }
 * @param {object} input.escrow - see normalizeEscrowFacts (cancel_after required)
 * @param {string} input.finisher - classic address that will sign and submit EscrowFinish
 * @param {string} input.codeHash - commit hash recorded in the audit memo
 * @param {{ oracleRegistry?: any, trustedReceivers?: any, requiredOracleRoles?: string[] }} [input.trust]
 * @param {number} [input.nowMs]
 * @param {Set|Function} [input.seen] - previously consumed attestation / bundle hashes
 * @param {string} [input.fulfillment] - only on the vendor's own machine (release engine); never sent to the API
 * @param {string} [input.referenceFeeDrops='10']
 */
function evaluateVendorReleaseGate({
  tier, proof, escrow, finisher, codeHash, trust = {}, nowMs = Date.now(), seen, fulfillment,
  referenceFeeDrops = '10',
} = {}) {
  const denied = (reason, extra = {}) => ({
    release_authorized: false,
    tier: VENDOR_TIERS.has(tier) ? tier : null,
    reason,
    ...extra,
    unsigned_escrow_finish: null,
    audit_memo: null,
  });

  if (!VENDOR_TIERS.has(tier)) return denied('invalid_vendor_tier');
  let facts;
  try {
    facts = normalizeEscrowFacts(escrow);
  } catch (error) {
    return denied(error.reason || 'invalid_escrow');
  }
  if (typeof finisher !== 'string' || !xrpl.isValidClassicAddress(finisher)) return denied('invalid_finisher');
  const timing = checkEscrowTiming(facts, nowMs);
  if (timing) return denied(timing);
  if (fulfillment !== undefined && !validateFulfillment(fulfillment, facts.condition)) {
    return denied('fulfillment_condition_mismatch');
  }

  let verification;
  let event;
  let auditData;
  if (tier === TIER_ORACLE) {
    verification = verifyOracleTier(proof && proof.attestations, {
      registry: trust.oracleRegistry,
      escrow: facts,
      nowMs,
      seen,
      requiredRoles: trust.requiredOracleRoles || DEFAULT_REQUIRED_ORACLE_ROLES,
    });
    if (!verification.valid) return denied(verification.reason, { verification });
    event = 'vendor-oracle-attestation';
    auditData = oracleAttestationAuditData(verification, facts);
  } else {
    verification = verifyPodBundle(proof || {}, {
      escrow: facts,
      trustedReceivers: trust.trustedReceivers,
      nowMs,
      seen,
    });
    if (!verification.valid) return denied(verification.reason, { verification });
    event = 'vendor-pod-verified';
    auditData = podAuditData(verification, facts);
  }

  let memo;
  try {
    memo = buildAuditMemo({ event, data: auditData, codeHash });
  } catch {
    return denied('invalid_code_hash', { verification });
  }

  const tx = {
    TransactionType: 'EscrowFinish',
    Account: finisher,
    Owner: facts.owner,
    OfferSequence: facts.sequence,
    Condition: facts.condition,
    Memos: [memo],
  };
  const feeBasis = fulfillment || '00'.repeat(STANDARD_FULFILLMENT_BYTES);
  tx.Fee = escrowFinishFeeDrops(feeBasis, referenceFeeDrops);
  if (fulfillment !== undefined) tx.Fulfillment = fulfillment.toUpperCase();
  xrpl.validate({ ...tx, Fulfillment: tx.Fulfillment || feeBasis });

  return {
    release_authorized: true,
    tier,
    reason: null,
    verification,
    escrow: facts,
    audit_event: event,
    audit_data: auditData,
    audit_memo: memo,
    unsigned_escrow_finish: tx,
    fulfillment_required: fulfillment === undefined,
    signing: 'not_signed_by_verichar',
  };
}

/**
 * Trust anchors for the API (public keys and addresses only, never secrets), read
 * from env JSON so changing them is an operator decision, not a request parameter.
 *   VENDOR_ORACLE_REGISTRY_JSON = [{ oracle_id, role, public_key, independent_of_verichar: true }]
 *   VENDOR_POD_TRUSTED_RECEIVERS_JSON = ["r..."]  (verified charities / independent verifiers)
 * Both default to empty, so every release fails closed until they are configured.
 */
function readVendorTrustConfig(env = process.env) {
  const parse = (value, name) => {
    try {
      return JSON.parse(value || '[]');
    } catch {
      throw new Error(`SECURITY: ${name} must be valid JSON.`);
    }
  };
  const oracleRegistry = normalizeOracleRegistry(parse(env.VENDOR_ORACLE_REGISTRY_JSON, 'VENDOR_ORACLE_REGISTRY_JSON'));
  const receivers = parse(env.VENDOR_POD_TRUSTED_RECEIVERS_JSON, 'VENDOR_POD_TRUSTED_RECEIVERS_JSON');
  if (!Array.isArray(receivers) || receivers.some((a) => typeof a !== 'string' || !xrpl.isValidClassicAddress(a))) {
    throw new Error('SECURITY: VENDOR_POD_TRUSTED_RECEIVERS_JSON must be an array of classic XRPL addresses.');
  }
  return { oracleRegistry, trustedReceivers: new Set(receivers) };
}

module.exports = {
  VERSION,
  ORACLE_HEADER,
  POD_HEADER,
  POD_COUNTERSIGN_HEADER,
  TIER_ORACLE,
  TIER_POD,
  ORACLE_ROLES,
  DEFAULT_REQUIRED_ORACLE_ROLES,
  RECEIVER_ROLES,
  EVIDENCE_KINDS,
  STANDARD_FULFILLMENT_BYTES,
  VendorVerificationError,
  normalizeEscrowBinding,
  normalizeOracleAttestation,
  oracleAttestationMessage,
  oracleAttestationHash,
  createOracleAttestation,
  signOracleAttestation,
  normalizeOracleRegistry,
  verifyOracleAttestation,
  verifyOracleTier,
  oracleAttestationAuditData,
  normalizePodBundle,
  podBundleMessage,
  podBundleHash,
  podCountersignMessage,
  podCountersignHash,
  createPodBundle,
  signPodBundleAsVendor,
  countersignPodBundle,
  verifyPodBundle,
  podAuditData,
  normalizeEscrowFacts,
  fetchEscrowFacts,
  evaluateVendorReleaseGate,
  readVendorTrustConfig,
};
