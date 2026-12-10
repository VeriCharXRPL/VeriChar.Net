'use strict';

/**
 * Fulfillment custody for PREIMAGE-SHA-256 conditional escrows. Zero plaintext at rest.
 *
 * Whitepaper v0.9: "The fulfillment is the control point on a conditional escrow:
 * anyone who has it can finish the escrow. VeriChar must not hold it." This module
 * lets the party that generates the condition (for example the donor's own client)
 * seal the fulfillment and split the sealing key between independent oracles, so:
 * - the sealed envelope can be stored anywhere (it reveals nothing without the key);
 * - no single oracle can recover the fulfillment (threshold shares, default 2-of-2);
 * - an envelope is bound to one escrow (owner, offerSequence, condition) by AES-GCM AAD,
 *   so it cannot be tampered with or replayed against another escrow;
 * - every recovered fulfillment is checked against the on-chain Condition before release.
 * VeriChar code can run these steps on the donor's or oracle's machine; it never needs
 * to receive the key, the shares, or the fulfillment.
 *
 * XRPL facts (xrpl.org): PREIMAGE-SHA-256 is the only supported crypto-condition type;
 * EscrowCreate.Condition and EscrowFinish.Fulfillment are hex blobs.
 * https://xrpl.org/docs/concepts/payment-types/escrow
 * https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 *
 * Crypto: Node built-in crypto only. AES-256-GCM (12-byte random IV, 16-byte tag).
 * Secret sharing: Shamir over GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1 (0x11B).
 * Shares carry no integrity of their own; integrity comes from the GCM tag (key shares)
 * or from the condition check (fulfillment shares).
 */

const crypto = require('node:crypto');
const { validateFulfillment } = require('./condition');
const { canonicalize } = require('./auditMemo');
const { xrpl } = require('./client');
const { donorGiftBinding, ENVELOPE_VERSION: DONOR_GIFT_ENVELOPE_VERSION } = require('./releaseKit');

const ENVELOPE_VERSION = 1;
// Version 2 envelopes belong to the retired release condition pool (stage 5): they were made
// before any escrow existed, so they are bound to the condition alone. They still open, so
// a gift already linked to a pool condition can be released; no new ones are made.
// Version 3 envelopes are made on the donor's own device when they give (releaseKit.js):
// bound to the condition and the gift's public terms (need, vendor, gift tag, amount).
// The escrow sequence is not known yet at that moment (the donor's wallet assigns it), and
// it is not needed: a fresh condition is made for every gift, so the condition already
// names exactly one escrow.
const CONDITION_ENVELOPE_VERSION = 2;
const CONDITION_PURPOSE = 'verichar-release-condition';
const ALG = 'AES-256-GCM';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

// ---------- GF(256) ----------
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    EXP[i] = x;
    LOG[x] = i;
    x ^= (x << 1) ^ ((x & 0x80) ? 0x11b : 0); // multiply by generator 3
    x &= 0xff;
  }
  for (let i = 255; i < 512; i += 1) EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfDiv(a, b) {
  if (b === 0) throw new Error('GF(256) division by zero');
  if (a === 0) return 0;
  return EXP[LOG[a] + 255 - LOG[b]];
}

function assertHex(value, field) {
  if (typeof value !== 'string' || !/^(?:[0-9a-f]{2})+$/i.test(value)) {
    throw new Error(`${field} must be non-empty, even-length hexadecimal`);
  }
}

/**
 * Split a secret into n shares; any `threshold` of them reconstruct it.
 * @param {Buffer} secret
 * @param {{ shares: number, threshold: number }} opts
 * @returns {{ v: number, threshold: number, x: number, y: string }[]}
 */
function splitSecret(secret, { shares, threshold } = {}) {
  if (!Buffer.isBuffer(secret) || secret.length === 0) {
    throw new Error('secret must be a non-empty Buffer');
  }
  if (!Number.isInteger(threshold) || !Number.isInteger(shares) || threshold < 2 || shares < threshold || shares > 255) {
    throw new Error('need integers 2 <= threshold <= shares <= 255');
  }
  const ys = Array.from({ length: shares }, () => Buffer.alloc(secret.length));
  const coeffs = Buffer.alloc(threshold - 1);
  for (let i = 0; i < secret.length; i += 1) {
    crypto.randomFillSync(coeffs);
    for (let s = 0; s < shares; s += 1) {
      const x = s + 1;
      // Horner: f(x) = secret + c1 x + ... + c(k-1) x^(k-1)
      let y = 0;
      for (let c = coeffs.length - 1; c >= 0; c -= 1) y = gfMul(y ^ coeffs[c], x);
      ys[s][i] = y ^ secret[i];
    }
  }
  coeffs.fill(0);
  return ys.map((y, s) => ({ v: ENVELOPE_VERSION, threshold, x: s + 1, y: y.toString('hex') }));
}

/**
 * Reconstruct a secret from at least `threshold` distinct shares (Lagrange at x = 0).
 * @returns {Buffer}
 */
function reconstructSecret(shares) {
  if (!Array.isArray(shares) || shares.length === 0) {
    throw new Error('shares are required');
  }
  const { threshold } = shares[0];
  const length = typeof shares[0].y === 'string' ? shares[0].y.length : -1;
  const xs = new Set();
  for (const share of shares) {
    if (
      !share || share.v !== ENVELOPE_VERSION || share.threshold !== threshold
      || !Number.isInteger(share.x) || share.x < 1 || share.x > 255
      || typeof share.y !== 'string' || share.y.length !== length
    ) {
      throw new Error('shares are malformed or inconsistent');
    }
    assertHex(share.y, 'share.y');
    if (xs.has(share.x)) throw new Error('duplicate share index');
    xs.add(share.x);
  }
  if (!Number.isInteger(threshold) || threshold < 2 || shares.length < threshold) {
    throw new Error(`need at least ${threshold} shares`);
  }
  const used = shares.slice(0, threshold);
  const ys = used.map((s) => Buffer.from(s.y, 'hex'));
  const out = Buffer.alloc(ys[0].length);
  for (let j = 0; j < used.length; j += 1) {
    // Lagrange basis at 0: prod x_m / (x_m - x_j); subtraction is XOR in GF(2^8).
    let basis = 1;
    for (let m = 0; m < used.length; m += 1) {
      if (m !== j) basis = gfMul(basis, gfDiv(used[m].x, used[m].x ^ used[j].x));
    }
    for (let i = 0; i < out.length; i += 1) out[i] ^= gfMul(ys[j][i], basis);
  }
  return out;
}

/** True only if the fulfillment derives exactly the given PREIMAGE-SHA-256 condition. */
function verifyFulfillmentMatchesCondition(fulfillmentHex, conditionHex) {
  return validateFulfillment(fulfillmentHex, conditionHex);
}

function escrowBinding({ owner, offerSequence, condition } = {}) {
  if (typeof owner !== 'string' || !xrpl.isValidClassicAddress(owner)) {
    throw new Error('owner must be a valid classic XRPL address');
  }
  if (!Number.isInteger(offerSequence) || offerSequence < 0 || offerSequence > 4294967295) {
    throw new Error('offerSequence must be a UInt32');
  }
  assertHex(condition, 'condition');
  return { condition: condition.toUpperCase(), offerSequence, owner, v: ENVELOPE_VERSION };
}

function conditionBinding({ condition } = {}) {
  assertHex(condition, 'condition');
  return { condition: condition.toUpperCase(), purpose: CONDITION_PURPOSE, v: CONDITION_ENVELOPE_VERSION };
}

function aadFor(binding) {
  return Buffer.from(canonicalize(binding), 'utf8');
}

/**
 * Seal a fulfillment for one escrow. Returns the envelope (safe to store) and the key
 * (secret: split it with splitSecret and wipe it with key.fill(0)).
 */
function sealFulfillment({ fulfillmentHex, owner, offerSequence, condition, key, conditionOnly = false } = {}) {
  const binding = conditionOnly ? conditionBinding({ condition }) : escrowBinding({ owner, offerSequence, condition });
  if (!verifyFulfillmentMatchesCondition(fulfillmentHex, binding.condition)) {
    throw new Error('fulfillment does not match condition; refusing to seal');
  }
  const sealingKey = key ?? crypto.randomBytes(KEY_BYTES);
  if (!Buffer.isBuffer(sealingKey) || sealingKey.length !== KEY_BYTES) {
    throw new Error('key must be a 32-byte Buffer');
  }
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', sealingKey, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(aadFor(binding));
  const plaintext = Buffer.from(fulfillmentHex, 'hex');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  plaintext.fill(0);
  return {
    envelope: {
      alg: ALG,
      ...binding,
      iv: iv.toString('hex'),
      ciphertext: ciphertext.toString('hex'),
      tag: cipher.getAuthTag().toString('hex'),
    },
    key: sealingKey,
  };
}

/**
 * Open an envelope for the escrow the caller expects. The AAD is rebuilt from
 * `expected`, so an envelope moved to another escrow fails authentication.
 * The result is checked against the condition before it is returned.
 * @returns {string} fulfillment hex (uppercase). Secret: never log.
 */
function unsealFulfillment(envelope, key, expected) {
  if (!envelope || ![ENVELOPE_VERSION, CONDITION_ENVELOPE_VERSION, DONOR_GIFT_ENVELOPE_VERSION].includes(envelope.v) || envelope.alg !== ALG) {
    throw new Error('unsupported envelope');
  }
  let binding;
  if (envelope.v === DONOR_GIFT_ENVELOPE_VERSION) binding = donorGiftBinding(expected || {});
  else if (envelope.v === CONDITION_ENVELOPE_VERSION) binding = conditionBinding({ condition: expected && expected.condition });
  else binding = escrowBinding(expected);
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new Error('key must be a 32-byte Buffer');
  }
  assertHex(envelope.iv, 'iv');
  assertHex(envelope.ciphertext, 'ciphertext');
  assertHex(envelope.tag, 'tag');
  const iv = Buffer.from(envelope.iv, 'hex');
  const tag = Buffer.from(envelope.tag, 'hex');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error('envelope iv or tag has the wrong length');
  }
  let plaintext;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(aadFor(binding));
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'hex')), decipher.final()]);
  } catch {
    throw new Error('envelope authentication failed (wrong key, wrong escrow, or tampered)');
  }
  const fulfillmentHex = plaintext.toString('hex').toUpperCase();
  plaintext.fill(0);
  if (!verifyFulfillmentMatchesCondition(fulfillmentHex, binding.condition)) {
    throw new Error('unsealed fulfillment does not match condition');
  }
  return fulfillmentHex;
}

/**
 * Seal, then split the sealing key across independent custodians (default: the two
 * oracles of whitepaper v0.9, both required). The key is wiped before returning.
 */
function sealAndSplitForCustodians({ fulfillmentHex, owner, offerSequence, condition, custodians = 2, threshold = 2 } = {}) {
  const { envelope, key } = sealFulfillment({ fulfillmentHex, owner, offerSequence, condition });
  try {
    return { envelope, keyShares: splitSecret(key, { shares: custodians, threshold }) };
  } finally {
    key.fill(0);
  }
}

/**
 * Pool version: seal a fulfillment bound to its condition only (no escrow exists yet),
 * then split the key. Used by the retired stage 5 pool; kept so its tests and v2 envelopes stay checkable.
 */
function sealAndSplitConditionForCustodians({ fulfillmentHex, condition, custodians = 2, threshold = 2 } = {}) {
  const { envelope, key } = sealFulfillment({ fulfillmentHex, condition, conditionOnly: true });
  try {
    return { envelope, keyShares: splitSecret(key, { shares: custodians, threshold }) };
  } finally {
    key.fill(0);
  }
}

/**
 * Recover the fulfillment from the envelope and at least `threshold` key shares.
 * Version 3 (donor gift) envelopes also need the gift's public terms: needId, destination,
 * destinationTag, amountDrops (from the release package and the validated ledger).
 */
function recoverFulfillment({ envelope, keyShares, owner, offerSequence, condition, needId, destination, destinationTag, amountDrops } = {}) {
  const key = reconstructSecret(keyShares);
  try {
    if (key.length !== KEY_BYTES) throw new Error('reconstructed key has the wrong length');
    return unsealFulfillment(envelope, key, { owner, offerSequence, condition, needId, destination, destinationTag, amountDrops });
  } finally {
    key.fill(0);
  }
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Deterministic audit data for auditMemo.js: hashes and metadata only. It never
 * contains the preimage, fulfillment, sealing key, or share values.
 */
function custodyAuditData({ envelope, keyShares } = {}) {
  if (!envelope || !Array.isArray(keyShares) || keyShares.length === 0) {
    throw new Error('envelope and keyShares are required');
  }
  return {
    alg: envelope.alg,
    condition: envelope.condition,
    custodians: keyShares.length,
    envelopeHash: sha256Hex(canonicalize(envelope)),
    offerSequence: envelope.offerSequence,
    owner: envelope.owner,
    shareCommitments: keyShares.map((s) => sha256Hex(canonicalize(s))),
    threshold: keyShares[0].threshold,
    v: envelope.v,
  };
}

module.exports = {
  ENVELOPE_VERSION,
  ALG,
  gfMul,
  gfDiv,
  splitSecret,
  reconstructSecret,
  verifyFulfillmentMatchesCondition,
  sealFulfillment,
  unsealFulfillment,
  sealAndSplitForCustodians,
  sealAndSplitConditionForCustodians,
  CONDITION_ENVELOPE_VERSION,
  DONOR_GIFT_ENVELOPE_VERSION,
  recoverFulfillment,
  custodyAuditData,
};
