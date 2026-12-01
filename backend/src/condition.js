'use strict';

/**
 * PREIMAGE-SHA-256 crypto-condition helpers for XRPL conditional escrow.
 * Only crypto-condition type supported by XRPL: PREIMAGE-SHA-256.
 * Never log or persist the fulfillment outside the oracle's secure store.
 */

const crypto = require('crypto');
const cc = require('five-bells-condition');

/**
 * Generate a new condition + fulfillment pair.
 * @returns {{ condition: string, fulfillment: string }}
 *   Hex strings (uppercase) suitable for EscrowCreate.Condition / EscrowFinish.Fulfillment.
 *   Caller must treat `fulfillment` as secret.
 */
function generateConditionPair() {
  const preimage = crypto.randomBytes(32);
  const fulfillmentObj = new cc.PreimageSha256();
  fulfillmentObj.setPreimage(preimage);

  const condition = fulfillmentObj.getConditionBinary().toString('hex').toUpperCase();
  const fulfillment = fulfillmentObj.serializeBinary().toString('hex').toUpperCase();

  return { condition, fulfillment };
}

/**
 * Validate that a fulfillment matches a condition (local check, no ledger).
 * Derives the condition from the fulfillment binary and compares hex.
 * @param {string} fulfillmentHex
 * @param {string} conditionHex
 * @returns {boolean}
 */
function validateFulfillment(fulfillmentHex, conditionHex) {
  try {
    if (!fulfillmentHex || !conditionHex) return false;
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(fulfillmentHex)) return false;
    const fulfillment = cc.fromFulfillmentBinary(
      Buffer.from(fulfillmentHex, 'hex')
    );
    if (fulfillment.getTypeName() !== 'preimage-sha-256') return false;
    // The parser tolerates a different ASN.1 tag class in the first byte (for
    // example 0x80 instead of 0xA0). Require the exact canonical encoding so only
    // the byte-for-byte fulfillment for this condition is accepted.
    const canonical = fulfillment.serializeBinary().toString('hex').toUpperCase();
    if (canonical !== String(fulfillmentHex).toUpperCase()) return false;
    const derived = fulfillment.getConditionBinary().toString('hex').toUpperCase();
    return derived === String(conditionHex).toUpperCase();
  } catch {
    return false;
  }
}

/**
 * True only for a canonical PREIMAGE-SHA-256 condition (the only type XRPL accepts in
 * EscrowCreate.Condition). Public data: safe to check and log.
 * @param {string} conditionHex
 * @returns {boolean}
 */
function isPreimageSha256Condition(conditionHex) {
  try {
    if (typeof conditionHex !== 'string' || !/^(?:[0-9a-fA-F]{2})+$/.test(conditionHex)) return false;
    const condition = cc.fromConditionBinary(Buffer.from(conditionHex, 'hex'));
    if (condition.getTypeName() !== 'preimage-sha-256') return false;
    return condition.serializeBinary().toString('hex').toUpperCase() === conditionHex.toUpperCase();
  } catch {
    return false;
  }
}

module.exports = {
  generateConditionPair,
  validateFulfillment,
  isPreimageSha256Condition,
};
