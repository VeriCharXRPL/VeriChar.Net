'use strict';

/**
 * XRPL conditional escrow module (XRP drops).
 * EscrowCreate: Condition (PREIMAGE-SHA-256) + Destination + CancelAfter.
 * EscrowFinish: Fulfillment (held by oracle).
 * EscrowCancel: after CancelAfter.
 *
 * This helper creates XRP-only escrows. XRPL token escrow is a separate,
 * amendment-enabled feature and is not implemented or tested here.
 */

const { xrpl } = require('./client');
const { generateConditionPair, validateFulfillment } = require('./condition');
const { attachAuditMemo } = require('./auditMemo');
const { DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS, assertCancelAfterWithinCredentialExpiration } = require('./credentialLifecycle');
const { toXrplTime, isoToXrplTime } = require('./xrplEpoch');

// Policy ceiling for CancelAfter (xrpl.org Escrow: funds stay locked until CancelAfter).
// Matches donationRails.MAX_CANCEL_AFTER_SECONDS; Mainnet value to be confirmed with counsel.
const MAX_CANCEL_AFTER_SECONDS = 365 * 24 * 60 * 60;

/**
 * Create a conditional XRP escrow.
 *
 * @param {xrpl.Client} client
 * @param {xrpl.Wallet} senderWallet - account that creates (and owns) the escrow
 * @param {object} opts
 * @param {string} opts.destination - vendor address (fixed Destination)
 * @param {string} opts.amountDrops - XRP amount in drops (string)
 * @param {number} opts.cancelAfterSeconds - seconds from now until CancelAfter
 * @param {string} [opts.condition] - optional pre-generated condition hex
 * @param {string} [opts.fulfillment] - optional pre-generated fulfillment
 * @param {{ codeHash: string, data?: object }} [opts.audit] - optional on-chain audit memo (hashes only)
 * @returns {Promise<{
 *   result: object,
 *   sequence: number,
 *   condition: string,
 *   fulfillment: string,
 *   cancelAfter: number
 * }>}
 *   fulfillment returned only so the oracle can store it securely. Do not log.
 */
async function createConditionalEscrow(client, senderWallet, opts) {
  const {
    destination,
    amountDrops,
    cancelAfterSeconds,
    condition: providedCondition,
    fulfillment: providedFulfillment,
  } = opts;

  if (!destination || typeof destination !== 'string') {
    throw new Error('destination is required');
  }
  if (!amountDrops || !/^\d+$/.test(String(amountDrops)) || BigInt(amountDrops) <= 0n) {
    throw new Error('amountDrops must be a positive integer string');
  }
  if (!cancelAfterSeconds || cancelAfterSeconds < 1) {
    throw new Error('cancelAfterSeconds must be >= 1 (every escrow needs CancelAfter)');
  }
  if (cancelAfterSeconds > MAX_CANCEL_AFTER_SECONDS) {
    throw new Error(`cancelAfterSeconds must be <= ${MAX_CANCEL_AFTER_SECONDS} (365 days)`);
  }

  let condition = providedCondition;
  let fulfillment = providedFulfillment;

  if (!condition || !fulfillment) {
    const pair = generateConditionPair();
    condition = pair.condition;
    fulfillment = pair.fulfillment;
  } else if (!validateFulfillment(fulfillment, condition)) {
    throw new Error('provided fulfillment does not match condition');
  }

  const cancelAfter = isoToXrplTime(
    new Date(Date.now() + cancelAfterSeconds * 1000).toISOString()
  );

  if (
    (opts.recipientCredentialExpiration !== undefined && opts.recipientCredentialExpiration !== null)
    || opts.recipientCredentialAccepted !== undefined
    || opts.enforceMinShippableWindow === true
  ) {
    assertCancelAfterWithinCredentialExpiration({
      cancelAfter,
      credentialExpiration: opts.recipientCredentialExpiration ?? null,
      credentialAccepted: opts.recipientCredentialAccepted,
      bufferSeconds: opts.credentialExpiryBufferSeconds ?? DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
      nowRipple: toXrplTime(Date.now()),
      enforceMinShippableWindow: opts.enforceMinShippableWindow !== false,
    });
  }

  const tx = attachAuditMemo({
    TransactionType: 'EscrowCreate',
    Account: senderWallet.address,
    Destination: destination,
    Amount: String(amountDrops),
    Condition: condition,
    CancelAfter: cancelAfter,
  }, opts.audit && {
    codeHash: opts.audit.codeHash,
    data: opts.audit.data ?? {
      amountDrops: String(amountDrops),
      cancelAfter,
      condition,
      destination,
    },
  }, 'escrow-create');
  // Stage 5: a gift for a listed need carries the need's destination tag and need memo.
  if (opts.destinationTag !== undefined && opts.destinationTag !== null) tx.DestinationTag = opts.destinationTag;
  if (Array.isArray(opts.memos) && opts.memos.length) tx.Memos = [...(tx.Memos || []), ...opts.memos];

  xrpl.validate(tx);

  const prepared = await client.autofill(tx);
  const signed = senderWallet.sign(prepared);
  const result = await client.submitAndWait(signed.tx_blob);

  const engineResult =
    result.result.meta?.TransactionResult || result.result.engine_result;

  if (engineResult !== 'tesSUCCESS') {
    throw new Error(`EscrowCreate failed: ${engineResult}`);
  }

  return {
    result: result.result,
    sequence: prepared.Sequence,
    condition,
    fulfillment,
    cancelAfter,
  };
}

/**
 * Minimum single-signature EscrowFinish fee, scaled by the ledger reference fee.
 * XRPL's formula is reference_fee * (33 + fulfillment_bytes / 16) when there
 * are no additional signers.
 * @param {string} fulfillmentHex
 * @param {string} [referenceFeeDrops='10']
 * @returns {string} fee in drops
 */
function escrowFinishFeeDrops(fulfillmentHex, referenceFeeDrops = '10') {
  if (typeof fulfillmentHex !== 'string' || !/^(?:[0-9a-f]{2})+$/i.test(fulfillmentHex)) {
    throw new Error('fulfillmentHex must be non-empty, even-length hexadecimal.');
  }
  if (!/^\d+$/.test(String(referenceFeeDrops)) || BigInt(referenceFeeDrops) <= 0n) {
    throw new Error('referenceFeeDrops must be a positive integer string.');
  }

  const fulfillmentBytes = BigInt(fulfillmentHex.length / 2);
  const referenceFee = BigInt(referenceFeeDrops);
  return (referenceFee * (33n + fulfillmentBytes / 16n)).toString();
}

/**
 * Pick the EscrowFinish fee: the larger of the load-aware fee xrpl.js autofill computed
 * and the xrpl.org fulfillment minimum, refusing anything above an explicit ceiling.
 * Pure function so the policy is testable offline.
 *
 * xrpl.org (Transaction Cost): the open-ledger cost rises with load, and an EscrowFinish
 * with a fulfillment costs at least reference_fee * (33 + fulfillment_bytes / 16).
 * https://xrpl.org/docs/concepts/transactions/transaction-cost
 *
 * @param {string} autofilledFeeDrops - Fee from client.autofill (load-aware)
 * @param {string} minFeeDrops - escrowFinishFeeDrops(...) at the current reference fee
 * @param {string} [maxFeeDrops] - optional ceiling; above it the finish is refused
 * @returns {string} fee in drops
 */
function resolveEscrowFinishFee(autofilledFeeDrops, minFeeDrops, maxFeeDrops) {
  for (const [name, value] of [['autofilledFeeDrops', autofilledFeeDrops], ['minFeeDrops', minFeeDrops]]) {
    if (!/^\d+$/.test(String(value)) || BigInt(value) <= 0n) {
      throw new Error(`${name} must be a positive integer string.`);
    }
  }
  const autofilled = BigInt(autofilledFeeDrops);
  const minimum = BigInt(minFeeDrops);
  const fee = autofilled > minimum ? autofilled : minimum;
  if (maxFeeDrops !== undefined && maxFeeDrops !== null) {
    if (!/^\d+$/.test(String(maxFeeDrops)) || BigInt(maxFeeDrops) <= 0n) {
      throw new Error('maxFeeDrops must be a positive integer string.');
    }
    if (fee > BigInt(maxFeeDrops)) {
      throw new Error(`EscrowFinish fee ${fee} drops exceeds the ${maxFeeDrops}-drop ceiling`);
    }
  }
  return fee.toString();
}

/**
 * Finish a conditional escrow by supplying the fulfillment.
 * Fee is left to xrpl.js autofill (load-aware, includes the fulfillment surcharge) and
 * then floored at the xrpl.org EscrowFinish-with-fulfillment minimum. An optional
 * `maxFeeDrops` ceiling refuses to sign when network load pushes the fee above it.
 *
 * @param {xrpl.Client} client
 * @param {xrpl.Wallet} finisherWallet - pays the fee
 * @param {object} opts
 * @param {string} opts.owner
 * @param {number} opts.offerSequence
 * @param {string} opts.condition
 * @param {string} opts.fulfillment - secret; never log
 * @param {string} [opts.maxFeeDrops] - optional fee ceiling in drops
 * @param {{ codeHash: string, data?: object }} [opts.audit] - optional on-chain audit memo (hashes only)
 * @returns {Promise<object>}
 */
async function finishEscrow(client, finisherWallet, opts) {
  const { owner, offerSequence, condition, fulfillment } = opts;

  if (!owner || offerSequence == null || !condition || !fulfillment) {
    throw new Error('owner, offerSequence, condition, and fulfillment are required');
  }
  if (!validateFulfillment(fulfillment, condition)) {
    throw new Error('fulfillment does not match condition');
  }

  const feeResponse = await client.request({ command: 'fee' });
  const referenceFeeDrops = feeResponse.result?.drops?.base_fee;
  const minFee = escrowFinishFeeDrops(fulfillment, referenceFeeDrops);

  const tx = attachAuditMemo({
    TransactionType: 'EscrowFinish',
    Account: finisherWallet.address,
    Owner: owner,
    OfferSequence: offerSequence,
    Condition: condition,
    Fulfillment: fulfillment,
  }, opts.audit && {
    codeHash: opts.audit.codeHash,
    data: opts.audit.data ?? {
      condition,
      offerSequence,
      owner,
    },
  }, 'escrow-finish');

  xrpl.validate(tx);

  // No explicit Fee: xrpl.js only computes its load-aware fee when Fee is absent.
  const prepared = await client.autofill(tx);
  prepared.Fee = resolveEscrowFinishFee(prepared.Fee, minFee, opts.maxFeeDrops);

  const signed = finisherWallet.sign(prepared);
  const result = await client.submitAndWait(signed.tx_blob);

  const engineResult =
    result.result.meta?.TransactionResult || result.result.engine_result;

  if (engineResult !== 'tesSUCCESS') {
    throw new Error(`EscrowFinish failed: ${engineResult}`);
  }

  return result.result;
}

/**
 * Cancel an expired escrow. Returns funds to the sender (owner).
 *
 * @param {xrpl.Client} client
 * @param {xrpl.Wallet} cancelerWallet
 * @param {object} opts
 * @param {string} opts.owner
 * @param {number} opts.offerSequence
 * @param {{ codeHash: string, data?: object }} [opts.audit] - optional on-chain audit memo (hashes only)
 * @returns {Promise<object>}
 */
async function cancelEscrow(client, cancelerWallet, opts) {
  const { owner, offerSequence } = opts;

  if (!owner || offerSequence == null) {
    throw new Error('owner and offerSequence are required');
  }

  const tx = attachAuditMemo({
    TransactionType: 'EscrowCancel',
    Account: cancelerWallet.address,
    Owner: owner,
    OfferSequence: offerSequence,
  }, opts.audit && {
    codeHash: opts.audit.codeHash,
    data: opts.audit.data ?? {
      offerSequence,
      owner,
    },
  }, 'escrow-cancel');

  xrpl.validate(tx);

  const prepared = await client.autofill(tx);
  const signed = cancelerWallet.sign(prepared);
  const result = await client.submitAndWait(signed.tx_blob);

  const engineResult =
    result.result.meta?.TransactionResult || result.result.engine_result;

  if (engineResult !== 'tesSUCCESS') {
    throw new Error(`EscrowCancel failed: ${engineResult}`);
  }

  return result.result;
}

module.exports = {
  MAX_CANCEL_AFTER_SECONDS,
  createConditionalEscrow,
  finishEscrow,
  cancelEscrow,
  escrowFinishFeeDrops,
  resolveEscrowFinishFee,
};
