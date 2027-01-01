'use strict';

/**
 * The donor side of a listed need (Testnet). Pure builders; no I/O.
 *
 * A donor gives from their OWN wallet. VeriChar prepares an unsigned EscrowCreate and the
 * donor signs it: one tap in Xaman (Xaman submits what the donor signed, from the donor's
 * app), or by copying the unsigned transaction into a wallet they trust. VeriChar never
 * signs, never submits, and never holds the funds, keys, or the release secret.
 *
 * The EscrowCreate (xrpl.org EscrowCreate):
 *   Destination    the need's vendor (funds can only go there, or back to the donor)
 *   DestinationTag the need's own tag: the required link between a gift and one need
 *   Amount         the need's total, in drops (XRP only)
 *   Condition      the PREIMAGE-SHA-256 condition the donor's own device made for this
 *                  gift (releaseKit.js); the fulfillment was sealed on that device and its
 *                  key split 2-of-2 between the need's vendor key and charity key
 *                  (own-oracle model) before anything was sent
 *   CancelAfter    now + the need's refund window; after it anyone may return the gift to
 *                  the donor with EscrowCancel
 *   Memos          one verichar/need memo with the need's public id (needMemo.js)
 * NetworkID is omitted: xrpl.org says it must not be set on networks with ID <= 1024
 * (Testnet is 1). Xaman's force_network pins the network instead.
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel
 *   https://xrpl.org/docs/references/protocol/transactions/common-fields
 *   https://docs.xaman.dev/concepts/payloads-sign-requests/networks
 */

const { NETWORK, NETWORK_CONFIG } = require('./config');
const { formatXamanReturnUrl } = require('./mobileReturn');
const xrpl = require('xrpl');
const { isPreimageSha256Condition } = require('./condition');
const { buildNeedMemo } = require('./needMemo');
const {
  DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
  assertCancelAfterWithinCredentialExpiration,
} = require('./credentialLifecycle');
const { shippingSnapshotOf } = require('./shippingTiers');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const MAX_CANCEL_AFTER_SECONDS = 365 * 24 * 60 * 60;
const ROLLOVER_MEMO_TYPE = 'verichar/escrow-rollover';
const toHexUtf8 = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();

function buildRolloverMemo({ rolledOverFromEscrowId, previousCancelAfter, newCancelAfter, originalOwner = null, originalSequence = null }) {
  const payload = {
    v: 1,
    rolledOverFromEscrowId,
    previousCancelAfter,
    newCancelAfter,
    ...(originalOwner ? { originalOwner } : {}),
    ...(Number.isInteger(originalSequence) ? { originalSequence } : {}),
  };
  return {
    Memo: {
      MemoType: toHexUtf8(ROLLOVER_MEMO_TYPE),
      MemoFormat: toHexUtf8('application/json'),
      MemoData: toHexUtf8(JSON.stringify(payload)),
    },
  };
}

function rolloverFail(code, message, extra = {}) {
  const err = new Error(message || code);
  err.code = code;
  Object.assign(err, extra);
  throw err;
}

const EXPLORER_TX = `${NETWORK_CONFIG.explorer}transactions/`;
const RESERVATION_SECONDS = 15 * 60;
// About 15 minutes of ledgers (validated ledgers close every 3-5 seconds) for a manual
// transaction: after LastLedgerSequence it can never be included.
// https://xrpl.org/docs/concepts/transactions/reliable-transaction-submission
const MANUAL_LEDGER_WINDOW = 250;
const XAMAN_EXPIRE_MINUTES = 10;

/**
 * Unsigned EscrowCreate for one need. `account` is optional: Xaman fills in the signer.
 * @param {{ need: object, condition: string, account?: string|null, nowMs?: number,
 *   lastLedgerSequence?: number|null }} input
 */
function buildDonorEscrowCreate({ need, condition, account = null, nowMs = Date.now(), lastLedgerSequence = null }) {
  if (!need || !xrpl.isValidClassicAddress(need.vendorAddress)) throw new Error('need has no vendor address');
  if (!Number.isInteger(need.destinationTag) || need.destinationTag < 1 || need.destinationTag > 0xFFFFFFFF) throw new Error('need has no destination tag');
  if (!/^\d+$/.test(String(need.totalDrops))) throw new Error('need has no amount');
  if (!isPreimageSha256Condition(condition)) throw new Error('not a PREIMAGE-SHA-256 condition');
  if (account !== null && (!xrpl.isValidClassicAddress(account) || account === need.vendorAddress)) throw new Error('invalid donor account');
  const cancelAfter = toXrplTime(nowMs) + need.cancelAfterDays * 86400;
  const tx = {
    TransactionType: 'EscrowCreate',
    ...(account ? { Account: account } : {}),
    Destination: need.vendorAddress,
    DestinationTag: need.destinationTag,
    Amount: String(need.totalDrops),
    Condition: condition.toUpperCase(),
    CancelAfter: cancelAfter,
    Memos: [buildNeedMemo(need.id)],
  };
  if (lastLedgerSequence !== null) {
    if (!Number.isInteger(lastLedgerSequence) || lastLedgerSequence < 1) throw new Error('invalid LastLedgerSequence');
    tx.LastLedgerSequence = lastLedgerSequence;
  }
  // xrpl.js needs an Account to validate; check the shape with a placeholder when absent.
  xrpl.validate({ ...tx, Account: tx.Account || 'rrrrrrrrrrrrrrrrrrrrBZbvji' });
  return tx;
}

/** A Xaman sign request for an unsigned transaction: Xaman submits after the donor signs. */
function xamanTxPayloadBody(txjson, { returnUrl, instruction, kind }) {
  const body = {
    txjson,
    options: { submit: true, expire: XAMAN_EXPIRE_MINUTES, force_network: NETWORK_CONFIG.xamanNetwork },
    custom_meta: {
      instruction,
      blob: { verichar: { network: NETWORK, kind, signed_by_verichar: false, custody: 'none' } },
    },
  };
  const formattedReturnUrl = formatXamanReturnUrl(returnUrl);
  if (formattedReturnUrl) body.options.return_url = formattedReturnUrl;
  return body;
}

/**
 * What a donor needs once the refund window opens: an unsigned EscrowCancel. After
 * CancelAfter anyone may submit it, and the XRP can only go back to the escrow owner.
 */
function refundPackage(escrow, nowMs = Date.now()) {
  const opensAt = new Date(fromXrplTime(escrow.cancelAfter)).toISOString();
  const open = toXrplTime(nowMs) > escrow.cancelAfter;
  const base = { network: NETWORK, refund_window_opens_at: opensAt, available: open && escrow.status === 'funded' };
  if (!base.available) return base;
  const tx = { TransactionType: 'EscrowCancel', Account: escrow.owner, Owner: escrow.owner, OfferSequence: escrow.sequence };
  xrpl.validate({ ...tx });
  return {
    ...base,
    version: 1,
    signing: 'not_signed_by_verichar',
    note: 'Sign this with your own wallet to return the gift to you. Any account may submit it; the XRP can only go back to the donor.',
    unsigned_escrow_cancel: tx,
  };
}

const explorerTx = (hash) => (hash ? `${EXPLORER_TX}${hash}` : null);

/**
 * Zero-custody pre-expiry escrow rollover builder.
 * Prepares an unsigned replacement XRPL EscrowCreate with an extended CancelAfter before the
 * original escrow expires, preserving exact destination, destinationTag, and amountDrops,
 * requiring a fresh PREIMAGE-SHA-256 condition, and enforcing both credential expiration
 * (lsfAccepted + 24h buffer) and the minimum shippable window (72h cutoff + 24h floor).
 * VeriChar never holds funds or signs for the donor.
 */
function buildDonorEscrowRollover({
  escrow,
  need,
  condition,
  newCancelAfter,
  account = null,
  nowMs = Date.now(),
  lastLedgerSequence = null,
  credentialExpiration = null,
  credentialAccepted = undefined,
  credentialExpiryBufferSeconds = DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
} = {}) {
  if (!escrow || typeof escrow !== 'object') rolloverFail('escrow_not_found', 'original escrow is required');
  if (escrow.status !== 'funded') {
    rolloverFail('escrow_not_active', `cannot roll over an escrow in status "${escrow.status}"`, { status: escrow.status });
  }
  const nowRipple = toXrplTime(nowMs);
  if (!Number.isInteger(escrow.cancelAfter) || nowRipple >= escrow.cancelAfter) {
    rolloverFail('escrow_already_expired', 'original escrow has already reached or passed CancelAfter', {
      previousCancelAfter: escrow.cancelAfter,
      nowRipple,
    });
  }
  if (!need || !xrpl.isValidClassicAddress(need.vendorAddress)) {
    rolloverFail('invalid_need', 'need has no valid vendor address');
  }
  if (
    need.vendorAddress !== escrow.destination
    || Number(need.destinationTag) !== Number(escrow.destinationTag)
    || (need.totalDrops != null && String(need.totalDrops) !== String(escrow.amountDrops))
  ) {
    rolloverFail('rollover_terms_mismatch', 'replacement escrow must keep exact destination, destinationTag, and amountDrops');
  }
  if (!isPreimageSha256Condition(condition)) {
    rolloverFail('invalid_condition', 'condition must be a canonical PREIMAGE-SHA-256 condition');
  }
  const upperCondition = condition.toUpperCase();
  if (typeof escrow.condition === 'string' && upperCondition === escrow.condition.toUpperCase()) {
    rolloverFail('rollover_condition_reuse_forbidden', 'replacement escrow must use a fresh PREIMAGE-SHA-256 condition');
  }
  if (account !== null) {
    if (!xrpl.isValidClassicAddress(account) || account === escrow.destination) {
      rolloverFail('invalid_account', 'invalid donor account');
    }
    if (escrow.owner && account !== escrow.owner) {
      rolloverFail('rollover_owner_mismatch', 'replacement escrow account must match the original escrow owner');
    }
  }
  if (!Number.isInteger(newCancelAfter) || newCancelAfter <= escrow.cancelAfter) {
    rolloverFail('rollover_cancel_after_not_extended', 'newCancelAfter must be strictly later than the original escrow CancelAfter', {
      previousCancelAfter: escrow.cancelAfter,
      newCancelAfter,
    });
  }
  if (newCancelAfter > nowRipple + MAX_CANCEL_AFTER_SECONDS) {
    rolloverFail('invalid_cancel_after', `newCancelAfter must be at most ${MAX_CANCEL_AFTER_SECONDS / 86400} days from now`);
  }

  // Enforce lsfAccepted, 24h credential buffer, and the minimum shippable window for the
  // shipping tier snapshotted on the original escrow (older escrows: domestic_express, 72h + 24h).
  assertCancelAfterWithinCredentialExpiration({
    cancelAfter: newCancelAfter,
    credentialExpiration,
    credentialAccepted,
    bufferSeconds: credentialExpiryBufferSeconds,
    nowRipple,
    shipmentCutoffSeconds: shippingSnapshotOf(escrow).shippingCutoffSeconds,
    enforceMinShippableWindow: true,
  });

  const tx = {
    TransactionType: 'EscrowCreate',
    ...(account ? { Account: account } : {}),
    Destination: escrow.destination,
    DestinationTag: Number(escrow.destinationTag),
    Amount: String(escrow.amountDrops),
    Condition: upperCondition,
    CancelAfter: newCancelAfter,
    Memos: [
      buildNeedMemo(need.id),
      buildRolloverMemo({
        rolledOverFromEscrowId: escrow.id,
        previousCancelAfter: escrow.cancelAfter,
        newCancelAfter,
        originalOwner: escrow.owner || null,
        originalSequence: Number.isInteger(escrow.sequence) ? escrow.sequence : null,
      }),
    ],
  };
  if (lastLedgerSequence !== null) {
    if (!Number.isInteger(lastLedgerSequence) || lastLedgerSequence < 1) rolloverFail('invalid_last_ledger_sequence', 'invalid LastLedgerSequence');
    tx.LastLedgerSequence = lastLedgerSequence;
  }
  xrpl.validate({ ...tx, Account: tx.Account || 'rrrrrrrrrrrrrrrrrrrrBZbvji' });

  return {
    unsignedTx: tx,
    rollover: {
      rolledOverFromEscrowId: escrow.id,
      previousCancelAfter: escrow.cancelAfter,
      newCancelAfter,
      destination: escrow.destination,
      destinationTag: Number(escrow.destinationTag),
      amountDrops: String(escrow.amountDrops),
      condition: upperCondition,
      rolloverStatus: 'prepared',
      custody: 'none',
      signedByVeriChar: false,
    },
  };
}

module.exports = {
  RESERVATION_SECONDS,
  MANUAL_LEDGER_WINDOW,
  XAMAN_EXPIRE_MINUTES,
  MAX_CANCEL_AFTER_SECONDS,
  ROLLOVER_MEMO_TYPE,
  buildDonorEscrowCreate,
  buildRolloverMemo,
  buildDonorEscrowRollover,
  xamanTxPayloadBody,
  refundPackage,
  explorerTx,
};
