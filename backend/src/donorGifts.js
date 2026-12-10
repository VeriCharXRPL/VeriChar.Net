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
 *   Condition      a PREIMAGE-SHA-256 condition from the release condition pool; the
 *                  fulfillment stays sealed with the release key holders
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

const xrpl = require('xrpl');
const { isPreimageSha256Condition } = require('./condition');
const { buildNeedMemo } = require('./needMemo');

const EXPLORER_TX = 'https://testnet.xrpl.org/transactions/';
const RESERVATION_SECONDS = 15 * 60;
// About 15 minutes of ledgers (validated ledgers close every 3-5 seconds) for a manual
// transaction: after LastLedgerSequence it can never be included.
// https://xrpl.org/docs/concepts/transactions/reliable-transaction-submission
const MANUAL_LEDGER_WINDOW = 250;
const XAMAN_EXPIRE_MINUTES = 10;
const MAX_UPLOAD_CONDITIONS = 500;
const BATCH_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;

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
  const cancelAfter = xrpl.unixTimeToRippleTime(nowMs) + need.cancelAfterDays * 86400;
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
    options: { submit: true, expire: XAMAN_EXPIRE_MINUTES, force_network: 'TESTNET' },
    custom_meta: {
      instruction,
      blob: { verichar: { network: 'testnet', kind, signed_by_verichar: false, custody: 'none' } },
    },
  };
  if (returnUrl) body.options.return_url = { app: returnUrl, web: returnUrl };
  return body;
}

/**
 * What a donor needs once the refund window opens: an unsigned EscrowCancel. After
 * CancelAfter anyone may submit it, and the XRP can only go back to the escrow owner.
 */
function refundPackage(escrow, nowMs = Date.now()) {
  const opensAt = new Date(xrpl.rippleTimeToUnixTime(escrow.cancelAfter)).toISOString();
  const open = xrpl.unixTimeToRippleTime(nowMs) > escrow.cancelAfter;
  const base = { network: 'testnet', refund_window_opens_at: opensAt, available: open && escrow.status === 'funded' };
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

/** Validate an upload of public release conditions (never fulfillments). */
function validateConditionUpload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { error: 'invalid_body' };
  const keys = Object.keys(body);
  if (keys.some((k) => !['batchId', 'conditions'].includes(k))) return { error: 'unknown_field' };
  if (typeof body.batchId !== 'string' || !BATCH_ID_RE.test(body.batchId)) return { error: 'invalid_batch_id' };
  if (!Array.isArray(body.conditions) || body.conditions.length < 1 || body.conditions.length > MAX_UPLOAD_CONDITIONS) return { error: 'invalid_conditions' };
  const conditions = [];
  for (const c of body.conditions) {
    if (typeof c !== 'string' || !isPreimageSha256Condition(c)) return { error: 'invalid_condition' };
    conditions.push(c.toUpperCase());
  }
  if (new Set(conditions).size !== conditions.length) return { error: 'duplicate_condition' };
  return { batchId: body.batchId, conditions };
}

const explorerTx = (hash) => (hash ? `${EXPLORER_TX}${hash}` : null);

module.exports = {
  RESERVATION_SECONDS,
  MANUAL_LEDGER_WINDOW,
  XAMAN_EXPIRE_MINUTES,
  MAX_UPLOAD_CONDITIONS,
  buildDonorEscrowCreate,
  xamanTxPayloadBody,
  refundPackage,
  validateConditionUpload,
  explorerTx,
};
