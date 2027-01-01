'use strict';

/**
 * Permissionless donor refund: find escrows past CancelAfter and cancel them.
 *
 * Whitepaper v0.9: if both confirmations never arrive, CancelAfter returns the
 * funds to the donor. On XRPL any account may submit EscrowCancel, and the XRP always
 * goes back to the escrow's Owner, never to the submitter. So anyone (the donor, the
 * charity, a volunteer, or an independent sweeper) can run this sweep; it cannot
 * redirect funds, only return them. VeriChar does not need to hold any key to run it.
 *
 * Checked against xrpl.org:
 * - EscrowCancel: Owner, OfferSequence (sequence or Ticket of the EscrowCreate). Any
 *   account may submit. Fails without CancelAfter, or if CancelAfter is not before the
 *   close time of the most recently closed ledger.
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel
 *   rippled EscrowCancel::doApply: `if (!after(parentCloseTime, CancelAfter)) tecNO_PERMISSION`,
 *   where after() is strictly greater. https://github.com/XRPLF/rippled (src/libxrpl/tx/transactors/escrow/EscrowCancel.cpp)
 * - Escrow entry: Account (owner, gets funds back on cancel), CancelAfter, PreviousTxnID;
 *   ID = SHA-512Half(0x0075, owner, EscrowCreate Sequence or TicketSequence).
 *   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/escrow
 * - account_objects type "escrow" lists escrows in the account's owner directory, which
 *   includes escrows where it is the Destination, so results are filtered by Account.
 *   Paginated by marker. https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_objects
 * - tx (api_version 2) to read the EscrowCreate from PreviousTxnID:
 *   https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/transaction-methods/tx
 * - EscrowCancel returns XRP from an expired escrow even if the owner uses DepositAuth:
 *   https://xrpl.org/docs/concepts/accounts/depositauth
 *
 * Opens no product door in compliance.js. Submitting helpers accept only the active network's allowlisted URLs (config.js).
 */

const xrpl = require('xrpl');
const { readNeedMemo } = require('./needMemo');
const { assertNetworkUrl } = require('./config');
const { attachAuditMemo } = require('./auditMemo');
const { fromXrplTime } = require('./xrplEpoch');

const MAX_UINT32 = 0xFFFFFFFF;
const PAGE_LIMIT = 400;
const MAX_PAGES = 100;

function assertAddress(address, field) {
  if (typeof address !== 'string' || !xrpl.isValidClassicAddress(address)) {
    throw new Error(`${field} must be a classic XRPL address`);
  }
}

function assertUInt32(value, field) {
  if (!Number.isInteger(value) || value < 0 || value > MAX_UINT32) throw new Error(`${field} must be a UInt32`);
}

/** Exactly the ledger rule: cancellable iff CancelAfter is set and closeTime > CancelAfter. */
function isEscrowCancellable(entry, closeTime) {
  if (!Number.isSafeInteger(closeTime)) throw new Error('closeTime must be an integer');
  const cancelAfter = entry?.CancelAfter;
  return Number.isInteger(cancelAfter) && closeTime > cancelAfter;
}

/** Latest validated ledger index and its close time (Ripple-epoch seconds). */
async function validatedLedger(client) {
  const response = await client.request({ command: 'ledger', ledger_index: 'validated' });
  const ledger = response.result?.ledger;
  const ledgerIndex = Number(response.result?.ledger_index ?? ledger?.ledger_index);
  const closeTime = ledger?.close_time;
  if (!Number.isSafeInteger(ledgerIndex) || !Number.isSafeInteger(closeTime)) {
    throw new Error('Could not read validated ledger close time.');
  }
  return { ledgerIndex, closeTime };
}

/** Resolve OfferSequence from the EscrowCreate that created the entry, and prove it. */
async function resolveOfferSequence(client, entry, owner) {
  const response = await client.request({
    command: 'tx', transaction: entry.PreviousTxnID, binary: false, api_version: 2,
  });
  const result = response.result || {};
  // xrpl.org tx: validated is true only when the data comes from a validated ledger.
  if (result.validated !== true) {
    throw new Error('PreviousTxnID is not in a validated ledger');
  }
  const meta = result.meta || result.metaData;
  if (!meta || meta.TransactionResult !== 'tesSUCCESS') {
    throw new Error('PreviousTxnID is not a successful EscrowCreate');
  }
  const tx = result.tx_json;
  if (!tx || tx.TransactionType !== 'EscrowCreate' || tx.Account !== owner) {
    throw new Error('PreviousTxnID is not this owner\'s EscrowCreate');
  }
  const offerSequence = tx.Sequence === 0 && Number.isInteger(tx.TicketSequence) ? tx.TicketSequence : tx.Sequence;
  assertUInt32(offerSequence, 'OfferSequence');
  // The Escrow ID is SHA-512Half(0x0075, owner, sequence): recompute it to be sure.
  if (xrpl.hashes.hashEscrow(owner, offerSequence).toUpperCase() !== String(entry.index).toUpperCase()) {
    throw new Error('resolved OfferSequence does not reproduce the Escrow ID');
  }
  // Validated close time of the EscrowCreate (an Escrow entry is never modified after it is
  // created, so PreviousTxnID is always its EscrowCreate). close_time_iso (api_version 2) or
  // the Ripple-epoch `date`; null if the server returns neither.
  const date = Number.isInteger(tx.date) ? tx.date : result.date;
  const createdAt = result.close_time_iso
    || (Number.isInteger(date) ? new Date(fromXrplTime(date)).toISOString() : null);
  return {
    offerSequence,
    createTxHash: String(result.hash || entry.PreviousTxnID).toUpperCase(),
    createdAt,
    needMemo: readNeedMemo(tx.Memos),
  };
}

/**
 * Escrows owned (funded) by ownerAddress that the validated ledger would let anyone cancel.
 * @returns {Promise<{ owner: string, ledgerIndex: number, closeTime: number,
 *   expired: Array<{ escrowId: string, owner: string, offerSequence: number, cancelAfter: number,
 *     amount: string|object, destination: string, createTxHash: string }>,
 *   pending: number, noCancelAfter: number, unresolved: Array<{ escrowId: string, error: string }> }>}
 */
async function findExpiredEscrows(client, ownerAddress) {
  assertAddress(ownerAddress, 'ownerAddress');
  const { ledgerIndex, closeTime } = await validatedLedger(client);
  const owned = [];
  let marker;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const response = await client.request({
      command: 'account_objects',
      account: ownerAddress,
      type: 'escrow',
      ledger_index: ledgerIndex,
      limit: PAGE_LIMIT,
      ...(marker === undefined ? {} : { marker }),
    });
    for (const entry of response.result?.account_objects || []) {
      if (entry.LedgerEntryType === 'Escrow' && entry.Account === ownerAddress) owned.push(entry);
    }
    marker = response.result?.marker;
    if (marker === undefined) break;
    if (page === MAX_PAGES - 1) throw new Error('too many escrow pages');
  }

  const expired = [];
  const unresolved = [];
  let pending = 0;
  let noCancelAfter = 0;
  for (const entry of owned) {
    if (!Number.isInteger(entry.CancelAfter)) { noCancelAfter += 1; continue; }
    if (!isEscrowCancellable(entry, closeTime)) { pending += 1; continue; }
    const escrowId = String(entry.index).toUpperCase();
    try {
      const { offerSequence, createTxHash } = await resolveOfferSequence(client, entry, ownerAddress);
      expired.push({
        escrowId,
        owner: ownerAddress,
        offerSequence,
        cancelAfter: entry.CancelAfter,
        amount: entry.Amount,
        destination: entry.Destination,
        createTxHash,
      });
    } catch (err) {
      unresolved.push({ escrowId, error: err.message });
    }
  }
  expired.sort((a, b) => a.offerSequence - b.offerSequence);
  return { owner: ownerAddress, ledgerIndex, closeTime, expired, pending, noCancelAfter, unresolved };
}

/** Unsigned EscrowCancel. `account` is any submitter; funds return to `owner`. */
function buildEscrowCancelTx({ account, owner, offerSequence, audit } = {}) {
  assertAddress(account, 'account');
  assertAddress(owner, 'owner');
  assertUInt32(offerSequence, 'offerSequence');
  const tx = attachAuditMemo({
    TransactionType: 'EscrowCancel',
    Account: account,
    Owner: owner,
    OfferSequence: offerSequence,
  }, audit && {
    codeHash: audit.codeHash,
    data: audit.data ?? { offerSequence, owner },
  }, 'escrow-cancel');
  xrpl.validate(tx);
  return tx;
}

/** Submit one EscrowCancel signed by submitterWallet. Returns { hash, result, response }. */
async function cancelExpiredEscrow(client, submitterWallet, { owner, offerSequence, audit } = {}) {
  assertNetworkUrl(client.url);
  const tx = buildEscrowCancelTx({ account: submitterWallet.address, owner, offerSequence, audit });
  const response = await client.submitAndWait(tx, { wallet: submitterWallet, autofill: true });
  return {
    hash: response.result?.hash ?? null,
    result: response.result?.meta?.TransactionResult ?? null,
    response,
  };
}

/**
 * Cancel every expired escrow funded by ownerAddress. Safe to run repeatedly and by
 * anyone: a cancelled escrow leaves the ledger, so a second run finds nothing. If someone
 * else cancels first, that escrow is reported in `failed` (for example tecNO_TARGET).
 * @param {{ audit?: { codeHash: string } }} [opts] - one hash-only memo per cancel
 */
async function sweepExpiredEscrows(client, ownerAddress, submitterWallet, { audit } = {}) {
  assertNetworkUrl(client.url);
  const found = await findExpiredEscrows(client, ownerAddress);
  const cancelled = [];
  const failed = [];
  for (const escrow of found.expired) {
    try {
      const { hash, result } = await cancelExpiredEscrow(client, submitterWallet, {
        owner: escrow.owner,
        offerSequence: escrow.offerSequence,
        audit: audit && {
          codeHash: audit.codeHash,
          data: {
            cancelAfter: escrow.cancelAfter,
            escrowId: escrow.escrowId,
            offerSequence: escrow.offerSequence,
            owner: escrow.owner,
          },
        },
      });
      if (result === 'tesSUCCESS') cancelled.push({ ...escrow, hash, result });
      else failed.push({ escrowId: escrow.escrowId, offerSequence: escrow.offerSequence, hash, result });
    } catch (err) {
      failed.push({ escrowId: escrow.escrowId, offerSequence: escrow.offerSequence, hash: null, result: err.message });
    }
  }
  return {
    owner: ownerAddress,
    submitter: submitterWallet.address,
    ledgerIndex: found.ledgerIndex,
    closeTime: found.closeTime,
    expiredFound: found.expired.length,
    cancelledCount: cancelled.length,
    cancelled,
    failed,
    pending: found.pending,
    noCancelAfter: found.noCancelAfter,
    unresolved: found.unresolved,
  };
}

module.exports = {
  isEscrowCancellable,
  resolveOfferSequence,
  findExpiredEscrows,
  buildEscrowCancelTx,
  cancelExpiredEscrow,
  sweepExpiredEscrows,
};
