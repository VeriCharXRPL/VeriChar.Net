'use strict';

/**
 * A stand-in for a connected xrpl.Client over createFakeLedger() (deliveryApiSuite.js):
 * enough of the public API for releaseEscrow.releaseFromPackage (ledger_entry, ledger, fee,
 * autofill, submitAndWait). submitAndWait decodes the signed blob, verifies its signature
 * and that the Fulfillment derives the escrow Condition (as the ledger would), records it,
 * and closes the escrow as released. Nothing here touches a network.
 */

const xrpl = require('xrpl');
const { validateFulfillment } = require('../../src/condition');

function createFakeXrplClient(ledger, { closeTime = () => xrpl.unixTimeToRippleTime(Date.now()), baseFee = '10', failNext = null } = {}) {
  const submitted = [];
  const state = { failNext };
  return {
    submitted,
    state,
    async request(req) {
      if (req.command === 'ledger_entry') {
        const e = ledger.escrows.get(`${req.escrow.owner}:${req.escrow.seq}`);
        if (!e) {
          const error = new Error('entryNotFound');
          error.data = { error: 'entryNotFound' };
          throw error;
        }
        const node = { LedgerEntryType: 'Escrow', Account: e.owner, Destination: e.destination, Amount: String(e.amount), Condition: e.condition, CancelAfter: e.cancelAfter };
        if (e.destinationTag != null) node.DestinationTag = e.destinationTag;
        if (e.finishAfter != null) node.FinishAfter = e.finishAfter;
        return { result: { node } };
      }
      if (req.command === 'ledger') return { result: { ledger: { close_time: closeTime() } } };
      if (req.command === 'fee') return { result: { drops: { base_fee: baseFee } } };
      throw new Error(`unexpected command ${req.command}`);
    },
    async autofill(tx) {
      return { ...tx, Fee: baseFee, Sequence: 7, LastLedgerSequence: ledger.ledgerIndex + 20 };
    },
    async submitAndWait(blob) {
      if (state.failNext) {
        const error = new Error(state.failNext);
        state.failNext = null;
        throw error;
      }
      const tx = xrpl.decode(blob);
      if (!xrpl.verifySignature(blob)) throw new Error('bad signature');
      const hash = xrpl.hashes.hashSignedTx(blob);
      const e = ledger.escrows.get(`${tx.Owner}:${tx.OfferSequence}`);
      if (!e) return { result: { hash, meta: { TransactionResult: 'tecNO_TARGET' } } };
      if (tx.Condition !== e.condition || !validateFulfillment(tx.Fulfillment, e.condition)) return { result: { hash, meta: { TransactionResult: 'tecCRYPTOCONDITION_ERROR' } } };
      submitted.push(tx);
      ledger.close(tx.Owner, tx.OfferSequence, { state: 'released', txHash: hash, account: tx.Account, closedAt: new Date().toISOString() });
      return { result: { hash, meta: { TransactionResult: 'tesSUCCESS' } } };
    },
  };
}

module.exports = { createFakeXrplClient };
