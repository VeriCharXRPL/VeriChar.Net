'use strict';

// Ownership proof and matching rules for donor gifts and enterprise grants.

/** True when a ledger escrow or EscrowCreate transaction belongs to this gift request. */
function escrowBelongsToRequest(escrow, reqRecord, { checkOwner = true, originalOwner = null } = {}) {
  if (!escrow || !reqRecord) return false;
  if (typeof escrow.condition !== 'string' || typeof reqRecord.condition !== 'string') return false;
  if (escrow.condition.toUpperCase() !== reqRecord.condition.toUpperCase()) return false;
  if (!reqRecord.destination || escrow.destination !== reqRecord.destination) return false;
  if (!Number.isInteger(escrow.destinationTag) || escrow.destinationTag !== Number(reqRecord.destinationTag)) return false;
  if (escrow.needMemo && (escrow.needMemo.invalid || escrow.needMemo.needId !== reqRecord.needId)) return false;
  if (checkOwner) {
    if (!escrow.owner) return false;
    if (reqRecord.donorAccount && escrow.owner !== reqRecord.donorAccount) return false;
    if (originalOwner && escrow.owner !== originalOwner) return false;
  }
  return true;
}

module.exports = { escrowBelongsToRequest };
