'use strict';

/**
 * Delivery confirmation: the last step of a listed need, on top of the existing Tier 2
 * proof-of-delivery model (vendorVerification.js). Pure functions; no I/O.
 *
 *   listed -> funded -> delivered -> confirmed -> released
 *                                 \-> disputed (paused) -> refunded at CancelAfter
 *
 * - funded:    a donor's own conditional EscrowCreate pays exactly this need: the
 *              vendor is Destination (and DestinationTag if listed), Amount is the
 *              need's total in drops, a PREIMAGE-SHA-256 Condition and CancelAfter
 *              are present, and CancelAfter is within the need's refund terms.
 * - delivered: the vendor (the escrow Destination's key) signs a statement naming one
 *              evidence bundle: SHA-256 fingerprints of at least one itemized invoice
 *              and at least one proof of delivery, hashed on the vendor's device.
 * - confirmed: the charity's linked wallet signs a decision statement that names the
 *              need, the escrow, the condition, the bundle hash, and the exact Tier 2
 *              countersignature hash. The release gate then prepares an UNSIGNED
 *              EscrowFinish with a hash-only verichar/vendor-pod-verified memo.
 * - released:  own-oracle release (Q1): the charity re-locks its half of the donor-made
 *              release key to the need's vendor key (releaseKit.relockCharityHalf, R35);
 *              the vendor's own auto-release engine (releaseEngine.js) then recovers the
 *              fulfillment on the vendor's machine, checks it against the Condition (R36),
 *              and submits EscrowFinish automatically. VeriChar never holds the
 *              fulfillment, keys, or funds, and submits nothing.
 * - disputed:  the charity signs a dispute instead. VeriChar prepares no release and
 *              accepts no new proof for that gift; the donor's CancelAfter refund
 *              window is the backstop. No arbitration is offered or implied.
 */

const { NETWORK_CONFIG } = require('./config');
const { createHash, timingSafeEqual } = require('node:crypto');
const xrpl = require('xrpl');
const { dropsToXrpString } = require('./charityPortal');
const { isCheckoutLedgerAmount } = require('./checkoutAsset');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const EXPLORER_TX = `${NETWORK_CONFIG.explorer}transactions/`;
const EXPLORER_ACCOUNT = `${NETWORK_CONFIG.explorer}accounts/`;
const INVOICE_KINDS = Object.freeze(['invoice']);
const DELIVERY_KINDS = Object.freeze(['receipt', 'photo', 'carrier_tracking', 'signed_delivery_note']);
const PROOF_TTL_SECONDS = 24 * 60 * 60; // the Tier 2 maximum (vendorVerification.MAX_TTL_SECONDS)
const SIGNATURE_REQUEST_TTL_SECONDS = 600;
// Anti-griefing / race protection: refuse a NEW delivery proof or care attestation when
// CancelAfter is this close. Fifteen minutes is enough for the vendor to submit proof,
// the charity to confirm, and the vendor to finish, without starting a delivery that
// EscrowCancel can race. Once a proof is already in, confirmation and EscrowFinish stay
// allowed until CancelAfter itself (oracle-rules R11).
const DELIVERY_START_BUFFER_SECONDS = 15 * 60;

/**
 * True when a new delivery must not start because CancelAfter is inside the safety buffer.
 * Missing or non-integer CancelAfter fails closed.
 */
function deliveryStartTooClose(cancelAfter, nowMs) {
  if (!Number.isInteger(cancelAfter) || !Number.isFinite(nowMs)) return true;
  return cancelAfter - toXrplTime(nowMs) <= DELIVERY_START_BUFFER_SECONDS;
}
// Ship-at-the-buzzer protection: refuse attaching a new shipment / marking an order shipped
// when remaining time before CancelAfter is at or below 72 hours, so transit + confirmation
// cannot race EscrowCancel.
const SHIPMENT_CUTOFF_BUFFER_SECONDS = 72 * 60 * 60;
const CONDITION_RE = /^A0258020[0-9A-F]{64}810120$/;
const CROCKFORD_BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const VISUAL_CODE_LENGTH = 6;

/**
 * Evaluate remaining time before CancelAfter against the shipment cutoff (default 72h).
 * Fails closed when CancelAfter or the clock is missing.
 */
function shipmentCutoffStatus(cancelAfter, nowMs = Date.now(), bufferSeconds = SHIPMENT_CUTOFF_BUFFER_SECONDS) {
  const safeBuffer = Number.isInteger(bufferSeconds) && bufferSeconds >= 0 ? bufferSeconds : SHIPMENT_CUTOFF_BUFFER_SECONDS;
  const serverNowRipple = Number.isFinite(nowMs) ? toXrplTime(nowMs) : null;
  if (!Number.isInteger(cancelAfter) || serverNowRipple === null || !Number.isInteger(bufferSeconds) || bufferSeconds < 0) {
    return {
      blocked: true,
      remainingSeconds: 0,
      cutoffSeconds: safeBuffer,
      shippingCutoffRemainingSec: 0,
      shipBySecondsRemaining: 0,
      serverNowRipple,
    };
  }
  const remainingSeconds = cancelAfter - serverNowRipple;
  const shippingCutoffRemainingSec = Math.max(0, remainingSeconds - safeBuffer);
  return {
    blocked: remainingSeconds <= safeBuffer,
    remainingSeconds,
    cutoffSeconds: safeBuffer,
    shippingCutoffRemainingSec,
    shipBySecondsRemaining: shippingCutoffRemainingSec,
    serverNowRipple,
  };
}

function shipmentCutoffTooClose(cancelAfter, nowMs = Date.now(), bufferSeconds = SHIPMENT_CUTOFF_BUFFER_SECONDS) {
  return shipmentCutoffStatus(cancelAfter, nowMs, bufferSeconds).blocked;
}

/**
 * Deterministic, zero-custody 6-character Crockford Base32 visual session code derived from
 * the escrow's PREIMAGE-SHA-256 condition. Unpredictable before the donor creates the
 * condition; vendors can write it on the shipping label or include it in the live photo.
 */
function deriveDeliveryVisualCode(condition) {
  const c = typeof condition === 'string' ? condition.trim().toUpperCase() : '';
  if (!CONDITION_RE.test(c)) throw new Error('condition must be a canonical PREIMAGE-SHA-256 condition');
  const digest = createHash('sha256').update('verichar:pod-visual-code:v1:' + c).digest();
  let code = '';
  for (let i = 0; i < VISUAL_CODE_LENGTH; i += 1) {
    code += CROCKFORD_BASE32[digest[i] & 31];
  }
  return code;
}

/** Case-insensitive constant-time verification of a submitted visual session code. */
function verifyDeliveryVisualCode(condition, submitted) {
  const expected = deriveDeliveryVisualCode(condition);
  const normalized = typeof submitted === 'string' ? submitted.trim().toUpperCase().replace(/[\s-]+/g, '') : '';
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(normalized, 'utf8');
  const valid = a.length === b.length && timingSafeEqual(a, b);
  return { valid, expected, normalized };
}

const EVIDENCE_LABELS = Object.freeze({
  invoice: 'Itemized invoice',
  receipt: 'Receipt',
  photo: 'Delivery photo',
  carrier_tracking: 'Carrier tracking record',
  signed_delivery_note: 'Signed delivery note',
  other: 'Other record',
});
const DISPUTE_REASON_LABELS = Object.freeze({
  not_delivered: 'Nothing arrived',
  incomplete: 'Only part of the order arrived',
  wrong_items: 'Wrong items',
  damaged: 'Arrived damaged',
  not_as_invoiced: 'Does not match the invoice',
  other: 'Another problem',
});

const explorerTx = (hash) => (hash ? `${EXPLORER_TX}${hash}` : null);
const rippleToIso = (seconds) => (Number.isInteger(seconds) ? new Date(fromXrplTime(seconds)).toISOString() : null);

// Ledger close times are rounded (close time resolution); allow a minute of skew.
const PUBLISH_SKEW_MS = 60_000;
const LEGACY_SOURCES = Object.freeze(['backfilled', 'legacy_vendor_tag']);
const LEGACY_MATCH_NOTE = 'Matched without this need\'s tag: the gift was locked before VeriChar gave each need its own tag, and no other need has the same vendor and amount.';

/**
 * The documented fallback for gifts made before tags existed: a need that got its tag
 * from migration 008 may accept an escrow created BEFORE that tag was assigned, if the
 * escrow carries what the need asked for at the time (its old vendor tag, or none).
 * The caller must also prove no other need shares the vendor and amount (ambiguity).
 */
function legacyPreTagEligible(facts, need) {
  if (!LEGACY_SOURCES.includes(need.destinationTagSource)) return false;
  const assignedMs = Date.parse(need.destinationTagAssignedAt || '');
  const createdMs = Date.parse(facts.createdAt || '');
  if (!Number.isFinite(assignedMs) || !Number.isFinite(createdMs) || createdMs >= assignedMs) return false;
  const oldTag = need.vendorDestinationTag == null ? null : Number(need.vendorDestinationTag);
  return (facts.destinationTag ?? null) === oldTag;
}

/**
 * Does this ledger escrow fund this need exactly? The need's DestinationTag is required;
 * vendor (Destination) and amount are extra checks, then condition, refund terms, memo,
 * and creation time.
 * @param {object} facts deliveryLedger.readEscrow result
 * @param {object} need stored need record
 * @param {{ legacyAmbiguous?: boolean }} [opts] another need shares this vendor and amount
 * @returns {{ reason: string|null, method: 'destination_tag'|'legacy_pre_tag'|null }}
 */
function matchEscrow(facts, need, { legacyAmbiguous = false, nowMs = Date.now(), expectedAmountDrops = null } = {}) {
  const no = (reason) => ({ reason, method: null });
  if (!facts) return no('escrow_not_found');
  if (!isCheckoutLedgerAmount(facts.amount)) return no('escrow_not_xrp');
  if (facts.destination !== need.vendorAddress) return no('escrow_wrong_vendor');
  let method = null;
  if (Number.isInteger(need.destinationTag) && facts.destinationTag === need.destinationTag) {
    method = 'destination_tag';
  } else if (legacyPreTagEligible(facts, need)) {
    if (legacyAmbiguous) return no('legacy_escrow_ambiguous');
    method = 'legacy_pre_tag';
  } else {
    return no(facts.destinationTag == null ? 'escrow_missing_destination_tag' : 'escrow_wrong_destination_tag');
  }
  if (facts.needMemo && facts.needMemo.invalid) return no('escrow_need_memo_invalid');
  if (facts.needMemo && facts.needMemo.needId !== need.id) return no('escrow_memo_names_other_need');
  const expectedDrops = expectedAmountDrops != null ? String(expectedAmountDrops) : (need.totalDrops != null ? String(need.totalDrops) : null);
  if (!expectedDrops || facts.amount !== expectedDrops) return no('escrow_amount_mismatch');
  if (!facts.condition) return no('escrow_has_no_condition');
  if (typeof facts.condition !== 'string' || !CONDITION_RE.test(facts.condition)) return no('escrow_invalid_condition');
  if (facts.finishAfter != null) return no('escrow_has_finish_after');
  if (!Number.isInteger(facts.cancelAfter)) return no('escrow_missing_cancel_after');
  // An escrow whose CancelAfter has passed cannot take the need's slot. Shorter refund
  // windows can still be linked; the 15-minute start buffer applies when a vendor starts a proof.
  if (!Number.isFinite(nowMs) || facts.cancelAfter <= toXrplTime(nowMs)) return no('escrow_cancel_after_passed');
  if (facts.owner === need.vendorAddress) return no('escrow_owner_is_vendor');
  const latest = toXrplTime(Date.parse(need.listingExpiresAt)) + need.cancelAfterDays * 86400;
  if (facts.cancelAfter > latest) return no('escrow_cancel_after_beyond_terms');
  // A gift for this need cannot predate it: an older escrow with the same amount and vendor
  // belongs to something else. Fail closed when the ledger gives no creation time.
  const createdMs = Date.parse(facts.createdAt || '');
  if (!Number.isFinite(createdMs)) return no('escrow_created_time_unknown');
  const publishedMs = Date.parse(need.publishedAt || need.createdAt || '');
  if (!Number.isFinite(publishedMs) || createdMs < publishedMs - PUBLISH_SKEW_MS) return no('escrow_predates_need');
  return { reason: null, method };
}

/** Reason code, or null when the escrow funds the need (see matchEscrow). */
function escrowMismatch(facts, need, opts) {
  return matchEscrow(facts, need, opts).reason;
}

/** Evidence must include an itemized invoice AND a proof of delivery (dual verification). */
function evidencePolicyReason(evidence) {
  if (!Array.isArray(evidence) || evidence.length === 0) return 'missing_evidence';
  if (!evidence.some((e) => e && INVOICE_KINDS.includes(e.kind))) return 'invoice_required';
  if (!evidence.some((e) => e && DELIVERY_KINDS.includes(e.kind))) return 'delivery_evidence_required';
  return null;
}

/** Effective proof status at nowMs (a pending proof past its lifetime is expired). */
function proofStatus(proof, nowMs) {
  if (!proof) return null;
  if ((proof.status === 'pending' || proof.status === 'awaiting_vendor') && Date.parse(proof.expiresAt) <= nowMs) {
    return proof.status === 'pending' ? 'expired' : 'abandoned';
  }
  return proof.status;
}

function presentProof(proof, { nowMs = Date.now(), includeRelease = true } = {}) {
  if (!proof) return null;
  const status = proofStatus(proof, nowMs);
  const view = {
    id: proof.id,
    escrowId: proof.escrowId,
    needId: proof.needId,
    status,
    bundleHash: proof.bundleHash,
    deliveredAt: proof.bundle.delivered_at,
    evidence: proof.bundle.evidence_hashes.map((e) => ({ kind: e.kind, label: EVIDENCE_LABELS[e.kind] || e.kind, sha256: e.sha256 })),
    vendorAddress: proof.bundle.vendor_address,
    receiverAddress: proof.bundle.receiver_address,
    vendorSignedWith: proof.vendorSignature ? proof.vendorSignature.format : null,
    submittedAt: proof.submittedAt || null,
    expiresAt: proof.expiresAt,
    decidedAt: proof.decidedAt || null,
    decidedBy: proof.decidedBy || null,
    decisionSignedWith: proof.decisionSignature ? proof.decisionSignature.format : null,
    disputeReason: proof.disputeReason || null,
    disputeReasonLabel: proof.disputeReason ? DISPUTE_REASON_LABELS[proof.disputeReason] : null,
    // Everything needed to re-check the signatures independently (public data only:
    // hashes, addresses, statements, signatures; never a file, key, or fulfillment).
    verification: {
      bundle: proof.bundle,
      vendorSignature: proof.vendorSignature || null,
      decisionSignature: proof.decisionSignature || null,
    },
  };
  if (includeRelease && status === 'confirmed' && proof.releasePackage) view.releasePackage = proof.releasePackage;
  return view;
}

function presentEscrow(escrow) {
  return {
    id: escrow.id,
    needId: escrow.needId,
    owner: escrow.owner,
    sequence: escrow.sequence,
    destination: escrow.destination,
    destinationTag: escrow.destinationTag,
    matchMethod: escrow.matchMethod || 'destination_tag',
    matchNote: escrow.matchMethod === 'legacy_pre_tag' ? LEGACY_MATCH_NOTE : null,
    amountDrops: escrow.amountDrops,
    amountXrp: dropsToXrpString(escrow.amountDrops),
    condition: escrow.condition,
    visualCode: CONDITION_RE.test(String(escrow.condition || '')) ? deriveDeliveryVisualCode(escrow.condition) : null,
    cancelAfter: escrow.cancelAfter,
    refundWindowOpensAt: rippleToIso(escrow.cancelAfter),
    finishAfter: escrow.finishAfter,
    status: escrow.status,
    createTxHash: escrow.createTxHash,
    createTxUrl: explorerTx(escrow.createTxHash),
    closeTxHash: escrow.closeTxHash || null,
    closeTxUrl: explorerTx(escrow.closeTxHash),
    closedAt: escrow.closedAt || null,
    releasedWithConfirmedProof: escrow.status === 'released' ? escrow.releasedWithConfirmedProof === true : null,
    linkedAt: escrow.linkedAt,
    ownerUrl: `${EXPLORER_ACCOUNT}${escrow.owner}`,
  };
}

/**
 * One gift's status timeline, in plain language. Every step that happened on the ledger
 * carries its transaction hash and a Testnet explorer link; off-ledger signatures say so.
 */
function giftTimeline({ need, escrow, proof, nowMs = Date.now() }) {
  const pStatus = proofStatus(proof, nowMs);
  const refundOpens = escrow ? rippleToIso(escrow.cancelAfter) : null;
  const refundOpen = escrow && Number.isInteger(escrow.cancelAfter) && toXrplTime(nowMs) > escrow.cancelAfter;
  const steps = [];
  const step = (key, label, state, extra = {}) => steps.push({ key, label, state, at: null, txHash: null, explorerUrl: null, note: '', ...extra });

  step('listed', 'Listed', 'done', { at: need.publishedAt || need.createdAt, note: 'The charity published this need on VeriChar.' });
  if (!escrow) {
    step('funded', 'Funded', 'current', { note: `Waiting for a donor. A gift is locked on the XRP Ledger, payable only to the vendor, with destination tag ${need.destinationTag}.` });
    for (const [key, label] of [['delivered', 'Delivered'], ['confirmed', 'Confirmed'], ['released', 'Paid to vendor']]) step(key, label, 'upcoming');
    return steps;
  }
  step('funded', 'Funded', 'done', {
    at: escrow.linkedAt, txHash: escrow.createTxHash, explorerUrl: explorerTx(escrow.createTxHash),
    note: escrow.matchMethod === 'legacy_pre_tag'
      ? `A donor locked the gift on the XRP Ledger, payable only to the vendor. VeriChar never holds it. ${LEGACY_MATCH_NOTE}`
      : `A donor locked the gift on the XRP Ledger, payable only to the vendor, with destination tag ${escrow.destinationTag}. VeriChar never holds it.`,
    destinationTag: escrow.destinationTag,
  });

  const closed = escrow.status === 'released' || escrow.status === 'refunded';
  const delivered = proof && ['pending', 'confirmed', 'disputed'].includes(pStatus);
  if (delivered) {
    step('delivered', 'Delivered', 'done', { at: proof.submittedAt, note: 'The vendor sent proof of delivery (an itemized invoice and delivery records, shared as fingerprints), signed with its wallet. No XRP was sent.' });
  } else if (closed) {
    step('delivered', 'Delivered', 'skipped', { note: 'No confirmed proof of delivery was recorded on VeriChar.' });
  } else {
    const note = pStatus === 'expired' ? 'The last proof expired before it was confirmed. The vendor can send it again.' : 'Waiting for the vendor to send proof of delivery.';
    step('delivered', 'Delivered', 'current', { note });
  }

  if (pStatus === 'confirmed') {
    step('confirmed', 'Confirmed', 'done', { at: proof.decidedAt, note: 'The charity confirmed delivery with its wallet. No XRP was sent.' });
  } else if (pStatus === 'disputed') {
    step('disputed', 'Disputed', 'blocked', {
      at: proof.decidedAt,
      note: `The charity reported a problem (${DISPUTE_REASON_LABELS[proof.disputeReason] || 'other'}). VeriChar will not prepare a payout for this gift. If it is not paid out, the donor can be refunded once the refund window opens.`,
    });
  } else if (delivered) {
    step('confirmed', 'Confirmed', 'current', { note: 'Waiting for the charity to confirm or report a problem.' });
  } else {
    step('confirmed', 'Confirmed', closed ? 'skipped' : 'upcoming');
  }

  if (escrow.status === 'released') {
    step('released', 'Paid to vendor', 'done', {
      at: escrow.closedAt, txHash: escrow.closeTxHash, explorerUrl: explorerTx(escrow.closeTxHash),
      note: escrow.releasedWithConfirmedProof
        ? 'The ledger released the gift to the vendor after the charity confirmed delivery.'
        : 'The ledger released the gift to the vendor. VeriChar has no confirmed delivery on record for it.',
    });
  } else if (escrow.status === 'refunded') {
    step('refunded', 'Returned to donor', 'done', {
      at: escrow.closedAt, txHash: escrow.closeTxHash, explorerUrl: explorerTx(escrow.closeTxHash),
      note: 'The refund window opened and the gift went back to the donor.',
    });
  } else {
    step('released', 'Paid to vendor', pStatus === 'confirmed' ? 'current' : 'upcoming', {
      note: pStatus === 'confirmed' ? 'Ready to pay out. The release is submitted by the people who hold the release key, not by VeriChar.' : '',
    });
    step('refund_window', 'Refund window', refundOpen ? 'current' : 'upcoming', {
      at: refundOpens,
      note: refundOpen
        ? 'The refund window is open: the gift can now be returned to the donor.'
        : 'If the gift is not paid out before this date, it can be returned to the donor.',
    });
  }
  return steps;
}

/** One-word summary for a need: the stage of its active gift (at most one at a time). */
function needDeliveryStage(need, gifts, nowMs = Date.now()) {
  if (!gifts.length) return 'listed';
  const { escrow, proof } = gifts.find((g) => g.escrow.status !== 'refunded') || gifts[0];
  if (escrow.status === 'released') return 'released';
  if (escrow.status === 'refunded') return 'refunded';
  const p = proofStatus(proof, nowMs);
  if (p === 'confirmed') return 'confirmed';
  if (p === 'disputed') return 'disputed';
  if (p === 'pending') return 'delivered';
  return 'funded';
}

module.exports = {
  EXPLORER_TX,
  EXPLORER_ACCOUNT,
  INVOICE_KINDS,
  DELIVERY_KINDS,
  PROOF_TTL_SECONDS,
  SIGNATURE_REQUEST_TTL_SECONDS,
  DELIVERY_START_BUFFER_SECONDS,
  deliveryStartTooClose,
  SHIPMENT_CUTOFF_BUFFER_SECONDS,
  shipmentCutoffStatus,
  shipmentCutoffTooClose,
  deriveDeliveryVisualCode,
  verifyDeliveryVisualCode,
  EVIDENCE_LABELS,
  DISPUTE_REASON_LABELS,
  LEGACY_MATCH_NOTE,
  explorerTx,
  escrowMismatch,
  matchEscrow,
  legacyPreTagEligible,
  evidencePolicyReason,
  proofStatus,
  presentProof,
  presentEscrow,
  giftTimeline,
  needDeliveryStage,
};
