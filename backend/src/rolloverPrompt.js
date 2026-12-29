'use strict';

/**
 * Vendor delayed_in_transit flag and the automated zero-custody active-transit rollover prompt.
 *
 * An XRPL escrow's CancelAfter is immutable and VeriChar never holds donor keys, so nothing here
 * signs, submits, or moves funds. When a shipped gift is still unconfirmed and either the vendor
 * flagged it delayed_in_transit or less than ROLLOVER_PROMPT_WINDOW_SECONDS (48h) remain before
 * CancelAfter, the detector builds a rollover prompt the donor can act on with PR #95's
 * POST /v1/donor/gifts/:id/rollover route (which prepares an UNSIGNED replacement EscrowCreate
 * for the donor to sign in Xaman).
 */

const xrpl = require('xrpl');
const { shippingSnapshotOf } = require('./shippingTiers');
const { DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS } = require('./credentialLifecycle');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const ROLLOVER_PROMPT_WINDOW_SECONDS = 48 * 60 * 60;
const ROLLOVER_EXTENSION_SECONDS = 7 * 24 * 60 * 60;
const MAX_CANCEL_AFTER_SECONDS = 365 * 24 * 60 * 60;

const DELAY_REASON_MAX = 280;
const DELAY_TRACKING_UPDATE_MAX = 200;
const DELAY_CARRIER_NOTE_MAX = 500;
const DELAY_FIELDS = Object.freeze(['reason', 'trackingUpdate', 'carrierNote']);

const TWO_X_LOCKUP_WARNING = 'Temporary 2x XRP lockup: the replacement escrow locks the same XRP amount again while the original escrow stays locked until its CancelAfter. After that, EscrowCancel returns the original XRP to your wallet.';

class DelayError extends Error {
  constructor(code, field, message) {
    super(message || code);
    this.name = 'DelayError';
    this.code = code;
    this.field = field;
  }
}

function cleanText(value, field, max, { required }) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new DelayError('delay_reason_required', field);
    return null;
  }
  if (typeof value !== 'string') throw new DelayError(`invalid_${field.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`)}`, field);
  const text = value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  if (!text) {
    if (required) throw new DelayError('delay_reason_required', field);
    return null;
  }
  if (text.length > max) throw new DelayError(`${field.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`)}_too_long`, field);
  return text;
}

/** Validate the vendor delay body { reason, trackingUpdate?, carrierNote? }. */
function validateDelayInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new DelayError('invalid_json_or_body_too_large');
  const unknown = Object.keys(body).find((k) => !DELAY_FIELDS.includes(k));
  if (unknown) {
    const err = new DelayError('unknown_field', unknown);
    throw err;
  }
  return {
    reason: cleanText(body.reason, 'reason', DELAY_REASON_MAX, { required: true }),
    trackingUpdate: cleanText(body.trackingUpdate, 'trackingUpdate', DELAY_TRACKING_UPDATE_MAX, { required: false }),
    carrierNote: cleanText(body.carrierNote, 'carrierNote', DELAY_CARRIER_NOTE_MAX, { required: false }),
  };
}

/** The delay flag as shown on vendor, charity, and donor views (null when never flagged). */
function presentDelay(shipment) {
  if (!shipment || shipment.delayedInTransit !== true) return null;
  return {
    status: 'delayed_in_transit',
    delayedInTransit: true,
    reason: shipment.delayReason || null,
    trackingUpdate: shipment.delayTrackingUpdate || null,
    carrierNote: shipment.delayCarrierNote || null,
    delayedAt: shipment.delayedAt || null,
    updatedAt: shipment.delayUpdatedAt || shipment.delayedAt || null,
  };
}

/**
 * Can the vendor flag this gift as delayed_in_transit?
 * Needs an attached shipment (the vendor marked it shipped), an escrow still funded (not
 * released / refunded), a shipment the carrier has not marked delivered, and no charity
 * confirmation yet.
 */
function delayEligibility({ escrow, shipment, proof } = {}) {
  if (!escrow) return { ok: false, status: 404, error: 'gift_not_found' };
  if (!shipment) return { ok: false, status: 409, error: 'shipment_not_shipped' };
  if (escrow.status !== 'funded') return { ok: false, status: 409, error: 'gift_closed', escrowStatus: escrow.status };
  if (shipment.status === 'delivered') return { ok: false, status: 409, error: 'shipment_already_delivered' };
  if (proof && proof.status === 'confirmed') return { ok: false, status: 409, error: 'delivery_already_confirmed' };
  return { ok: true };
}

function shipmentInTransit(shipment) {
  if (!shipment) return false;
  if (shipment.status === 'delivered') return false;
  // Attaching tracking is how a vendor marks an order shipped; pending / in_transit /
  // out_for_delivery / exception are all still on their way to the charity.
  return ['pending', 'in_transit', 'out_for_delivery', 'exception'].includes(shipment.status);
}

/**
 * Evaluate the active-transit rollover prompt for one escrow. Pure; no I/O.
 *
 * @param {object} p
 * @param {object} p.escrow            linked escrow record (status, cancelAfter, shipping snapshot)
 * @param {object|null} p.shipment     vendor shipment (status, delayedInTransit, ...)
 * @param {boolean} p.charityConfirmed charity confirmed delivery
 * @param {number} [p.nowMs]
 * @param {number|null} [p.credentialExpiration] recipient credential expiration (Ripple epoch), if known
 * @param {boolean} [p.rolloverSubmitted] a replacement escrow was prepared / linked through the rollover route
 * @param {number} [p.promptWindowSeconds]
 */
function evaluateRolloverPrompt({
  escrow,
  shipment,
  charityConfirmed = false,
  nowMs = Date.now(),
  credentialExpiration = null,
  rolloverSubmitted = false,
  promptWindowSeconds = ROLLOVER_PROMPT_WINDOW_SECONDS,
} = {}) {
  const nowRipple = toXrplTime(nowMs);
  const shipping = shippingSnapshotOf(escrow);
  const cancelAfter = escrow && Number.isInteger(escrow.cancelAfter) ? escrow.cancelAfter : null;
  const remainingSeconds = cancelAfter === null ? null : cancelAfter - nowRipple;
  const delayed = Boolean(shipment && shipment.delayedInTransit === true);
  const base = {
    needsRolloverPrompt: false,
    rolloverPromptStatus: null,
    trigger: null,
    delayedInTransit: delayed,
    cancelAfter,
    secondsUntilCancelAfter: remainingSeconds,
    promptWindowSeconds,
    shippingTier: shipping.shippingTier,
    shippingCutoffSeconds: shipping.shippingCutoffSeconds,
    suggestedNewCancelAfter: null,
    suggestedNewCancelAfterIso: null,
    warnings: [],
    originalReclaimable: cancelAfter !== null && escrow.status === 'funded' && nowRipple >= cancelAfter,
    rolloverRoute: escrow ? `/v1/donor/gifts/${escrow.id}/rollover` : null,
    custody: 'none',
    serverNowRipple: nowRipple,
  };
  if (!escrow || cancelAfter === null) return base;

  const active = escrow.status === 'funded';
  const inTransit = shipmentInTransit(shipment);
  const beforeExpiry = remainingSeconds > 0;
  const windowHit = remainingSeconds <= promptWindowSeconds;
  const submitted = Boolean(rolloverSubmitted);

  // After CancelAfter the pre-expiry rollover is no longer possible; a submitted rollover can
  // still surface the reclaim flag for the original escrow.
  if (!active || charityConfirmed || !inTransit) return base;
  if (!beforeExpiry) {
    if (submitted) return { ...base, rolloverPromptStatus: 'rollover_submitted' };
    return base;
  }
  if (!(delayed || windowHit) && !submitted) return base;

  let suggested = cancelAfter + ROLLOVER_EXTENSION_SECONDS;
  const warnings = [TWO_X_LOCKUP_WARNING];
  let clampedByCredential = false;
  if (Number.isInteger(credentialExpiration)) {
    const maxAllowed = credentialExpiration - DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS;
    if (suggested > maxAllowed) {
      suggested = maxAllowed;
      clampedByCredential = true;
    }
  }
  const maxByProtocol = nowRipple + MAX_CANCEL_AFTER_SECONDS;
  if (suggested > maxByProtocol) suggested = maxByProtocol;
  // The replacement must also leave the tier's shippable window (cutoff + 24h floor).
  const minShippable = nowRipple + shipping.shippingCutoffSeconds + 24 * 60 * 60;
  let feasible = suggested > cancelAfter && suggested >= minShippable;
  if (clampedByCredential) {
    warnings.push('The suggested new CancelAfter was shortened to stay at least 24 hours before the recipient credential expires.');
  }
  if (!feasible) {
    warnings.push('No extended CancelAfter fits before the recipient credential expires; renew the credential before rolling over.');
  }

  return {
    ...base,
    needsRolloverPrompt: !submitted,
    rolloverPromptStatus: submitted ? 'rollover_submitted' : 'rollover_pending_unapproved',
    trigger: delayed ? 'delayed_in_transit' : (windowHit ? 'within_prompt_window' : 'rollover_submitted'),
    suggestedNewCancelAfter: feasible ? suggested : null,
    suggestedNewCancelAfterIso: feasible ? new Date(fromXrplTime(suggested)).toISOString() : null,
    extensionSeconds: ROLLOVER_EXTENSION_SECONDS,
    warnings,
  };
}

module.exports = {
  ROLLOVER_PROMPT_WINDOW_SECONDS,
  ROLLOVER_EXTENSION_SECONDS,
  DELAY_REASON_MAX,
  DELAY_TRACKING_UPDATE_MAX,
  DELAY_CARRIER_NOTE_MAX,
  TWO_X_LOCKUP_WARNING,
  DelayError,
  validateDelayInput,
  presentDelay,
  delayEligibility,
  shipmentInTransit,
  evaluateRolloverPrompt,
};
