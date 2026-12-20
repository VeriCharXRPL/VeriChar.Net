'use strict';

/**
 * CancelAfter safety buffer: a vendor may not start a new delivery inside the last
 * 15 minutes before CancelAfter, but an already-delivered gift can still be confirmed
 * and finished until CancelAfter itself.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  DELIVERY_START_BUFFER_SECONDS,
  deliveryStartTooClose,
} = require('../src/deliveryConfirmation');
const { CANCEL_AFTER_SAFETY_SECONDS } = require('../src/releaseEscrow');

describe('CancelAfter delivery-start safety buffer', () => {
  const nowMs = Date.parse('2026-12-20T12:00:00.000Z');
  const nowRipple = xrpl.unixTimeToRippleTime(nowMs);

  it('is documented as 15 minutes and does not apply a finish-path buffer', () => {
    assert.equal(DELIVERY_START_BUFFER_SECONDS, 15 * 60);
    assert.equal(CANCEL_AFTER_SAFETY_SECONDS, 0);
  });

  it('rejects a new delivery start inside the buffer, including the exact boundary', () => {
    assert.equal(deliveryStartTooClose(nowRipple + DELIVERY_START_BUFFER_SECONDS, nowMs), true);
    assert.equal(deliveryStartTooClose(nowRipple + DELIVERY_START_BUFFER_SECONDS - 1, nowMs), true);
    assert.equal(deliveryStartTooClose(nowRipple + 60, nowMs), true);
    assert.equal(deliveryStartTooClose(nowRipple, nowMs), true);
  });

  it('allows a new delivery start outside the buffer', () => {
    assert.equal(deliveryStartTooClose(nowRipple + DELIVERY_START_BUFFER_SECONDS + 1, nowMs), false);
    assert.equal(deliveryStartTooClose(nowRipple + 30 * 60, nowMs), false);
  });

  it('fails closed when CancelAfter or the clock is missing', () => {
    assert.equal(deliveryStartTooClose(undefined, nowMs), true);
    assert.equal(deliveryStartTooClose(nowRipple + 3600, NaN), true);
  });
});
