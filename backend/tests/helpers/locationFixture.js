'use strict';

// A valid mandatory location block (deliveryLocation.js) for delivery proofs and charity
// confirmations. Coordinates are fixed, recognisable sentinels so non-leakage tests can search
// every public / charity / donor / shelter response for them.
const { CONSENT_VERSION } = require('../../src/deliveryLocation');

const SENTINEL = Object.freeze({ latitude: 41.8781136, longitude: -87.6297982, accuracyMeters: 7.5, photoMetadataSha256: 'ab'.repeat(32) });

function locationBody(nowMs = Date.now(), overrides = {}) {
  const at = new Date(Math.floor(nowMs / 1000) * 1000 - 60_000).toISOString();
  return {
    consent: { granted: true, version: CONSENT_VERSION, acceptedAt: at },
    gps: { latitude: SENTINEL.latitude, longitude: SENTINEL.longitude, accuracyMeters: SENTINEL.accuracyMeters, capturedAt: at },
    photoMetadataSha256: SENTINEL.photoMetadataSha256,
    ...overrides,
  };
}

/** Throws if any sentinel value appears anywhere in a serialized response. */
function assertNoLocationLeak(assert, payload, where = 'response') {
  const text = typeof payload === 'string' ? payload : JSON.stringify(payload);
  for (const v of ['41.8781136', '-87.6297982', SENTINEL.photoMetadataSha256, 'accuracyMeters', 'photoMetadataSha256', 'latitude', 'longitude']) {
    assert.ok(!text.includes(v), `${where} leaks location evidence (${v})`);
  }
}

module.exports = { locationBody, assertNoLocationLeak, SENTINEL };
