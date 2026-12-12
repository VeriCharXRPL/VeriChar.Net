'use strict';

// Mandatory GPS / photo-metadata consent and sealed (private) location evidence (t56u).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const loc = require('../src/deliveryLocation');
const { locationBody, assertNoLocationLeak, SENTINEL } = require('./helpers/locationFixture');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const NOW = Date.parse('2026-12-11T18:00:00Z');
const code = (fn) => { try { fn(); } catch (e) { return e.code || e.message; } return 'ok'; };

describe('delivery location consent (deliveryLocation.js)', () => {
  it('accepts a complete, consented block and normalizes it', () => {
    const p = loc.parseLocationEvidence(locationBody(NOW, { photoMetadataSha256: 'AB'.repeat(32) }), { nowMs: NOW });
    assert.equal(p.consent.version, loc.CONSENT_VERSION);
    assert.equal(p.evidence.photoMetadataSha256, SENTINEL.photoMetadataSha256);
    assert.equal(p.evidence.latitude, SENTINEL.latitude);
  });

  it('refuses missing or partial consent, GPS, or photo metadata with a specific code', () => {
    const g = locationBody(NOW);
    const parse = (x) => code(() => loc.parseLocationEvidence(x, { nowMs: NOW }));
    assert.equal(parse(undefined), 'location_consent_required');
    assert.equal(parse({ ...g, consent: undefined }), 'location_consent_required');
    assert.equal(parse({ ...g, consent: { ...g.consent, granted: false } }), 'location_consent_required');
    assert.equal(parse({ ...g, consent: { ...g.consent, acceptedAt: 'yesterday' } }), 'location_consent_required');
    assert.equal(parse({ ...g, consent: { ...g.consent, extra: 1 } }), 'location_consent_required');
    assert.equal(parse({ ...g, gps: undefined }), 'gps_required');
    assert.equal(parse({ ...g, gps: { ...g.gps, latitude: -90.5 } }), 'gps_required');
    assert.equal(parse({ ...g, gps: { ...g.gps, longitude: 181 } }), 'gps_required');
    assert.equal(parse({ ...g, gps: { ...g.gps, accuracyMeters: Number.NaN } }), 'gps_required');
    assert.equal(parse({ ...g, gps: { ...g.gps, accuracyMeters: 20_000 } }), 'gps_required');
    assert.equal(parse({ ...g, gps: { ...g.gps, capturedAt: new Date(NOW - 31 * 86400_000).toISOString() } }), 'gps_required');
    assert.equal(parse({ ...g, photoMetadataSha256: '' }), 'photo_metadata_required');
    assert.equal(parse({ ...g, photoMetadataSha256: 'a'.repeat(63) }), 'photo_metadata_required');
    assert.equal(parse([g]), 'location_invalid');
    assert.equal(parse({ ...g, address: 'x' }), 'location_invalid');
    for (const k of Object.keys(loc.MESSAGES)) assert.ok(loc.MESSAGES[k].length > 20);
  });

  it('seals the coordinates and photo hash (AES-256-GCM); only the consent record stays readable', () => {
    const parsed = loc.parseLocationEvidence(locationBody(NOW), { nowMs: NOW });
    const rec = loc.sealLocationEvidence(parsed, { role: 'charity', proofId: '11111111-1111-4111-8111-111111111111', signatureRequestId: null, dataKey: DATA_KEY, nowMs: NOW });
    assertNoLocationLeak(assert, rec, 'sealed record');
    assert.equal(rec.consentVersion, loc.CONSENT_VERSION);
    assert.equal(Buffer.from(rec.sealed.nonce, 'base64').length, 12);
    assert.equal(Buffer.from(rec.sealed.authTag, 'base64').length, 16);
    assert.deepEqual(loc.openLocationEvidence(rec, DATA_KEY).longitude, SENTINEL.longitude);
    assert.throws(() => loc.openLocationEvidence(rec, Buffer.alloc(32, 1).toString('hex')), 'another key cannot open it');
    const tampered = { ...rec, sealed: { ...rec.sealed, data: Buffer.from('x'.repeat(40)).toString('base64') } };
    assert.throws(() => loc.openLocationEvidence(tampered, DATA_KEY));
  });

  it('fails closed without a data key (never stores plaintext) and refuses unknown roles', () => {
    const parsed = loc.parseLocationEvidence(locationBody(NOW), { nowMs: NOW });
    assert.throws(() => loc.sealLocationEvidence(parsed, { role: 'vendor', proofId: 'p', dataKey: 'short', nowMs: NOW }));
    assert.throws(() => loc.sealLocationEvidence(parsed, { role: 'donor', proofId: 'p', dataKey: DATA_KEY, nowMs: NOW }), /role/);
  });
});
