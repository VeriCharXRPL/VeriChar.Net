import test from 'node:test';
import assert from 'node:assert/strict';
import { assertSafeOutbound, buildLocationBlock, hashPhotoMetadata, sha256Hex, stripToCommitment, setSha256Provider, ProofError } from '../src/security/proofHash.ts';
import { assertNoSeedString, assertStorable, looksLikeFamilySeed, looksLikeMnemonic, SeedGuardError } from '../src/security/seedGuard.ts';
import { FAKE_MNEMONIC, FAKE_SEED, FAKE_SEED_SECP, HASH_A, LOCATION, UUID_A } from './helpers.ts';

const enc = (s: string) => new TextEncoder().encode(s);
const PROOF = `/v1/deliveries/escrows/${UUID_A}/proofs`;
const code = (fn: () => unknown) => { try { fn(); } catch (e) { return (e as { code: string }).code; } return 'no_throw'; };

test('sha256Hex: known vectors, computed locally', async () => {
  assert.equal(await sha256Hex(enc('')), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(await sha256Hex(enc('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
test('sha256Hex: uses a registered provider and fails closed without any', async () => {
  const real = globalThis.crypto;
  setSha256Provider(async () => new Uint8Array(32).fill(1));
  assert.equal(await sha256Hex(enc('x')), '01'.repeat(32));
  setSha256Provider(undefined);
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
  await assert.rejects(() => sha256Hex(enc('x')), { code: 'sha256_provider_missing' });
  Object.defineProperty(globalThis, 'crypto', { value: real, configurable: true });
});
test('stripToCommitment: drops bytes, EXIF, GPS, uri; keeps only kind + sha256', async () => {
  const c = await stripToCommitment({ kind: 'photo', bytes: enc('jpeg-bytes'), exif: { GPSLatitude: 1 }, gps: { latitude: 1 }, uri: 'file:///x.jpg' });
  assert.deepEqual(Object.keys(c).sort(), ['kind', 'sha256']);
  assert.match(c.sha256, /^[0-9a-f]{64}$/);
  await assert.rejects(() => stripToCommitment({ kind: 'selfie' as never, bytes: enc('x') }), { code: 'evidence_kind_invalid' });
});
test('hashPhotoMetadata: canonical (key order independent), 64-hex, deterministic', async () => {
  const a = await hashPhotoMetadata({ make: 'x', model: 'y', t: 1 });
  assert.equal(a, await hashPhotoMetadata({ t: 1, model: 'y', make: 'x' }));
  assert.match(a, /^[0-9a-f]{64}$/);
});
test('buildLocationBlock: exact backend shape; validates ranges, consent and fingerprint', () => {
  const b = buildLocationBlock({ consentAcceptedAt: LOCATION.consent.acceptedAt, gps: LOCATION.gps, photoMetadataSha256: HASH_A });
  assert.deepEqual(Object.keys(b).sort(), ['consent', 'gps', 'photoMetadataSha256']);
  assert.equal(b.consent.version, 'verichar/location-photo-consent/v1');
  assert.equal(code(() => buildLocationBlock({ consentAcceptedAt: 'nope', gps: LOCATION.gps, photoMetadataSha256: HASH_A })), 'location_consent_required');
  assert.equal(code(() => buildLocationBlock({ consentAcceptedAt: LOCATION.consent.acceptedAt, gps: { ...LOCATION.gps, latitude: 91 }, photoMetadataSha256: HASH_A })), 'gps_required');
  assert.equal(code(() => buildLocationBlock({ consentAcceptedAt: LOCATION.consent.acceptedAt, gps: { ...LOCATION.gps, accuracyMeters: 0 }, photoMetadataSha256: HASH_A })), 'gps_required');
  assert.equal(code(() => buildLocationBlock({ consentAcceptedAt: LOCATION.consent.acceptedAt, gps: LOCATION.gps, photoMetadataSha256: 'zz' })), 'photo_metadata_required');
});
test('outbound: a hash-only proof with the consented location block is accepted', () => {
  assert.doesNotThrow(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'invoice', sha256: HASH_A }, { kind: 'photo', sha256: HASH_A }], deliveredAt: '2026-12-12T20:00:00Z', location: LOCATION }));
  assert.doesNotThrow(() => assertSafeOutbound('POST', `/v1/charity/deliveries/${UUID_A}/decision`, { decision: 'confirm', location: LOCATION }));
});
test('outbound: rejects raw photo bytes in every shape', () => {
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', sha256: new Uint8Array(8) }] })), 'raw_bytes_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', bytes: new Uint8Array(8) }] })), 'raw_photo_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', sha256: new ArrayBuffer(8) }] })), 'raw_bytes_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', sha256: 'data:image/jpeg;base64,AAAA' }] })), 'raw_photo_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', sha256: '/9j/4AAQSkZJRgABAQ' }] })), 'raw_photo_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', sha256: 'A'.repeat(5000) }] })), 'raw_bytes_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { photo: 'x' })), 'raw_photo_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [], exif: { Make: 'x' } })), 'raw_photo_forbidden');
});
test('outbound: GPS is rejected everywhere except the exact consented location block on the two routes', () => {
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { gps: { latitude: 1, longitude: 2 } })), 'gps_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [], latitude: 41.8, longitude: -87.6 })), 'gps_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { evidence: [{ kind: 'photo', sha256: HASH_A, gps: { latitude: 1 } }] })), 'gps_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', '/v1/mobile/devices', { location: LOCATION })), 'gps_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', '/v1/account/2fa/verify', { location: LOCATION })), 'gps_forbidden');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { location: { ...LOCATION, extra: 1 } })), 'location_invalid');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { location: { ...LOCATION, gps: { ...LOCATION.gps, altitude: 3 } } })), 'gps_required');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { location: { ...LOCATION, consent: { ...LOCATION.consent, version: 'v0' } } })), 'location_consent_required');
  assert.equal(code(() => assertSafeOutbound('POST', PROOF, { location: { ...LOCATION, photoMetadataSha256: 'raw exif' } })), 'photo_metadata_required');
});
test('outbound: rejects wallet seeds, mnemonics and secret-named fields anywhere', () => {
  assert.equal(code(() => assertSafeOutbound('POST', '/v1/account/2fa/verify', { method: 'totp', code: FAKE_SEED })), 'wallet_seed_detected');
  assert.equal(code(() => assertSafeOutbound('POST', '/v1/account/2fa/verify', { note: `my seed is ${FAKE_SEED_SECP}.` })), 'wallet_seed_detected');
  assert.equal(code(() => assertSafeOutbound('POST', '/v1/account/2fa/verify', { note: FAKE_MNEMONIC })), 'mnemonic_detected');
  for (const k of ['seed', 'mnemonic', 'privateKey', 'secret', 'passcode', 'vaultKey', 'biometricTemplate']) {
    assert.equal(code(() => assertSafeOutbound('POST', '/v1/account/2fa/verify', { [k]: 'x' })), 'forbidden_field', k);
  }
});
test('outbound: normal hashes, UUIDs, r-addresses and tokens are NOT mistaken for seeds', () => {
  assert.doesNotThrow(() => assertSafeOutbound('POST', '/v1/account/signin/challenge', { role: 'vendor', address: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', via: 'xaman' }));
  assert.doesNotThrow(() => assertSafeOutbound('POST', '/v1/account/signin/finish', { challengeId: UUID_A, requestSecret: HASH_A }));
  assert.equal(looksLikeFamilySeed(HASH_A), false);
  assert.equal(looksLikeMnemonic('You have a pending delivery confirmation.'), false);
  assert.ok(looksLikeFamilySeed(FAKE_SEED) && looksLikeMnemonic(FAKE_MNEMONIC));
});
test('storage guard: only allowlisted keys, never seed-like values', () => {
  assert.doesNotThrow(() => assertStorable('vc.role', 'vendor'));
  assert.throws(() => assertStorable('wallet.seed', 'x'), SeedGuardError);
  assert.throws(() => assertStorable('vc.session', FAKE_SEED), SeedGuardError);
  assert.throws(() => assertNoSeedString(FAKE_MNEMONIC), SeedGuardError);
});
test('ProofError is a typed error', () => assert.ok(new ProofError('x') instanceof Error));
