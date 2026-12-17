'use strict';

// webauthn.js: strict server-side WebAuthn verification on node:crypto, against a software authenticator with
// real ephemeral ES256 (P-256) and RS256 (RSA-2048) keys and real CBOR / authenticatorData / signatures.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const wa = require('../src/webauthn');
const { createSoftAuthenticator, cbor, FLAGS, sha256 } = require('./helpers/softAuthenticator');

const config = wa.normalizeConfig({ rpId: 'verichar.net', origins: ['https://verichar.net', 'https://www.verichar.net'] });
const newChallenge = () => { const c = randomBytes(32); return { challenge: c.toString('base64url'), challengeHash: sha256(c) }; };
const reason = (fn) => { try { fn(); } catch (e) { assert.ok(e instanceof wa.WebAuthnError, String(e)); return e.reason; } return 'passed'; };

describe('webauthn: registration (attestationObject + clientDataJSON)', () => {
  for (const alg of [-7, -257]) {
    it('accepts a real ' + (alg === -7 ? 'ES256' : 'RS256') + ' passkey with fmt none, and stores only public metadata', () => {
      const a = createSoftAuthenticator({ alg });
      const { challenge, challengeHash } = newChallenge();
      const rec = wa.verifyRegistration(a.register({ challenge, publicKey: a.publicKeySpki, publicKeyAlgorithm: alg }), { challengeHash, config });
      assert.deepEqual(Object.keys(rec).sort(), ['aaguid', 'algorithm', 'backedUp', 'backupEligible', 'credentialId', 'publicKeySpki', 'signCount', 'transports']);
      assert.equal(rec.credentialId, a.credentialId);
      assert.equal(rec.publicKeySpki, a.publicKeySpki);
      assert.equal(rec.algorithm, alg);
      assert.deepEqual(rec.transports, ['internal', 'hybrid'], 'unknown transports dropped');
    });
  }
  it('accepts packed SELF attestation (signature checked), refuses packed x5c (no AAGUID allow-list) and unknown formats', () => {
    const a = createSoftAuthenticator();
    let c = newChallenge();
    assert.equal(wa.verifyRegistration(a.register({ challenge: c.challenge, fmt: 'packed' }), { challengeHash: c.challengeHash, config }).credentialId, a.credentialId);
    c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, fmt: 'packed', attStmt: new Map([['alg', -7], ['sig', Buffer.alloc(70, 1)]]) }), { challengeHash: c.challengeHash, config })), 'bad_signature');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, fmt: 'packed', attStmt: new Map([['alg', -7], ['sig', Buffer.alloc(70, 1)], ['x5c', [Buffer.alloc(10)]]]) }), { challengeHash: c.challengeHash, config })), 'attestation_format_unsupported');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, fmt: 'tpm' }), { challengeHash: c.challengeHash, config })), 'attestation_format_unsupported');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, attStmt: new Map([['x', 1]]) }), { challengeHash: c.challengeHash, config })), 'attestation_malformed');
  });
  it('refuses a wrong origin, rpIdHash, type, challenge, crossOrigin, and UP=0 / UV=0', () => {
    const a = createSoftAuthenticator();
    const cases = [
      [{ origin: 'https://evil.example' }, 'origin_mismatch'],
      [{ origin: 'https://verichar.net.evil.example' }, 'origin_mismatch'],
      [{ origin: 'http://verichar.net' }, 'origin_mismatch'],
      [{ rp: 'evil.example' }, 'rp_id_mismatch'],
      [{ type: 'webauthn.get' }, 'client_data_type_mismatch'],
      [{ crossOrigin: true }, 'cross_origin'],
      [{ flags: FLAGS.UV }, 'user_not_present'],
      [{ flags: FLAGS.UP }, 'user_not_verified'],
      [{ trailing: Buffer.from([0]) }, 'auth_data_trailing_bytes'],
    ];
    for (const [o, want] of cases) {
      const { challenge, challengeHash } = newChallenge();
      assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge, ...o }), { challengeHash, config })), want, JSON.stringify(o));
    }
    const { challengeHash } = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: newChallenge().challenge }), { challengeHash, config })), 'challenge_mismatch');
  });
  it('never trusts a client SPKI or id on its own: they must match the attested credential', () => {
    const a = createSoftAuthenticator(); const other = createSoftAuthenticator();
    let c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, publicKey: other.publicKeySpki }), { challengeHash: c.challengeHash, config })), 'public_key_mismatch');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, publicKeyAlgorithm: -257 }), { challengeHash: c.challengeHash, config })), 'public_key_mismatch');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyRegistration(a.register({ challenge: c.challenge, id: other.credentialId }), { challengeHash: c.challengeHash, config })), 'credential_id_mismatch');
  });
});

describe('webauthn: assertion (step-up)', () => {
  for (const alg of [-7, -257]) {
    it((alg === -7 ? 'ES256' : 'RS256') + ': verifies, advances the counter, refuses rollback, tampering, wrong challenge / origin / rpId, UP=0, UV=0', () => {
      const a = createSoftAuthenticator({ alg });
      const stored = { credentialId: a.credentialId, publicKeySpki: a.publicKeySpki, algorithm: alg, signCount: 0 };
      let c = newChallenge();
      const ok = wa.verifyAssertion(a.assert({ challenge: c.challenge }), { challengeHash: c.challengeHash, config, stored });
      assert.equal(ok.signCount, 1);
      stored.signCount = 5;
      c = newChallenge();
      assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge, signCount: 5 }), { challengeHash: c.challengeHash, config, stored })), 'counter_rollback');
      c = newChallenge();
      assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge, signCount: 2 }), { challengeHash: c.challengeHash, config, stored })), 'counter_rollback');
      c = newChallenge();
      assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge, signCount: 0 }), { challengeHash: c.challengeHash, config, stored })), 'counter_rollback', 'a counter that went back to 0 is a clone');
      const cases = [
        [{ tamper: true, signCount: 9 }, 'bad_signature'],
        [{ origin: 'https://evil.example', signCount: 9 }, 'origin_mismatch'],
        [{ rp: 'evil.example', signCount: 9 }, 'rp_id_mismatch'],
        [{ flags: FLAGS.UV, signCount: 9 }, 'user_not_present'],
        [{ flags: FLAGS.UP, signCount: 9 }, 'user_not_verified'],
        [{ type: 'webauthn.create', signCount: 9 }, 'client_data_type_mismatch'],
        [{ crossOrigin: true, signCount: 9 }, 'cross_origin'],
      ];
      for (const [o, want] of cases) {
        c = newChallenge();
        assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge, ...o }), { challengeHash: c.challengeHash, config, stored })), want, JSON.stringify(o));
      }
      c = newChallenge();
      assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: newChallenge().challenge, signCount: 9 }), { challengeHash: c.challengeHash, config, stored })), 'challenge_mismatch');
      c = newChallenge();
      assert.equal(wa.verifyAssertion(a.assert({ challenge: c.challenge, signCount: 6 }), { challengeHash: c.challengeHash, config, stored }).signCount, 6);
    });
  }
  it('a synced passkey (signCount always 0) is accepted 0 -> 0', () => {
    const a = createSoftAuthenticator({ synced: true });
    const stored = { credentialId: a.credentialId, publicKeySpki: a.publicKeySpki, algorithm: -7, signCount: 0 };
    for (let i = 0; i < 3; i += 1) {
      const c = newChallenge();
      const out = wa.verifyAssertion(a.assert({ challenge: c.challenge }), { challengeHash: c.challengeHash, config, stored });
      assert.deepEqual(out, { signCount: 0, backedUp: true });
    }
  });
  it('another key, another id, or a key of the wrong algorithm never verifies', () => {
    const a = createSoftAuthenticator(); const b = createSoftAuthenticator();
    let c = newChallenge();
    assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge }), { challengeHash: c.challengeHash, config, stored: { credentialId: a.credentialId, publicKeySpki: b.publicKeySpki, algorithm: -7, signCount: 0 } })), 'bad_signature');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge }), { challengeHash: c.challengeHash, config, stored: { credentialId: b.credentialId, publicKeySpki: b.publicKeySpki, algorithm: -7, signCount: 0 } })), 'unknown_credential');
    c = newChallenge();
    assert.equal(reason(() => wa.verifyAssertion(a.assert({ challenge: c.challenge }), { challengeHash: c.challengeHash, config, stored: { credentialId: a.credentialId, publicKeySpki: a.publicKeySpki, algorithm: -257, signCount: 0 } })), 'stored_key_invalid');
  });
});

describe('webauthn: strict parsing and fail-closed config', () => {
  it('CBOR: refuses trailing bytes, indefinite lengths, tags, floats, duplicate keys, truncation', () => {
    assert.equal(reason(() => wa.decodeCbor(Buffer.concat([cbor(1), Buffer.from([0])]))), 'cbor_trailing_bytes');
    assert.equal(reason(() => wa.decodeCbor(Buffer.from([0x5f, 0xff]))), 'cbor_indefinite_or_reserved');
    assert.equal(reason(() => wa.decodeCbor(Buffer.from([0xc0, 0x01]))), 'cbor_unsupported_major');
    assert.equal(reason(() => wa.decodeCbor(Buffer.from([0xfb, 0, 0, 0, 0, 0, 0, 0, 0]))), 'cbor_unsupported_simple');
    assert.equal(reason(() => wa.decodeCbor(Buffer.from([0xa2, 0x01, 0x01, 0x01, 0x02]))), 'cbor_duplicate_key');
    assert.equal(reason(() => wa.decodeCbor(Buffer.from([0x58, 0x05, 1, 2]))), 'cbor_truncated');
    assert.equal(reason(() => wa.parseAuthData(Buffer.alloc(36))), 'auth_data_malformed');
  });
  it('COSE: ES256 and RS256 only; off-curve points and small RSA keys refused', () => {
    const a = createSoftAuthenticator();
    const bad = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.alloc(32, 1)], [-3, Buffer.alloc(32, 2)]]);
    assert.equal(reason(() => wa.coseToPublicKey(bad)), 'cose_malformed');
    assert.equal(reason(() => wa.coseToPublicKey(new Map([[1, 1], [3, -8]]))), 'algorithm_unsupported');
    assert.equal(reason(() => wa.coseToPublicKey(new Map([[1, 3], [3, -257], [-1, Buffer.alloc(128, 0xff)], [-2, Buffer.from([1, 0, 1])]]))), 'cose_malformed');
    assert.ok(a.publicKeySpki.length > 100);
  });
  it('config: https on rpId only; localhost only when allowed; anything else fails closed', () => {
    assert.equal(reason(() => wa.normalizeConfig({ rpId: 'verichar.net', origins: ['http://verichar.net'] })), 'webauthn_misconfigured');
    assert.equal(reason(() => wa.normalizeConfig({ rpId: 'verichar.net', origins: ['https://evil.example'] })), 'webauthn_misconfigured');
    assert.equal(reason(() => wa.normalizeConfig({ rpId: 'verichar.net', origins: ['https://verichar.net/'] })), 'webauthn_misconfigured');
    assert.equal(reason(() => wa.normalizeConfig({ rpId: 'localhost', origins: ['http://localhost:8080'] })), 'webauthn_misconfigured');
    assert.equal(reason(() => wa.normalizeConfig({ rpId: 'verichar.net', origins: [] })), 'webauthn_misconfigured');
    assert.deepEqual(wa.normalizeConfig({ rpId: 'localhost', origins: ['http://localhost:8080'], allowLocalhost: true }).origins, ['http://localhost:8080']);
  });
});
