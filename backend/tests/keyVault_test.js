'use strict';

// Zero-knowledge key vault (client crypto, run in Node with the same Web Crypto API browsers have).

const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const Vault = require('../src/keyVault');
const kitLib = require('../src/releaseKit');
const sec = require('../src/accountSecurity');
const { compliantRecord } = require('./helpers/compliantVault');

const ACCOUNT = '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a90';
const PASS = 'correct horse 42';
const PRF = new Uint8Array(32).fill(11);
const CRED = Buffer.alloc(16, 3).toString('base64url');
const PRF_SALT = Buffer.alloc(32, 4).toString('base64url');

describe('zero-knowledge key vault', () => {
  let made; let compliant;
  before(async () => { made = await Vault.createVault({ passcode: PASS, accountId: ACCOUNT }); compliant = await compliantRecord(made, ACCOUNT); });

  it('derives with Argon2id (OWASP memory-hard, 16-byte salt) and HKDF; uploads nothing secret', async () => {
    assert.equal(made.record.kdf.alg, 'Argon2id');
    assert.equal(made.record.kdf.m, Vault.ARGON2ID_MEMORY_KIB);
    assert.equal(made.record.kdf.t, Vault.ARGON2ID_ITERATIONS);
    assert.equal(Buffer.from(made.record.kdf.salt, 'base64url').length, 16);
    assert.equal(Buffer.from(made.authVerifier, 'base64url').length, 32);
    assert.throws(() => sec.validateVaultRecord(made.record), /passcode_slot_not_allowed/, 'a legacy passcode-slot record is no longer accepted for saving');
    assert.doesNotThrow(() => sec.validateVaultRecord(compliant), 'the server accepts a passkey + Recovery Kit record');
    assert.equal(sec.findForbiddenFields(made.record).length, 0);
    const text = JSON.stringify(made.record);
    const key = Vault.releaseKeyFor(made.payload);
    assert.doesNotMatch(text, new RegExp(key.privateKeyJwk.d), 'the private key is never in the clear');
    assert.doesNotMatch(text, new RegExp(key.privateKeyJwk.mlkem768Seed));
    assert.equal(await kitLib.keyIdOf(key.publicKeyJwk, key.mlKemPublicKey), key.keyId, 'the re-derived public keys match the keyId');
    assert.doesNotMatch(text, /correct horse/);
    assert.equal(made.record.publicKeys.keyId, key.keyId);
    assert.ok(kitLib.isHybridKey({ publicKeyJwk: key.publicKeyJwk, mlKemPublicKey: key.mlKemPublicKey }), 'the vault key is post-quantum hybrid');
    // The authVerifier is independent of the vault key: knowing it does not decrypt the vault.
    const again = await Vault.deriveSecrets(PASS, made.record.kdf);
    assert.equal(again.authVerifier, made.authVerifier);
    assert.equal(again.vaultKey.extractable, false);
  });

  it('opens with the passcode only, and only for this account', async () => {
    const u = await Vault.unlockWithPasscode(made.record, PASS, { accountId: ACCOUNT });
    assert.equal(u.payload.keys[0].keyId, made.record.publicKeys.keyId);
    await assert.rejects(Vault.unlockWithPasscode(made.record, 'wrong passcode 1', { accountId: ACCOUNT }), /vault_unlock_failed/);
    await assert.rejects(Vault.unlockWithPasscode(made.record, PASS, { accountId: 'someone-else' }), /vault_unlock_failed/);
    const tampered = { ...made.record, ciphertext: made.record.ciphertext.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) };
    await assert.rejects(Vault.unlockWithPasscode(tampered, PASS, { accountId: ACCOUNT }), /vault_unlock_failed/);
    await assert.rejects(Vault.unlockWithPasscode({ ...made.record, vaultVersion: 2 }, PASS, { accountId: ACCOUNT }), /vault_unlock_failed/, 'versions are bound (no rollback splice)');
  });

  it('a passkey (WebAuthn PRF) slot opens the same vault; the PRF output is never uploaded', async () => {
    const next = await Vault.addPrfSlot(made.record, { dek: made.dek, payload: made.payload, prfOutput: PRF, credentialId: CRED, prfSalt: PRF_SALT, rpId: 'verichar.net', label: '<b>Phone</b>', accountId: ACCOUNT });
    assert.equal(next.vaultVersion, made.record.vaultVersion + 1);
    assert.throws(() => sec.validateVaultRecord(next), /passcode_slot_not_allowed/);
    assert.doesNotThrow(() => sec.validateVaultRecord(compliant));
    assert.equal(next.slots.find((s) => s.kind === 'webauthn_prf').label, 'bPhone/b');
    const u = await Vault.unlockWithPrf(next, { prfOutput: PRF, credentialId: CRED, accountId: ACCOUNT });
    assert.equal(u.payload.keys[0].keyId, made.record.publicKeys.keyId);
    await assert.rejects(Vault.unlockWithPrf(next, { prfOutput: new Uint8Array(32).fill(12), credentialId: CRED, accountId: ACCOUNT }), /vault_unlock_failed/);
    assert.equal((await Vault.unlockWithPasscode(next, PASS, { accountId: ACCOUNT })).payload.keys.length, 1);
  });

  it('a vault key opens a hybrid release share made for its public key', async () => {
    const u = await Vault.unlockWithPasscode(made.record, PASS, { accountId: ACCOUNT });
    const key = Vault.releaseKeyFor(u.payload);
    const other = await kitLib.generateHybridPartyKeyPair();
    const need = { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', vendorAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: 7, totalDrops: '1000' };
    const kit = await kitLib.createReleaseKit({ need, keys: { vendor: { publicKeyJwk: other.publicKeyJwk, mlKemPublicKey: other.mlKemPublicKey }, charity: { publicKeyJwk: key.publicKeyJwk, mlKemPublicKey: key.mlKemPublicKey } }, requirePostQuantum: true });
    const share = await kitLib.openShare(kit.oracleShares[1], key.privateKeyJwk, { recipient: 'charity', condition: kit.condition });
    assert.equal(share.threshold, 2);
  });

  it('rotation adds a new current key and keeps old ones to open older gifts (many rotations fit the 16 KiB API limit)', async () => {
    const u = await Vault.unlockWithPasscode(made.record, PASS, { accountId: ACCOUNT });
    const out = await Vault.rotateReleaseKey(made.record, { dek: u.dek, payload: u.payload, accountId: ACCOUNT });
    assert.equal(out.record.keyVersion, 2);
    assert.notEqual(out.record.publicKeys.keyId, made.record.publicKeys.keyId);
    assert.throws(() => sec.validateVaultRecord(out.record), /passcode_slot_not_allowed/);
    const opened = await Vault.unlockWithPasscode(out.record, PASS, { accountId: ACCOUNT });
    assert.equal(opened.payload.keys.length, 2);
    assert.equal(Vault.releaseKeyFor(opened.payload).keyVersion, 2);
    assert.equal(Vault.releaseKeyFor(opened.payload, made.record.publicKeys.keyId).keyVersion, 1);
    let rec = out.record; let payload = out.payload;
    for (let i = 0; i < 8; i += 1) ({ record: rec, payload } = await Vault.rotateReleaseKey(rec, { dek: u.dek, payload, accountId: ACCOUNT }));
    assert.equal(rec.keyVersion, 10);
    assert.throws(() => sec.validateVaultRecord(rec), /passcode_slot_not_allowed/);
    assert.ok(Buffer.byteLength(JSON.stringify({ record: rec, expectedVersion: 1 })) < 16 * 1024);
  });

  it('changing the passcode re-wraps the same data key (passkeys keep working)', async () => {
    const withPk = await Vault.addPrfSlot(made.record, { dek: made.dek, payload: made.payload, prfOutput: PRF, credentialId: CRED, prfSalt: PRF_SALT, rpId: 'verichar.net', accountId: ACCOUNT });
    const ch = await Vault.changePasscode(withPk, { oldPasscode: PASS, newPasscode: 'a new passcode 7', accountId: ACCOUNT });
    assert.notEqual(ch.authVerifier, made.authVerifier);
    assert.equal(ch.currentAuthVerifier, made.authVerifier);
    await assert.rejects(Vault.unlockWithPasscode(ch.record, PASS, { accountId: ACCOUNT }));
    assert.ok(await Vault.unlockWithPasscode(ch.record, 'a new passcode 7', { accountId: ACCOUNT }));
    assert.ok(await Vault.unlockWithPrf(ch.record, { prfOutput: PRF, credentialId: CRED, accountId: ACCOUNT }));
  });

  it('refuses weak passcodes and weak KDF parameters; will not upload secret fields', async () => {
    assert.throws(() => Vault.checkPasscode('short'), /passcode_too_short/);
    assert.throws(() => Vault.checkPasscode('short12345'), /passcode_too_short/);
    assert.throws(() => Vault.checkPasscode('aaaaaaaaaaaa'), /passcode_too_simple/);
    assert.throws(() => Vault.checkPasscode('0123456789ab'), /passcode_too_simple/);
    await assert.rejects(Vault.deriveSecrets(PASS, { salt: made.record.kdf.salt, iterations: 1000 }), /kdf_too_weak/);
    assert.throws(() => Vault.assertServerSafe({ record: { publicKeys: { p256: { d: 'x' } } } }), /secret field/);
    assert.throws(() => Vault.assertServerSafe({ prfOutput: 'x' }), /secret field/);
  });

  it('WebAuthn options: PRF eval, user verification required, attestation none', () => {
    const c = Vault.prfCreationOptions({ rpId: 'verichar.net', prfSalt: PRF_SALT }).publicKey;
    assert.equal(c.attestation, 'none');
    assert.equal(c.authenticatorSelection.userVerification, 'required');
    assert.equal(c.extensions.prf.eval.first.length, 32);
    const g = Vault.prfAssertionOptions({ rpId: 'verichar.net', slots: [{ credentialId: CRED, prfSalt: PRF_SALT }] }).publicKey;
    assert.equal(g.userVerification, 'required');
    assert.equal(g.extensions.prf.evalByCredential[CRED].first.length, 32);
    assert.throws(() => Vault.prfOutputOf({ getClientExtensionResults: () => ({}) }), /prf_not_supported/);
    assert.equal(Vault.prfOutputOf({ getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).buffer } } }) }).length, 32);
  });
});
