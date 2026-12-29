'use strict';

/**
 * M1 + H2 (December 2026 hardening), offline:
 * - hybrid ML-KEM-768 + P-256 ECDH share wrapping (HKDF over both secrets, transcript-bound AAD),
 *   interoperable with the pinned npm @noble/post-quantum, tamper-evident, no downgrade, < 16 KB;
 * - the donor's browser verifies every release-key signature (XRPL wallet signature or Xaman
 *   SignIn blob) before it locks a gift; unsigned, swapped or wrong-account keys are refused;
 * - the browser SignIn parser signs exactly the bytes xrpl.encodeForSigning does.
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { ml_kem768 } = require('@noble/post-quantum/ml-kem.js');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const { recoverFulfillment } = require('../src/fulfillmentCustody');
const { validateFulfillment } = require('../src/condition');
const { signInBlob } = require('./helpers/xamanFake');

const NEED = { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', destinationTag: 4021, totalDrops: '1200000' };
const terms = (condition, vendorAddress) => ({ condition, needId: NEED.id, destination: vendorAddress, destinationTag: NEED.destinationTag, amountDrops: NEED.totalDrops });
const NETWORK = 'testnet';

/** A registered key record exactly as GET /release-keys shows it, signed by the wallet. */
function signedRecord({ role, wallet, pair, needId = NEED.id }) {
  const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
  const signed = partyKeys.signStatement(statement, wallet);
  return { role, keyId: statement.keyId, publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), signerAddress: wallet.classicAddress, signerPublicKey: signed.publicKey, signature: signed.signature, attestation: 'wallet_signature' };
}

describe('M1: hybrid post-quantum share wrapping (ML-KEM-768 + P-256)', () => {
  let vendor; let charity; let keys; let kit; let vendorWallet; let need;
  before(async () => {
    vendorWallet = xrpl.Wallet.generate();
    need = { ...NEED, vendorAddress: vendorWallet.classicAddress };
    vendor = await kitLib.generateHybridPartyKeyPair();
    charity = await kitLib.generateHybridPartyKeyPair();
    keys = { vendor: { publicKeyJwk: vendor.publicKeyJwk, mlKemPublicKey: vendor.mlKemPublicKey }, charity: { publicKeyJwk: charity.publicKeyJwk, mlKemPublicKey: charity.mlKemPublicKey } };
    kit = await kitLib.createReleaseKit({ need, keys, requirePostQuantum: true });
  });

  it('ML-KEM-768 sizes and keyIds bind both public keys', async () => {
    assert.equal(kitLib.fromB64u(vendor.mlKemPublicKey).length, 1184);
    assert.equal(vendor.keyId, await kitLib.keyIdOf(vendor.publicKeyJwk, vendor.mlKemPublicKey));
    assert.notEqual(vendor.keyId, await kitLib.keyIdOf(vendor.publicKeyJwk), 'the classic id differs: no silent downgrade to P-256 only');
    assert.equal(partyKeys.keyIdFor(vendor.publicKeyJwk, vendor.mlKemPublicKey), vendor.keyId, 'server and browser compute the same id');
    assert.ok(kitLib.isHybridKey(keys.vendor));
  });

  it('wraps both shares hybrid (v3), opens with each private key, and recovers the fulfillment', async () => {
    for (const s of kit.oracleShares) {
      assert.equal(s.v, kitLib.HYBRID_SHARE_VERSION);
      assert.equal(s.alg, kitLib.HYBRID_SHARE_ALG);
      assert.match(s.kemCt, /^[0-9A-F]{2176}$/i);
    }
    assert.equal(await kitLib.checkReleaseKitShape(kit, terms(kit.condition, need.vendorAddress), keys, { requirePostQuantum: true }), null);
    const s1 = await kitLib.openShare(kit.oracleShares[0], vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition });
    const s2 = await kitLib.openShare(kit.oracleShares[1], charity.privateKeyJwk, { recipient: 'charity', condition: kit.condition });
    const fulfillment = recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1, s2], ...terms(kit.condition, need.vendorAddress) });
    assert.ok(validateFulfillment(fulfillment, kit.condition));
  });

  it('stays under the 16 KB release-kit cap', () => {
    assert.ok(Buffer.byteLength(JSON.stringify(kit)) < 16 * 1024, String(Buffer.byteLength(JSON.stringify(kit))));
  });

  it('interoperates with the pinned npm @noble/post-quantum (vendored bundle == npm package)', () => {
    const pq = require('../src/vendor/verichar-pq.js');
    const seed = new Uint8Array(64).fill(7);
    const a = pq.ml_kem768.keygen(seed);
    const b = ml_kem768.keygen(seed);
    assert.deepEqual(Buffer.from(a.publicKey), Buffer.from(b.publicKey), 'deterministic keygen matches (KAT-style)');
    const enc = ml_kem768.encapsulate(a.publicKey);
    assert.deepEqual(Buffer.from(pq.ml_kem768.decapsulate(enc.cipherText, a.secretKey)), Buffer.from(enc.sharedSecret));
    const enc2 = pq.ml_kem768.encapsulate(b.publicKey);
    assert.deepEqual(Buffer.from(ml_kem768.decapsulate(enc2.cipherText, b.secretKey)), Buffer.from(enc2.sharedSecret));
  });

  it('any tampering fails closed: KEM ciphertext, ephemeral key, condition, or the wrong key', async () => {
    const s = kit.oracleShares[0];
    const flip = (hex, i) => hex.slice(0, i) + (hex[i] === '0' ? '1' : '0') + hex.slice(i + 1);
    await assert.rejects(kitLib.openShare({ ...s, kemCt: flip(s.kemCt, 10) }, vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }));
    await assert.rejects(kitLib.openShare({ ...s, ciphertext: flip(s.ciphertext, 4) }, vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }));
    await assert.rejects(kitLib.openShare(s, charity.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }), /different key/);
    // Break the classical half only (wrong P-256 private key, right ML-KEM seed): still fails.
    const mixed = { ...vendor.privateKeyJwk, d: charity.privateKeyJwk.d, x: charity.privateKeyJwk.x, y: charity.privateKeyJwk.y };
    await assert.rejects(kitLib.openShare(s, mixed, { recipient: 'vendor', condition: kit.condition }));
  });

  it('no downgrade: a classic (v2) share or a missing kemCt is refused for a hybrid key', async () => {
    const classic = await kitLib.createReleaseKit({ need, keys: { vendor: { publicKeyJwk: vendor.publicKeyJwk }, charity: { publicKeyJwk: charity.publicKeyJwk } } });
    assert.equal(classic.oracleShares[0].v, 2);
    assert.notEqual(await kitLib.checkReleaseKitShape(classic, terms(classic.condition, need.vendorAddress), keys), null);
    assert.equal(await kitLib.checkReleaseKitShape(classic, terms(classic.condition, need.vendorAddress), { vendor: { publicKeyJwk: vendor.publicKeyJwk }, charity: { publicKeyJwk: charity.publicKeyJwk } }, { requirePostQuantum: true }), 'release_kit_not_post_quantum');
    const stripped = { ...kit, oracleShares: [{ ...kit.oracleShares[0] }, kit.oracleShares[1]] };
    delete stripped.oracleShares[0].kemCt;
    assert.notEqual(await kitLib.checkReleaseKitShape(stripped, terms(kit.condition, need.vendorAddress), keys), null);
    await assert.rejects(kitLib.createReleaseKit({ need, keys: { vendor: { publicKeyJwk: vendor.publicKeyJwk }, charity: keys.charity }, requirePostQuantum: true }));
  });

  it('the charity re-locks its half to the vendor hybrid key; only the vendor opens it', async () => {
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: charity.privateKeyJwk, vendorKey: keys.vendor });
    assert.equal(half.v, kitLib.HYBRID_SHARE_VERSION);
    assert.equal(await kitLib.checkCharityHalfShape(half, kit.condition, keys.vendor), null);
    await assert.rejects(kitLib.openShare(half, charity.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }));
  });
});

describe('H2: the donor browser verifies release-key signatures before locking a gift', () => {
  let vendorWallet; let charityWallet; let vendor; let charity; let need;
  before(async () => {
    vendorWallet = xrpl.Wallet.generate();
    charityWallet = xrpl.Wallet.generate('ed25519');
    need = { ...NEED, vendorAddress: vendorWallet.classicAddress };
    vendor = await kitLib.generateHybridPartyKeyPair();
    charity = await kitLib.generateHybridPartyKeyPair();
  });

  it('accepts wallet-signed keys (secp256k1 and Ed25519) and makes the lock', async () => {
    const keys = { vendor: signedRecord({ role: 'vendor', wallet: vendorWallet, pair: vendor }), charity: signedRecord({ role: 'charity', wallet: charityWallet, pair: charity }) };
    const v = await kitLib.verifyPartyKeys(keys, { need: { id: need.id, vendorAddress: need.vendorAddress }, network: NETWORK });
    assert.equal(v.postQuantum, true);
    const kit = await kitLib.createVerifiedReleaseKit({ need, keys, network: NETWORK, requirePostQuantum: true });
    assert.equal(kit.oracleShares[0].v, kitLib.HYBRID_SHARE_VERSION);
  });

  it('the browser key statement is byte-identical to the server statement', async () => {
    const s = partyKeys.keyStatement({ needId: need.id, role: 'vendor', address: vendorWallet.classicAddress, publicKeyJwk: vendor.publicKeyJwk, mlKemPublicKey: vendor.mlKemPublicKey });
    const b = kitLib.releaseKeyStatement({ needId: need.id, role: 'vendor', address: vendorWallet.classicAddress, keyId: vendor.keyId, network: s.network });
    assert.equal(kitLib.canonicalize(b), kitLib.canonicalize(s));
    assert.equal(await kitLib.deriveXrplAddress(vendorWallet.publicKey), vendorWallet.classicAddress);
    assert.equal(await kitLib.deriveXrplAddress(charityWallet.publicKey), charityWallet.classicAddress);
  });

  it('refuses an unsigned key, a legacy session key, a swapped key, a wrong account, and the same party twice', async () => {
    const good = { vendor: signedRecord({ role: 'vendor', wallet: vendorWallet, pair: vendor }), charity: signedRecord({ role: 'charity', wallet: charityWallet, pair: charity }) };
    const ctx = { need: { id: need.id, vendorAddress: need.vendorAddress }, network: NETWORK };
    const unsigned = { ...good, charity: { ...good.charity, signerPublicKey: null, signature: null } };
    await assert.rejects(kitLib.verifyPartyKeys(unsigned, ctx), /charity unsigned/);
    await assert.rejects(kitLib.verifyPartyKeys({ ...good, charity: { ...good.charity, attestation: 'charity_wallet_session' } }, ctx), /unsigned/);
    // A man in the middle swaps in its own key but keeps the old signature.
    const evil = await kitLib.generateHybridPartyKeyPair();
    const swapped = { ...good, vendor: { ...good.vendor, publicKeyJwk: evil.publicKeyJwk, mlKemPublicKey: evil.mlKemPublicKey, keyId: evil.keyId } };
    await assert.rejects(kitLib.verifyPartyKeys(swapped, ctx), /bad_signature/);
    // ...or signs its own key with its own wallet: not the need's vendor address.
    const mitm = xrpl.Wallet.generate();
    await assert.rejects(kitLib.verifyPartyKeys({ ...good, vendor: signedRecord({ role: 'vendor', wallet: mitm, pair: evil }) }, ctx), /wrong_account/);
    // A key signed for another need or role is refused.
    const otherNeed = signedRecord({ role: 'vendor', wallet: vendorWallet, pair: vendor, needId: '4f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90' });
    await assert.rejects(kitLib.verifyPartyKeys({ ...good, vendor: otherNeed }, ctx), /bad_signature/);
    await assert.rejects(kitLib.verifyPartyKeys(good, { ...ctx, network: 'mainnet' }), /bad_signature/, 'a Testnet signature never verifies for Mainnet');
    const same = { vendor: good.vendor, charity: signedRecord({ role: 'charity', wallet: vendorWallet, pair: charity }) };
    await assert.rejects(kitLib.verifyPartyKeys(same, ctx), /different accounts/);
    await assert.rejects(kitLib.createVerifiedReleaseKit({ need, keys: unsigned, network: NETWORK }), /release_key_unverified/);
  });

  it('verifies a Xaman SignIn blob in the browser; the parser signs what xrpl.encodeForSigning signs', async () => {
    const statement = partyKeys.keyStatement({ needId: need.id, role: 'charity', address: charityWallet.classicAddress, publicKeyJwk: charity.publicKeyJwk, mlKemPublicKey: charity.mlKemPublicKey });
    const message = kitLib.canonicalize(statement);
    for (const wallet of [charityWallet, xrpl.Wallet.generate()]) {
      const blob = signInBlob(wallet, message, { memoType: 'verichar/release-key' });
      const parsed = kitLib.parseSignInBlob(blob);
      const decoded = xrpl.decode(blob);
      delete decoded.TxnSignature;
      assert.equal(Buffer.from(parsed.signingBytes).toString('hex').toUpperCase(), xrpl.encodeForSigning(decoded).toUpperCase());
    }
    const blob = signInBlob(charityWallet, message, { memoType: 'verichar/release-key' });
    assert.equal((await kitLib.verifySignInMemoBlob(blob, { message, address: charityWallet.classicAddress })).valid, true);
    assert.equal((await kitLib.verifySignInMemoBlob(blob, { message: message + ' ', address: charityWallet.classicAddress })).reason, 'challenge_mismatch');
    assert.equal((await kitLib.verifySignInMemoBlob(blob, { message, address: vendorWallet.classicAddress })).reason, 'signer_mismatch');
    assert.equal((await kitLib.verifySignInMemoBlob(signInBlob(charityWallet, message, { memoType: 'verichar/release-key', xamanSignInUuid: '2500693e-9dc5-469a-b7d3-82997dd06e3e' }), { message, address: charityWallet.classicAddress, payloadUuid: '2500693e-9dc5-469a-b7d3-82997dd06e3e' })).valid, true);
    assert.equal((await kitLib.verifySignInMemoBlob(signInBlob(charityWallet, message, { memoType: 'verichar/release-key', xamanSignInUuid: '2500693e-9dc5-469a-b7d3-82997dd06e3e' }), { message, address: charityWallet.classicAddress, payloadUuid: '00000000-0000-4000-8000-000000000000' })).reason, 'challenge_mismatch');
    assert.equal((await kitLib.verifySignInMemoBlob(signInBlob(charityWallet, message, { extraMemo: true }), { message })).reason, 'challenge_mismatch');
    const tampered = blob.slice(0, -10) + (blob.slice(-10, -9) === '0' ? '1' : '0') + blob.slice(-9);
    assert.equal((await kitLib.verifySignInMemoBlob(tampered, { message })).valid, false);
    const rec = { role: 'charity', keyId: statement.keyId, publicKeyJwk: charity.publicKeyJwk, mlKemPublicKey: charity.mlKemPublicKey, signerAddress: charityWallet.classicAddress, attestation: 'xaman_signin_memo', signedBlob: blob };
    const out = await kitLib.verifyReleaseKeyRecord(rec, { needId: need.id, role: 'charity', network: statement.network });
    assert.equal(out.attestation, 'xaman_signin_memo');
    await assert.rejects(kitLib.verifyReleaseKeyRecord({ ...rec, signedBlob: signInBlob(vendorWallet, message) }, { needId: need.id, role: 'charity', network: statement.network }));
  });
});
