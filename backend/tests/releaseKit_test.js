'use strict';

/**
 * The release kit (releaseKit.js) that the donor's own device runs when they give, checked
 * against the backend's independent implementations and against xrpl.org:
 * - PREIMAGE-SHA-256 condition and fulfillment bytes match five-bells-condition (the
 *   library XRPL's own examples use) and the documented XRPL format;
 * - own-oracle model (Q1): share 1 is locked to the need's vendor key, share 2 to its
 *   charity key (R10); the sealed envelope and the 2-of-2 key shares open with
 *   fulfillmentCustody.js (Node crypto) once each party opens its own share;
 * - the charity re-locks its half to the vendor key (R35) and the vendor alone then
 *   recovers the exact fulfillment (R36) with the browser-side code;
 * - one share, the wrong key, a different gift, or any tampering fails;
 * - nothing secret is in what leaves the device or the charity's machine.
 * https://xrpl.org/docs/concepts/payment-types/escrow
 * https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const cc = require('five-bells-condition');
const kitLib = require('../src/releaseKit');
const { canonicalize } = require('../src/auditMemo');
const { validateFulfillment, isPreimageSha256Condition } = require('../src/condition');
const { recoverFulfillment, unsealFulfillment, reconstructSecret, DONOR_GIFT_ENVELOPE_VERSION } = require('../src/fulfillmentCustody');

const NEED = { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', vendorAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: 4021, totalDrops: '1200000' };
const terms = (condition) => ({ condition, needId: NEED.id, destination: NEED.vendorAddress, destinationTag: NEED.destinationTag, amountDrops: NEED.totalDrops });

describe('release kit: PREIMAGE-SHA-256 per xrpl.org', () => {
  it('matches five-bells-condition byte for byte for the same preimage', async () => {
    for (let i = 0; i < 20; i += 1) {
      const preimage = new Uint8Array(32);
      globalThis.crypto.getRandomValues(preimage);
      const ours = await kitLib.conditionFromPreimage(preimage);
      const f = new cc.PreimageSha256();
      f.setPreimage(Buffer.from(preimage));
      assert.equal(ours.condition, f.getConditionBinary().toString('hex').toUpperCase());
      assert.equal(kitLib.toHex(ours.fulfillment), f.serializeBinary().toString('hex').toUpperCase());
      assert.ok(isPreimageSha256Condition(ours.condition));
      assert.ok(validateFulfillment(kitLib.toHex(ours.fulfillment), ours.condition));
    }
  });

  it('uses the documented layout: A0 25 80 20 <sha256(preimage)> 81 01 20, fulfillment A0 22 80 20 <preimage>', async () => {
    const preimage = new Uint8Array(32).fill(7);
    const { condition, fulfillment } = await kitLib.conditionFromPreimage(preimage);
    const digest = createHash('sha256').update(Buffer.from(preimage)).digest('hex').toUpperCase();
    assert.equal(condition, `A0258020${digest}810120`);
    assert.equal(kitLib.toHex(fulfillment), `A0228020${'07'.repeat(32)}`);
    assert.equal(await kitLib.fulfillmentMatchesCondition(kitLib.toHex(fulfillment), condition), true);
    assert.equal(await kitLib.fulfillmentMatchesCondition(`A0228020${'08'.repeat(32)}`, condition), false);
  });

  it('agrees with the xrpl.org escrow example condition through the same library', () => {
    // xrpl.org "Use an escrow as a smart contract" example: the empty-preimage pair.
    const f = new cc.PreimageSha256();
    f.setPreimage(Buffer.alloc(0));
    assert.equal(f.getConditionBinary().toString('hex').toUpperCase(),
      'A0258020E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855810100');
    assert.equal(f.serializeBinary().toString('hex').toUpperCase(), 'A0028000');
  });

  it('canonical JSON matches the backend (the AAD must be identical on both sides)', () => {
    const v = { z: [1, 'é', { b: null, a: true }], a: 'x', m: 3.5 };
    assert.equal(kitLib.canonicalize(v), canonicalize(v));
  });
});

describe('release kit: sealed on the donor device, locked to the need\'s vendor and charity keys', () => {
  let vendor;
  let charity;
  let keys;
  let kit;
  before(async () => {
    vendor = await kitLib.generatePartyKeyPair();
    charity = await kitLib.generatePartyKeyPair();
    keys = { vendor: { publicKeyJwk: vendor.publicKeyJwk }, charity: { publicKeyJwk: charity.publicKeyJwk } };
    kit = await kitLib.createReleaseKit({ need: NEED, keys });
  });

  it('sends only public parts: a condition, a sealed envelope, a vendor share and a charity share', async () => {
    assert.deepEqual(Object.keys(kit).sort(), ['condition', 'oracleShares', 'sealedEnvelope', 'version']);
    assert.equal(kit.version, 2);
    assert.ok(isPreimageSha256Condition(kit.condition));
    assert.equal(kit.sealedEnvelope.v, DONOR_GIFT_ENVELOPE_VERSION);
    assert.deepEqual(kit.oracleShares.map((s) => [s.role, s.recipient, s.keyId]), [['vendor', 'vendor', vendor.keyId], ['charity', 'charity', charity.keyId]]);
    const text = JSON.stringify(kit);
    assert.doesNotMatch(text, /A0228020/i, 'no fulfillment');
    assert.doesNotMatch(text, /"(d|threshold|preimage|fulfillment|key|keyShares?|sealingKey)":/, 'no private key, plain share, or secret field');
    assert.equal(await kitLib.checkReleaseKitShape(kit, terms(kit.condition), keys), null);
  });

  it('vendor and charity, each with its own private key, recover the exact fulfillment (Node crypto side)', async () => {
    const s1 = await kitLib.openShare(kit.oracleShares[0], vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition });
    const s2 = await kitLib.openShare(kit.oracleShares[1], charity.privateKeyJwk, { recipient: 'charity', condition: kit.condition });
    const fulfillment = recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1, s2], ...terms(kit.condition) });
    assert.ok(validateFulfillment(fulfillment, kit.condition));
    // The browser-side combine is the same math as fulfillmentCustody.reconstructSecret.
    assert.equal(kitLib.toHex(kitLib.combineShares([s1, s2])).toLowerCase(), reconstructSecret([s1, s2]).toString('hex'));
  });

  it('R35/R36: the charity re-locks its half to the vendor key; only the vendor then recovers the fulfillment', async () => {
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: charity.privateKeyJwk, vendorKey: keys.vendor });
    assert.deepEqual([half.role, half.recipient, half.purpose, half.keyId, half.condition], ['charity', 'vendor', kitLib.RELOCKED_PURPOSE, vendor.keyId, kit.condition]);
    assert.doesNotMatch(JSON.stringify(half), /"(d|threshold|preimage|fulfillment)":/, 'the half is ciphertext only');
    assert.equal(await kitLib.checkCharityHalfShape(half, kit.condition, keys.vendor), null);
    assert.equal(await kitLib.checkCharityHalfShape(null, kit.condition, keys.vendor), 'charity_half_missing');
    assert.equal(await kitLib.checkCharityHalfShape(half, kit.condition, keys.charity), 'charity_half_wrong_key');
    assert.equal(await kitLib.checkCharityHalfShape({ ...half, condition: kit.condition.replace(/^(A0258020)(.)/, (all, head, ch) => head + (ch === 'F' ? '0' : 'F')) }, kit.condition, keys.vendor), 'charity_half_wrong_gift');
    assert.equal(await kitLib.checkCharityHalfShape(kit.oracleShares[1], kit.condition, keys.vendor), 'charity_half_invalid', 'the un-relocked share is not a half');
    const fulfillment = await kitLib.recoverFulfillmentAsVendor({ kit, charityHalf: half, vendorPrivateKeyJwk: vendor.privateKeyJwk, expectedBinding: terms(kit.condition) });
    assert.ok(validateFulfillment(fulfillment, kit.condition));
    // The charity key cannot open the re-locked half, and the vendor needs the half.
    await assert.rejects(kitLib.openShare(half, charity.privateKeyJwk, { recipient: 'charity', condition: kit.condition }), /other party/);
    await assert.rejects(kitLib.recoverFulfillmentAsVendor({ kit, charityHalf: null, vendorPrivateKeyJwk: vendor.privateKeyJwk, expectedBinding: terms(kit.condition) }), /charity_half_missing/);
    await assert.rejects(kitLib.recoverFulfillmentAsVendor({ kit, charityHalf: half, vendorPrivateKeyJwk: vendor.privateKeyJwk, expectedBinding: { ...terms(kit.condition), amountDrops: '1' } }), /does not match/);
    await assert.rejects(kitLib.recoverFulfillmentAsVendor({ kit, charityHalf: half, vendorPrivateKeyJwk: charity.privateKeyJwk, expectedBinding: terms(kit.condition) }), /different key/);
  });

  it('refuses one share, the wrong key, another gift, and tampering', async () => {
    const s1 = await kitLib.openShare(kit.oracleShares[0], vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition });
    const s2 = await kitLib.openShare(kit.oracleShares[1], charity.privateKeyJwk, { recipient: 'charity', condition: kit.condition });
    assert.throws(() => recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1], ...terms(kit.condition) }), /at least 2 shares/);
    await assert.rejects(kitLib.openShare(kit.oracleShares[0], charity.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }), /different key/);
    await assert.rejects(kitLib.openShare(kit.oracleShares[1], vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }), /other party/);
    // A share whose ciphertext was swapped from the other party fails authentication.
    const forged = { ...kit.oracleShares[0], ciphertext: kit.oracleShares[1].ciphertext };
    await assert.rejects(kitLib.openShare(forged, vendor.privateKeyJwk, { recipient: 'vendor', condition: kit.condition }), /authentication failed/);
    for (const wrong of [{ destinationTag: 4022 }, { amountDrops: '1200001' }, { needId: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a91' }, { destination: 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx' }]) {
      assert.throws(() => recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1, s2], ...terms(kit.condition), ...wrong }), /authentication failed/);
    }
    const flipped = { ...kit.sealedEnvelope, ciphertext: (kit.sealedEnvelope.ciphertext[0] === 'A' ? 'B' : 'A') + kit.sealedEnvelope.ciphertext.slice(1) };
    assert.throws(() => recoverFulfillment({ envelope: flipped, keyShares: [s1, s2], ...terms(kit.condition) }), /authentication failed/);
    assert.throws(() => unsealFulfillment(kit.sealedEnvelope, Buffer.alloc(32), terms(kit.condition)), /authentication failed/);
    assert.throws(() => unsealFulfillment({ ...kit.sealedEnvelope, v: 2 }, Buffer.alloc(32), terms(kit.condition)), /unsupported envelope/, 'pool (v2) envelopes are gone');
  });

  it('makes a fresh condition every time', async () => {
    const again = await kitLib.createReleaseKit({ need: NEED, keys });
    assert.notEqual(again.condition, kit.condition);
    assert.notEqual(again.oracleShares[0].epk.x, kit.oracleShares[0].epk.x);
  });

  it('R10: checks the public shape against the gift and the need\'s registered keys', async () => {
    const check = (k, t = terms(kit.condition), o = keys) => kitLib.checkReleaseKitShape(k, t, o);
    assert.equal(await check({ ...kit, sealedEnvelope: { ...kit.sealedEnvelope, destinationTag: 1 } }), 'release_kit_wrong_gift');
    assert.equal(await check(kit, { ...terms(kit.condition), amountDrops: '5' }), 'release_kit_wrong_gift');
    assert.equal(await check({ ...kit, sealedEnvelope: { ...kit.sealedEnvelope, extra: 1 } }), 'release_kit_envelope_invalid');
    assert.equal(await check({ ...kit, oracleShares: [kit.oracleShares[0]] }), 'release_kit_shares_invalid');
    assert.equal(await check({ ...kit, oracleShares: [kit.oracleShares[1], kit.oracleShares[0]] }), 'release_kit_wrong_key');
    const c = await kitLib.generatePartyKeyPair();
    assert.equal(await check(kit, terms(kit.condition), { vendor: { publicKeyJwk: c.publicKeyJwk }, charity: keys.charity }), 'release_kit_wrong_key');
    assert.equal(await check(kit, terms(kit.condition), { vendor: keys.vendor, charity: { publicKeyJwk: c.publicKeyJwk } }), 'release_kit_wrong_key');
    const plain = { ...kit, oracleShares: [{ v: 1, threshold: 2, x: 1, y: 'ab'.repeat(32) }, kit.oracleShares[1]] };
    assert.equal(await check(plain), 'release_kit_shares_invalid', 'a readable share is refused');
    const offCurve = { ...kit.oracleShares[0], epk: { ...kit.oracleShares[0].epk, y: kit.oracleShares[0].epk.x } };
    assert.equal(await check({ ...kit, oracleShares: [offCurve, kit.oracleShares[1]] }), 'release_kit_shares_invalid');
  });

  it('refuses to make a kit without two different registered keys', async () => {
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, keys: {} }), /registered vendor release key/);
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, keys: { vendor: keys.vendor } }), /registered charity release key/);
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, keys: { vendor: keys.vendor, charity: keys.vendor } }), /must be different/);
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, keys: { vendor: { publicKeyJwk: { kty: 'RSA' } }, charity: keys.charity } }), /P-256/);
  });
  it('a device-bound charity key is non-extractable and still re-locks the charity half (charity portal)', async () => {
    const vendorPair = await kitLib.generatePartyKeyPair();
    const device = await kitLib.generateDeviceKeyPair();
    assert.equal(device.privateKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey('jwk', device.privateKey));
    assert.equal(device.keyId, await kitLib.keyIdOf(device.publicKeyJwk));
    const need = { id: '7b0e4b8e-1111-4c2a-9d7e-0123456789ab', vendorAddress: 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY', destinationTag: 4242, totalDrops: '1000000' };
    const made = await kitLib.createReleaseKit({ need, keys: { vendor: { publicKeyJwk: vendorPair.publicKeyJwk }, charity: { publicKeyJwk: device.publicKeyJwk } } });
    const half = await kitLib.relockCharityHalf({ kit: made, charityDeviceKey: { privateKey: device.privateKey, publicKeyJwk: device.publicKeyJwk }, vendorKey: { publicKeyJwk: vendorPair.publicKeyJwk } });
    assert.equal(half.recipient, 'vendor');
    const fulfillment = await kitLib.recoverFulfillmentAsVendor({ kit: made, charityHalf: half, vendorPrivateKeyJwk: vendorPair.privateKeyJwk,
      expectedBinding: { amountDrops: need.totalDrops, condition: made.condition, destination: need.vendorAddress, destinationTag: need.destinationTag, needId: need.id } });
    assert.ok(await kitLib.fulfillmentMatchesCondition(fulfillment, made.condition));
    assert.equal(kitLib.charityDevice.setup, undefined, 'no new device-only keys: new release keys are made in the account vault');
    assert.equal(kitLib.charityDevice.supported(), false, 'Node has no WebAuthn: the vault is browser-only');
  });
});
