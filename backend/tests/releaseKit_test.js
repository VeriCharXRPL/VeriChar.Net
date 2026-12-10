'use strict';

/**
 * The release kit (releaseKit.js) that the donor's own device runs when they give, checked
 * against the backend's independent implementations and against xrpl.org:
 * - PREIMAGE-SHA-256 condition and fulfillment bytes match five-bells-condition (the
 *   library XRPL's own examples use) and the documented XRPL format;
 * - the sealed envelope and the 2-of-2 key shares open with fulfillmentCustody.js (Node
 *   crypto) once each oracle opens its own share with its own private key;
 * - one share, the wrong oracle key, a different gift, or any tampering fails;
 * - nothing secret is in what leaves the device.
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
const { recoverFulfillment, unsealFulfillment, DONOR_GIFT_ENVELOPE_VERSION } = require('../src/fulfillmentCustody');
const { parseOracleConfig } = require('../src/oracleConfig');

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

describe('release kit: sealed on the donor device, opened only by both oracles', () => {
  let a;
  let b;
  let oracles;
  let kit;
  before(async () => {
    a = await kitLib.generateOracleKeyPair();
    b = await kitLib.generateOracleKeyPair();
    oracles = parseOracleConfig(JSON.stringify([
      { id: 'oracle-a', name: 'Oracle A', publicKeyJwk: a.publicKeyJwk },
      { id: 'oracle-b', name: 'Oracle B', publicKeyJwk: b.publicKeyJwk },
    ]));
    kit = await kitLib.createReleaseKit({ need: NEED, oracles });
  });

  it('sends only public parts: a condition, a sealed envelope, two oracle-encrypted shares', async () => {
    assert.deepEqual(Object.keys(kit).sort(), ['condition', 'oracleShares', 'sealedEnvelope', 'version']);
    assert.ok(isPreimageSha256Condition(kit.condition));
    assert.equal(kit.sealedEnvelope.v, DONOR_GIFT_ENVELOPE_VERSION);
    assert.equal(kit.oracleShares.length, 2);
    const text = JSON.stringify(kit);
    assert.doesNotMatch(text, /A0228020/i, 'no fulfillment');
    assert.doesNotMatch(text, /"(d|threshold|preimage|fulfillment|key|keyShares?|sealingKey)":/, 'no private key, plain share, or secret field');
    assert.equal(await kitLib.checkReleaseKitShape(kit, terms(kit.condition), oracles), null);
    assert.equal(oracles[0].keyId, a.keyId);
  });

  it('both oracles, each with its own private key, recover the exact fulfillment (Node crypto side)', async () => {
    const s1 = await kitLib.openOracleShare(kit.oracleShares[0], a.privateKeyJwk, { oracleId: 'oracle-a', condition: kit.condition });
    const s2 = await kitLib.openOracleShare(kit.oracleShares[1], b.privateKeyJwk, { oracleId: 'oracle-b', condition: kit.condition });
    const fulfillment = recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1, s2], ...terms(kit.condition) });
    assert.ok(validateFulfillment(fulfillment, kit.condition));
  });

  it('refuses one share, the wrong oracle key, another gift, and tampering', async () => {
    const s1 = await kitLib.openOracleShare(kit.oracleShares[0], a.privateKeyJwk, { oracleId: 'oracle-a', condition: kit.condition });
    const s2 = await kitLib.openOracleShare(kit.oracleShares[1], b.privateKeyJwk, { oracleId: 'oracle-b', condition: kit.condition });
    assert.throws(() => recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1], ...terms(kit.condition) }), /at least 2 shares/);
    await assert.rejects(kitLib.openOracleShare(kit.oracleShares[0], b.privateKeyJwk, { oracleId: 'oracle-a', condition: kit.condition }), /different key/);
    await assert.rejects(kitLib.openOracleShare(kit.oracleShares[1], a.privateKeyJwk, { oracleId: 'oracle-a', condition: kit.condition }), /different oracle/);
    // A share whose ciphertext was swapped from the other oracle fails authentication.
    const forged = { ...kit.oracleShares[0], ciphertext: kit.oracleShares[1].ciphertext };
    await assert.rejects(kitLib.openOracleShare(forged, a.privateKeyJwk, { oracleId: 'oracle-a', condition: kit.condition }), /authentication failed/);
    for (const wrong of [{ destinationTag: 4022 }, { amountDrops: '1200001' }, { needId: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a91' }, { destination: 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx' }]) {
      assert.throws(() => recoverFulfillment({ envelope: kit.sealedEnvelope, keyShares: [s1, s2], ...terms(kit.condition), ...wrong }), /authentication failed/);
    }
    const flipped = { ...kit.sealedEnvelope, ciphertext: (kit.sealedEnvelope.ciphertext[0] === 'A' ? 'B' : 'A') + kit.sealedEnvelope.ciphertext.slice(1) };
    assert.throws(() => recoverFulfillment({ envelope: flipped, keyShares: [s1, s2], ...terms(kit.condition) }), /authentication failed/);
    assert.throws(() => unsealFulfillment(kit.sealedEnvelope, Buffer.alloc(32), terms(kit.condition)), /authentication failed/);
  });

  it('makes a fresh condition every time', async () => {
    const again = await kitLib.createReleaseKit({ need: NEED, oracles });
    assert.notEqual(again.condition, kit.condition);
    assert.notEqual(again.oracleShares[0].epk.x, kit.oracleShares[0].epk.x);
  });

  it('checks the public shape against the gift and the configured oracles', async () => {
    const check = (k, t = terms(kit.condition), o = oracles) => kitLib.checkReleaseKitShape(k, t, o);
    assert.equal(await check({ ...kit, sealedEnvelope: { ...kit.sealedEnvelope, destinationTag: 1 } }), 'release_kit_wrong_gift');
    assert.equal(await check(kit, { ...terms(kit.condition), amountDrops: '5' }), 'release_kit_wrong_gift');
    assert.equal(await check({ ...kit, sealedEnvelope: { ...kit.sealedEnvelope, extra: 1 } }), 'release_kit_envelope_invalid');
    assert.equal(await check({ ...kit, oracleShares: [kit.oracleShares[0]] }), 'release_kit_shares_invalid');
    assert.equal(await check({ ...kit, oracleShares: [kit.oracleShares[1], kit.oracleShares[0]] }), 'release_kit_wrong_oracle');
    const c = await kitLib.generateOracleKeyPair();
    const other = parseOracleConfig(JSON.stringify([{ id: 'oracle-a', publicKeyJwk: c.publicKeyJwk }, { id: 'oracle-b', publicKeyJwk: b.publicKeyJwk }]));
    assert.equal(await check(kit, terms(kit.condition), other), 'release_kit_wrong_oracle');
    const plain = { ...kit, oracleShares: [{ v: 1, threshold: 2, x: 1, y: 'ab'.repeat(32) }, kit.oracleShares[1]] };
    assert.equal(await check(plain), 'release_kit_shares_invalid', 'a readable share is refused');
    const offCurve = { ...kit.oracleShares[0], epk: { ...kit.oracleShares[0].epk, y: kit.oracleShares[0].epk.x } };
    assert.equal(await check({ ...kit, oracleShares: [offCurve, kit.oracleShares[1]] }), 'release_kit_shares_invalid');
  });

  it('refuses to make a kit without two different oracles', async () => {
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, oracles: [] }), /two independent oracles/);
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, oracles: [oracles[0], { ...oracles[1], id: 'oracle-a' }] }), /different/);
    await assert.rejects(kitLib.createReleaseKit({ need: NEED, oracles: [oracles[0], { ...oracles[1], publicKeyJwk: oracles[0].publicKeyJwk }] }), /different keys/);
  });
});

describe('oracle configuration (public keys only)', () => {
  it('accepts exactly two distinct public keys, or none (giving paused)', async () => {
    const a = await kitLib.generateOracleKeyPair();
    const b = await kitLib.generateOracleKeyPair();
    assert.deepEqual(parseOracleConfig(undefined), []);
    assert.deepEqual(parseOracleConfig('[]'), []);
    const two = parseOracleConfig(JSON.stringify([{ id: 'oracle-a', publicKeyJwk: a.publicKeyJwk }, { id: 'oracle-b', name: 'B', publicKeyJwk: b.publicKeyJwk }]));
    assert.deepEqual(two.map((o) => [o.id, o.name, o.keyId]), [['oracle-a', 'oracle-a', a.keyId], ['oracle-b', 'B', b.keyId]]);
    assert.throws(() => parseOracleConfig(JSON.stringify([{ id: 'oracle-a', publicKeyJwk: a.publicKeyJwk }])), /exactly two/);
    assert.throws(() => parseOracleConfig(JSON.stringify([{ id: 'oracle-a', publicKeyJwk: a.publicKeyJwk }, { id: 'oracle-b', publicKeyJwk: a.publicKeyJwk }])), /different keys/);
    assert.throws(() => parseOracleConfig(JSON.stringify([{ id: 'oracle-a', publicKeyJwk: a.privateKeyJwk }, { id: 'oracle-b', publicKeyJwk: b.publicKeyJwk }])), /public key only/);
    assert.throws(() => parseOracleConfig('{'), /not valid JSON/);
  });
});
