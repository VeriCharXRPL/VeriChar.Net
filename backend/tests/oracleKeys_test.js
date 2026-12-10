'use strict';

/**
 * The oracle tool (oracleKeys.js) and the release tool with donor-made kits, offline:
 * - keygen writes the private key with mode 600 and gives out only the public key;
 * - open-share opens only this oracle's share, only for the gift the release package names;
 * - escrow:release recovers the fulfillment from the public kit and both opened shares;
 * - envelopes from the retired pool (v2) still open, so pool-linked gifts can be released.
 * The live Testnet run is in donor_testnet_test.js.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const kitLib = require('../src/releaseKit');
const { keygen, openShare, checkKitAgainstPackage, parseArgs } = require('../src/oracleKeys');
const { fulfillmentFromEnv } = require('../src/releaseEscrow');
const { validateFulfillment, generateConditionPair } = require('../src/condition');
const { sealAndSplitConditionForCustodians, recoverFulfillment } = require('../src/fulfillmentCustody');
const { buildAuditMemo } = require('../src/auditMemo');

const NEED = { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', vendorAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: 4021, totalDrops: '1200000' };
const OWNER = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';

function releasePackageFor(condition, o = {}) {
  const memo = buildAuditMemo({ event: 'vendor-pod-verified', data: { bundle: 'x' }, codeHash: 'c'.repeat(40) });
  return {
    version: 1,
    network: 'testnet',
    need_id: NEED.id,
    escrow: { owner: OWNER, sequence: 12, condition, destination: NEED.vendorAddress, destination_tag: NEED.destinationTag, amount_drops: NEED.totalDrops, ...o },
    unsigned_escrow_finish: { TransactionType: 'EscrowFinish', Owner: OWNER, OfferSequence: 12, Condition: condition, Memos: [memo] },
  };
}

describe('oracle tool and release with a donor-made kit', () => {
  let dir;
  let a;
  let b;
  let kit;
  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-oracle-'));
    a = await keygen({ out: path.join(dir, 'oracle-a') });
    b = await keygen({ out: path.join(dir, 'oracle-b') });
    kit = await kitLib.createReleaseKit({ need: NEED, oracles: [{ id: 'oracle-a', publicKeyJwk: a.publicKeyJwk }, { id: 'oracle-b', publicKeyJwk: b.publicKeyJwk }] });
  });
  after(() => fs.rmSync(dir, { recursive: true, force: true }));

  it('keygen keeps the private key private (mode 600) and gives out only the public key', async () => {
    const priv = path.join(dir, 'oracle-a', 'private-key.jwk.json');
    assert.equal(fs.statSync(priv).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(dir, 'oracle-a')).mode & 0o777, 0o700);
    const pub = JSON.parse(fs.readFileSync(path.join(dir, 'oracle-a', 'public-key.json'), 'utf8'));
    assert.equal(pub.publicKeyJwk.d, undefined);
    assert.equal(pub.keyId, a.keyId);
    assert.ok(JSON.parse(fs.readFileSync(priv, 'utf8')).d);
    await assert.rejects(keygen({ out: path.join(dir, 'oracle-a') }), /already exists/);
  });

  it('opens only its own share, only for the gift the release package names', async () => {
    const pkg = releasePackageFor(kit.condition);
    assert.doesNotThrow(() => checkKitAgainstPackage(kit, pkg));
    assert.throws(() => checkKitAgainstPackage(kit, releasePackageFor(kit.condition, { destination_tag: 9 })), /does not match the release package \(destinationTag\)/);
    assert.throws(() => checkKitAgainstPackage(kit, releasePackageFor(kit.condition, { amount_drops: undefined })), /does not name the amount/);
    const otherKit = await kitLib.createReleaseKit({ need: NEED, oracles: [{ id: 'oracle-a', publicKeyJwk: a.publicKeyJwk }, { id: 'oracle-b', publicKeyJwk: b.publicKeyJwk }] });
    assert.throws(() => checkKitAgainstPackage(otherKit, pkg), /different escrow/);
    await assert.rejects(openShare({ keyFile: path.join(dir, 'oracle-b', 'private-key.jwk.json'), oracleId: 'oracle-a', kit, releasePackage: pkg, out: path.join(dir, 'x.json') }), /different key/);

    const outA = path.join(dir, 'share-a.json');
    const outB = path.join(dir, 'share-b.json');
    await openShare({ keyFile: path.join(dir, 'oracle-a', 'private-key.jwk.json'), oracleId: 'oracle-a', kit, releasePackage: pkg, out: outA });
    await openShare({ keyFile: path.join(dir, 'oracle-b', 'private-key.jwk.json'), oracleId: 'oracle-b', kit, releasePackage: pkg, out: outB });
    assert.equal(fs.statSync(outA).mode & 0o777, 0o600);

    // The release tool: the public kit file plus both opened shares.
    const kitFile = path.join(dir, 'release-kit.json');
    fs.writeFileSync(kitFile, JSON.stringify(kit));
    const f = fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: `${outA},${outB}` }, pkg.unsigned_escrow_finish, pkg);
    assert.ok(validateFulfillment(f, kit.condition));
    assert.throws(() => fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: outA }, pkg.unsigned_escrow_finish, pkg), /at least 2 shares/);
    assert.throws(() => fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: `${outA},${outB}` }, pkg.unsigned_escrow_finish, releasePackageFor(kit.condition, { amount_drops: '1' })), /authentication failed/);
  });

  it('parses only known options', () => {
    assert.deepEqual(parseArgs(['keygen', '--out', 'd']), { command: 'keygen', out: 'd' });
    assert.throws(() => parseArgs(['open-share', '--seed', 'x']), /unknown option/);
  });

  it('still opens envelopes from the retired pool (v2), so pool-linked gifts can be released', () => {
    const pair = generateConditionPair();
    const { envelope, keyShares } = sealAndSplitConditionForCustodians({ fulfillmentHex: pair.fulfillment, condition: pair.condition });
    assert.equal(envelope.v, 2);
    assert.equal(recoverFulfillment({ envelope, keyShares, condition: pair.condition }), pair.fulfillment);
  });
});
