'use strict';

/**
 * The own-oracle party tool (oracleKeys.js) and the manual release fallback, offline:
 * - keygen writes the private key with mode 600 and gives out only the public key;
 * - register signs a key statement with the party's XRPL account that anyone can verify;
 * - relock (charity) re-locks the charity half to the vendor key and signs it; nothing
 *   secret is in the request body;
 * - escrow:release (manual fallback) recovers the fulfillment from the public kit and both
 *   parties' opened shares;
 * - envelopes from the removed pool (v2) are refused.
 * The live Testnet run is in donor_testnet_test.js.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const { keygen, registrationBody, charityHalfBody, parseArgs } = require('../src/oracleKeys');
const { fulfillmentFromEnv } = require('../src/releaseEscrow');
const { validateFulfillment } = require('../src/condition');
const fulfillmentCustody = require('../src/fulfillmentCustody');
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

describe('own-oracle party tool and the manual release fallback', () => {
  let dir;
  let vendor;
  let charity;
  let keys;
  let kit;
  const read = (role) => JSON.parse(fs.readFileSync(path.join(dir, role, 'private-key.jwk.json'), 'utf8'));
  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-party-'));
    vendor = await keygen({ out: path.join(dir, 'vendor') });
    charity = await keygen({ out: path.join(dir, 'charity') });
    // M1: keygen makes hybrid (P-256 + ML-KEM-768) keys, so the kit wraps shares post-quantum.
    keys = { vendor: { publicKeyJwk: vendor.publicKeyJwk, mlKemPublicKey: vendor.mlKemPublicKey }, charity: { publicKeyJwk: charity.publicKeyJwk, mlKemPublicKey: charity.mlKemPublicKey } };
    kit = await kitLib.createReleaseKit({ need: NEED, keys });
  });
  after(() => fs.rmSync(dir, { recursive: true, force: true }));

  it('keygen keeps the private key private (mode 600) and gives out only the public key', async () => {
    const priv = path.join(dir, 'vendor', 'private-key.jwk.json');
    assert.equal(fs.statSync(priv).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(dir, 'vendor')).mode & 0o777, 0o700);
    const pub = JSON.parse(fs.readFileSync(path.join(dir, 'vendor', 'public-key.json'), 'utf8'));
    assert.equal(pub.publicKeyJwk.d, undefined);
    assert.equal(pub.keyId, vendor.keyId);
    assert.equal(typeof pub.mlKemPublicKey, 'string', 'hybrid: the ML-KEM-768 public key is published');
    assert.doesNotMatch(JSON.stringify(pub), /mlkem768Seed|"d":/, 'no secret in the public file');
    assert.ok(read('vendor').mlkem768Seed, 'the ML-KEM seed stays in the private file (mode 600)');
    assert.equal(kit.oracleShares[0].v, kitLib.HYBRID_SHARE_VERSION);
    assert.ok(read('vendor').d);
    await assert.rejects(keygen({ out: path.join(dir, 'vendor') }), /already exists/);
  });

  it('register: a key statement signed by the party\'s XRPL account, verifiable by anyone', () => {
    const wallet = xrpl.Wallet.generate();
    const { statement, body } = registrationBody({ needId: NEED.id, role: 'vendor', publicKeyJwk: vendor.publicKeyJwk, mlKemPublicKey: vendor.mlKemPublicKey, wallet });
    assert.deepEqual(Object.keys(body).sort(), ['mlKemPublicKey', 'publicKey', 'publicKeyJwk', 'role', 'signature']);
    assert.equal(body.publicKeyJwk.d, undefined);
    assert.equal(statement.keyId, vendor.keyId);
    assert.equal(partyKeys.verifyStatement(statement, body), null);
    assert.equal(partyKeys.verifyStatement({ ...statement, role: 'charity' }, body), 'bad_signature');
    assert.equal(partyKeys.verifyStatement({ ...statement, address: OWNER }, body), 'address_mismatch');
    assert.throws(() => registrationBody({ needId: 'nope', role: 'vendor', publicKeyJwk: vendor.publicKeyJwk, wallet }), /UUID/);
    assert.throws(() => registrationBody({ needId: NEED.id, role: 'donor', publicKeyJwk: vendor.publicKeyJwk, wallet }), /vendor or charity/);
  });

  it('relock: the charity half is ciphertext for the vendor key, signed by the charity wallet', async () => {
    const wallet = xrpl.Wallet.generate();
    const { statement, body } = await charityHalfBody({ kit, vendorKey: keys.vendor, charityPrivateKeyJwk: read('charity'), wallet });
    assert.deepEqual(Object.keys(body).sort(), ['half', 'publicKey', 'signature']);
    assert.equal(await kitLib.checkCharityHalfShape(body.half, kit.condition, keys.vendor), null);
    assert.equal(statement.halfHash, partyKeys.halfHash(body.half));
    assert.equal(partyKeys.verifyStatement(statement, body), null);
    assert.doesNotMatch(JSON.stringify(body), /"(d|threshold|fulfillment|preimage)":/);
    await assert.rejects(charityHalfBody({ kit, vendorKey: keys.vendor, charityPrivateKeyJwk: read('vendor'), wallet }), /different key/);
  });

  it('manual fallback: escrow:release recovers the fulfillment from the kit and both opened shares', async () => {
    const pkg = releasePackageFor(kit.condition);
    const outV = path.join(dir, 'share-vendor.json');
    const outC = path.join(dir, 'share-charity.json');
    fs.writeFileSync(outV, JSON.stringify(await kitLib.openShare(kit.oracleShares[0], read('vendor'), { recipient: 'vendor', condition: kit.condition })), { mode: 0o600 });
    fs.writeFileSync(outC, JSON.stringify(await kitLib.openShare(kit.oracleShares[1], read('charity'), { recipient: 'charity', condition: kit.condition })), { mode: 0o600 });
    const kitFile = path.join(dir, 'release-kit.json');
    fs.writeFileSync(kitFile, JSON.stringify(kit));
    const f = fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: `${outV},${outC}` }, pkg.unsigned_escrow_finish, pkg);
    assert.ok(validateFulfillment(f, kit.condition));
    assert.throws(() => fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: outV }, pkg.unsigned_escrow_finish, pkg), /at least 2 shares/);
    assert.throws(() => fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: `${outV},${outC}` }, pkg.unsigned_escrow_finish, releasePackageFor(kit.condition, { amount_drops: '1' })), /authentication failed/);
  });

  it('parses only known options', () => {
    assert.deepEqual(parseArgs(['keygen', '--out', 'd']), { command: 'keygen', out: 'd' });
    assert.deepEqual(parseArgs(['register', '--role', 'vendor', '--need', NEED.id]), { command: 'register', role: 'vendor', need: NEED.id });
    assert.throws(() => parseArgs(['relock', '--seed', 'x']), /unknown option/);
  });

  it('the removed pool is gone: no condition-only (v2) sealing, and v2 envelopes are refused', () => {
    assert.equal(fulfillmentCustody.sealAndSplitConditionForCustodians, undefined);
    assert.equal(fulfillmentCustody.CONDITION_ENVELOPE_VERSION, undefined);
    assert.throws(() => fulfillmentCustody.unsealFulfillment({ v: 2, alg: 'AES-256-GCM' }, Buffer.alloc(32), {}), /unsupported envelope/);
  });
});

describe('oracle:keys CLI: key files are retired', () => {
  it('keygen and register refuse and point to the account key vault (Settings & Privacy)', () => {
    const { spawnSync } = require('node:child_process');
    const tool = path.join(__dirname, '..', 'src', 'oracleKeys.js');
    const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vc-retired-')), 'k');
    for (const args of [['keygen', '--out', out], ['register', '--role', 'vendor', '--need', NEED.id, '--public-key', 'x.json']]) {
      const r = spawnSync(process.execPath, [tool, ...args], { encoding: 'utf8' });
      assert.equal(r.status, 1);
      assert.match(r.stderr, /account key vault \(Account, then Settings & Privacy\)/);
    }
    assert.equal(fs.existsSync(out), false, 'no key file is written');
  });
});
