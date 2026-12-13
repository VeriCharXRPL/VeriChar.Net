'use strict';

/**
 * npm run care:sign: the zero-custody signing helper for the clinician's attestation (and the charity's
 * countersignature). A helper-made signature must pass the SAME verification the API and
 * careVouchers / vendorVerification run, and the helper must refuse anything else.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const xrpl = require('xrpl');
const vv = require('../src/vendorVerification');
const care = require('../src/careVouchers');
const { signCareMessage, messageText, classify } = require('../src/signCareMessage');

const toHex = (t) => Buffer.from(t, 'utf8').toString('hex').toUpperCase();
const NPI = (() => { for (let d = 0; d <= 9; d += 1) if (care.npiLuhnOk('128435679' + d)) return '128435679' + d; throw new Error('npi'); })();
const SCRIPT = path.join(__dirname, '..', 'src', 'signCareMessage.js');

function fixture(algorithm) {
  const clinician = xrpl.Wallet.generate(algorithm);
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  const attestation = care.buildAttestation({
    need_id: '0b1d3c9e-5a77-4c8e-8d2a-2f6f7a1b9c10', escrow_owner: donor.classicAddress, escrow_sequence: 7, condition: 'A0258020' + 'AB'.repeat(32) + '810120',
    service_category: Object.keys(care.SERVICE_CATEGORIES)[0], redeemed_count: 2, vouchers_sha256: 'cd'.repeat(32), attested_week: '2026-W50',
    clinician_npi: NPI, payee_address: clinician.classicAddress, salt: care.newSalt(),
  });
  const bundle = vv.createPodBundle({
    escrowOwner: donor.classicAddress, escrowSequence: 7, condition: 'A0258020' + 'AB'.repeat(32) + '810120', vendorAddress: clinician.classicAddress,
    receiverAddress: charity.classicAddress, receiverRole: 'charity', evidenceHashes: [{ kind: 'other', sha256: attestation.sha256 }],
    deliveredAt: '2026-12-07T00:00:00.000Z', ttlSeconds: 3600, nowMs: Date.UTC(2026, 11, 9, 15),
  });
  return { clinician, charity, bundle, message: vv.podBundleMessage(bundle) };
}

describe('care:sign helper (zero custody)', () => {
  for (const [name, algorithm] of [['Ed25519', xrpl.ECDSA.ed25519], ['secp256k1', xrpl.ECDSA.secp256k1]]) {
    it('signs the clinician proof bundle (' + name + '): hex, API JSON and plain text all give the signature the API verifies', () => {
      const { clinician, bundle, message } = fixture(algorithm);
      const reference = vv.signPodBundleAsVendor(bundle, clinician);
      const hex = signCareMessage(toHex(message), clinician.seed);
      assert.deepEqual({ public_key: hex.public_key, signature: hex.signature }, reference);
      assert.deepEqual([hex.kind, hex.address], ['attestation', clinician.classicAddress]);
      const json = signCareMessage(JSON.stringify({ attestation: { id: 'x' }, signMessage: message, signMessageHex: toHex(message), signer: clinician.classicAddress }), clinician.seed);
      const text = signCareMessage(message, clinician.seed);
      assert.equal(json.signature, hex.signature);
      assert.equal(text.signature, hex.signature);
      // The exact check careApi.js runs on /finish.
      assert.equal(xrpl.deriveAddress(hex.public_key), clinician.classicAddress);
      assert.equal(xrpl.verifyKeypairSignature(toHex(vv.podBundleMessage(bundle)), hex.signature, hex.public_key), true);
      assert.match(hex.public_key, /^(02|03|ED)[0-9A-F]{64}$/);
      assert.match(hex.signature, /^([0-9A-F]{2}){8,72}$/);
    });
  }

  it('signs the charity countersignature, and it passes verifyPodBundle', () => {
    const { clinician, charity, bundle } = fixture(xrpl.ECDSA.ed25519);
    const vendorSig = vv.signPodBundleAsVendor(bundle, clinician);
    const countersignMessage = vv.podCountersignMessage(bundle, vendorSig);
    const out = signCareMessage(JSON.stringify({ block: { completion: { countersignMessage } } }), charity.seed);
    assert.deepEqual({ public_key: out.public_key, signature: out.signature }, vv.countersignPodBundle(bundle, vendorSig, charity));
    assert.equal(out.kind, 'countersignature');
    assert.equal(xrpl.verifyKeypairSignature(toHex(countersignMessage), out.signature, out.public_key), true);
  });

  it('refuses anything that is not a VeriChar care message, or a key that does not own the named address', () => {
    const { clinician, charity, message } = fixture(xrpl.ECDSA.ed25519);
    const reason = (fn) => { try { fn(); } catch (e) { return e.reason; } return 'signed'; };
    assert.equal(reason(() => signCareMessage(toHex('Send 1000 XRP to rEvil'), clinician.seed)), 'not_a_verichar_care_message');
    assert.equal(reason(() => signCareMessage(toHex(vv.ORACLE_HEADER + '\nrole: charity'), clinician.seed)), 'not_a_verichar_care_message');
    assert.equal(reason(() => signCareMessage(JSON.stringify({ foo: 1 }), clinician.seed)), 'message_not_found_in_json');
    assert.equal(reason(() => signCareMessage('{nope', clinician.seed)), 'message_not_json');
    assert.equal(reason(() => signCareMessage('', clinician.seed)), 'message_missing_or_too_long');
    assert.equal(reason(() => signCareMessage('FF', clinician.seed)), 'message_hex_not_text');
    assert.equal(reason(() => signCareMessage(message, charity.seed)), 'key_does_not_match_message_address');
    assert.equal(reason(() => signCareMessage(message, 'not-a-seed')), 'invalid_seed');
    assert.equal(reason(() => signCareMessage(message, '')), 'seed_missing');
    assert.equal(reason(() => signCareMessage('A'.repeat(9000), clinician.seed)), 'message_missing_or_too_long');
    assert.equal(classify(message).kind, 'attestation');
    assert.equal(messageText(toHex(message)), message);
  });

  it('the command prints exactly { public_key, signature }, never the seed, and sends nothing', () => {
    const { clinician, bundle, message } = fixture(xrpl.ECDSA.secp256k1);
    const run = (args, env, input) => spawnSync(process.execPath, [SCRIPT, ...args], { env: { PATH: process.env.PATH, ...env }, input, encoding: 'utf8' });
    const ok = run([toHex(message)], { WALLET_SEED: clinician.seed });
    assert.equal(ok.status, 0, ok.stderr);
    assert.deepEqual(Object.keys(JSON.parse(ok.stdout)).sort(), ['public_key', 'signature']);
    assert.deepEqual(JSON.parse(ok.stdout), vv.signPodBundleAsVendor(bundle, clinician));
    assert.ok(!ok.stdout.includes(clinician.seed) && !ok.stderr.includes(clinician.seed));
    assert.match(ok.stderr, /Nothing was sent anywhere/);
    const piped = run([], { WALLET_SEED: clinician.seed }, toHex(message) + '\n');
    assert.equal(piped.status, 0, piped.stderr);
    assert.deepEqual(JSON.parse(piped.stdout), vv.signPodBundleAsVendor(bundle, clinician));
    const noSeed = run([toHex(message)], {});
    assert.equal(noSeed.status, 1);
    assert.equal(noSeed.stdout, '');
    assert.match(noSeed.stderr, /Set WALLET_SEED/);
    const wrong = run([toHex(message)], { WALLET_SEED: xrpl.Wallet.generate().seed });
    assert.equal(wrong.status, 1);
    assert.equal(wrong.stdout, '');
    assert.match(wrong.stderr, /does not belong to the wallet address/);
    const badSeed = run([toHex(message)], { WALLET_SEED: 'sNotARealSeedAtAll' });
    assert.ok(!badSeed.stderr.includes('sNotARealSeedAtAll'));
  });
});
