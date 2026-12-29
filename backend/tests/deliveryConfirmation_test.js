'use strict';

/**
 * Delivery confirmation domain rules: the Tier 2 gate with signed statements (Xaman or
 * manual), exact escrow-to-need matching, the dual-evidence rule, and the timeline.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const vv = require('../src/vendorVerification');
const st = require('../src/deliveryStatements');
const d = require('../src/deliveryConfirmation');
const { signStatement } = require('../src/signStatement');
const { signInBlob } = require('./helpers/xamanFake');
const { generateConditionPair } = require('../src/condition');

const sha = (t) => createHash('sha256').update(t).digest('hex');
const NOW = Date.parse('2026-12-05T20:00:00.000Z');
const CODE_HASH = 'a'.repeat(40);
const donor = xrpl.Wallet.generate();
const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
const charity = xrpl.Wallet.generate(xrpl.ECDSA.ed25519);
const stranger = xrpl.Wallet.generate();
const { condition, fulfillment } = generateConditionPair();
const NEED = randomUUID();
const cancelAfter = xrpl.unixTimeToRippleTime(NOW) + 7 * 86400;
const escrow = { owner: donor.classicAddress, sequence: 41, condition, destination: vendor.classicAddress, cancel_after: cancelAfter };

function makeBundle(o = {}) {
  return vv.createPodBundle({
    escrowOwner: donor.classicAddress, escrowSequence: 41, condition, vendorAddress: vendor.classicAddress,
    receiverAddress: charity.classicAddress, evidenceHashes: [{ kind: 'invoice', sha256: sha('inv') }, { kind: 'photo', sha256: sha('pic') }],
    deliveredAt: '2026-12-05T18:00:00.000Z', nowMs: NOW, ...o,
  });
}

function vendorStatement(bundle, o = {}) {
  return st.buildVendorStatement({
    need_id: NEED, escrow_owner: bundle.escrow_owner, escrow_sequence: bundle.escrow_sequence,
    bundle_hash: vv.podBundleHash(bundle), vendor_address: bundle.vendor_address,
    issued_at: '2026-12-05T20:00:00.000Z', nonce: sha('v'), ...o,
  });
}

function decisionStatement(bundle, vendorSig, o = {}) {
  return st.buildDecisionStatement({
    decision: 'confirm', need_id: NEED, escrow_owner: bundle.escrow_owner, escrow_sequence: bundle.escrow_sequence,
    condition: bundle.condition, bundle_hash: vv.podBundleHash(bundle), countersign_sha256: vv.podCountersignHash(bundle, vendorSig),
    receiver_address: bundle.receiver_address, issued_at: '2026-12-05T20:05:00.000Z', nonce: sha('c'), ...o,
  });
}

const xamanSig = (wallet, statement) => ({ format: st.FORMAT_XAMAN, statement, signed_tx: signInBlob(wallet, statement, { memoType: st.STATEMENT_MEMO_TYPE }) });
const gate = (proof, o = {}) => vv.evaluateVendorReleaseGate({
  tier: 'proof_of_delivery', proof, escrow, finisher: vendor.classicAddress, codeHash: CODE_HASH,
  trust: { trustedReceivers: [charity.classicAddress] }, nowMs: NOW + 60_000, ...o,
});

describe('Tier 2 gate with signed statements', () => {
  it('releases on a Xaman-signed vendor statement and a Xaman-signed charity confirmation', () => {
    const bundle = makeBundle();
    const vendorSig = xamanSig(vendor, vendorStatement(bundle));
    const receiverSig = xamanSig(charity, decisionStatement(bundle, vendorSig));
    const r = gate({ bundle, vendor_signature: vendorSig, receiver_signature: receiverSig });
    assert.equal(r.release_authorized, true, r.reason);
    assert.equal(r.audit_event, 'vendor-pod-verified');
    assert.equal(r.unsigned_escrow_finish.Fulfillment, undefined, 'never carries a fulfillment');
    assert.equal(r.unsigned_escrow_finish.Account, vendor.classicAddress);
    const memo = JSON.stringify(r.audit_memo);
    for (const secret of [fulfillment, vendor.seed, charity.seed]) assert.ok(!memo.includes(secret));
  });

  it('mixes freely: manual vendor statement + Xaman charity, raw legacy vendor + manual charity', () => {
    const bundle = makeBundle();
    const manualVendor = signStatement(vendorStatement(bundle), vendor.seed);
    const r1 = gate({ bundle, vendor_signature: manualVendor, receiver_signature: xamanSig(charity, decisionStatement(bundle, manualVendor)) });
    assert.equal(r1.release_authorized, true, r1.reason);
    const legacyVendor = vv.signPodBundleAsVendor(bundle, vendor);
    const r2 = gate({ bundle, vendor_signature: legacyVendor, receiver_signature: signStatement(decisionStatement(bundle, legacyVendor), charity.seed) });
    assert.equal(r2.release_authorized, true, r2.reason);
    const legacyReceiver = vv.countersignPodBundle(bundle, legacyVendor, charity);
    assert.equal(gate({ bundle, vendor_signature: legacyVendor, receiver_signature: legacyReceiver }).release_authorized, true, 'original format unchanged');
  });

  it('a dispute never releases, and every binding is checked', () => {
    const bundle = makeBundle();
    const vendorSig = xamanSig(vendor, vendorStatement(bundle));
    const dispute = xamanSig(charity, decisionStatement(bundle, vendorSig, { decision: 'dispute', reason: 'wrong_items' }));
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: dispute }).reason, 'receiver_disputed');

    const otherBundle = makeBundle({ evidenceHashes: [{ kind: 'invoice', sha256: sha('inv2') }, { kind: 'photo', sha256: sha('pic') }] });
    const wrongBundle = xamanSig(vendor, vendorStatement(otherBundle));
    assert.equal(gate({ bundle, vendor_signature: wrongBundle, receiver_signature: dispute }).reason, 'vendor_statement_mismatch');

    const wrongCs = xamanSig(charity, decisionStatement(bundle, vendorSig, { countersign_sha256: sha('other') }));
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: wrongCs }).reason, 'receiver_statement_mismatch');

    const wrongEscrow = xamanSig(charity, decisionStatement(bundle, vendorSig, { escrow_sequence: 42 }));
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: wrongEscrow }).reason, 'receiver_statement_mismatch');

    const strangerConfirm = xamanSig(stranger, decisionStatement(bundle, vendorSig));
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: strangerConfirm }).reason, 'receiver_key_mismatch');
    const strangerVendor = xamanSig(stranger, vendorStatement(bundle));
    assert.equal(gate({ bundle, vendor_signature: strangerVendor, receiver_signature: strangerConfirm }).reason, 'vendor_key_mismatch');

    const good = xamanSig(charity, decisionStatement(bundle, vendorSig));
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: good }, { trust: { trustedReceivers: [] } }).reason, 'receiver_not_trusted');
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: good }, { nowMs: NOW + 2 * 86400_000 }).reason, 'expired');
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: good }, { escrow: { ...escrow, sequence: 99 } }).reason, 'escrow_mismatch');
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: good }, { seen: new Set([vv.podBundleHash(bundle)]) }).reason, 'replayed');
    assert.equal(gate({ bundle, vendor_signature: { ...vendorSig, statement: 'nope' }, receiver_signature: good }).reason, 'malformed_vendor_signature');
    assert.equal(gate({ bundle, vendor_signature: vendorSig, receiver_signature: { ...good, statement: vendorStatement(bundle) } }).reason, 'malformed_receiver_signature');
  });
});

const need = {
  id: NEED, vendorAddress: vendor.classicAddress, vendorDestinationTag: null, destinationTag: 2718281828, destinationTagSource: 'assigned',
  destinationTagAssignedAt: new Date(NOW - 2 * 86400_000).toISOString(), totalDrops: '42000000',
  listingExpiresAt: new Date(NOW + 10 * 86400_000).toISOString(), cancelAfterDays: 21,
  publishedAt: new Date(NOW - 86400_000).toISOString(), createdAt: new Date(NOW - 2 * 86400_000).toISOString(),
};
const facts = (o = {}) => ({
  owner: donor.classicAddress, sequence: 41, destination: vendor.classicAddress, destinationTag: 2718281828,
  amount: '42000000', condition, cancelAfter, finishAfter: null, createTxHash: 'A'.repeat(64), createdAt: new Date(NOW).toISOString(), ...o,
});

describe('escrow must fund the need exactly', () => {
  it('accepts an exact match and names every mismatch', () => {
    const o = { nowMs: NOW };
    assert.equal(d.escrowMismatch(facts(), need, o), null);
    assert.equal(d.escrowMismatch(null, need, o), 'escrow_not_found');
    assert.equal(d.escrowMismatch(facts({ amount: { currency: 'USD', value: '42', issuer: donor.classicAddress } }), need, o), 'escrow_not_xrp');
    assert.equal(d.escrowMismatch(facts({ destination: stranger.classicAddress }), need, o), 'escrow_wrong_vendor');
    assert.equal(d.escrowMismatch(facts({ destinationTag: 7 }), need, o), 'escrow_wrong_destination_tag');
    assert.equal(d.escrowMismatch(facts({ destinationTag: null }), need, o), 'escrow_missing_destination_tag');
    assert.deepEqual(d.matchEscrow(facts(), need, o), { reason: null, method: 'destination_tag' });
    // The need memo is optional; when present it must name this need and be well formed.
    assert.equal(d.escrowMismatch(facts({ needMemo: { needId: NEED } }), need, o), null);
    assert.equal(d.escrowMismatch(facts({ needMemo: { needId: randomUUID() } }), need, o), 'escrow_memo_names_other_need');
    assert.equal(d.escrowMismatch(facts({ needMemo: { invalid: true } }), need, o), 'escrow_need_memo_invalid');
    assert.equal(d.escrowMismatch(facts({ amount: '41999999' }), need, o), 'escrow_amount_mismatch');
    assert.equal(d.escrowMismatch(facts({ condition: null }), need, o), 'escrow_has_no_condition');
    assert.equal(d.escrowMismatch(facts({ condition: 'A0058000810100' }), need, o), 'escrow_invalid_condition');
    assert.equal(d.escrowMismatch(facts({ finishAfter: cancelAfter - 1 }), need, o), 'escrow_has_finish_after');
    assert.equal(d.escrowMismatch(facts({ cancelAfter: null }), need, o), 'escrow_missing_cancel_after');
    // The 15-minute start buffer applies when a vendor starts a new proof, not at linking,
    // so a gift with a short refund window can still be linked and refunded after CancelAfter.
    assert.equal(d.escrowMismatch(facts({ cancelAfter: xrpl.unixTimeToRippleTime(NOW) + d.DELIVERY_START_BUFFER_SECONDS }), need, o), null);
    assert.equal(d.deliveryStartTooClose(xrpl.unixTimeToRippleTime(NOW) - 3600, NOW), true);
    assert.equal(d.deliveryStartTooClose(xrpl.unixTimeToRippleTime(NOW) + d.DELIVERY_START_BUFFER_SECONDS, NOW), true);
    assert.equal(d.escrowMismatch(facts({ owner: vendor.classicAddress }), need, o), 'escrow_owner_is_vendor');
    assert.equal(d.escrowMismatch(facts({ cancelAfter: cancelAfter + 365 * 86400 }), need, o), 'escrow_cancel_after_beyond_terms');
    // An escrow created before the need was published belongs to something else.
    assert.equal(d.escrowMismatch(facts({ createdAt: new Date(NOW - 2 * 86400_000).toISOString() }), need, o), 'escrow_predates_need');
    assert.equal(d.escrowMismatch(facts({ createdAt: new Date(Date.parse(need.publishedAt) - 30_000).toISOString() }), need, o), null, 'close-time rounding');
    assert.equal(d.escrowMismatch(facts({ createdAt: null }), need, o), 'escrow_created_time_unknown');
  });

  it('rejects an escrow whose CancelAfter has passed or is now, and accepts one with 20 seconds left', () => {
    const o = { nowMs: NOW };
    const nowR = xrpl.unixTimeToRippleTime(NOW);
    assert.equal(d.escrowMismatch(facts({ cancelAfter: nowR - 3600 }), need, o), 'escrow_cancel_after_passed');
    assert.equal(d.escrowMismatch(facts({ cancelAfter: nowR }), need, o), 'escrow_cancel_after_passed');
    assert.equal(d.escrowMismatch(facts({ cancelAfter: nowR + 20 }), need, o), null);
    assert.equal(d.escrowMismatch(facts(), need, { nowMs: NaN }), 'escrow_cancel_after_passed');
    assert.equal(d.escrowMismatch(facts(), need, { nowMs: Infinity }), 'escrow_cancel_after_passed');
  });

  it('accepts only canonical uppercase escrow conditions', () => {
    const o = { nowMs: NOW };
    const upper = 'A0258020' + 'ABCDEF01'.repeat(8) + '810120';
    assert.equal(d.escrowMismatch(facts({ condition: upper }), need, o), null);
    assert.equal(d.escrowMismatch(facts({ condition: upper.toLowerCase() }), need, o), 'escrow_invalid_condition');
    assert.equal(d.escrowMismatch(facts({ condition: 'A0258020' + 'a' + upper.slice(9) }), need, o), 'escrow_invalid_condition');
  });

  it('legacy fallback only for a backfilled need and an escrow locked before its tag existed', () => {
    const o = { nowMs: NOW };
    const tagAt = new Date(NOW + 3600_000).toISOString(); // migration 008 ran after the escrow
    const legacy = { ...need, destinationTagSource: 'backfilled', destinationTagAssignedAt: tagAt };
    const untagged = facts({ destinationTag: null });
    assert.deepEqual(d.matchEscrow(untagged, legacy, o), { reason: null, method: 'legacy_pre_tag' });
    assert.equal(d.escrowMismatch(untagged, legacy, { legacyAmbiguous: true, nowMs: NOW }), 'legacy_escrow_ambiguous');
    // Not for a need that was tagged from the start, or an escrow made after the tag existed.
    assert.equal(d.escrowMismatch(untagged, need, o), 'escrow_missing_destination_tag');
    assert.equal(d.escrowMismatch(facts({ destinationTag: null, createdAt: new Date(NOW + 7200_000).toISOString() }), legacy, o), 'escrow_missing_destination_tag');
    // The old vendor tag is what an earlier gift carried.
    const vendorTagged = { ...legacy, destinationTagSource: 'legacy_vendor_tag', vendorDestinationTag: 7 };
    assert.equal(d.matchEscrow(facts({ destinationTag: 7 }), vendorTagged, o).method, 'legacy_pre_tag');
    assert.equal(d.escrowMismatch(untagged, vendorTagged, o), 'escrow_missing_destination_tag');
    // Legacy matches still pass every other check.
    assert.equal(d.escrowMismatch(facts({ destinationTag: null, amount: '1' }), legacy, o), 'escrow_amount_mismatch');
  });

  it('requires an itemized invoice and a proof of delivery', () => {
    assert.equal(d.evidencePolicyReason([]), 'missing_evidence');
    assert.equal(d.evidencePolicyReason([{ kind: 'photo', sha256: sha('p') }]), 'invoice_required');
    assert.equal(d.evidencePolicyReason([{ kind: 'invoice', sha256: sha('i') }, { kind: 'other', sha256: sha('o') }]), 'delivery_evidence_required');
    assert.equal(d.evidencePolicyReason([{ kind: 'invoice', sha256: sha('i') }, { kind: 'carrier_tracking', sha256: sha('t') }]), null);
  });
});

describe('status timeline', () => {
  const stored = { id: randomUUID(), needId: NEED, owner: donor.classicAddress, sequence: 41, condition, destination: vendor.classicAddress,
    amountDrops: '42000000', cancelAfter, status: 'funded', createTxHash: 'B'.repeat(64), linkedAt: new Date(NOW).toISOString() };
  const bundle = makeBundle();
  const proof = (o = {}) => ({ id: randomUUID(), escrowId: stored.id, needId: NEED, status: 'pending', bundle, bundleHash: vv.podBundleHash(bundle),
    receiverAddress: charity.classicAddress, submittedAt: new Date(NOW).toISOString(), expiresAt: bundle.expires_at, ...o });
  const keys = (steps) => steps.map((s) => `${s.key}:${s.state}`);

  it('walks listed -> funded -> delivered -> confirmed -> released with explorer links', () => {
    assert.deepEqual(keys(d.giftTimeline({ need, escrow: null, proof: null, nowMs: NOW })), ['listed:done', 'funded:current', 'delivered:upcoming', 'confirmed:upcoming', 'released:upcoming']);
    const funded = d.giftTimeline({ need, escrow: stored, proof: null, nowMs: NOW });
    assert.deepEqual(keys(funded), ['listed:done', 'funded:done', 'delivered:current', 'confirmed:upcoming', 'released:upcoming', 'refund_window:upcoming']);
    assert.equal(funded[1].explorerUrl, `https://testnet.xrpl.org/transactions/${'B'.repeat(64)}`);
    assert.deepEqual(keys(d.giftTimeline({ need, escrow: stored, proof: proof(), nowMs: NOW })).slice(2, 4), ['delivered:done', 'confirmed:current']);
    const confirmed = d.giftTimeline({ need, escrow: stored, proof: proof({ status: 'confirmed', decidedAt: new Date(NOW).toISOString() }), nowMs: NOW });
    assert.deepEqual(keys(confirmed).slice(3, 5), ['confirmed:done', 'released:current']);
    const released = d.giftTimeline({ need, escrow: { ...stored, status: 'released', closeTxHash: 'C'.repeat(64), releasedWithConfirmedProof: true },
      proof: proof({ status: 'confirmed' }), nowMs: NOW });
    assert.equal(released.at(-1).key, 'released');
    assert.equal(released.at(-1).explorerUrl, `https://testnet.xrpl.org/transactions/${'C'.repeat(64)}`);
    assert.equal(d.needDeliveryStage(need, [{ escrow: { ...stored, status: 'released' }, proof: null }], NOW), 'released');
  });

  it('shows a dispute as paused with the refund window, and a refund with its transaction', () => {
    const disputed = d.giftTimeline({ need, escrow: stored, proof: proof({ status: 'disputed', disputeReason: 'damaged' }), nowMs: NOW });
    assert.deepEqual(keys(disputed).slice(3), ['disputed:blocked', 'released:upcoming', 'refund_window:upcoming']);
    assert.match(disputed[3].note, /Arrived damaged/);
    assert.match(disputed[3].note, /does not decide|will not prepare/);
    const open = d.giftTimeline({ need, escrow: stored, proof: null, nowMs: NOW + 8 * 86400_000 });
    assert.equal(open.at(-1).state, 'current');
    const refunded = d.giftTimeline({ need, escrow: { ...stored, status: 'refunded', closeTxHash: 'D'.repeat(64) }, proof: null, nowMs: NOW });
    assert.deepEqual(keys(refunded).slice(2), ['delivered:skipped', 'confirmed:skipped', 'refunded:done']);
    assert.equal(d.needDeliveryStage(need, [{ escrow: stored, proof: proof({ status: 'disputed' }) }], NOW), 'disputed');
    assert.equal(d.proofStatus(proof(), Date.parse(bundle.expires_at) + 1), 'expired');
  });
});

describe('local release tool (npm run escrow:release)', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { checkPackage, fulfillmentFromEnv } = require('../src/releaseEscrow');
  const custody = require('../src/fulfillmentCustody');

  function pkg() {
    const bundle = makeBundle();
    const vendorSig = signStatement(vendorStatement(bundle), vendor.seed);
    const r = gate({ bundle, vendor_signature: vendorSig, receiver_signature: signStatement(decisionStatement(bundle, vendorSig), charity.seed) });
    return { version: 1, network: 'testnet', unsigned_escrow_finish: r.unsigned_escrow_finish,
      escrow: { owner: donor.classicAddress, sequence: 41, condition, destination: vendor.classicAddress } };
  }

  it('accepts only an unsigned Testnet EscrowFinish with one VeriChar memo and no fulfillment', () => {
    assert.equal(checkPackage(pkg()).TransactionType, 'EscrowFinish');
    const p = pkg();
    assert.throws(() => checkPackage({ ...p, network: 'mainnet' }), /Testnet/);
    assert.throws(() => checkPackage({ ...p, unsigned_escrow_finish: { ...p.unsigned_escrow_finish, Fulfillment: fulfillment } }), /no fulfillment/);
    assert.throws(() => checkPackage({ ...p, unsigned_escrow_finish: { ...p.unsigned_escrow_finish, TxnSignature: 'AB' } }), /unsigned/);
    assert.throws(() => checkPackage({ ...p, escrow: { ...p.escrow, sequence: 42 } }), /disagree/);
    assert.throws(() => checkPackage({ ...p, unsigned_escrow_finish: { ...p.unsigned_escrow_finish, Memos: [] } }), /exactly one/);
  });

  it('recovers the fulfillment from the sealed envelope and two custodian share files', () => {
    const binding = { owner: donor.classicAddress, offerSequence: 41, condition };
    const { envelope, keyShares } = custody.sealAndSplitForCustodians({ fulfillmentHex: fulfillment, ...binding });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-release-'));
    try {
      const files = keyShares.map((share, i) => { const f = path.join(dir, `share-${i}.json`); fs.writeFileSync(f, JSON.stringify(share)); return f; });
      const envFile = path.join(dir, 'envelope.json');
      fs.writeFileSync(envFile, JSON.stringify(envelope));
      const tx = checkPackage(pkg());
      assert.equal(fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: envFile, ESCROW_KEY_SHARE_FILES: files.join(',') }, tx), fulfillment.toUpperCase());
      assert.throws(() => fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: envFile, ESCROW_KEY_SHARE_FILES: files[0] }, tx), /at least 2/);
      assert.throws(() => fulfillmentFromEnv({}, tx), /Set FULFILLMENT/);
      assert.equal(fulfillmentFromEnv({ FULFILLMENT: ` ${fulfillment.toLowerCase()} ` }, tx), fulfillment.toUpperCase());
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
