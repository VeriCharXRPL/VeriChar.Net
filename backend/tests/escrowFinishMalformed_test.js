'use strict';

/**
 * Malformed EscrowFinish crypto-conditions and fulfillments are refused before anything is
 * signed or submitted (prep for the fixCleanup3_5_0 amendment, which tightens how rippled
 * treats malformed Condition/Fulfillment fields). XRPL accepts only PREIMAGE-SHA-256:
 *   Condition   = A0 25 80 20 <sha256(preimage)> 81 01 20
 *   Fulfillment = A0 22 80 20 <32-byte preimage>
 * https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * Also checks the CancelAfter safety buffer in releaseEscrow.releaseFromPackage.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const xrpl = require('xrpl');
const { generateConditionPair, validateFulfillment, isPreimageSha256Condition } = require('../src/condition');
const kitLib = require('../src/releaseKit');
const { releaseFromPackage, CANCEL_AFTER_SAFETY_SECONDS } = require('../src/releaseEscrow');
const { buildAuditMemo } = require('../src/auditMemo');
const { createFakeLedger } = require('./helpers/deliveryApiSuite');
const { createFakeXrplClient } = require('./helpers/fakeXrplClient');

const preimage = Buffer.alloc(32, 7);
const digest = crypto.createHash('sha256').update(preimage).digest('hex').toUpperCase();
const CONDITION = `A0258020${digest}810120`;
const FULFILLMENT = `A0228020${preimage.toString('hex').toUpperCase()}`;

const MALFORMED_CONDITIONS = {
  empty: '',
  odd_length_hex: CONDITION.slice(0, -1),
  not_hex: CONDITION.replace('A0', 'ZZ'),
  truncated_digest: `A0258020${digest.slice(0, 62)}810120`,
  trailing_bytes: `${CONDITION}00`,
  wrong_tag_class: `80258020${digest}810120`,
  other_type_threshold: `A2258020${digest}810120`,
  missing_cost: `A0228020${digest}`,
};
const MALFORMED_FULFILLMENTS = {
  empty: '',
  odd_length_hex: FULFILLMENT.slice(0, -1),
  not_hex: FULFILLMENT.replace('A0', 'GG'),
  wrong_tag_class: `80228020${preimage.toString('hex')}`,
  truncated_preimage: `A0228020${preimage.toString('hex').slice(0, 62)}`,
  trailing_bytes: `${FULFILLMENT}00`,
  wrong_length_prefix: `A0238021${preimage.toString('hex')}00`,
  other_preimage: `A0228020${Buffer.alloc(32, 8).toString('hex')}`,
  condition_in_place_of_fulfillment: CONDITION,
};

describe('malformed EscrowFinish conditions and fulfillments are refused (fixCleanup3_5_0 prep)', () => {
  it('accepts the canonical pair (control)', async () => {
    assert.ok(isPreimageSha256Condition(CONDITION));
    assert.ok(validateFulfillment(FULFILLMENT, CONDITION));
    assert.ok(await kitLib.fulfillmentMatchesCondition(FULFILLMENT, CONDITION));
    const fresh = generateConditionPair();
    assert.ok(validateFulfillment(fresh.fulfillment, fresh.condition));
  });

  for (const [name, bad] of Object.entries(MALFORMED_CONDITIONS)) {
    it(`refuses condition: ${name}`, async () => {
      assert.equal(isPreimageSha256Condition(bad), false);
      assert.equal(validateFulfillment(FULFILLMENT, bad), false);
      assert.equal(await kitLib.fulfillmentMatchesCondition(FULFILLMENT, bad).catch(() => false), false);
    });
  }

  for (const [name, bad] of Object.entries(MALFORMED_FULFILLMENTS)) {
    it(`refuses fulfillment: ${name}`, async () => {
      assert.equal(validateFulfillment(bad, CONDITION), false);
      assert.equal(await kitLib.fulfillmentMatchesCondition(bad, CONDITION).catch(() => false), false);
    });
  }

  function setup({ closeOffset }) {
    const ledger = createFakeLedger();
    const donor = xrpl.Wallet.generate();
    const vendor = xrpl.Wallet.generate();
    const now = xrpl.unixTimeToRippleTime(Date.now());
    const cancelAfter = now + 3600;
    ledger.add({ owner: donor.classicAddress, sequence: 9, destination: vendor.classicAddress, destinationTag: 77, amount: '5000000', condition: CONDITION, cancelAfter });
    const client = createFakeXrplClient(ledger, { closeTime: () => cancelAfter + closeOffset });
    const memo = buildAuditMemo({ event: 'vendor-pod-verified', data: { bundle: 'x' }, codeHash: 'c'.repeat(40) });
    const releasePackage = {
      version: 1, network: 'testnet', need_id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90',
      escrow: { owner: donor.classicAddress, sequence: 9, condition: CONDITION, destination: vendor.classicAddress, destination_tag: 77, amount_drops: '5000000', cancel_after: cancelAfter },
      unsigned_escrow_finish: { TransactionType: 'EscrowFinish', Owner: donor.classicAddress, OfferSequence: 9, Condition: CONDITION, Memos: [memo] },
    };
    return { client, vendor, releasePackage };
  }

  it('a well-formed condition with a different cost (preimage length) never matches a 32-byte fulfillment', async () => {
    // Cost 0x21 is a valid encoding for a 33-byte preimage, so the generic shape check
    // accepts it; the donor flow's CONDITION_RE (cost exactly 0x20) and the fulfillment
    // check both refuse it, so no EscrowFinish is ever built for it.
    const otherCost = `A0258020${digest}810121`;
    assert.equal(kitLib.CONDITION_RE.test(otherCost), false);
    assert.equal(validateFulfillment(FULFILLMENT, otherCost), false);
    assert.equal(await kitLib.fulfillmentMatchesCondition(FULFILLMENT, otherCost).catch(() => false), false);
  });

  it('releaseFromPackage refuses every malformed fulfillment before signing or submitting', async () => {
    const { client, vendor, releasePackage } = setup({ closeOffset: -3000 });
    for (const bad of Object.values(MALFORMED_FULFILLMENTS)) {
      await assert.rejects(releaseFromPackage({ client, wallet: vendor, releasePackage: structuredClone(releasePackage), fulfillment: bad }), /fulfillment does not match the condition/);
    }
    assert.equal(client.submitted.length, 0, 'nothing was submitted, so no fee was burned');
  });

  it(`does not submit within ${CANCEL_AFTER_SAFETY_SECONDS} s of CancelAfter (no tecNO_PERMISSION race), and does before that`, async () => {
    assert.equal(CANCEL_AFTER_SAFETY_SECONDS, 300);
    const near = setup({ closeOffset: -(CANCEL_AFTER_SAFETY_SECONDS - 10) });
    await assert.rejects(releaseFromPackage({ client: near.client, wallet: near.vendor, releasePackage: near.releasePackage, fulfillment: FULFILLMENT }), /refund window opens within 300 seconds/);
    assert.equal(near.client.submitted.length, 0);
    const safe = setup({ closeOffset: -(CANCEL_AFTER_SAFETY_SECONDS + 60) });
    const out = await releaseFromPackage({ client: safe.client, wallet: safe.vendor, releasePackage: safe.releasePackage, fulfillment: FULFILLMENT });
    assert.equal(out.result, 'tesSUCCESS');
    assert.equal(safe.client.submitted.length, 1);
  });
});
