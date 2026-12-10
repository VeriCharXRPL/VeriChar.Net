'use strict';

/** Unsigned donor transactions: EscrowCreate for a need, Xaman sign request, refund package. */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const gifts = require('../src/donorGifts');
const { generateConditionPair } = require('../src/condition');
const { readNeedMemo } = require('../src/needMemo');

const VENDOR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const DONOR = xrpl.Wallet.generate().classicAddress;
const NOW = Date.parse('2026-12-10T18:00:00Z');
const need = {
  id: '3f0c1d2e-4b5a-4c6d-8e7f-9a0b1c2d3e4f', vendorAddress: VENDOR, destinationTag: 3141592653, totalDrops: '30000000', cancelAfterDays: 21,
};
const { condition } = generateConditionPair();

describe('donor EscrowCreate', () => {
  it('pays only the vendor, carries the gift tag and need memo, and is unsigned', () => {
    const tx = gifts.buildDonorEscrowCreate({ need, condition, account: DONOR, nowMs: NOW, lastLedgerSequence: 12345 });
    assert.deepEqual(Object.keys(tx).sort(), ['Account', 'Amount', 'CancelAfter', 'Condition', 'Destination', 'DestinationTag', 'LastLedgerSequence', 'Memos', 'TransactionType']);
    assert.equal(tx.Destination, VENDOR);
    assert.equal(tx.DestinationTag, 3141592653);
    assert.equal(tx.CancelAfter, xrpl.unixTimeToRippleTime(NOW) + 21 * 86400);
    assert.equal(tx.FinishAfter, undefined, 'released by the condition, not by time');
    assert.deepEqual(readNeedMemo(tx.Memos), { needId: need.id });
    const noAccount = gifts.buildDonorEscrowCreate({ need, condition, nowMs: NOW });
    assert.equal(noAccount.Account, undefined);
    assert.equal(noAccount.LastLedgerSequence, undefined);
  });

  it('refuses to build anything that could not match the need', () => {
    assert.throws(() => gifts.buildDonorEscrowCreate({ need: { ...need, destinationTag: null }, condition }), /destination tag/);
    assert.throws(() => gifts.buildDonorEscrowCreate({ need: { ...need, destinationTag: 0 }, condition }), /destination tag/);
    assert.throws(() => gifts.buildDonorEscrowCreate({ need, condition: 'A0' }), /PREIMAGE/);
    assert.throws(() => gifts.buildDonorEscrowCreate({ need, condition, account: VENDOR }), /donor account/);
    assert.throws(() => gifts.buildDonorEscrowCreate({ need, condition, lastLedgerSequence: 0 }), /LastLedgerSequence/);
  });
});

describe('Xaman sign request body', () => {
  it('asks Xaman to submit on Testnet only and says VeriChar signs nothing', () => {
    const tx = gifts.buildDonorEscrowCreate({ need, condition, nowMs: NOW });
    const body = gifts.xamanTxPayloadBody(tx, { returnUrl: 'https://verichar.net/donate?gift=1', instruction: 'Give', kind: 'donor_escrow_create' });
    assert.equal(body.options.submit, true);
    assert.equal(body.options.force_network, 'TESTNET');
    assert.equal(body.options.expire, gifts.XAMAN_EXPIRE_MINUTES);
    assert.deepEqual(body.options.return_url, { app: 'https://verichar.net/donate?gift=1', web: 'https://verichar.net/donate?gift=1' });
    assert.deepEqual(body.custom_meta.blob.verichar, { network: 'testnet', kind: 'donor_escrow_create', signed_by_verichar: false, custody: 'none' });
  });
});

describe('refund package', () => {
  const escrow = { owner: DONOR, sequence: 77, cancelAfter: xrpl.unixTimeToRippleTime(NOW) + 3600, status: 'funded' };
  it('is offered only after CancelAfter, for a still-funded gift, and returns XRP to the donor', () => {
    const early = gifts.refundPackage(escrow, NOW);
    assert.equal(early.available, false);
    assert.equal(early.unsigned_escrow_cancel, undefined);
    assert.equal(early.refund_window_opens_at, new Date(NOW + 3600_000).toISOString());
    const late = gifts.refundPackage(escrow, NOW + 3601_000);
    assert.equal(late.available, true);
    assert.deepEqual(late.unsigned_escrow_cancel, { TransactionType: 'EscrowCancel', Account: DONOR, Owner: DONOR, OfferSequence: 77 });
    assert.equal(late.signing, 'not_signed_by_verichar');
    assert.equal(gifts.refundPackage({ ...escrow, status: 'released' }, NOW + 3601_000).available, false);
  });
});

describe('condition upload validation', () => {
  const ok = [generateConditionPair().condition, generateConditionPair().condition];
  it('accepts public conditions only', () => {
    assert.deepEqual(gifts.validateConditionUpload({ batchId: 'b-1', conditions: ok.map((c) => c.toLowerCase()) }), { batchId: 'b-1', conditions: ok });
    assert.equal(gifts.validateConditionUpload({ batchId: 'b 1', conditions: ok }).error, 'invalid_batch_id');
    assert.equal(gifts.validateConditionUpload({ batchId: 'b', conditions: [] }).error, 'invalid_conditions');
    assert.equal(gifts.validateConditionUpload({ batchId: 'b', conditions: [ok[0], ok[0]] }).error, 'duplicate_condition');
    assert.equal(gifts.validateConditionUpload({ batchId: 'b', conditions: [generateConditionPair().fulfillment] }).error, 'invalid_condition');
    assert.equal(gifts.validateConditionUpload({ batchId: 'b', conditions: ok, extra: 1 }).error, 'unknown_field');
    assert.equal(gifts.validateConditionUpload({ batchId: 'b', conditions: Array(501).fill(ok[0]) }).error, 'invalid_conditions');
  });
  it('links explorer pages on Testnet', () => {
    assert.equal(gifts.explorerTx('AB'), 'https://testnet.xrpl.org/transactions/AB');
    assert.equal(gifts.explorerTx(null), null);
  });
});
