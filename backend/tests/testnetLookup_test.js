'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { attachAuditMemo } = require('../src/auditMemo');
const { fetchValidatedAuditMemo, fetchValidatedTx } = require('./helpers/testnetLookup');

const codeHash = 'c'.repeat(40);
const data = { owner: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', offerSequence: 3 };
const tx = attachAuditMemo(
  { TransactionType: 'EscrowCancel', Account: data.owner, Owner: data.owner, OfferSequence: 3 },
  { codeHash, data }, 'escrow-cancel',
);
const hash = 'D'.repeat(64);
const expected = { event: 'escrow-cancel', codeHash, data };
const response = (validated) => ({ result: { hash, validated, tx_json: { ...tx } } });
const notFound = () => Object.assign(new Error('Transaction not found.'), { data: { error: 'txnNotFound' } });

function setup(t, sequence) {
  let now = 0;
  let calls = 0;
  t.mock.method(Date, 'now', () => now);
  t.mock.method(global, 'setTimeout', (fn, ms) => {
    now += ms;
    queueMicrotask(fn);
    return 0;
  });
  const client = {
    async request() {
      const item = sequence[Math.min(calls, sequence.length - 1)];
      calls += 1;
      if (item instanceof Error) throw item;
      return item;
    },
  };
  return { client, calls: () => calls, elapsed: () => now };
}

test('retries txnNotFound and unvalidated audit memo lookups until validated', async (t) => {
  const s = setup(t, [notFound(), response(false), response(undefined), response(true)]);
  const result = await fetchValidatedAuditMemo(s.client, hash, expected);
  assert.equal(result.validated, true);
  assert.equal(result.valid, true);
  assert.equal(s.calls(), 4);
});

test('fails immediately on a validated memo mismatch', async (t) => {
  const s = setup(t, [response(true)]);
  await assert.rejects(fetchValidatedAuditMemo(s.client, hash, { ...expected, data: { owner: 'other' } }));
  assert.equal(s.calls(), 1);
});

test('does not retry unrelated lookup errors', async (t) => {
  const error = new Error('network failure');
  const s = setup(t, [error]);
  await assert.rejects(fetchValidatedAuditMemo(s.client, hash, expected), (err) => err === error);
  assert.equal(s.calls(), 1);
});

test('fails closed after 45 seconds when the transaction remains unvalidated', async (t) => {
  const s = setup(t, [response(false)]);
  await assert.rejects(fetchValidatedAuditMemo(s.client, hash, expected), /not validated/);
  assert.equal(s.elapsed(), 45000);
});

test('fails closed after 45 seconds when the transaction remains missing', async (t) => {
  const error = notFound();
  const s = setup(t, [error]);
  await assert.rejects(fetchValidatedTx(s.client, { command: 'tx', transaction: hash }), (err) => err === error);
  assert.equal(s.elapsed(), 45000);
});

test('retries direct tx lookups and returns only a validated response', async (t) => {
  const s = setup(t, [notFound(), response(false), response(true)]);
  const result = await fetchValidatedTx(s.client, { command: 'tx', transaction: hash });
  assert.equal(result.result.validated, true);
  assert.equal(s.calls(), 3);
});
