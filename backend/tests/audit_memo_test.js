'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  SCHEMA_VERSION,
  MEMO_FORMAT,
  MEMO_TYPE_PREFIX,
  MAX_MEMOS_SERIALIZED_BYTES,
  ALLOWED_EVENTS,
  canonicalize,
  hashCanonical,
  hexEncodeUtf8,
  hexDecodeUtf8,
  serializedMemosSize,
  assertMemosSizeLimit,
  buildAuditMemo,
  attachAuditMemo,
  decodeAuditMemo,
  findVeriCharMemo,
  extractMemos,
  extractTxHash,
  verifyAuditMemo,
  isUrlAllowed,
} = require('../src/auditMemo');
const CODE_HASH = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const SAMPLE_DATA = { amountDrops: '100000', destination: 'rVendorPathForHashOnly' };

describe('canonicalize and hashCanonical', () => {
  it('sorts object keys so hash is independent of insertion order', () => {
    const left = canonicalize({ b: 1, a: { d: 4, c: 3 } });
    const right = canonicalize({ a: { c: 3, d: 4 }, b: 1 });
    assert.equal(left, '{"a":{"c":3,"d":4},"b":1}');
    assert.equal(left, right);
    assert.equal(hashCanonical({ b: 1, a: 2 }), hashCanonical({ a: 2, b: 1 }));
    assert.match(hashCanonical(SAMPLE_DATA), /^[a-f0-9]{64}$/);
  });

  it('rejects values that are not canonical JSON', () => {
    assert.throws(() => canonicalize(undefined), /undefined/);
    assert.throws(() => canonicalize(10n), /bigint/);
    assert.throws(() => canonicalize(Number.NaN), /non-finite/);
    assert.throws(() => canonicalize({ x: undefined }), /undefined/);
    assert.throws(() => canonicalize(new Date()), /plain objects/);
  });
});

describe('hex encoding (xrpl.js / xrpl.org examples)', () => {
  it('matches the MemoType and MemoData example on xrpl.org common-fields', () => {
    // https://xrpl.org/docs/references/protocol/transactions/common-fields
    assert.equal(
      hexEncodeUtf8('http://example.com/memo/generic'),
      '687474703A2F2F6578616D706C652E636F6D2F6D656D6F2F67656E65726963'
    );
    assert.equal(hexEncodeUtf8('rent'), '72656E74');
    assert.equal(
      hexDecodeUtf8('687474703a2f2f6578616d706c652e636f6d2f6d656d6f2f67656e65726963'),
      'http://example.com/memo/generic'
    );
    assert.equal(hexDecodeUtf8('72656e74'), 'rent');
    assert.equal(hexDecodeUtf8(hexEncodeUtf8('application/json')), 'application/json');
  });
});

describe('URL-allowed MemoType / MemoFormat characters', () => {
  it('accepts verichar event types and application/json', () => {
    for (const event of ALLOWED_EVENTS) {
      assert.equal(isUrlAllowed(`${MEMO_TYPE_PREFIX}${event}`), true);
    }
    assert.equal(isUrlAllowed(MEMO_FORMAT), true);
  });

  it('rejects characters xrpl.org disallows in MemoType and MemoFormat', () => {
    assert.equal(isUrlAllowed('ONE<INFINITY'), false);
    assert.equal(isUrlAllowed('NoBraces{}InURL'), false);
    assert.equal(isUrlAllowed('space here'), false);
  });
});

describe('buildAuditMemo', () => {
  it('writes only hashed fields, hex-encoded per xrpl.org', () => {
    const memo = buildAuditMemo({
      event: 'escrow-create',
      data: SAMPLE_DATA,
      codeHash: CODE_HASH,
    });
    assert.deepEqual(Object.keys(memo), ['Memo']);
    assert.deepEqual(Object.keys(memo.Memo).sort(), ['MemoData', 'MemoFormat', 'MemoType']);
    assert.equal(hexDecodeUtf8(memo.Memo.MemoType), 'verichar/escrow-create');
    assert.equal(hexDecodeUtf8(memo.Memo.MemoFormat), 'application/json');

    const payload = JSON.parse(hexDecodeUtf8(memo.Memo.MemoData));
    assert.deepEqual(payload, {
      codeHash: CODE_HASH,
      dataHash: hashCanonical(SAMPLE_DATA),
      event: 'escrow-create',
      v: SCHEMA_VERSION,
    });
    assert.equal(JSON.stringify(payload).includes('rVendorPathForHashOnly'), false);
    assert.equal(Object.hasOwn(payload, 'data'), false);
  });

  it('normalizes uppercase code hashes and rejects secrets and bad events', () => {
    const memo = buildAuditMemo({
      event: 'proof',
      data: { invoiceSha256: hashCanonical({ invoice: 1 }) },
      codeHash: CODE_HASH.toUpperCase(),
    });
    const decoded = decodeAuditMemo(memo);
    assert.equal(decoded.payload.codeHash, CODE_HASH);

    assert.throws(
      () => buildAuditMemo({ event: 'escrow-finish', data: { fulfillment: 'SECRET' }, codeHash: CODE_HASH }),
      /secret field/
    );
    assert.throws(
      () => buildAuditMemo({ event: 'not-an-event', data: SAMPLE_DATA, codeHash: CODE_HASH }),
      /unsupported audit event/
    );
    assert.throws(
      () => buildAuditMemo({ event: 'page', data: SAMPLE_DATA, codeHash: 'short' }),
      /codeHash/
    );
  });

  it('round-trips through decode and verify', () => {
    const memo = buildAuditMemo({
      event: 'verification',
      data: { einHash: hashCanonical({ ein: 'off-chain' }) },
      codeHash: CODE_HASH,
    });
    const verified = verifyAuditMemo(memo, {
      event: 'verification',
      data: { einHash: hashCanonical({ ein: 'off-chain' }) },
      codeHash: CODE_HASH,
    });
    assert.equal(verified.valid, true);
    assert.deepEqual(verified.reasons, []);

    const mismatch = verifyAuditMemo(memo, { data: { einHash: 'wrong' }, codeHash: CODE_HASH });
    assert.equal(mismatch.valid, false);
    assert.ok(mismatch.reasons.includes('dataHash mismatch'));
  });
});

describe('attachAuditMemo backward compatibility and size limit', () => {
  it('leaves a transaction unchanged when audit is omitted', () => {
    const tx = { TransactionType: 'EscrowCreate', Account: 'rExample' };
    assert.deepEqual(attachAuditMemo(tx, undefined, 'escrow-create'), tx);
    assert.deepEqual(attachAuditMemo(tx, null, 'escrow-create'), tx);
    assert.equal(Object.hasOwn(attachAuditMemo(tx, undefined, 'escrow-create'), 'Memos'), false);
  });

  it('attaches one memo when audit is provided', () => {
    const tx = attachAuditMemo(
      { TransactionType: 'EscrowCreate', Account: 'rExample' },
      { codeHash: CODE_HASH, data: SAMPLE_DATA },
      'escrow-create'
    );
    assert.equal(tx.Memos.length, 1);
    const verified = verifyAuditMemo(tx.Memos, {
      event: 'escrow-create',
      data: SAMPLE_DATA,
      codeHash: CODE_HASH,
    });
    assert.equal(verified.valid, true);
    assert.ok(serializedMemosSize(tx.Memos) <= MAX_MEMOS_SERIALIZED_BYTES);
    assert.equal(assertMemosSizeLimit(tx.Memos) > 0, true);
  });

  it('enforces the 1 KB serialized Memos limit from xrpl.org', () => {
    const oversized = [
      {
        Memo: {
          MemoType: xrpl.convertStringToHex('verichar/proof'),
          MemoFormat: xrpl.convertStringToHex('application/json'),
          MemoData: xrpl.convertStringToHex('x'.repeat(1200)),
        },
      },
    ];
    assert.ok(serializedMemosSize(oversized) > MAX_MEMOS_SERIALIZED_BYTES);
    assert.throws(() => assertMemosSizeLimit(oversized), /1 KB/);
  });
});

describe('extract helpers', () => {
  it('reads Memos and hashes from submitAndWait and tx-command shapes', () => {
    const memos = [
      buildAuditMemo({ event: 'page', data: { pageId: 'p1' }, codeHash: CODE_HASH }),
    ];
    assert.deepEqual(extractMemos({ tx_json: { Memos: memos } }), memos);
    assert.deepEqual(extractMemos({ result: { tx_json: { Memos: memos } } }), memos);
    assert.equal(extractTxHash({ hash: 'AB' }), 'AB');
    assert.equal(extractTxHash({ result: { hash: 'CD' } }), 'CD');
    assert.equal(findVeriCharMemo(memos).payload.event, 'page');
  });
});

describe('fetchAndVerifyAuditMemo fails closed on unvalidated results (X-8)', () => {
  const { fetchAndVerifyAuditMemo, attachAuditMemo: attach } = require('../src/auditMemo');
  const codeHash = 'c'.repeat(40);
  const data = { owner: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', offerSequence: 3 };
  const tx = attach({ TransactionType: 'EscrowCancel', Account: data.owner, Owner: data.owner, OfferSequence: 3 },
    { codeHash, data }, 'escrow-cancel');
  const mockClient = (validated) => ({
    async request(req) {
      assert.equal(req.command, 'tx');
      return { result: { hash: 'D'.repeat(64), validated, tx_json: { ...tx } } };
    },
  });

  it('is valid only when the ledger result is validated', async () => {
    const ok = await fetchAndVerifyAuditMemo(mockClient(true), 'D'.repeat(64), { event: 'escrow-cancel', codeHash, data });
    assert.equal(ok.validated, true);
    assert.equal(ok.valid, true, JSON.stringify(ok.reasons));
  });

  it('rejects a matching memo that is not yet validated', async () => {
    const pending = await fetchAndVerifyAuditMemo(mockClient(false), 'D'.repeat(64), { event: 'escrow-cancel', codeHash, data });
    assert.equal(pending.validated, false);
    assert.equal(pending.valid, false);
    assert.ok(pending.reasons.includes('transaction_not_validated'));

    const missing = await fetchAndVerifyAuditMemo(mockClient(undefined), 'D'.repeat(64), { event: 'escrow-cancel', codeHash, data });
    assert.equal(missing.valid, false);
  });
});
