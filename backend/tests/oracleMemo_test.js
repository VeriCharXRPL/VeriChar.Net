'use strict';

/** Oracle audit memos, schema v2, next to the unchanged schema v1. */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, createHash } = require('node:crypto');
const xrpl = require('xrpl');
const om = require('../src/oracleMemo');
const am = require('../src/auditMemo');
const { loadRuleBook } = require('../src/oracleRuleBook');

const sha = (t) => createHash('sha256').update(t).digest('hex');
const RB = loadRuleBook('1.0.0');
const CODE = 'a'.repeat(40);
const owner = xrpl.Wallet.generate().classicAddress;
const party = xrpl.Wallet.generate().classicAddress;
const common = { rules: '1.0.0', rulesHash: RB.rulesHash, code: CODE };
const gift = { tag: 4100123, need: randomUUID(), escrow: owner + ':4242', bundle: sha('bundle') };
const INPUTS = {
  'oracle-rules': { ...common },
  'oracle-key': { ...common, role: 'vendor', addr: party, keyFp: sha('key'), stmt: sha('stmt') },
  'oracle-proof': { ...common, ...gift, stmt: sha('stmt') },
  'oracle-check': { ...common, ...gift, result: 'fail', report: sha('report') },
  'oracle-decision': { ...common, ...gift, decision: 'dispute', reason: 'not_as_invoiced', stmt: sha('stmt') },
  'oracle-release': { ...common, ...gift, report: sha('report'), decision: sha('confirm stmt') },
  'oracle-refund': { ...common, ...gift, bundle: undefined, cause: 'no_proof' },
};
delete INPUTS['oracle-refund'].bundle;
const build = (event, o = {}) => om.buildOracleMemo({ event, ...INPUTS[event], ...o });

describe('schema v2 memos', () => {
  it('covers the seven oracle events of the design', () => {
    assert.deepEqual(om.EVENTS_V2, ['oracle-rules', 'oracle-key', 'oracle-proof', 'oracle-check', 'oracle-decision', 'oracle-release', 'oracle-refund']);
  });

  for (const event of Object.keys(INPUTS)) {
    it(event + ' round-trips as canonical, hash-only JSON under 1 KB', () => {
      const memo = build(event);
      assert.equal(am.hexDecodeUtf8(memo.Memo.MemoType), 'verichar/' + event);
      assert.equal(am.hexDecodeUtf8(memo.Memo.MemoFormat), 'application/json');
      const d = om.decodeOracleMemo(memo);
      assert.equal(d.schema, 2);
      assert.equal(d.payload.v, 2);
      assert.equal(d.payload.event, event);
      assert.equal(d.memoData, am.canonicalize(d.payload));
      const size = am.serializedMemosSize([memo]);
      assert.ok(size <= 1024, String(size));
      assert.ok(size <= om.worstCaseMemoSizes()[event]);
    });
  }

  it('names the gift tag in every gift memo, so the tag is the search key', () => {
    for (const event of ['oracle-proof', 'oracle-check', 'oracle-decision', 'oracle-release', 'oracle-refund']) {
      assert.equal(om.decodeOracleMemo(build(event)).payload.tag, gift.tag, event);
    }
  });

  it('stays under 1 KB at the longest possible value of every field (measured with xrpl.encode)', () => {
    const sizes = om.assertWorstCaseMemoSizes();
    assert.deepEqual(Object.keys(sizes), om.EVENTS_V2);
    for (const [event, size] of Object.entries(sizes)) assert.ok(size > 200 && size <= 1024, event + ' ' + size);
    assert.equal(om.LONGEST_VALUES.escrow.length, 35 + 1 + 10);
    assert.equal(om.LONGEST_VALUES.tag, 4294967295);
  });

  it('refuses missing, extra, and secret fields', () => {
    assert.throws(() => build('oracle-proof', { stmt: undefined }), /invalid v2 field stmt/);
    assert.throws(() => build('oracle-proof', { extra: 1 }), /unexpected memo fields/);
    assert.throws(() => build('oracle-proof', { fulfillment: 'A0' }), /unexpected memo fields/);
    assert.throws(() => om.buildOracleMemo({ event: 'escrow-finish', ...common }), /unsupported v2 event/);
  });

  it('checks every field type', () => {
    const cases = [
      ['oracle-proof', { tag: 4294967296 }], ['oracle-proof', { tag: -1 }], ['oracle-proof', { tag: 1.5 }], ['oracle-proof', { tag: '12' }],
      ['oracle-proof', { need: 'nope' }], ['oracle-proof', { escrow: owner }], ['oracle-proof', { escrow: owner + ':0' }],
      ['oracle-proof', { escrow: 'rBadAddressxxxxxxxxxxxxxxxx:1' }], ['oracle-proof', { bundle: 'AB' }],
      ['oracle-check', { result: 'maybe' }], ['oracle-key', { role: 'donor' }], ['oracle-key', { addr: 'rNope' }],
      ['oracle-refund', { cause: 'boredom' }], ['oracle-rules', { rules: '1.0' }], ['oracle-rules', { rulesHash: 'x' }],
      ['oracle-rules', { code: 'abc' }],
    ];
    for (const [event, o] of cases) assert.throws(() => build(event, o), om.OracleMemoError, event + ' ' + JSON.stringify(o));
  });

  it('keeps decisions consistent: confirm has reason none, dispute has a reason, release names a statement hash', () => {
    assert.doesNotThrow(() => build('oracle-decision', { decision: 'confirm', reason: 'none' }));
    assert.throws(() => build('oracle-decision', { decision: 'confirm', reason: 'damaged' }), /reason none/);
    assert.throws(() => build('oracle-decision', { decision: 'dispute', reason: 'none' }), /needs a reason/);
    assert.throws(() => build('oracle-decision', { decision: 'maybe' }), /confirm or dispute/);
    assert.throws(() => build('oracle-release', { decision: 'confirm' }), /SHA-256/);
  });

  it('lower-cases the code commit', () => {
    assert.equal(om.decodeOracleMemo(build('oracle-rules', { code: 'A'.repeat(40) })).payload.code, 'a'.repeat(40));
  });

  it('refuses non-canonical MemoData and a MemoType that does not match the event', () => {
    const p = om.decodeOracleMemo(build('oracle-rules')).payload;
    const spaced = { Memo: { MemoType: am.hexEncodeUtf8('verichar/oracle-rules'), MemoFormat: am.hexEncodeUtf8('application/json'), MemoData: am.hexEncodeUtf8(JSON.stringify(p, null, 1)) } };
    assert.throws(() => om.decodeOracleMemo(spaced), /canonical/);
    const wrongType = { Memo: { ...build('oracle-rules').Memo, MemoType: am.hexEncodeUtf8('verichar/oracle-key') } };
    assert.throws(() => om.decodeOracleMemo(wrongType), /does not match/);
  });
});

describe('schema v1 keeps working next to v2', () => {
  const v1 = am.buildAuditMemo({ event: 'escrow-create', data: { a: 1 }, codeHash: CODE });

  it('v1 memos still build and decode exactly as before', () => {
    const d = am.decodeAuditMemo(v1);
    assert.deepEqual(Object.keys(d.payload).sort(), ['codeHash', 'dataHash', 'event', 'v']);
    assert.equal(d.payload.v, 1);
    assert.equal(d.payload.dataHash, am.hashCanonical({ a: 1 }));
    assert.equal(am.SCHEMA_VERSION, 1);
  });

  it('the v1 decoder rejects every v2 memo', () => {
    for (const event of Object.keys(INPUTS)) assert.throws(() => am.decodeAuditMemo(build(event)), /not a valid VeriChar audit payload/);
  });

  it('the v2 decoder rejects v1, and decodeAnyAuditMemo accepts both', () => {
    assert.throws(() => om.decodeOracleMemo(v1), /not a schema v2 payload/);
    assert.equal(om.decodeAnyAuditMemo(v1).schema, 1);
    assert.equal(om.decodeAnyAuditMemo(v1).payload.event, 'escrow-create');
    assert.equal(om.decodeAnyAuditMemo(build('oracle-check')).schema, 2);
  });

  it('finds exactly one VeriChar memo of either schema among other memos', () => {
    const other = { Memo: { MemoType: am.hexEncodeUtf8('example/other'), MemoData: 'AB' } };
    assert.equal(om.findAnyVeriCharMemo([other, build('oracle-proof')]).payload.event, 'oracle-proof');
    assert.equal(om.findAnyVeriCharMemo([other, v1]).schema, 1);
    assert.throws(() => om.findAnyVeriCharMemo([v1, build('oracle-proof')]), /exactly one/);
    assert.throws(() => om.findAnyVeriCharMemo([]), /no Memos/);
  });

  it('verifyOracleMemo compares fields and flags a v1 memo', () => {
    const memo = build('oracle-check');
    assert.equal(om.verifyOracleMemo(memo, { tag: gift.tag, result: 'fail' }).valid, true);
    assert.deepEqual(om.verifyOracleMemo(memo, { result: 'pass' }).reasons, ['result mismatch']);
    assert.ok(om.verifyOracleMemo(v1).reasons.includes('not_schema_v2'));
  });
});

describe('anchor transactions', () => {
  it('builds an unsigned no-op AccountSet carrying one oracle memo', () => {
    const tx = om.buildOracleAnchorTx({ account: owner, memo: build('oracle-rules') });
    assert.deepEqual(Object.keys(tx).sort(), ['Account', 'Memos', 'TransactionType']);
    assert.equal(tx.TransactionType, 'AccountSet');
    assert.equal(tx.Memos.length, 1);
    assert.ok(xrpl.encode({ ...tx, Fee: '12', Sequence: 1, SigningPubKey: '' }).length > 0);
  });

  it('refuses events that ride on escrow transactions, and AccountSets that change settings', () => {
    assert.throws(() => om.buildOracleAnchorTx({ account: owner, memo: build('oracle-release') }), /does not ride on AccountSet/);
    assert.throws(() => om.buildOracleAnchorTx({ account: 'rNope', memo: build('oracle-rules') }), /classic address/);
    assert.throws(() => om.assertNoOpAccountSet({ TransactionType: 'AccountSet', SetFlag: 1 }), /SetFlag/);
    assert.throws(() => om.assertNoOpAccountSet({ TransactionType: 'AccountSet', Domain: 'AB' }), /Domain/);
    assert.throws(() => om.assertNoOpAccountSet({ TransactionType: 'AccountSet', Flags: 65536 }), /Flags/);
  });
});

describe('fetchAndVerifyOracleMemo (stubbed ledger)', () => {
  const memo = build('oracle-rules');
  const HASH = 'C'.repeat(64);
  const fake = (result) => ({ request: async () => ({ result: { hash: HASH, ...result } }) });
  const tx = { TransactionType: 'AccountSet', Account: owner, Memos: [memo] };

  it('is valid only for a validated, successful, no-op AccountSet', async () => {
    const ok = await om.fetchAndVerifyOracleMemo(fake({ validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: tx }), HASH, { rulesHash: RB.rulesHash });
    assert.equal(ok.valid, true);
    assert.equal(ok.account, owner);
    const pending = await om.fetchAndVerifyOracleMemo(fake({ validated: false, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: tx }), HASH);
    assert.ok(pending.reasons.includes('transaction_not_validated'));
    const failed = await om.fetchAndVerifyOracleMemo(fake({ validated: true, meta: { TransactionResult: 'tecNO_PERMISSION' }, tx_json: tx }), HASH);
    assert.ok(failed.reasons.includes('transaction_not_successful'));
    const flagged = await om.fetchAndVerifyOracleMemo(fake({ validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: { ...tx, SetFlag: 8 } }), HASH);
    assert.ok(flagged.reasons.includes('anchor_changes_account_settings'));
    const wrong = await om.fetchAndVerifyOracleMemo(fake({ validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: { ...tx, TransactionType: 'Payment' } }), HASH);
    assert.ok(wrong.reasons.includes('wrong_transaction_type'));
  });

  it('refuses a malformed hash', async () => {
    await assert.rejects(() => om.fetchAndVerifyOracleMemo(fake({}), 'xyz'), /hash is required/);
  });
});
