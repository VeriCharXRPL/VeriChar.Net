'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  ANALYTICS_SCHEMA, CSV_COLUMNS, ProofBundleError, buildProofBundle, getAnalyticsSchema,
} = require('../src/enterpriseAnalytics');

const corp = xrpl.Wallet.generate().address;
const charity = xrpl.Wallet.generate().address;
const vendor = xrpl.Wallet.generate().address;
const issuer = xrpl.Wallet.generate().address;
const h = (c) => c.repeat(64);
const H = (c) => c.toUpperCase().repeat(64);

const line = (o = {}) => ({
  line_ref: 'grant-001',
  program: 'grant',
  need_hash: h('a'),
  charity_account: charity,
  vendor_account: vendor,
  vendor_tier: 'proof_of_delivery',
  amount: { currency: 'XRP', drops: '20000000' },
  escrow: { owner: corp, sequence: 10, create_tx: H('1'), finish_tx: H('2') },
  audit_memos: [{ event: 'verichar/escrow-create', data_hash: h('b') }, { event: 'verichar/vendor-pod-verified', data_hash: h('c') }],
  ...o,
});
const input = (lines, o = {}) => ({ organization_ref: 'acme-csr', period: { from: '2026-01-01', to: '2026-12-31' }, lines, ...o });

describe('enterprise analytics schema', () => {
  it('is frozen, Testnet-only, and carries no metrics', () => {
    const s = getAnalyticsSchema();
    assert.equal(s, ANALYTICS_SCHEMA);
    assert.ok(Object.isFrozen(s) && Object.isFrozen(s.capabilities));
    assert.equal(s.network, 'testnet');
    assert.equal(s.giving_live, false);
    assert.equal(s.live_metrics, null);
    const ids = s.capabilities.map((c) => c.id);
    for (const id of ['esg_csr_impact_reporting', 'credential_audit_trail', 'board_auditor_exports', 'employee_giving_matching']) assert.ok(ids.includes(id), id);
    for (const c of s.capabilities) assert.ok(['implemented_testnet', 'roadmap'].includes(c.status), c.id);
    assert.match(s.pricing_note, /free for donors, charities, and vendors/);
  });
});

describe('proof bundle builder', () => {
  it('maps each escrow to released / returned / locked with per-asset totals and explorer links', () => {
    const b = buildProofBundle(input([
      line(),
      line({ line_ref: 'grant-002', escrow: { owner: corp, sequence: 11, create_tx: H('3'), cancel_tx: H('4') }, amount: { currency: 'XRP', drops: '5000000' } }),
      line({ line_ref: 'match-001', program: 'employee_match', employee_ref_hash: h('d'), escrow: { owner: corp, sequence: 12, create_tx: H('5') }, amount: { currency: 'RLUSD'.slice(0, 3), issuer, value: '12.5' } }),
      line({ line_ref: 'match-002', program: 'employee_match', employee_ref_hash: h('e'), escrow: { owner: corp, sequence: 13, create_tx: H('6'), finish_tx: H('7') }, amount: { currency: 'RLU', issuer, value: '0.25' } }),
    ]));
    assert.deepEqual(b.by_state, { locked: 1, released: 2, returned: 1 });
    const xrp = b.totals.find((t) => t.asset === 'XRP');
    assert.deepEqual(xrp, { asset: 'XRP', unit: 'drops', lines: 2, locked: '0', released_to_vendors: '20000000', returned_to_giver: '5000000' });
    const token = b.totals.find((t) => t.asset !== 'XRP');
    assert.equal(token.locked, '12.5');
    assert.equal(token.released_to_vendors, '0.25');
    assert.equal(b.lines[0].explorer.create_tx, `https://testnet.xrpl.org/transactions/${H('1')}`);
    assert.equal(b.stored, false);
    assert.equal(b.signed_by_verichar, false);
    assert.equal(b.network, 'testnet');
    const rows = b.csv.split('\n');
    assert.equal(rows[0], CSV_COLUMNS.join(','));
    assert.equal(rows.length, 5);
  });

  it('is deterministic regardless of input order', () => {
    const a = buildProofBundle(input([line(), line({ line_ref: 'grant-000', escrow: { owner: corp, sequence: 99, create_tx: H('9') } })]));
    const b = buildProofBundle(input([line({ line_ref: 'grant-000', escrow: { owner: corp, sequence: 99, create_tx: H('9') } }), line()]));
    assert.equal(a.bundle_hash, b.bundle_hash);
    assert.match(a.bundle_hash, /^[a-f0-9]{64}$/);
  });

  it('refuses personal data and secrets anywhere in the input', () => {
    for (const bad of [
      input([line({ employee_email: 'x@example.com' })]),
      input([line({ escrow: { ...line().escrow, name: 'Jane' } })]),
      input([line()], { ein: '123456789' }),
      input([line()], { meta: { Contact: 'x' } }),
    ]) assert.throws(() => buildProofBundle(bad), /personal data not accepted/);
    assert.throws(() => buildProofBundle(input([line({ fulfillment: 'A0' })])), /secret fields not accepted/);
    assert.throws(() => buildProofBundle(input([line()], { seed: 'sXXX' })), /secret fields not accepted/);
  });

  it('fails closed on inconsistent or malformed ledger references', () => {
    const bad = [
      line({ escrow: { owner: corp, sequence: 10, create_tx: H('1'), finish_tx: H('2'), cancel_tx: H('3') } }),
      line({ escrow: { owner: corp, sequence: 10 } }),
      line({ escrow: { owner: vendor, sequence: 10, create_tx: H('1') } }),
      line({ escrow: { owner: corp, sequence: 0, create_tx: H('1') } }),
      line({ escrow: { owner: corp, sequence: 10, create_tx: 'abc' } }),
      line({ vendor_account: 'nope' }),
      line({ vendor_tier: 'gold' }),
      line({ amount: { currency: 'XRP', drops: '1.5' } }),
      line({ amount: { currency: 'XRP', drops: '0' } }),
      line({ amount: { currency: 'USD', value: '1' } }),
      line({ program: 'employee_match' }),
      line({ need_hash: 'xyz' }),
      line({ audit_memos: [{ event: 'other/thing', data_hash: h('a') }] }),
      line({ line_ref: 'has space' }),
    ];
    for (const l of bad) assert.throws(() => buildProofBundle(input([l])), ProofBundleError, JSON.stringify(l).slice(0, 80));
    assert.throws(() => buildProofBundle(input([line(), line({ line_ref: 'dup' })])), /duplicate escrow/);
    assert.throws(() => buildProofBundle(input([])), /lines must hold/);
    assert.throws(() => buildProofBundle(input([line()], { period: { from: '2026-12-31', to: '2026-01-01' } })), /period invalid/);
    assert.throws(() => buildProofBundle(null), /input must be an object/);
  });
});
