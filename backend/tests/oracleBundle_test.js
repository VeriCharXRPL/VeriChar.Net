'use strict';

/** Oracle evidence bundle v2: fingerprints, canonical form, and the invoice summary. */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const ob = require('../src/oracleBundle');
const { canonicalize } = require('../src/auditMemo');

const owner = xrpl.Wallet.generate().classicAddress;
const vendor = xrpl.Wallet.generate().classicAddress;
const H = (t) => ({ sha256: createHash('sha256').update(t).digest('hex'), sha3_256: createHash('sha3-256').update(t).digest('hex') });
const input = (o = {}) => ({
  needId: randomUUID(),
  escrowOwner: owner,
  escrowSequence: 7,
  giftTag: 12,
  vendorAddress: vendor,
  invoice: { item: 'Rice, 20 lb bags', quantity: 4, unitPriceDrops: '1500000', totalDrops: '6000000', currency: 'XRP', invoiceDate: '2026-12-04' },
  evidence: [{ kind: 'receipt', ...H('r') }, { kind: 'invoice', ...H('i') }],
  deliveredAt: '2026-12-05T18:00:00.000Z',
  rulesVersion: '1.0.0',
  ...o,
});

describe('file fingerprints', () => {
  it('match the FIPS 180-4 and FIPS 202 test vectors for "abc" and the empty string', () => {
    assert.deepEqual(ob.fingerprintFile(Buffer.from('abc')), {
      sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      sha3_256: '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    });
    assert.deepEqual(ob.fingerprintFile(new Uint8Array(0)), {
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      sha3_256: 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
    });
  });

  it('needs bytes, not a string', () => {
    assert.throws(() => ob.fingerprintFile('abc'), /file_bytes_required/);
  });
});

describe('evidence bundle v2', () => {
  it('is canonical: the same files in any order give the same bundle hash', () => {
    const a = input();
    const b = { ...a, evidence: [...a.evidence].reverse() };
    assert.equal(ob.bundleHash(ob.buildBundle(a)), ob.bundleHash(ob.buildBundle(b)));
    const bundle = ob.buildBundle(a);
    assert.equal(ob.bundleHash(bundle), createHash('sha256').update(canonicalize(bundle), 'utf8').digest('hex'));
    assert.equal(ob.canonicalBundle(bundle), canonicalize(bundle));
    assert.deepEqual(bundle.evidence.map((e) => e.kind), ['invoice', 'receipt']);
  });

  it('names the need, escrow, gift tag, vendor, invoice summary, files, delivery time, and rules version', () => {
    const bundle = ob.buildBundle(input());
    assert.deepEqual(Object.keys(bundle).sort(), [
      'delivered_at', 'escrow_owner', 'escrow_sequence', 'evidence', 'gift_tag', 'invoice', 'kind', 'need_id', 'rules_version', 'v', 'vendor_address',
    ]);
    assert.equal(bundle.v, 2);
    assert.equal(bundle.kind, 'verichar-evidence-bundle');
    assert.equal(bundle.gift_tag, 12);
  });

  it('changes its hash when any field changes', () => {
    const base = ob.bundleHash(ob.buildBundle(input()));
    const a = input();
    for (const o of [{ giftTag: 13 }, { escrowSequence: 8 }, { deliveredAt: '2026-12-05T18:00:01.000Z' }, { invoice: { ...a.invoice, quantity: 5, totalDrops: '7500000' } }]) {
      assert.notEqual(ob.bundleHash(ob.buildBundle({ ...a, ...o })), base);
    }
  });

  it('refuses malformed input with a reason code', () => {
    const a = input();
    const cases = [
      [{ giftTag: 4294967296 }, 'bundle_gift_tag_invalid'],
      [{ giftTag: -1 }, 'bundle_gift_tag_invalid'],
      [{ escrowSequence: 0 }, 'bundle_escrow_sequence_invalid'],
      [{ escrowOwner: 'rNotAnAddress' }, 'bundle_escrow_owner_invalid'],
      [{ needId: 'not-a-uuid' }, 'bundle_need_invalid'],
      [{ deliveredAt: '2026-12-05' }, 'bundle_delivered_at_invalid'],
      [{ rulesVersion: '1.0' }, 'bundle_rules_version_invalid'],
      [{ evidence: [] }, 'evidence_required'],
      [{ evidence: [{ kind: 'selfie', ...H('x') }] }, 'evidence_kind_invalid'],
      [{ evidence: [{ kind: 'invoice', sha256: 'AB', sha3_256: H('x').sha3_256 }] }, 'evidence_fingerprint_invalid'],
      [{ invoice: { ...a.invoice, totalDrops: '6000001' } }, 'invoice_total_not_unit_times_quantity'],
      [{ invoice: { ...a.invoice, invoiceDate: '2026-02-30' } }, 'invoice_date_invalid'],
      [{ invoice: { ...a.invoice, currency: 'USD' } }, 'invoice_currency_invalid'],
      [{ invoice: { ...a.invoice, quantity: 0 } }, 'invoice_quantity_invalid'],
      [{ invoice: { ...a.invoice, unitPriceDrops: '01500000' } }, 'invoice_amount_invalid'],
    ];
    for (const [o, reason] of cases) {
      assert.throws(() => ob.buildBundle({ ...a, ...o }), (e) => e.reason === reason, reason);
    }
  });

  it('keeps contact details out of the public invoice summary', () => {
    const a = input();
    for (const item of ['Call 815-555-0100 for pickup', 'coats from jane@example.com', 'see https://example.com']) {
      assert.throws(() => ob.buildBundle({ ...a, invoice: { ...a.invoice, item } }), (e) => e.reason === 'invoice_item_looks_like_contact_details');
    }
    assert.doesNotThrow(() => ob.buildBundle({ ...a, invoice: { ...a.invoice, item: 'Diapers, size 4, 120 count' } }));
  });

  it('normalizes spacing in the item and rejects a hand-built bundle that is not normalized or sorted', () => {
    const a = input();
    const b = ob.buildBundle({ ...a, invoice: { ...a.invoice, item: '  Rice,   20 lb bags ' } });
    assert.equal(b.invoice.item, 'Rice, 20 lb bags');
    assert.throws(() => ob.validateBundle({ ...b, invoice: { ...b.invoice, item: 'Rice,  20 lb bags' } }), (e) => e.reason === 'invoice_item_invalid');
    assert.throws(() => ob.validateBundle({ ...b, evidence: [...b.evidence].reverse() }), (e) => e.reason === 'bundle_evidence_not_sorted');
    assert.throws(() => ob.validateBundle({ ...b, extra: 1 }), (e) => e.reason === 'bundle_fields');
    assert.throws(() => ob.validateBundle({ ...b, invoice: { ...b.invoice, invoice_number: 'INV-1' } }), (e) => e.reason === 'invoice_summary_fields');
  });
});

describe('invoice number hash', () => {
  const key = Buffer.alloc(32, 1);
  it('is a keyed SHA-256 that ignores spacing and letter case', () => {
    const h = ob.invoiceNumberHash(key, 'inv 0042');
    assert.match(h, /^[0-9a-f]{64}$/);
    assert.equal(ob.invoiceNumberHash(key, 'INV0042'), h);
    assert.notEqual(ob.invoiceNumberHash(key, 'INV0043'), h);
    assert.notEqual(ob.invoiceNumberHash(Buffer.alloc(32, 2), 'INV0042'), h);
    assert.notEqual(createHash('sha256').update('INV0042').digest('hex'), h);
  });
  it('needs a key of at least 32 bytes and a number', () => {
    assert.throws(() => ob.invoiceNumberHash(Buffer.alloc(16), 'INV1'), /invoice_hash_key_too_short/);
    assert.throws(() => ob.invoiceNumberHash(key, '   '), /invoice_number_required/);
  });
});

describe('escrow id', () => {
  it('is owner:sequence and checks both parts', () => {
    assert.equal(ob.escrowId(owner, 9), owner + ':9');
    assert.throws(() => ob.escrowId(owner, 0));
    assert.throws(() => ob.escrowId('rBad', 9));
  });
});
