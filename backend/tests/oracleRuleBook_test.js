'use strict';

/** The published oracle rule book (oracle-rules/1.0.0.json) and its generated copy. */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const rb = require('../src/oracleRuleBook');
const { assertEngineCoversRuleBook, RULES } = require('../src/oracleRules');

const loaded = rb.loadRuleBook('1.0.0');
const { book } = loaded;
const clone = () => JSON.parse(JSON.stringify(book));

function withTempBook(mutate, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oracle-rules-'));
  try {
    const b = clone();
    const text = mutate(b);
    fs.writeFileSync(path.join(dir, b.version + '.json'), typeof text === 'string' ? text : rb.serializeRuleBook(b));
    return fn(dir, b);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('oracle rule book 1.0.0', () => {
  it('lists R1 to R37 in order, each with published fail codes, and no code is shared', () => {
    assert.equal(book.rules.length, 37);
    book.rules.forEach((r, i) => assert.equal(r.id, 'R' + (i + 1)));
    const codes = book.rules.flatMap((r) => r.failCodes);
    assert.equal(new Set(codes).size, codes.length);
  });

  it('carries every fail code named in the design (section 6)', () => {
    const designCodes = [
      'escrow_not_found', 'escrow_not_xrp', 'escrow_wrong_vendor', 'escrow_wrong_destination_tag', 'escrow_missing_destination_tag',
      'escrow_amount_mismatch', 'escrow_condition_mismatch', 'escrow_cancel_after_beyond_terms', 'escrow_predates_need',
      'escrow_owner_is_party', 'release_kit_mismatch', 'refund_window_open', 'vendor_signature_invalid', 'charity_signature_invalid',
      'party_key_unregistered', 'statement_replayed', 'statement_expired', 'same_party', 'sanctions_hit', 'invoice_required',
      'delivery_evidence_required', 'fingerprint_invalid', 'duplicate_file', 'file_reused', 'bundle_hash_mismatch',
      'rules_version_mismatch', 'item_mismatch', 'quantity_short', 'invoice_over_need', 'invoice_date_out_of_range',
      'invoice_reused', 'delivery_time_out_of_range', 'rules_not_passed', 'decision_mismatch', 'file_fingerprint_mismatch',
      'already_decided', 'charity_half_missing', 'fulfillment_mismatch', 'fee_too_low',
    ];
    const codes = new Set(book.rules.flatMap((r) => r.failCodes));
    for (const c of designCodes) assert.ok(codes.has(c), c);
  });

  it('is a draft that is not in force, on Testnet', () => {
    assert.equal(book.status, 'draft');
    assert.equal(book.network, 'testnet');
    assert.equal(book.effectiveFrom, null);
    assert.match(book.statusNote, /not in force/);
  });

  it('leaves the rules that wait on open decisions pending, and they fail closed', () => {
    const pending = book.rules.filter((r) => r.status === 'pending').map((r) => r.id);
    assert.deepEqual(pending, ['R10', 'R14', 'R35', 'R36', 'R37']);
    for (const r of book.rules.filter((x) => x.status === 'pending')) assert.ok(r.pendingOn.length > 0);
    assert.match(book.failClosed, /not built yet is a fail/);
  });

  it('uses the strictest draft values for the open decisions it depends on', () => {
    assert.equal(book.parameters.invoiceTotalPolicy, 'equal'); // Q8
    assert.equal(book.parameters.allowDisputeWithdrawal, false); // Q4
    const q = Object.fromEntries(book.openDecisions.map((d) => [d.id, d]));
    for (const id of ['Q1', 'Q4', 'Q8', 'Q9']) assert.ok(q[id], id);
  });

  it('cites only xrpl.org pages as rule sources', () => {
    for (const r of book.rules) for (const u of r.sources || []) assert.match(u, /^https:\/\/xrpl\.org\//);
  });

  it('fingerprints the exact file bytes with SHA-256', () => {
    const bytes = fs.readFileSync(loaded.path);
    assert.equal(loaded.rulesHash, createHash('sha256').update(bytes).digest('hex'));
    assert.equal(rb.serializeRuleBook(book), bytes.toString('utf8'));
  });

  it('keeps the generated .md copy current and names the fingerprint in it', () => {
    const results = rb.checkAll();
    assert.deepEqual(results.map((r) => r.version), ['1.0.0']);
    const md = fs.readFileSync(path.join(rb.RULE_BOOK_DIR, '1.0.0.md'), 'utf8');
    assert.ok(md.includes(loaded.rulesHash));
    for (const r of book.rules) assert.ok(md.includes('| ' + r.id + ' |'), r.id);
  });

  it('is frozen once loaded', () => {
    assert.throws(() => { book.rules[0].title = 'x'; });
  });

  it('matches the engine: every active rule has a check and no pending rule does', () => {
    assert.equal(assertEngineCoversRuleBook(book), true);
    assert.equal(Object.keys(RULES).length, 32);
    const b = clone();
    b.rules[9].status = 'active';
    delete b.rules[9].pendingOn;
    assert.throws(() => assertEngineCoversRuleBook(b), /no check/);
  });
});

describe('oracle rule book validation', () => {
  it('refuses a file that is not in canonical layout', () => {
    withTempBook((b) => JSON.stringify(b), (dir) => {
      assert.throws(() => rb.loadRuleBook('1.0.0', { dir }), /canonical layout/);
    });
  });

  it('refuses a missing rule, a shared code, a pending rule with no decision, and unknown fields', () => {
    const cases = [
      [(b) => { b.rules.pop(); }, /R1 to R37/],
      [(b) => { b.rules[1].failCodes = ['escrow_not_found']; }, /more than one rule/],
      [(b) => { delete b.rules[9].pendingOn; }, /names no open decision/],
      [(b) => { b.rules[0].pendingOn = ['Q1']; }, /not pending but has pendingOn/],
      [(b) => { b.rules[0].secret = 'x'; }, /unexpected fields/],
      [(b) => { b.rules[0].sources = ['https://example.com/x']; }, /xrpl\.org/],
      [(b) => { b.parameters.invoiceTotalPolicy = 'anything'; }, /invoiceTotalPolicy/],
      [(b) => { b.parameters.fileHashes = ['sha256']; }, /fileHashes/],
      [(b) => { b.rules[9].pendingOn = ['Q77']; }, /not listed in openDecisions/],
      [(b) => { b.version = '1.0'; }, /MAJOR\.MINOR\.PATCH/],
    ];
    for (const [mutate, re] of cases) {
      const b = clone();
      mutate(b);
      assert.throws(() => rb.validateRuleBook(b), re);
    }
  });

  it('refuses a file whose version does not match its name', () => {
    withTempBook((b) => { b.version = '1.0.1'; return rb.serializeRuleBook(b).replace('"1.0.1"', '"1.0.1"'); }, (dir) => {
      fs.renameSync(path.join(dir, '1.0.1.json'), path.join(dir, '1.0.0.json'));
      assert.throws(() => rb.loadRuleBook('1.0.0', { dir }), /names version 1\.0\.1/);
    });
  });

  it('flags a stale .md copy', () => {
    withTempBook(() => undefined, (dir) => {
      fs.writeFileSync(path.join(dir, '1.0.0.md'), 'old');
      assert.throws(() => rb.checkAll({ dir }), /out of date/);
      rb.checkAll({ dir, write: true });
      assert.doesNotThrow(() => rb.checkAll({ dir }));
    });
  });
});
