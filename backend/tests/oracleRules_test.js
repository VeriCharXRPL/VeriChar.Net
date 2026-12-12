'use strict';

/**
 * The oracle rules engine: every built rule passes on a correct gift and fails with its
 * exact published code when one fact is wrong; pending rules fail closed.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { evaluateStage, reportHash, validateReport, rulesForStage, RULES } = require('../src/oracleRules');
const { matchEscrow } = require('../src/deliveryConfirmation');
const { buildBundle, bundleHash, fingerprintFile } = require('../src/oracleBundle');
const { signStatement } = require('../src/signStatement');
const { buildVendorStatement } = require('../src/deliveryStatements');
const { generateConditionPair } = require('../src/condition');
const { sha, RULE_BOOK, makeWorld, decisionFacts } = require('./helpers/oracleFixtures');

const check = (report, id) => report.checks.find((c) => c.id === id);
const proof = (facts) => evaluateStage(RULE_BOOK, 'proof', facts).report;
const decide = (facts) => evaluateStage(RULE_BOOK, 'decision', facts).report;

/** Re-sign the vendor statement over a changed bundle, so only the intended rule fails. */
function withBundle(world, bundleInput) {
  const bundle = buildBundle(bundleInput);
  const hash = bundleHash(bundle);
  const text = buildVendorStatement({
    need_id: world.need.id, escrow_owner: world.escrow.owner, escrow_sequence: world.escrow.sequence, bundle_hash: hash,
    vendor_address: world.vendor.classicAddress, issued_at: '2026-12-05T19:59:00.000Z', nonce: sha('vendor-nonce'),
  });
  return { ...world.facts, bundle, claimedBundleHash: hash, vendorStatement: { text, signature: signStatement(text, world.vendor.seed) } };
}

function bundleInputFrom(world, o = {}) {
  const b = world.bundle;
  return {
    needId: b.need_id, escrowOwner: b.escrow_owner, escrowSequence: b.escrow_sequence, giftTag: b.gift_tag,
    vendorAddress: b.vendor_address,
    invoice: {
      item: b.invoice.item, quantity: b.invoice.quantity, unitPriceDrops: b.invoice.unit_price_drops,
      totalDrops: b.invoice.total_drops, currency: b.invoice.currency, invoiceDate: b.invoice.invoice_date,
    },
    evidence: b.evidence, deliveredAt: b.delivered_at, rulesVersion: b.rules_version, ...o,
  };
}

describe('rules engine: proof stage on a correct gift', () => {
  const world = makeWorld();
  const report = proof(world.facts);

  it('passes every built rule and fails closed only on the two rules that are not built yet', () => {
    const notPass = report.checks.filter((c) => c.outcome !== 'pass');
    assert.deepEqual(notPass.map((c) => [c.id, c.outcome, c.code]), [
      ['R10', 'not_built', 'release_kit_mismatch'],
      ['R14', 'not_built', 'party_key_unregistered'],
    ]);
    assert.equal(report.result, 'fail');
    assert.deepEqual(report.failed, ['release_kit_mismatch', 'party_key_unregistered']);
  });

  it('runs exactly the proof-stage rules from the rule book, in order', () => {
    assert.deepEqual(report.checks.map((c) => c.id), rulesForStage(RULE_BOOK.book, 'proof').map((r) => r.id));
    assert.deepEqual(report.checks.map((c) => c.id), [
      'R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8', 'R9', 'R10', 'R11', 'R12', 'R14', 'R15', 'R16', 'R17',
      'R18', 'R19', 'R20', 'R21', 'R22', 'R23', 'R24', 'R25', 'R26', 'R27', 'R28', 'R29',
    ]);
  });

  it('agrees with the merged stage 4 escrow match for the same facts', () => {
    assert.deepEqual(matchEscrow(world.escrow, world.need), { reason: null, method: 'destination_tag' });
  });

  it('names the gift tag, need, escrow, bundle, and rule book in the report', () => {
    assert.deepEqual(report.subject, {
      tag: world.need.destinationTag,
      need: world.need.id,
      escrow: world.escrow.owner + ':' + world.escrow.sequence,
      bundle: world.bundleHash,
    });
    assert.equal(report.rules, '1.0.0');
    assert.equal(report.rulesHash, RULE_BOOK.rulesHash);
    assert.equal(report.rulesStatus, 'draft');
    assert.equal(report.evaluatedAt, new Date(world.facts.nowMs).toISOString());
  });
});

describe('rules engine: each rule fails with its exact code', () => {
  const world = makeWorld();
  const f = world.facts;
  const e = world.escrow;
  const n = world.need;
  const other = xrpl.Wallet.generate().classicAddress;
  const cases = [
    ['R1', { escrow: null }, 'escrow_not_found'],
    ['R1', { escrow: { ...e, sequence: e.sequence + 1 } }, 'escrow_not_found'],
    ['R2', { escrow: { ...e, amount: { currency: 'USD', issuer: other, value: '25' } } }, 'escrow_not_xrp'],
    ['R3', { escrow: { ...e, destination: other } }, 'escrow_wrong_vendor'],
    ['R4', { escrow: { ...e, destinationTag: n.destinationTag + 1 } }, 'escrow_wrong_destination_tag'],
    ['R4', { escrow: { ...e, destinationTag: null } }, 'escrow_missing_destination_tag'],
    ['R5', { escrow: { ...e, amount: '25000001' } }, 'escrow_amount_mismatch'],
    ['R6', { recordedCondition: generateConditionPair().condition }, 'escrow_condition_mismatch'],
    ['R6', { escrow: { ...e, condition: 'A0258020' + 'AB'.repeat(32) + '810120' } }, 'escrow_condition_mismatch'],
    ['R7', { escrow: { ...e, cancelAfter: null } }, 'escrow_missing_cancel_after'],
    ['R7', { escrow: { ...e, finishAfter: e.cancelAfter - 100 } }, 'escrow_has_finish_after'],
    ['R7', { escrow: { ...e, cancelAfter: xrpl.unixTimeToRippleTime(Date.parse(n.listingExpiresAt)) + 31 * 86400 } }, 'escrow_cancel_after_beyond_terms'],
    ['R8', { escrow: { ...e, createdAt: '2026-11-30T15:00:00.000Z' } }, 'escrow_predates_need'],
    ['R8', { escrow: { ...e, createdAt: null } }, 'escrow_created_time_unknown'],
    ['R9', { escrow: { ...e, owner: n.charityWallet }, escrowRef: { owner: n.charityWallet, sequence: e.sequence } }, 'escrow_owner_is_party'],
    ['R11', { nowMs: xrpl.rippleTimeToUnixTime(e.cancelAfter) }, 'refund_window_open'],
    ['R12', { vendorStatement: { ...f.vendorStatement, signature: signStatement(f.vendorStatement.text, xrpl.Wallet.generate().seed) } }, 'vendor_signature_invalid'],
    ['R15', { usedNonces: new Set([sha('vendor-nonce')]) }, 'statement_replayed'],
    ['R15', { nowMs: Date.parse('2026-12-06T20:00:00.000Z') }, 'statement_expired'],
    ['R15', { nowMs: Date.parse('2026-12-05T19:57:00.000Z') }, 'statement_expired'],
    ['R15', { need: { ...n, id: '3f1c8a4e-2b6d-4c1e-9a7f-0d2b4c6e8f10' } }, 'statement_not_bound'],
    ['R16', { need: { ...n, charityWallet: n.vendorAddress } }, 'same_party'],
    ['R17', { sanctions: { vendor: 'hit', charity: 'clear' } }, 'sanctions_hit'],
    ['R17', { sanctions: { vendor: 'clear' } }, 'sanctions_unknown'],
    ['R17', { sanctions: undefined }, 'sanctions_unknown'],
    ['R21', { otherGiftFileHashes: new Set([world.bundle.evidence[0].sha3_256]) }, 'file_reused'],
    ['R21', { otherGiftFileHashes: undefined }, 'file_reused'],
    ['R22', { claimedBundleHash: sha('something else') }, 'bundle_hash_mismatch'],
    ['R23', { rulesVersionInForce: '1.0.1' }, 'rules_version_mismatch'],
    ['R24', { need: { ...n, item: 'Winter boots', acceptedItems: [] } }, 'item_mismatch'],
    ['R25', { need: { ...n, quantity: 11 } }, 'quantity_short'],
    ['R26', { need: { ...n, totalDrops: '24999999' } }, 'invoice_over_need'],
    ['R26', { need: { ...n, totalDrops: '25000001' } }, 'invoice_total_mismatch'],
    ['R26', { need: { ...n, currency: 'USD' } }, 'invoice_currency_mismatch'],
    ['R27', { need: { ...n, publishedAt: '2026-12-04T23:00:00.000Z' } }, null],
    ['R27', { need: { ...n, publishedAt: '2026-12-05T01:00:00.000Z' } }, 'invoice_date_out_of_range'],
    ['R27', { submittedAtMs: Date.parse('2026-12-03T12:00:00.000Z') }, 'invoice_date_out_of_range'],
    ['R28', { otherGiftInvoiceNumberHashes: new Set([f.invoiceNumberHash]) }, 'invoice_reused'],
    ['R28', { invoiceNumberHash: undefined }, 'invoice_number_missing'],
    ['R29', { escrow: { ...e, createdAt: '2026-12-05T18:00:00.000Z' } }, 'delivery_time_out_of_range'],
    ['R29', { submittedAtMs: Date.parse('2026-12-05T17:00:00.000Z') }, 'delivery_time_out_of_range'],
  ];

  for (const [id, change, code] of cases) {
    it(id + (code ? ' -> ' + code : ' passes') + ' (' + Object.keys(change).join(', ') + ')', () => {
      const r = proof({ ...f, ...change });
      const c = check(r, id);
      if (code === null) {
        assert.equal(c.outcome, 'pass');
      } else {
        assert.equal(c.outcome, 'fail');
        assert.equal(c.code, code);
        assert.ok(r.failed.includes(code));
        assert.equal(r.result, 'fail');
      }
    });
  }

  it('R4 passes a legacy pre-tag gift only when no other need shares its vendor and amount', () => {
    const legacyNeed = { ...n, destinationTagSource: 'backfilled', destinationTagAssignedAt: '2026-12-03T00:00:00.000Z', vendorDestinationTag: null };
    const legacyEscrow = { ...e, destinationTag: null };
    assert.deepEqual([check(proof({ ...f, need: legacyNeed, escrow: legacyEscrow }), 'R4').outcome, check(proof({ ...f, need: legacyNeed, escrow: legacyEscrow }), 'R4').detail], ['pass', 'legacy_pre_tag']);
    assert.equal(check(proof({ ...f, need: legacyNeed, escrow: legacyEscrow, legacyAmbiguous: true }), 'R4').code, 'legacy_escrow_ambiguous');
    assert.equal(check(proof({ ...f, need: legacyNeed, escrow: legacyEscrow, legacyAmbiguous: undefined }), 'R4').code, 'legacy_escrow_ambiguous');
  });

  it('R18 to R20 judge the evidence list', () => {
    const fp = (t) => fingerprintFile(Buffer.from(t));
    const noInvoice = withBundle(world, bundleInputFrom(world, { evidence: [{ kind: 'photo', ...fp('p') }] }));
    assert.equal(check(proof(noInvoice), 'R18').code, 'invoice_required');
    const noDelivery = withBundle(world, bundleInputFrom(world, { evidence: [{ kind: 'invoice', ...fp('i') }, { kind: 'other', ...fp('o') }] }));
    assert.equal(check(proof(noDelivery), 'R19').code, 'delivery_evidence_required');
    const dup = withBundle(world, bundleInputFrom(world, { evidence: [{ kind: 'invoice', ...fp('same') }, { kind: 'receipt', ...fp('same') }] }));
    assert.equal(check(proof(dup), 'R20').code, 'duplicate_file');
    const badHex = { ...f, bundle: { ...f.bundle, evidence: [{ kind: 'invoice', sha256: 'zz', sha3_256: 'zz' }] } };
    assert.equal(check(proof(badHex), 'R20').code, 'fingerprint_invalid');
  });

  it('R24 accepts a listed substitute and ignores letter case and spacing', () => {
    const sub = withBundle(world, bundleInputFrom(world, { invoice: { ...bundleInputFrom(world).invoice, item: 'WINTER COATS,  kids size 8' } }));
    assert.equal(check(proof(sub), 'R24').outcome, 'pass');
  });

  it('R26 lets a lower total through only when the rule book says at_most', () => {
    const lower = withBundle(world, bundleInputFrom(world, { invoice: { ...bundleInputFrom(world).invoice, unitPriceDrops: '2400000', totalDrops: '24000000' } }));
    assert.equal(check(proof(lower), 'R26').code, 'invoice_total_mismatch');
    const atMostBook = { ...RULE_BOOK, book: { ...RULE_BOOK.book, parameters: { ...RULE_BOOK.book.parameters, invoiceTotalPolicy: 'at_most' } } };
    assert.equal(check(evaluateStage(atMostBook, 'proof', lower).report, 'R26').outcome, 'pass');
  });

  it('fails closed on missing input instead of passing', () => {
    const bare = { nowMs: f.nowMs, need: n, escrowRef: f.escrowRef };
    const r = proof(bare);
    assert.equal(r.result, 'fail');
    // R16 only needs the need record, which is present; everything else lacks its input.
    for (const c of r.checks) if (c.id !== 'R16') assert.notEqual(c.outcome, 'pass', c.id);
    assert.equal(check(r, 'R16').outcome, 'pass');
  });

  it('only ever reports codes the rule book publishes for that rule', () => {
    const published = Object.fromEntries(RULE_BOOK.book.rules.map((r) => [r.id, r.failCodes]));
    for (const [, change] of cases) {
      for (const c of proof({ ...f, ...change }).checks) if (c.code) assert.ok(published[c.id].includes(c.code), c.id + ' ' + c.code);
    }
  });
});

describe('rules engine: decision stage', () => {
  const world = makeWorld();

  it('passes a correct confirm (R33 does not apply when no files were opened)', () => {
    const r = decide(decisionFacts(world));
    assert.equal(r.result, 'pass');
    assert.deepEqual(r.checks.map((c) => c.id), ['R11', 'R13', 'R15', 'R30', 'R31', 'R32', 'R33', 'R34']);
    assert.equal(check(r, 'R33').outcome, 'not_applicable');
    assert.equal(check(r, 'R32').detail, 'attested');
  });

  it('does not require a passing rules report for a dispute', () => {
    const r = decide(decisionFacts(world, { decision: 'dispute', proofResult: 'fail' }));
    assert.equal(check(r, 'R30').outcome, 'not_applicable');
    assert.equal(check(r, 'R32').outcome, 'not_applicable');
    assert.equal(r.result, 'pass');
  });

  it('refuses a confirm when the rules report failed or names another bundle', () => {
    assert.equal(check(decide(decisionFacts(world, { proofResult: 'fail' })), 'R30').code, 'rules_not_passed');
    const d = decisionFacts(world);
    assert.equal(check(decide({ ...d, proofReport: { ...d.proofReport, bundleHash: sha('x') } }), 'R30').code, 'rules_not_passed');
  });

  it('R13 refuses a decision not signed by the charity wallet', () => {
    const d = decisionFacts(world);
    const forged = { ...d, decisionStatement: { ...d.decisionStatement, signature: signStatement(d.decisionStatement.text, world.vendor.seed) } };
    assert.equal(check(decide(forged), 'R13').code, 'charity_signature_invalid');
  });

  it('R15 refuses a decision bound to another condition, and a replayed decision nonce', () => {
    const d = decisionFacts(world);
    assert.equal(check(decide({ ...d, escrow: { ...d.escrow, condition: generateConditionPair().condition } }), 'R15').code, 'statement_not_bound');
    assert.equal(check(decide({ ...d, usedNonces: new Set([sha('decision-nonce-confirm')]) }), 'R15').code, 'statement_replayed');
  });

  it('R31 refuses a decision that names another report', () => {
    const d = decisionFacts(world);
    assert.equal(check(decide({ ...d, decision: { ...d.decision, reportHash: sha('other report') } }), 'R31').code, 'decision_mismatch');
  });

  it('R33 checks opened files against the bundle fingerprints', () => {
    const d = decisionFacts(world);
    const good = fingerprintFile(world.files[0]);
    assert.equal(check(decide({ ...d, openedFiles: [good] }), 'R33').outcome, 'pass');
    assert.equal(check(decide({ ...d, openedFiles: [fingerprintFile(Buffer.from('tampered'))] }), 'R33').code, 'file_fingerprint_mismatch');
  });

  it('R34 allows one decision per bundle and freezes a disputed gift', () => {
    const d = decisionFacts(world);
    assert.equal(check(decide({ ...d, priorDecisions: [{ bundleHash: world.bundleHash, decision: 'confirm' }] }), 'R34').code, 'already_decided');
    const r = check(decide({ ...d, priorDecisions: [{ bundleHash: sha('older bundle'), decision: 'dispute' }] }), 'R34');
    assert.equal(r.code, 'already_decided');
    assert.equal(r.detail, 'gift_disputed');
    assert.equal(check(decide({ ...d, priorDecisions: [{ bundleHash: sha('older bundle'), decision: 'confirm' }] }), 'R34').outcome, 'pass');
  });
});

describe('rules engine: release stage', () => {
  it('is not built: every release rule fails closed', () => {
    const world = makeWorld();
    const r = evaluateStage(RULE_BOOK, 'release', world.facts).report;
    assert.deepEqual(r.checks.map((c) => [c.id, c.outcome]), [['R11', 'pass'], ['R35', 'not_built'], ['R36', 'not_built'], ['R37', 'not_built']]);
    assert.equal(r.result, 'fail');
  });
});

describe('rules report', () => {
  const world = makeWorld();

  it('has a stable SHA-256 over its canonical form', () => {
    const a = evaluateStage(RULE_BOOK, 'proof', world.facts);
    const b = evaluateStage(RULE_BOOK, 'proof', { ...world.facts });
    assert.equal(a.reportHash, b.reportHash);
    assert.match(a.reportHash, /^[0-9a-f]{64}$/);
    assert.equal(reportHash(a.report), a.reportHash);
    const c = evaluateStage(RULE_BOOK, 'proof', { ...world.facts, sanctions: { vendor: 'hit', charity: 'clear' } });
    assert.notEqual(c.reportHash, a.reportHash);
  });

  it('holds only public data: no file, key, fulfillment, or invoice number', () => {
    const { report } = evaluateStage(RULE_BOOK, 'proof', world.facts);
    const text = JSON.stringify(report);
    assert.ok(!/fulfillment|preimage|seed|INV-2026/i.test(text));
    assert.ok(!text.includes(world.vendor.seed));
  });

  it('refuses a tampered report whose result does not follow from its checks', () => {
    const { report } = evaluateStage(RULE_BOOK, 'proof', world.facts);
    assert.throws(() => validateReport({ ...report, result: 'pass' }), /does not follow/);
    assert.throws(() => validateReport({ ...report, extra: true }), /fields/);
  });

  it('refuses to evaluate without a rule book, a need with a gift tag, or the escrow reference', () => {
    assert.throws(() => evaluateStage(null, 'proof', world.facts), /rule book/);
    assert.throws(() => evaluateStage(RULE_BOOK, 'proof', { ...world.facts, need: { ...world.need, destinationTag: null } }), /destinationTag/);
    assert.throws(() => evaluateStage(RULE_BOOK, 'proof', { ...world.facts, escrowRef: undefined }), /escrowRef/);
    assert.throws(() => evaluateStage(RULE_BOOK, 'payout', world.facts), /unknown stage/);
  });

  it('turns a check that throws into a fail with the rule\'s own code', () => {
    const original = RULES.R25;
    RULES.R25 = () => { throw new Error('boom'); };
    try {
      const c = check(proof(world.facts), 'R25');
      assert.deepEqual([c.outcome, c.code, c.detail], ['fail', 'quantity_short', 'check_error']);
    } finally {
      RULES.R25 = original;
    }
  });
});
