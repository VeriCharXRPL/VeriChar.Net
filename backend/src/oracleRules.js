'use strict';

/**
 * The VeriChar oracle rules engine (design section 6). Pure functions; no I/O.
 *
 * One function per rule in the published rule book (oracle-rules/<version>.json). Each
 * returns { outcome, code, detail } where outcome is:
 *   pass            the rule holds
 *   fail            the rule does not hold; code is one of the rule's published fail codes
 *   not_applicable  the rule does not apply to this case (for example R30 on a dispute)
 *   not_built       the rule is "pending" in the rule book; it fails closed
 *
 * A stage passes only if every rule for that stage is pass or not_applicable. Missing
 * input is a fail with the rule's own code and detail "missing_input" (fail closed).
 *
 * The caller (later phases) gathers the facts: the escrow as read from a validated ledger
 * (deliveryLedger.readEscrow), the stored need, the signed statements, and the reuse
 * sets. Nothing here reads the network or a database, so the same code can run in the
 * vendor's or charity's browser and in an auditor's own re-check.
 *
 * XRPL facts the rules rely on (xrpl.org, checked December 10, 2026):
 * - "The only supported crypto-condition type is PREIMAGE-SHA-256."
 *   https://xrpl.org/docs/concepts/payment-types/escrow
 * - "An escrow without a finish-after time must have an expiration time."
 *   https://xrpl.org/docs/concepts/payment-types/escrow
 * - EscrowCreate Amount, Destination, DestinationTag (UInt32), Condition, CancelAfter:
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 * - "You cannot execute an escrow after it has expired."
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * - An outcome is final only when it is in a validated ledger:
 *   https://xrpl.org/docs/concepts/transactions/finality-of-results
 * - Addresses derive from the signing public key:
 *   https://xrpl.org/docs/concepts/accounts/addresses
 */

const xrpl = require('xrpl');
const { hashCanonical, assertNoSecretKeys } = require('./auditMemo');
const { isPreimageSha256Condition } = require('./condition');
const { legacyPreTagEligible } = require('./deliveryConfirmation');
const { isCheckoutLedgerAmount } = require('./checkoutAsset');
const { parseStatement, verifyStatementSignature } = require('./deliveryStatements');
const {
  validateBundle, bundleHash, normalizeItemText, isValidDate, isValidIso, escrowId,
} = require('./oracleBundle');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const REPORT_KIND = 'verichar-oracle-rules-report';
const REPORT_VERSION = 1;
const OUTCOMES = Object.freeze(['pass', 'fail', 'not_applicable', 'not_built']);
const HEX64 = /^[0-9a-f]{64}$/;

const pass = (detail) => ({ outcome: 'pass', code: null, detail: detail || null });
const failWith = (code, detail) => ({ outcome: 'fail', code, detail: detail || null });
const notApplicable = (detail) => ({ outcome: 'not_applicable', code: null, detail: detail || null });
const missing = (code) => failWith(code, 'missing_input');
const isSet = (v) => v instanceof Set;
const parseMs = (iso) => (typeof iso === 'string' ? Date.parse(iso) : NaN);

function safeBundleHash(bundle) {
  try {
    return bundleHash(bundle);
  } catch {
    return null;
  }
}

function safeBundle(bundle) {
  try {
    return validateBundle(bundle);
  } catch {
    return null;
  }
}

function safeParse(text) {
  try {
    return parseStatement(text);
  } catch {
    return null;
  }
}

function latestCancelAfter(need) {
  const expiresMs = parseMs(need.listingExpiresAt);
  if (!Number.isFinite(expiresMs) || !Number.isInteger(need.cancelAfterDays)) return null;
  return toXrplTime(expiresMs) + need.cancelAfterDays * 86400;
}

function utcDate(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

// ---------------------------------------------------------------- the gift on the ledger

const RULES = {
  R1(f) {
    if (!f.escrowRef) return missing('escrow_not_found');
    const e = f.escrow;
    if (!e || e.validated === false) return failWith('escrow_not_found');
    if (e.owner !== f.escrowRef.owner || e.sequence !== f.escrowRef.sequence) return failWith('escrow_not_found', 'ledger_entry_mismatch');
    return pass();
  },
  R2(f) {
    if (!f.escrow) return missing('escrow_not_xrp');
    return typeof f.escrow.amount === 'string' && /^\d+$/.test(f.escrow.amount) ? pass() : failWith('escrow_not_xrp');
  },
  R3(f) {
    if (!f.escrow || !f.need) return missing('escrow_wrong_vendor');
    return f.escrow.destination === f.need.vendorAddress ? pass() : failWith('escrow_wrong_vendor');
  },
  R4(f) {
    if (!f.escrow || !f.need) return missing('escrow_wrong_destination_tag');
    const { escrow, need } = f;
    if (Number.isInteger(need.destinationTag) && escrow.destinationTag === need.destinationTag) return pass('destination_tag');
    if (legacyPreTagEligible(escrow, need)) {
      if (f.legacyAmbiguous !== false) return failWith('legacy_escrow_ambiguous', f.legacyAmbiguous === undefined ? 'missing_input' : null);
      return pass('legacy_pre_tag');
    }
    return failWith(escrow.destinationTag == null ? 'escrow_missing_destination_tag' : 'escrow_wrong_destination_tag');
  },
  R5(f) {
    if (!f.escrow || !f.need) return missing('escrow_amount_mismatch');
    const expected = f.expectedAmountDrops != null ? String(f.expectedAmountDrops)
      : (f.giftRequest && f.giftRequest.amountDrops != null ? String(f.giftRequest.amountDrops)
        : (f.need.totalDrops != null ? String(f.need.totalDrops) : null));
    if (!expected) return missing('escrow_amount_mismatch');
    return f.escrow.amount === expected ? pass() : failWith('escrow_amount_mismatch');
  },
  R6(f) {
    if (!f.escrow || typeof f.recordedCondition !== 'string') return missing('escrow_condition_mismatch');
    const c = f.escrow.condition;
    if (typeof c !== 'string' || !isPreimageSha256Condition(c)) return failWith('escrow_condition_mismatch', 'not_preimage_sha256');
    return c.toUpperCase() === f.recordedCondition.toUpperCase() ? pass() : failWith('escrow_condition_mismatch');
  },
  R7(f) {
    if (!f.escrow || !f.need) return missing('escrow_missing_cancel_after');
    if (!Number.isInteger(f.escrow.cancelAfter)) return failWith('escrow_missing_cancel_after');
    if (f.escrow.finishAfter != null) return failWith('escrow_has_finish_after');
    const latest = latestCancelAfter(f.need);
    if (latest == null) return missing('escrow_cancel_after_beyond_terms');
    return f.escrow.cancelAfter <= latest ? pass() : failWith('escrow_cancel_after_beyond_terms');
  },
  R8(f, p) {
    if (!f.escrow || !f.need) return missing('escrow_predates_need');
    const createdMs = parseMs(f.escrow.createdAt);
    if (!Number.isFinite(createdMs)) return failWith('escrow_created_time_unknown');
    const publishedMs = parseMs(f.need.publishedAt || f.need.createdAt);
    if (!Number.isFinite(publishedMs)) return missing('escrow_predates_need');
    return createdMs >= publishedMs - p.publishSkewSeconds * 1000 ? pass() : failWith('escrow_predates_need');
  },
  R9(f) {
    if (!f.escrow || !f.need || typeof f.need.charityWallet !== 'string') return missing('escrow_owner_is_party');
    const owner = f.escrow.owner;
    return owner !== f.need.vendorAddress && owner !== f.need.charityWallet ? pass() : failWith('escrow_owner_is_party');
  },
  R11(f) {
    if (!f.escrow || !Number.isInteger(f.escrow.cancelAfter) || !Number.isFinite(f.nowMs)) return missing('refund_window_open');
    // Ledger times are seconds since the Ripple epoch; the escrow is expired once
    // CancelAfter has passed, so a step must happen strictly before it.
    return f.nowMs < fromXrplTime(f.escrow.cancelAfter) ? pass() : failWith('refund_window_open');
  },

  // ---------------------------------------------------------------- who signed

  R12(f) {
    const s = f.vendorStatement;
    if (!s || typeof s.text !== 'string' || !f.escrow) return missing('vendor_signature_invalid');
    const parsed = safeParse(s.text);
    if (!parsed || parsed.kind !== 'vendor') return failWith('vendor_signature_invalid', 'not_a_vendor_statement');
    const checked = verifyStatementSignature(s.signature, { statement: s.text, address: f.escrow.destination });
    return checked.valid ? pass() : failWith('vendor_signature_invalid', checked.reason);
  },
  R13(f) {
    const s = f.decisionStatement;
    if (!s || typeof s.text !== 'string' || !f.need || typeof f.need.charityWallet !== 'string') return missing('charity_signature_invalid');
    const parsed = safeParse(s.text);
    if (!parsed || parsed.kind !== 'decision') return failWith('charity_signature_invalid', 'not_a_decision_statement');
    const checked = verifyStatementSignature(s.signature, { statement: s.text, address: f.need.charityWallet });
    return checked.valid ? pass() : failWith('charity_signature_invalid', checked.reason);
  },
  R15(f, p, stage) {
    const s = stage === 'decision' ? f.decisionStatement : f.vendorStatement;
    if (!s || typeof s.text !== 'string' || !f.need || !f.escrowRef || !isSet(f.usedNonces) || !Number.isFinite(f.nowMs)) return missing('statement_not_bound');
    const parsed = safeParse(s.text);
    if (!parsed) return failWith('statement_not_bound', 'malformed_statement');
    const v = parsed.fields;
    const expectedBundle = safeBundleHash(f.bundle);
    const bound = v.need_id === f.need.id
      && v.escrow_owner === f.escrowRef.owner
      && v.escrow_sequence === f.escrowRef.sequence
      && expectedBundle !== null && v.bundle_hash === expectedBundle
      && (stage === 'decision'
        ? (parsed.kind === 'decision' && f.escrow && typeof f.escrow.condition === 'string' && v.condition === f.escrow.condition.toUpperCase())
        : (parsed.kind === 'vendor' && v.vendor_address === f.need.vendorAddress));
    if (!bound) return failWith('statement_not_bound');
    if (f.usedNonces.has(v.nonce)) return failWith('statement_replayed');
    const issuedMs = Date.parse(v.issued_at);
    if (issuedMs > f.nowMs + p.publishSkewSeconds * 1000) return failWith('statement_expired', 'issued_in_future');
    if (f.nowMs - issuedMs > p.statementLifetimeSeconds * 1000) return failWith('statement_expired');
    return pass();
  },
  R16(f) {
    if (!f.need || typeof f.need.charityWallet !== 'string' || typeof f.need.vendorAddress !== 'string') return missing('same_party');
    return f.need.vendorAddress !== f.need.charityWallet ? pass() : failWith('same_party');
  },
  R17(f) {
    const s = f.sanctions;
    if (!s || typeof s !== 'object') return failWith('sanctions_unknown', 'missing_input');
    if (s.vendor === 'hit' || s.charity === 'hit') return failWith('sanctions_hit');
    if (s.vendor !== 'clear' || s.charity !== 'clear') return failWith('sanctions_unknown');
    return pass();
  },

  // ---------------------------------------------------------------- the evidence bundle

  R18(f, p) {
    const ev = f.bundle && Array.isArray(f.bundle.evidence) ? f.bundle.evidence : null;
    if (!ev) return missing('invoice_required');
    return ev.some((e) => e && p.invoiceKinds.includes(e.kind)) ? pass() : failWith('invoice_required');
  },
  R19(f, p) {
    const ev = f.bundle && Array.isArray(f.bundle.evidence) ? f.bundle.evidence : null;
    if (!ev) return missing('delivery_evidence_required');
    return ev.some((e) => e && p.deliveryKinds.includes(e.kind)) ? pass() : failWith('delivery_evidence_required');
  },
  R20(f, p) {
    const ev = f.bundle && Array.isArray(f.bundle.evidence) ? f.bundle.evidence : null;
    if (!ev || ev.length === 0) return missing('fingerprint_invalid');
    const kinds = [...p.invoiceKinds, ...p.deliveryKinds, ...p.otherKinds];
    const seen = new Set();
    for (const e of ev) {
      if (!e || !kinds.includes(e.kind) || typeof e.sha256 !== 'string' || !HEX64.test(e.sha256)
        || typeof e.sha3_256 !== 'string' || !HEX64.test(e.sha3_256)) return failWith('fingerprint_invalid');
      for (const h of [e.sha256, e.sha3_256]) {
        if (seen.has(h)) return failWith('duplicate_file');
        seen.add(h);
      }
    }
    return pass();
  },
  R21(f) {
    const ev = f.bundle && Array.isArray(f.bundle.evidence) ? f.bundle.evidence : null;
    if (!ev || !isSet(f.otherGiftFileHashes)) return missing('file_reused');
    return ev.some((e) => e && (f.otherGiftFileHashes.has(e.sha256) || f.otherGiftFileHashes.has(e.sha3_256)))
      ? failWith('file_reused') : pass();
  },
  R22(f) {
    if (!f.bundle || typeof f.claimedBundleHash !== 'string') return missing('bundle_hash_mismatch');
    const actual = safeBundleHash(f.bundle);
    if (!actual) return failWith('bundle_hash_mismatch', 'bundle_malformed');
    return actual === f.claimedBundleHash ? pass() : failWith('bundle_hash_mismatch');
  },
  R23(f, p, stage, book) {
    if (!f.bundle || typeof f.rulesVersionInForce !== 'string') return missing('rules_version_mismatch');
    return f.bundle.rules_version === f.rulesVersionInForce && f.bundle.rules_version === book.version
      ? pass() : failWith('rules_version_mismatch');
  },

  // ---------------------------------------------------------------- the invoice summary

  R24(f) {
    const inv = f.bundle && f.bundle.invoice;
    if (!inv || typeof inv.item !== 'string' || !f.need || typeof f.need.item !== 'string') return missing('item_mismatch');
    const norm = (t) => normalizeItemText(t).toLowerCase();
    const allowed = [f.need.item, ...(Array.isArray(f.need.acceptedItems) ? f.need.acceptedItems : [])]
      .filter((t) => typeof t === 'string').map(norm);
    return allowed.includes(norm(inv.item)) ? pass() : failWith('item_mismatch');
  },
  R25(f) {
    const inv = f.bundle && f.bundle.invoice;
    if (!inv || !f.need || !Number.isInteger(f.need.quantity)) return missing('quantity_short');
    return Number.isInteger(inv.quantity) && inv.quantity >= f.need.quantity ? pass() : failWith('quantity_short');
  },
  R26(f, p) {
    const inv = f.bundle && f.bundle.invoice;
    if (!inv || !f.need || !isCheckoutLedgerAmount(inv.total_drops)) return missing('invoice_total_mismatch');
    if (!p.listingCurrencies.includes(f.need.currency) || inv.currency !== f.need.currency) return failWith('invoice_currency_mismatch');
    const expectedRaw = f.expectedAmountDrops != null ? f.expectedAmountDrops
      : (f.giftRequest && f.giftRequest.amountDrops != null ? f.giftRequest.amountDrops
        : (f.need.totalDrops != null ? f.need.totalDrops : (f.escrow && f.escrow.amount != null ? f.escrow.amount : null)));
    if (expectedRaw == null) return missing('invoice_total_mismatch');
    let total;
    let listed;
    try {
      total = BigInt(inv.total_drops);
      listed = BigInt(String(expectedRaw));
    } catch {
      return failWith('invoice_total_mismatch', 'not_a_whole_number_of_drops');
    }
    if (total > listed) return failWith('invoice_over_need');
    if (p.invoiceTotalPolicy === 'equal' && total !== listed) return failWith('invoice_total_mismatch');
    if (total <= 0n) return failWith('invoice_total_mismatch');
    return pass(p.invoiceTotalPolicy);
  },
  R27(f) {
    const inv = f.bundle && f.bundle.invoice;
    const publishedMs = f.need ? parseMs(f.need.publishedAt || f.need.createdAt) : NaN;
    if (!inv || !Number.isFinite(publishedMs) || !Number.isFinite(f.submittedAtMs)) return missing('invoice_date_out_of_range');
    if (!isValidDate(inv.invoice_date)) return failWith('invoice_date_out_of_range', 'invalid_date');
    // Calendar dates compared in UTC: an invoice dated the publish day is allowed.
    return inv.invoice_date >= utcDate(publishedMs) && inv.invoice_date <= utcDate(f.submittedAtMs)
      ? pass() : failWith('invoice_date_out_of_range');
  },
  R28(f) {
    if (typeof f.invoiceNumberHash !== 'string' || !HEX64.test(f.invoiceNumberHash)) return failWith('invoice_number_missing');
    if (!isSet(f.otherGiftInvoiceNumberHashes)) return missing('invoice_reused');
    return f.otherGiftInvoiceNumberHashes.has(f.invoiceNumberHash) ? failWith('invoice_reused') : pass();
  },
  R29(f) {
    const deliveredMs = f.bundle ? parseMs(f.bundle.delivered_at) : NaN;
    const createdMs = f.escrow ? parseMs(f.escrow.createdAt) : NaN;
    if (!f.bundle || !isValidIso(f.bundle.delivered_at) || !Number.isFinite(createdMs) || !Number.isFinite(f.submittedAtMs)) {
      return missing('delivery_time_out_of_range');
    }
    return deliveredMs > createdMs && deliveredMs <= f.submittedAtMs ? pass() : failWith('delivery_time_out_of_range');
  },

  // ---------------------------------------------------------------- the charity's decision

  R30(f) {
    const kind = decisionKind(f);
    if (kind === 'dispute') return notApplicable('dispute');
    if (kind !== 'confirm') return missing('rules_not_passed');
    const r = f.proofReport;
    if (!r || typeof r.reportHash !== 'string') return missing('rules_not_passed');
    const expectedBundle = safeBundleHash(f.bundle);
    return r.result === 'pass' && r.bundleHash === expectedBundle ? pass() : failWith('rules_not_passed');
  },
  R31(f) {
    const d = f.decision;
    const r = f.proofReport;
    if (!d || !r) return missing('decision_mismatch');
    const expectedBundle = safeBundleHash(f.bundle);
    return expectedBundle !== null && d.bundleHash === expectedBundle && r.bundleHash === expectedBundle && d.reportHash === r.reportHash
      ? pass() : failWith('decision_mismatch');
  },
  R32(f, p) {
    const kind = decisionKind(f);
    if (kind === 'dispute') return notApplicable('dispute');
    if (kind !== 'confirm') return missing('attestation_missing');
    const lines = f.decisionStatement.text.split('\n');
    return lines[lines.length - 1].startsWith(p.confirmAttestation) ? pass('attested') : failWith('attestation_missing');
  },
  R33(f) {
    const opened = f.openedFiles;
    if (opened === undefined || (Array.isArray(opened) && opened.length === 0)) return notApplicable('no_files_opened');
    if (!Array.isArray(opened) || !f.bundle || !Array.isArray(f.bundle.evidence)) return missing('file_fingerprint_mismatch');
    const ok = opened.every((o) => o && f.bundle.evidence.some((e) => e.sha256 === o.sha256 && e.sha3_256 === o.sha3_256));
    return ok ? pass() : failWith('file_fingerprint_mismatch');
  },
  R34(f, p) {
    if (!Array.isArray(f.priorDecisions)) return missing('already_decided');
    const expectedBundle = safeBundleHash(f.bundle);
    if (f.priorDecisions.some((d) => d && d.bundleHash === expectedBundle)) return failWith('already_decided', 'bundle_already_decided');
    if (!p.allowDisputeWithdrawal && f.priorDecisions.some((d) => d && d.decision === 'dispute')) return failWith('already_decided', 'gift_disputed');
    return pass();
  },
};

function decisionKind(f) {
  const s = f.decisionStatement;
  if (!s || typeof s.text !== 'string') return null;
  const parsed = safeParse(s.text);
  return parsed && parsed.kind === 'decision' ? parsed.fields.decision : null;
}

/** Rules (in rule book order) that apply to a stage. */
function rulesForStage(book, stage) {
  return book.rules.filter((r) => r.stages.includes(stage));
}

/** Every active or attestation rule must have a function; pending rules must not. */
function assertEngineCoversRuleBook(book) {
  for (const rule of book.rules) {
    const has = typeof RULES[rule.id] === 'function';
    if (rule.status === 'pending' && has) throw new Error(rule.id + ' is pending in rule book ' + book.version + ' but the engine implements it');
    if (rule.status !== 'pending' && !has) throw new Error(rule.id + ' is ' + rule.status + ' in rule book ' + book.version + ' but the engine has no check for it');
  }
  return true;
}

/** Run one rule. A pending rule fails closed with its first published code. */
function runRule(rule, facts, book, stage) {
  if (rule.status === 'pending') return { outcome: 'not_built', code: rule.failCodes[0], detail: 'waits on ' + rule.pendingOn.join(', ') };
  const fn = RULES[rule.id];
  let result;
  try {
    result = fn(facts, book.parameters, stage, book);
  } catch {
    result = failWith(rule.failCodes[0], 'check_error');
  }
  if (!result || !OUTCOMES.includes(result.outcome)) return failWith(rule.failCodes[0], 'check_error');
  if (result.outcome === 'fail' && !rule.failCodes.includes(result.code)) {
    throw new Error(rule.id + ' returned unpublished code ' + result.code);
  }
  return result;
}

/**
 * Evaluate one stage ("proof", "decision", or "release") against a loaded rule book.
 * @param {{ book: object, rulesHash: string }} ruleBook loadRuleBook result
 * @param {string} stage
 * @param {object} facts see the module comment and tests for the shape
 * @returns {{ report: object, reportHash: string }}
 */
function evaluateStage(ruleBook, stage, facts) {
  const { book, rulesHash } = ruleBook || {};
  if (!book || typeof rulesHash !== 'string' || !HEX64.test(rulesHash)) throw new Error('a loaded rule book is required');
  if (!['proof', 'decision', 'release'].includes(stage)) throw new Error('unknown stage ' + stage);
  if (!facts || typeof facts !== 'object') throw new Error('facts are required');
  if (!Number.isFinite(facts.nowMs)) throw new Error('facts.nowMs is required');
  if (!facts.need || typeof facts.need.id !== 'string' || !Number.isInteger(facts.need.destinationTag)) throw new Error('facts.need with id and destinationTag is required');
  if (!facts.escrowRef) throw new Error('facts.escrowRef { owner, sequence } is required');
  assertEngineCoversRuleBook(book);

  const checks = rulesForStage(book, stage).map((rule) => {
    const r = runRule(rule, facts, book, stage);
    return { id: rule.id, outcome: r.outcome, code: r.outcome === 'fail' || r.outcome === 'not_built' ? r.code : null, detail: r.detail || null };
  });
  const failed = [];
  for (const c of checks) if (c.code && !failed.includes(c.code)) failed.push(c.code);
  const report = {
    v: REPORT_VERSION,
    kind: REPORT_KIND,
    stage,
    rules: book.version,
    rulesHash,
    rulesStatus: book.status,
    subject: {
      tag: facts.need.destinationTag,
      need: facts.need.id,
      escrow: escrowId(facts.escrowRef.owner, facts.escrowRef.sequence),
      bundle: safeBundleHash(facts.bundle),
    },
    evaluatedAt: new Date(facts.nowMs).toISOString(),
    result: checks.every((c) => c.outcome === 'pass' || c.outcome === 'not_applicable') ? 'pass' : 'fail',
    failed,
    checks,
  };
  assertNoSecretKeys(report, 'report');
  return { report, reportHash: reportHash(report) };
}

/** Strict check of a rules report's shape. Returns true or throws. */
function validateReport(report) {
  const badReport = (why) => { throw new Error('invalid rules report: ' + why); };
  if (!report || typeof report !== 'object' || Array.isArray(report)) badReport('not an object');
  const keys = 'checks,evaluatedAt,failed,kind,result,rules,rulesHash,rulesStatus,stage,subject,v';
  if (Object.keys(report).sort().join(',') !== keys) badReport('fields');
  if (report.v !== REPORT_VERSION || report.kind !== REPORT_KIND) badReport('version');
  if (!['proof', 'decision', 'release'].includes(report.stage)) badReport('stage');
  if (!HEX64.test(report.rulesHash)) badReport('rulesHash');
  if (report.result !== 'pass' && report.result !== 'fail') badReport('result');
  if (!Array.isArray(report.checks) || !Array.isArray(report.failed)) badReport('lists');
  for (const c of report.checks) {
    if (!c || !/^R\d{1,2}$/.test(c.id) || !OUTCOMES.includes(c.outcome)) badReport('check');
  }
  const computedPass = report.checks.every((c) => c.outcome === 'pass' || c.outcome === 'not_applicable');
  if ((report.result === 'pass') !== computedPass) badReport('result does not follow from checks');
  if (!isValidIso(report.evaluatedAt)) badReport('evaluatedAt');
  return true;
}

/** SHA-256 of the canonical report: the "report" field of oracle-check memos. */
function reportHash(report) {
  validateReport(report);
  return hashCanonical(report);
}

module.exports = {
  REPORT_KIND,
  REPORT_VERSION,
  OUTCOMES,
  RULES,
  rulesForStage,
  assertEngineCoversRuleBook,
  evaluateStage,
  validateReport,
  reportHash,
};
