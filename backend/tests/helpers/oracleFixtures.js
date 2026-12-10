'use strict';

/**
 * Shared facts for the oracle rules engine tests: one need, one ledger escrow that funds
 * it exactly, one v2 evidence bundle, and a vendor statement signed by the escrow's
 * Destination key. Every value is public data or a throwaway Testnet-style key made
 * here; nothing is a real wallet.
 */

const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { generateConditionPair } = require('../../src/condition');
const { buildVendorStatement, buildDecisionStatement } = require('../../src/deliveryStatements');
const { signStatement } = require('../../src/signStatement');
const { buildBundle, bundleHash, fingerprintFile, invoiceNumberHash } = require('../../src/oracleBundle');
const { loadRuleBook } = require('../../src/oracleRuleBook');

const sha = (t) => createHash('sha256').update(t).digest('hex');
const RULE_BOOK = loadRuleBook('1.0.0');
const INVOICE_KEY = Buffer.alloc(32, 7);

function makeWorld() {
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.ed25519);
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  const { condition } = generateConditionPair();
  const publishedAt = '2026-12-01T15:00:00.000Z';
  const createdAt = '2026-12-02T15:00:00.000Z';
  const deliveredAt = '2026-12-05T18:00:00.000Z';
  const submittedAtMs = Date.parse('2026-12-05T20:00:00.000Z');
  const nowMs = Date.parse('2026-12-05T20:10:00.000Z');
  const listingExpiresAt = '2026-12-31T06:00:00.000Z';
  const need = {
    id: randomUUID(),
    item: 'Winter coats, children size 8',
    acceptedItems: ['Winter coats, kids size 8'],
    quantity: 10,
    unitPriceDrops: '2500000',
    totalDrops: '25000000',
    currency: 'XRP',
    vendorAddress: vendor.classicAddress,
    vendorDestinationTag: null,
    destinationTag: 4100123,
    destinationTagSource: 'assigned',
    destinationTagAssignedAt: '2026-12-01T14:00:00.000Z',
    listingExpiresAt,
    cancelAfterDays: 30,
    publishedAt,
    createdAt: '2026-12-01T14:00:00.000Z',
    charityWallet: charity.classicAddress,
  };
  const cancelAfter = xrpl.unixTimeToRippleTime(Date.parse(listingExpiresAt)) + 10 * 86400;
  const escrow = {
    owner: donor.classicAddress,
    sequence: 4242,
    destination: vendor.classicAddress,
    destinationTag: need.destinationTag,
    amount: need.totalDrops,
    condition,
    cancelAfter,
    finishAfter: null,
    createTxHash: 'A'.repeat(64),
    createdAt,
    needMemo: { needId: need.id },
  };
  const files = [Buffer.from('invoice file bytes'), Buffer.from('delivery photo bytes'), Buffer.from('signed note bytes')];
  const [inv, photo, note] = files.map(fingerprintFile);
  const bundle = buildBundle({
    needId: need.id,
    escrowOwner: escrow.owner,
    escrowSequence: escrow.sequence,
    giftTag: need.destinationTag,
    vendorAddress: vendor.classicAddress,
    invoice: {
      item: 'Winter coats, children size 8', quantity: 10, unitPriceDrops: '2500000', totalDrops: '25000000', currency: 'XRP', invoiceDate: '2026-12-04',
    },
    evidence: [{ kind: 'photo', ...photo }, { kind: 'invoice', ...inv }, { kind: 'signed_delivery_note', ...note }],
    deliveredAt,
    rulesVersion: '1.0.0',
  });
  const hash = bundleHash(bundle);
  const vendorText = buildVendorStatement({
    need_id: need.id, escrow_owner: escrow.owner, escrow_sequence: escrow.sequence, bundle_hash: hash,
    vendor_address: vendor.classicAddress, issued_at: '2026-12-05T19:59:00.000Z', nonce: sha('vendor-nonce'),
  });
  const vendorStatement = { text: vendorText, signature: signStatement(vendorText, vendor.seed) };
  const facts = {
    nowMs,
    submittedAtMs,
    need,
    escrowRef: { owner: escrow.owner, sequence: escrow.sequence },
    escrow,
    legacyAmbiguous: false,
    recordedCondition: condition,
    bundle,
    claimedBundleHash: hash,
    vendorStatement,
    rulesVersionInForce: '1.0.0',
    usedNonces: new Set([sha('some-other-nonce')]),
    sanctions: { vendor: 'clear', charity: 'clear' },
    otherGiftFileHashes: new Set([sha('another gift file')]),
    invoiceNumberHash: invoiceNumberHash(INVOICE_KEY, 'INV-2026-0042'),
    otherGiftInvoiceNumberHashes: new Set([invoiceNumberHash(INVOICE_KEY, 'INV-2026-0001')]),
  };
  return { vendor, charity, donor, need, escrow, bundle, bundleHash: hash, facts, files };
}

/** Decision-stage facts on top of a world: the charity signs confirm (or dispute). */
function decisionFacts(world, { decision = 'confirm', reason, reportHash = sha('proof report'), proofResult = 'pass' } = {}) {
  const { need, escrow, charity, bundleHash: hash, facts } = world;
  const text = buildDecisionStatement({
    decision,
    need_id: need.id,
    escrow_owner: escrow.owner,
    escrow_sequence: escrow.sequence,
    condition: escrow.condition,
    bundle_hash: hash,
    countersign_sha256: sha('countersign'),
    receiver_address: charity.classicAddress,
    reason: decision === 'dispute' ? (reason || 'not_delivered') : undefined,
    issued_at: '2026-12-05T20:05:00.000Z',
    nonce: sha('decision-nonce-' + decision),
  });
  return {
    ...facts,
    usedNonces: new Set([sha('vendor-nonce')]),
    decisionStatement: { text, signature: signStatement(text, charity.seed) },
    decision: { bundleHash: hash, reportHash },
    proofReport: { result: proofResult, bundleHash: hash, reportHash },
    priorDecisions: [],
  };
}

module.exports = { sha, RULE_BOOK, INVOICE_KEY, makeWorld, decisionFacts };
