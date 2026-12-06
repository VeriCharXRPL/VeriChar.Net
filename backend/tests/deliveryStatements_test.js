'use strict';

/** Signed delivery statements (deliveryStatements.js) and the Tier 2 statement envelope. */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const st = require('../src/deliveryStatements');
const { signStatement, statementFrom } = require('../src/signStatement');
const { signInBlob } = require('./helpers/xamanFake');
const { generateConditionPair } = require('../src/condition');

const sha = (t) => createHash('sha256').update(t).digest('hex');
const owner = xrpl.Wallet.generate().classicAddress;
const vendor = xrpl.Wallet.generate(xrpl.ECDSA.ed25519);
const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
const { condition } = generateConditionPair();
const NEED = randomUUID();

const vendorFields = (o = {}) => ({
  need_id: NEED, escrow_owner: owner, escrow_sequence: 12, bundle_hash: sha('bundle'),
  vendor_address: vendor.classicAddress, issued_at: '2026-12-05T20:00:00.000Z', nonce: sha('n1'), ...o,
});
const decisionFields = (o = {}) => ({
  decision: 'confirm', need_id: NEED, escrow_owner: owner, escrow_sequence: 12, condition,
  bundle_hash: sha('bundle'), countersign_sha256: sha('cs'), receiver_address: charity.classicAddress,
  issued_at: '2026-12-05T20:05:00.000Z', nonce: sha('n2'), ...o,
});

describe('delivery statements: build and parse', () => {
  it('round-trips vendor and decision statements byte for byte', () => {
    const v = st.buildVendorStatement(vendorFields());
    assert.match(v, /^VeriChar vendor delivery statement v1\nneed_id: /);
    assert.equal(st.parseStatement(v).kind, 'vendor');
    assert.equal(st.parseStatement(v).fields.escrow_sequence, 12);
    const c = st.buildDecisionStatement(decisionFields());
    assert.match(c, /\ndecision: confirm\n/);
    assert.match(c, /\nreason: none\n/);
    assert.deepEqual(st.parseStatement(c).fields.decision, 'confirm');
    const d = st.buildDecisionStatement(decisionFields({ decision: 'dispute', reason: 'damaged' }));
    assert.match(d, /Pause this gift/);
    assert.equal(st.parseStatement(d).fields.reason, 'damaged');
  });

  it('stays inside the XRPL memo budget even at the longest field values', () => {
    const c = st.buildDecisionStatement(decisionFields({ escrow_sequence: 4294967295, decision: 'dispute', reason: 'not_as_invoiced' }));
    assert.ok(Buffer.byteLength(c) < st.MAX_STATEMENT_BYTES, `${Buffer.byteLength(c)} bytes`);
  });

  it('refuses bad fields, unknown headers, reordering, extra lines, and edits', () => {
    for (const bad of [{ need_id: 'x' }, { escrow_owner: 'rNope' }, { escrow_sequence: 0 }, { bundle_hash: 'AB' }, { nonce: 'short' }, { issued_at: '2026-12-05' }]) {
      assert.throws(() => st.buildVendorStatement(vendorFields(bad)), st.StatementError, JSON.stringify(bad));
    }
    assert.throws(() => st.buildDecisionStatement(decisionFields({ decision: 'maybe' })), /invalid_decision/);
    assert.throws(() => st.buildDecisionStatement(decisionFields({ decision: 'dispute' })), /invalid_reason/);
    assert.throws(() => st.buildDecisionStatement(decisionFields({ reason: 'damaged' })), /invalid_reason/);
    const v = st.buildVendorStatement(vendorFields());
    const lines = v.split('\n');
    assert.throws(() => st.parseStatement(`X${v}`), /unknown_statement/);
    assert.throws(() => st.parseStatement([lines[0], lines[2], lines[1], ...lines.slice(3)].join('\n')), /malformed_statement/);
    assert.throws(() => st.parseStatement(`${v}\nextra: 1`), /malformed_statement/);
    assert.throws(() => st.parseStatement(v.replace('I delivered', 'We delivered')), /malformed_statement/);
    assert.throws(() => st.parseStatement(v.replace('escrow_sequence: 12', 'escrow_sequence: 012')), st.StatementError);
  });
});

describe('delivery statements: signatures', () => {
  const statement = st.buildDecisionStatement(decisionFields());

  it('accepts an off-ledger Xaman SignIn whose only memo is the statement', () => {
    const sig = { format: st.FORMAT_XAMAN, statement, signed_tx: signInBlob(charity, statement, { memoType: st.STATEMENT_MEMO_TYPE }) };
    const r = st.verifyStatementSignature(sig, { statement, address: charity.classicAddress });
    assert.equal(r.valid, true, r.reason);
    assert.equal(r.address, charity.classicAddress);
    assert.equal(r.publicKey, charity.publicKey.toUpperCase());
  });

  it('accepts the manual path (npm run statement:sign) for both key types', () => {
    for (const wallet of [charity, vendor]) {
      const signed = signStatement(statement, wallet.seed);
      assert.deepEqual(Object.keys(signed).sort(), ['format', 'public_key', 'signature', 'statement']);
      const r = st.verifyStatementSignature(signed, { statement, address: wallet.classicAddress });
      assert.equal(r.valid, true, r.reason);
    }
    assert.equal(statementFrom(JSON.stringify({ statement })), statement);
    assert.equal(statementFrom(`${statement}\n`), statement);
    assert.throws(() => signStatement('hello', charity.seed), /unknown_statement/);
    assert.throws(() => signStatement(statement, ''), /WALLET_SEED/);
  });

  it('fails closed on a different signer, a different statement, tampering, or extra fields', () => {
    const blob = signInBlob(charity, statement, { memoType: st.STATEMENT_MEMO_TYPE });
    const ok = { format: st.FORMAT_XAMAN, statement, signed_tx: blob };
    assert.equal(st.verifyStatementSignature(ok, { statement, address: vendor.classicAddress }).reason, 'signer_mismatch');
    const other = st.buildDecisionStatement(decisionFields({ nonce: sha('n3') }));
    assert.equal(st.verifyStatementSignature({ ...ok, statement: other }, { statement: other }).reason, 'statement_mismatch');
    assert.equal(st.verifyStatementSignature(ok, { statement: other }).reason, 'statement_mismatch');
    const otherBlob = signInBlob(charity, other, { memoType: st.STATEMENT_MEMO_TYPE });
    assert.equal(st.verifyStatementSignature({ ...ok, signed_tx: otherBlob }, { statement }).reason, 'statement_mismatch');
    const flipped = blob.slice(0, -4) + (blob.slice(-4) === '0000' ? '1111' : '0000');
    assert.equal(st.verifyStatementSignature({ ...ok, signed_tx: flipped }, { statement }).valid, false);
    assert.equal(st.verifyStatementSignature({ ...ok, extra: 1 }, { statement }).reason, 'malformed_signature');
    const raw = signStatement(statement, charity.seed);
    assert.equal(st.verifyStatementSignature({ ...raw, signature: signStatement(other, charity.seed).signature }, { statement }).reason, 'bad_signature');
    assert.equal(st.verifyStatementSignature({ ...raw, format: 'pgp' }, { statement }).reason, 'unsupported_signature_format');
  });
});

describe('seed handling in the local signing tools', () => {
  const { walletFromSeed } = require('../src/seedWallet');
  const { signFromInput } = require('../src/signWalletProof');
  const { createOwnershipChallenge } = require('../src/walletProof');

  it('derives the account a secp256k1 or Ed25519 seed belongs to (xrpl.js defaults to Ed25519)', () => {
    for (const algorithm of [xrpl.ECDSA.secp256k1, xrpl.ECDSA.ed25519]) {
      const w = xrpl.Wallet.generate(algorithm);
      assert.equal(walletFromSeed(` ${w.seed} `).classicAddress, w.classicAddress, algorithm);
    }
    const secp = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
    assert.notEqual(xrpl.Wallet.fromSeed(secp.seed).classicAddress, secp.classicAddress, 'the pitfall this helper avoids');
    assert.throws(() => walletFromSeed(''), /seed/);
  });

  it('wallet-proof:sign now works with a secp256k1 seed', () => {
    const secp = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
    const challenge = createOwnershipChallenge({ address: secp.classicAddress, ein: '123456789' });
    const signed = signFromInput(JSON.stringify(challenge), secp.seed);
    assert.equal(signed.address, secp.classicAddress);
  });
});
