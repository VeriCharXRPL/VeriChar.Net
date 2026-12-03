'use strict';

// Pure local tests (no network): multisig release account + fulfillment custody.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const xrpl = require('xrpl');
const { generateConditionPair } = require('../src/condition');
const { decodeAuditMemo, verifyAuditMemo, hashCanonical, buildAuditMemo } = require('../src/auditMemo');
const {
  DOUBLE_ORACLE_POLICY,
  buildSignerListSetTx,
  calculateMultisigFeeDrops,
  signMultisigTx,
  combineMultisigTxs,
  buildMultisigEscrowFinishTx,
} = require('../src/multisig');
const custody = require('../src/fulfillmentCustody');
const compliance = require('../src/compliance');

const CODE_HASH = 'b'.repeat(40);
const wallets = Array.from({ length: 4 }, () => xrpl.Wallet.generate('ed25519'));
const [release, oracleA, oracleB, oracleC] = wallets;
const owner = xrpl.Wallet.generate().address;
const sig = (w, weight = 1) => ({ account: w.address, weight });

describe('SignerListSet builder', () => {
  it('builds a valid 2-of-2 double-oracle list with a signer-list-set memo', () => {
    const tx = buildSignerListSetTx({
      account: release.address,
      signerQuorum: DOUBLE_ORACLE_POLICY.signerQuorum,
      signers: [sig(oracleA), sig(oracleB)],
      audit: { codeHash: CODE_HASH },
    });
    assert.equal(tx.TransactionType, 'SignerListSet');
    assert.equal(tx.SignerQuorum, 2);
    assert.equal(tx.SignerEntries.length, 2);
    const decoded = decodeAuditMemo(tx.Memos[0]);
    assert.equal(decoded.memoType, 'verichar/signer-list-set');
    const sorted = [sig(oracleA), sig(oracleB)].sort((a, b) => (a.account < b.account ? -1 : 1));
    assert.equal(
      decoded.payload.dataHash,
      hashCanonical({ account: release.address, signerQuorum: 2, signers: sorted })
    );
  });

  it('enforces quorum > 0 and <= total weight', () => {
    const base = { account: release.address, signers: [sig(oracleA), sig(oracleB)] };
    assert.throws(() => buildSignerListSetTx({ ...base, signerQuorum: 0 }), /positive integer/);
    assert.throws(() => buildSignerListSetTx({ ...base, signerQuorum: 3 }), /temBAD_QUORUM/);
    assert.throws(() => buildSignerListSetTx({ ...base, signerQuorum: 1.5 }), /positive integer/);
    assert.ok(buildSignerListSetTx({ ...base, signers: [sig(oracleA, 2), sig(oracleB)], signerQuorum: 3 }));
  });

  it('rejects bad weights, duplicates, self-listing, excluded accounts, and invalid addresses', () => {
    const b = { account: release.address, signerQuorum: 1 };
    assert.throws(() => buildSignerListSetTx({ ...b, signers: [sig(oracleA, 0)] }), /weight/);
    assert.throws(() => buildSignerListSetTx({ ...b, signers: [sig(oracleA, 65536)] }), /weight/);
    assert.throws(() => buildSignerListSetTx({ ...b, signers: [sig(oracleA), sig(oracleA)] }), /duplicate/);
    assert.throws(() => buildSignerListSetTx({ ...b, signers: [sig(release)] }), /owner may not appear/);
    assert.throws(
      () => buildSignerListSetTx({ ...b, signers: [sig(oracleA), sig(oracleC)], excludedAccounts: [oracleC.address] }),
      /excluded/
    );
    assert.throws(() => buildSignerListSetTx({ ...b, signers: [{ account: 'rNotAnAddress', weight: 1 }] }), /valid classic/);
    assert.throws(() => buildSignerListSetTx({ ...b, signers: [] }), /1 to 32/);
  });

  it('allows 32 signers and rejects 33', () => {
    const many = Array.from({ length: 33 }, () => sig(xrpl.Wallet.generate()));
    assert.equal(
      buildSignerListSetTx({ account: release.address, signerQuorum: 32, signers: many.slice(0, 32) }).SignerEntries.length,
      32
    );
    assert.throws(() => buildSignerListSetTx({ account: release.address, signerQuorum: 1, signers: many }), /1 to 32/);
  });
});

describe('multisig fee (xrpl.org transaction cost)', () => {
  it('plain multi-signed tx costs reference x (1 + N)', () => {
    assert.equal(calculateMultisigFeeDrops({ signerCount: 2 }), '30');
    assert.equal(calculateMultisigFeeDrops({ signerCount: 4 }), '50'); // xrpl.org fee-levels example
    assert.equal(calculateMultisigFeeDrops({ referenceFeeDrops: '12', signerCount: 3 }), '48');
  });

  it('multi-signed EscrowFinish costs reference x (N + 33 + floor(bytes / 16))', () => {
    const { fulfillment } = generateConditionPair(); // 36 bytes for a 32-byte preimage
    assert.equal(fulfillment.length / 2, 36);
    assert.equal(calculateMultisigFeeDrops({ signerCount: 2, fulfillmentHex: fulfillment }), '370');
    assert.equal(calculateMultisigFeeDrops({ referenceFeeDrops: '20', signerCount: 3, fulfillmentHex: fulfillment }), '760');
  });

  it('rejects invalid inputs', () => {
    assert.throws(() => calculateMultisigFeeDrops({ signerCount: 0 }), /signerCount/);
    assert.throws(() => calculateMultisigFeeDrops({ signerCount: 33 }), /signerCount/);
    assert.throws(() => calculateMultisigFeeDrops({ signerCount: 2, referenceFeeDrops: '0' }), /referenceFeeDrops/);
    assert.throws(() => calculateMultisigFeeDrops({ signerCount: 2, fulfillmentHex: 'abc' }), /hexadecimal/);
  });
});

describe('offline multi-signing of EscrowFinish', () => {
  const { condition, fulfillment } = generateConditionPair();
  const signerList = { signerQuorum: 2, signers: [sig(oracleA), sig(oracleB), sig(oracleC)] };

  function prepared() {
    const tx = buildMultisigEscrowFinishTx({
      account: release.address, owner, offerSequence: 7, condition, fulfillment, audit: { codeHash: CODE_HASH },
    });
    // Offline equivalent of prepareMultisigTx: every field fixed before signing.
    return { ...tx, Fee: calculateMultisigFeeDrops({ signerCount: 2, fulfillmentHex: fulfillment }), Sequence: 5, LastLedgerSequence: 100, SigningPubKey: '' };
  }

  it('builds EscrowFinish with Condition, Fulfillment, OfferSequence, Owner and escrow-finish memo', () => {
    const tx = prepared();
    assert.equal(tx.Owner, owner);
    assert.equal(tx.OfferSequence, 7);
    const check = verifyAuditMemo(tx.Memos, {
      event: 'escrow-finish', codeHash: CODE_HASH,
      data: { condition, offerSequence: 7, owner, releaseAccount: release.address },
    });
    assert.equal(check.valid, true);
    assert.equal(JSON.stringify(tx.Memos).includes(fulfillment), false);
  });

  it('refuses a fulfillment that does not match the condition', () => {
    const other = generateConditionPair();
    assert.throws(() => buildMultisigEscrowFinishTx({
      account: release.address, owner, offerSequence: 7, condition, fulfillment: other.fulfillment,
    }), /does not match/);
  });

  it('any 2 of 3 signers combine into one tx with SigningPubKey "" and 2 Signers', () => {
    const tx = prepared();
    for (const pair of [[oracleA, oracleB], [oracleA, oracleC], [oracleB, oracleC]]) {
      const blobs = pair.map((w) => signMultisigTx(w, tx).tx_blob);
      const combined = combineMultisigTxs(blobs, signerList);
      assert.equal(combined.tx.SigningPubKey, '');
      assert.equal(combined.tx.Signers.length, 2);
      assert.deepEqual(new Set(combined.signers), new Set(pair.map((w) => w.address)));
      assert.equal(combined.tx.Fulfillment, fulfillment);
      assert.match(combined.hash, /^[0-9A-F]{64}$/);
    }
  });

  it('rejects below-quorum, off-list signers, and a pre-signed tx', () => {
    const tx = prepared();
    assert.throws(() => combineMultisigTxs([signMultisigTx(oracleA, tx).tx_blob], signerList), /below quorum/);
    const stranger = xrpl.Wallet.generate();
    assert.throws(
      () => combineMultisigTxs([signMultisigTx(oracleA, tx).tx_blob, signMultisigTx(stranger, tx).tx_blob], signerList),
      /not on the signer list/
    );
    assert.throws(() => signMultisigTx(oracleA, { ...tx, SigningPubKey: oracleA.publicKey }), /SigningPubKey/);
  });

  it('rejects a fee below (N + 33 + bytes/16) x 10 drops', () => {
    const tx = { ...prepared(), Fee: '350' };
    const blobs = [oracleA, oracleB].map((w) => signMultisigTx(w, tx).tx_blob);
    assert.throws(() => combineMultisigTxs(blobs, signerList), /Fee is below/);
  });
});

describe('fulfillment custody: AES-256-GCM sealing', () => {
  const { condition, fulfillment } = generateConditionPair();
  const binding = { owner, offerSequence: 11, condition };

  it('seals and unseals; envelope holds no plaintext', () => {
    const { envelope, key } = custody.sealFulfillment({ fulfillmentHex: fulfillment, ...binding });
    assert.equal(envelope.alg, 'AES-256-GCM');
    assert.equal(envelope.iv.length, 24);
    assert.equal(JSON.stringify(envelope).toUpperCase().includes(fulfillment), false);
    assert.equal(custody.unsealFulfillment(envelope, key, binding), fulfillment);
  });

  it('uses a fresh IV each time', () => {
    const key = crypto.randomBytes(32);
    const a = custody.sealFulfillment({ fulfillmentHex: fulfillment, ...binding, key }).envelope;
    const b = custody.sealFulfillment({ fulfillmentHex: fulfillment, ...binding, key }).envelope;
    assert.notEqual(a.iv, b.iv);
    assert.notEqual(a.ciphertext, b.ciphertext);
  });

  it('refuses to seal a mismatched fulfillment', () => {
    assert.throws(
      () => custody.sealFulfillment({ fulfillmentHex: generateConditionPair().fulfillment, ...binding }),
      /refusing to seal/
    );
  });

  it('rejects tampered ciphertext, tag, or IV', () => {
    const { envelope, key } = custody.sealFulfillment({ fulfillmentHex: fulfillment, ...binding });
    const flip = (hex) => (hex[0] === '0' ? '1' : '0') + hex.slice(1);
    for (const field of ['ciphertext', 'tag', 'iv']) {
      assert.throws(() => custody.unsealFulfillment({ ...envelope, [field]: flip(envelope[field]) }, key, binding), /authentication failed/);
    }
  });

  it('rejects replay on another escrow (wrong AAD)', () => {
    const { envelope, key } = custody.sealFulfillment({ fulfillmentHex: fulfillment, ...binding });
    assert.throws(() => custody.unsealFulfillment(envelope, key, { ...binding, offerSequence: 12 }), /authentication failed/);
    assert.throws(() => custody.unsealFulfillment(envelope, key, { ...binding, owner: xrpl.Wallet.generate().address }), /authentication failed/);
    const otherCondition = generateConditionPair().condition;
    assert.throws(() => custody.unsealFulfillment(envelope, key, { ...binding, condition: otherCondition }), /authentication failed/);
  });

  it('rejects the wrong key', () => {
    const { envelope } = custody.sealFulfillment({ fulfillmentHex: fulfillment, ...binding });
    assert.throws(() => custody.unsealFulfillment(envelope, crypto.randomBytes(32), binding), /authentication failed/);
  });
});

describe('fulfillment custody: GF(256) threshold shares', () => {
  const { condition, fulfillment } = generateConditionPair();
  const binding = { owner, offerSequence: 21, condition };

  it('2-of-3 fulfillment shares: any pair works, 1 share refused, tampered share fails condition check', () => {
    const shares = custody.splitSecret(Buffer.from(fulfillment, 'hex'), { shares: 3, threshold: 2 });
    for (const pair of [[0, 1], [0, 2], [1, 2], [2, 1]]) {
      const hex = custody.reconstructSecret(pair.map((i) => shares[i])).toString('hex').toUpperCase();
      assert.equal(custody.verifyFulfillmentMatchesCondition(hex, condition), true);
    }
    assert.throws(() => custody.reconstructSecret([shares[0]]), /at least 2/);
    const forged = { ...shares[0], threshold: 1 };
    assert.throws(() => custody.reconstructSecret([forged, shares[1]]), /inconsistent/);
    const tampered = { ...shares[1], y: (shares[1].y[0] === 'a' ? 'b' : 'a') + shares[1].y.slice(1) };
    const bad = custody.reconstructSecret([shares[0], tampered]).toString('hex');
    assert.equal(custody.verifyFulfillmentMatchesCondition(bad, condition), false);
  });

  it('3-of-5 works with any 3 shares', () => {
    const secret = crypto.randomBytes(32);
    const shares = custody.splitSecret(secret, { shares: 5, threshold: 3 });
    assert.ok(custody.reconstructSecret([shares[4], shares[0], shares[2]]).equals(secret));
    assert.throws(() => custody.reconstructSecret([shares[0], shares[1]]), /at least 3/);
  });

  it('rejects bad parameters and duplicate indexes', () => {
    assert.throws(() => custody.splitSecret(Buffer.from('aa', 'hex'), { shares: 2, threshold: 1 }), /threshold/);
    assert.throws(() => custody.splitSecret(Buffer.from('aa', 'hex'), { shares: 1, threshold: 2 }), /threshold/);
    assert.throws(() => custody.splitSecret(Buffer.alloc(0), { shares: 3, threshold: 2 }), /non-empty/);
    const shares = custody.splitSecret(crypto.randomBytes(8), { shares: 3, threshold: 2 });
    assert.throws(() => custody.reconstructSecret([shares[0], shares[0]]), /duplicate/);
  });

  it('double-oracle default: seal, split the key 2-of-2, recover only with both', () => {
    const { envelope, keyShares } = custody.sealAndSplitForCustodians({ fulfillmentHex: fulfillment, ...binding });
    assert.equal(keyShares.length, 2);
    assert.equal(custody.recoverFulfillment({ envelope, keyShares, ...binding }), fulfillment);
    assert.throws(() => custody.recoverFulfillment({ envelope, keyShares: [keyShares[0]], ...binding }), /at least 2/);
    const tampered = { ...keyShares[1], y: (keyShares[1].y[0] === 'f' ? 'e' : 'f') + keyShares[1].y.slice(1) };
    assert.throws(() => custody.recoverFulfillment({ envelope, keyShares: [keyShares[0], tampered], ...binding }), /authentication failed/);
    assert.throws(
      () => custody.recoverFulfillment({ envelope, keyShares, ...binding, offerSequence: 22 }),
      /authentication failed/
    );
  });
});

describe('custody audit payload', () => {
  const { condition, fulfillment } = generateConditionPair();
  const binding = { owner, offerSequence: 31, condition };

  it('is deterministic, hash-only, never leaks fulfillment, preimage, key, or shares, and fits a memo', () => {
    const { envelope, keyShares } = custody.sealAndSplitForCustodians({ fulfillmentHex: fulfillment, ...binding, custodians: 3, threshold: 2 });
    const a = custody.custodyAuditData({ envelope, keyShares });
    const b = custody.custodyAuditData({ envelope, keyShares });
    assert.deepEqual(a, b);
    const text = JSON.stringify(a).toUpperCase();
    const preimage = fulfillment.slice(8); // A0228020 || 32-byte preimage
    assert.equal(text.includes(fulfillment), false);
    assert.equal(text.includes(preimage), false);
    for (const share of keyShares) assert.equal(text.includes(share.y.toUpperCase()), false);
    assert.equal(text.includes(envelope.ciphertext.toUpperCase()), false);
    assert.equal(a.threshold, 2);
    assert.equal(a.custodians, 3);
    assert.ok(buildAuditMemo({ event: 'proof', data: a, codeHash: CODE_HASH }));
  });

  it('audit memos refuse secret field names', () => {
    for (const key of ['fulfillment', 'preimage', 'sealingKey', 'keyShares']) {
      assert.throws(() => buildAuditMemo({ event: 'proof', data: { [key]: 'x' }, codeHash: CODE_HASH }), /secret field/);
    }
  });
});

describe('product doors stay closed', () => {
  it('compliance gates still throw', () => {
    for (const fn of ['assertMayAcceptDonation', 'assertMayMarkCharityVerified', 'assertMayIssueTaxReceipt', 'assertMaySubmitLedgerTransaction', 'assertMainnetClosed']) {
      assert.throws(() => compliance[fn](), compliance.ComplianceClosed);
    }
  });
});

describe('disableMasterKey pre-flight (X-5, offline)', () => {
  const { disableMasterKey, assertAlternativeSigningReady } = require('../src/multisig');

  function mockClient({ validated = true, masterDisabled = false, regularKey, list }) {
    const calls = { submitted: 0 };
    return {
      calls,
      async request(req) {
        assert.equal(req.command, 'account_info');
        assert.equal(req.ledger_index, 'validated');
        return {
          result: {
            validated,
            account_flags: { disableMasterKey: masterDisabled },
            account_data: { Account: req.account, ...(regularKey ? { RegularKey: regularKey } : {}) },
            signer_lists: list
              ? [{
                SignerQuorum: list.signerQuorum,
                SignerEntries: list.signers.map((s) => ({ SignerEntry: { Account: s.account, SignerWeight: s.weight } })),
              }]
              : [],
          },
        };
      },
      async autofill(tx) {
        return { ...tx, Fee: '12', Sequence: 1, LastLedgerSequence: 100 };
      },
      async submitAndWait() {
        calls.submitted += 1;
        return { result: { hash: 'A'.repeat(64), meta: { TransactionResult: 'tesSUCCESS' } } };
      },
    };
  }

  const list = { signerQuorum: 2, signers: [sig(oracleA), sig(oracleB)] };

  it('refuses to lock the master key when no alternative signing method exists', async () => {
    const client = mockClient({});
    await assert.rejects(disableMasterKey(client, release), /no regular key or satisfiable signer list/);
    assert.equal(client.calls.submitted, 0);
  });

  it('refuses an unvalidated ledger view and an already-disabled master key', async () => {
    await assert.rejects(assertAlternativeSigningReady(mockClient({ validated: false, list }), release.address), /validated ledger/);
    await assert.rejects(assertAlternativeSigningReady(mockClient({ masterDisabled: true, list }), release.address), /already disabled/);
  });

  it('refuses a signer list whose weights cannot reach the quorum', async () => {
    const client = mockClient({ list: { signerQuorum: 3, signers: [sig(oracleA), sig(oracleB)] } });
    await assert.rejects(disableMasterKey(client, release), /satisfiable signer list/);
    assert.equal(client.calls.submitted, 0);
  });

  it('refuses when the on-ledger signer list drifted from the expected list', async () => {
    const client = mockClient({ list: { signerQuorum: 2, signers: [sig(oracleA), sig(oracleC)] } });
    await assert.rejects(disableMasterKey(client, release, { expectedSignerList: list }), /does not match the expected list/);
    assert.equal(client.calls.submitted, 0);
  });

  it('refuses when the on-ledger regular key is not the expected one', async () => {
    const client = mockClient({ regularKey: oracleC.address });
    await assert.rejects(
      disableMasterKey(client, release, { expectedRegularKey: oracleA.address }),
      /regular key does not match/
    );
    assert.equal(client.calls.submitted, 0);
  });

  it('submits asfDisableMaster once the expected signer list is verified on-ledger', async () => {
    const client = mockClient({ list });
    const out = await disableMasterKey(client, release, { expectedSignerList: list });
    assert.equal(client.calls.submitted, 1);
    assert.equal(out.tx.SetFlag, xrpl.AccountSetAsfFlags.asfDisableMaster);
  });

  it('accepts a configured regular key as the alternative', async () => {
    const client = mockClient({ regularKey: oracleA.address });
    const setup = await assertAlternativeSigningReady(client, release.address, { expectedRegularKey: oracleA.address });
    assert.equal(setup.regularKey, oracleA.address);
  });
});
