'use strict';

/**
 * Live XRPL Testnet: 2-of-2 multi-signed release with sealed fulfillment custody.
 * Runs only when RUN_LIVE_TESTNET=1 (set in GitHub Actions). Uses XRPL_WS_URL, which
 * config.js restricts to xrpl.org-listed Testnet hosts.
 *   RUN_LIVE_TESTNET=1 node --test tests/multisig_custody_testnet_test.js
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { generateConditionPair } = require('../src/condition');
const { createConditionalEscrow } = require('../src/escrow');
const { extractTxHash } = require('../src/auditMemo');
const { fetchValidatedAuditMemo } = require('./helpers/testnetLookup');
const {
  DOUBLE_ORACLE_POLICY,
  submitSignerListSet,
  disableMasterKey,
  getSigningSetup,
  calculateMultisigFeeDrops,
  prepareMultisigTx,
  signMultisigTx,
  combineMultisigTxs,
  buildMultisigEscrowFinishTx,
  submitMultisigned,
} = require('../src/multisig');
const custody = require('../src/fulfillmentCustody');

const CODE_HASH = 'c'.repeat(40);
const LIVE = process.env.RUN_LIVE_TESTNET === '1';

describe('2-of-2 multisig release on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let donor;
  let vendor;
  let release;
  // Oracle signer keys: xrpl.org says signers need not be funded accounts.
  const oracleA = xrpl.Wallet.generate('ed25519');
  const oracleB = xrpl.Wallet.generate('ed25519');

  before(async () => {
    client = await connectClient();
    [donor, vendor, release] = await fundTestWallets(client, 3);
  });

  after(async () => {
    if (client && client.isConnected()) await client.disconnect();
  });

  it('SignerListSet + master-key lock, donor escrow, sealed 2-of-2 custody, multi-signed EscrowFinish', async () => {
    const signers = [oracleA, oracleB].map((w) => ({ account: w.address, weight: DOUBLE_ORACLE_POLICY.signerWeight }));
    const signerList = { signerQuorum: DOUBLE_ORACLE_POLICY.signerQuorum, signers };

    // 1. Release account: oracle signer list (2-of-2), then disable its master key.
    const listSet = await submitSignerListSet(client, release, {
      account: release.address, ...signerList, audit: { codeHash: CODE_HASH },
    });
    const sortedSigners = [...signers].sort((a, b) => (a.account < b.account ? -1 : 1));
    const listLookup = await fetchValidatedAuditMemo(client, listSet.hash, {
      event: 'signer-list-set', codeHash: CODE_HASH,
      data: { account: release.address, signerQuorum: 2, signers: sortedSigners },
    });
    assert.equal(listLookup.validated, true);
    assert.equal(listLookup.valid, true);
    console.log('Testnet SignerListSet:', listSet.hash);

    const lock = await disableMasterKey(client, release, { audit: { codeHash: CODE_HASH }, expectedSignerList: signerList });
    console.log('Testnet AccountSet asfDisableMaster:', lock.hash);
    const setup = await getSigningSetup(client, release.address);
    assert.equal(setup.disableMasterKey, true);
    assert.equal(setup.signerQuorum, 2);
    assert.deepEqual(new Set(setup.signers.map((s) => s.account)), new Set([oracleA.address, oracleB.address]));

    // 2. Donor creates the conditional escrow from their own wallet, payable to the vendor.
    const pair = generateConditionPair();
    const amountDrops = '1000000';
    const created = await createConditionalEscrow(client, donor, {
      destination: vendor.address, amountDrops, cancelAfterSeconds: 900,
      condition: pair.condition, fulfillment: pair.fulfillment, audit: { codeHash: CODE_HASH },
    });
    const createHash = extractTxHash(created.result);
    const createLookup = await fetchValidatedAuditMemo(client, createHash, {
      event: 'escrow-create', codeHash: CODE_HASH,
      data: { amountDrops, cancelAfter: created.cancelAfter, condition: pair.condition, destination: vendor.address },
    });
    assert.equal(createLookup.validated, true);
    assert.equal(createLookup.valid, true);
    console.log('Testnet EscrowCreate:', createHash);

    // 3. Seal the fulfillment and split the sealing key between the two signers.
    const binding = { owner: donor.address, offerSequence: created.sequence, condition: pair.condition };
    const { envelope, keyShares } = custody.sealAndSplitForCustodians({ fulfillmentHex: pair.fulfillment, ...binding });
    pair.fulfillment = null; // the generator keeps nothing in plaintext
    const [shareA, shareB] = keyShares;
    assert.throws(() => custody.recoverFulfillment({ envelope, keyShares: [shareA], ...binding }), /at least 2/);
    const fulfillment = custody.recoverFulfillment({ envelope, keyShares: [shareA, shareB], ...binding });
    assert.equal(custody.verifyFulfillmentMatchesCondition(fulfillment, created.condition), true);

    // 4. Both signers confirm -> build, prepare, sign individually, combine, submit.
    const finishTx = buildMultisigEscrowFinishTx({
      account: release.address, ...binding, fulfillment, audit: { codeHash: CODE_HASH },
    });

    // One signer of VeriChar's own oracle alone cannot authorize the release account.
    const lone = await prepareMultisigTx(client, finishTx, 1);
    const loneBlob = combineMultisigTxs([signMultisigTx(oracleA, lone).tx_blob]).tx_blob;
    const loneResult = await client.submit(loneBlob);
    assert.equal(loneResult.result.engine_result, 'tefBAD_QUORUM');

    const prepared = await prepareMultisigTx(client, finishTx, 2);
    assert.equal(prepared.SigningPubKey, '');
    assert.ok(BigInt(prepared.Fee) >= BigInt(calculateMultisigFeeDrops({ signerCount: 2, fulfillmentHex: fulfillment })));
    const blobs = [signMultisigTx(oracleA, prepared).tx_blob, signMultisigTx(oracleB, prepared).tx_blob];
    const combined = combineMultisigTxs(blobs, signerList);

    const vendorBefore = BigInt(await client.getXrpBalance(vendor.address).then((x) => xrpl.xrpToDrops(x)));
    const finished = await submitMultisigned(client, combined.tx_blob);
    const finishHash = extractTxHash(finished);
    console.log('Testnet multi-signed EscrowFinish:', finishHash);

    // 5. Confirm on the validated ledger via tx.
    const finishLookup = await fetchValidatedAuditMemo(client, finishHash, {
      event: 'escrow-finish', codeHash: CODE_HASH,
      data: { condition: created.condition, offerSequence: created.sequence, owner: donor.address, releaseAccount: release.address },
    });
    assert.equal(finishLookup.validated, true);
    assert.equal(finishLookup.valid, true);
    const onLedger = finishLookup.tx.tx_json || finishLookup.tx;
    assert.equal(finishLookup.tx.meta.TransactionResult, 'tesSUCCESS');
    assert.equal(onLedger.SigningPubKey, '');
    assert.equal(onLedger.Signers.length, 2);
    assert.deepEqual(
      new Set(onLedger.Signers.map((s) => s.Signer.Account)),
      new Set([oracleA.address, oracleB.address])
    );
    const vendorAfter = BigInt(xrpl.xrpToDrops(await client.getXrpBalance(vendor.address)));
    assert.equal(vendorAfter - vendorBefore, BigInt(amountDrops));
  });
});
