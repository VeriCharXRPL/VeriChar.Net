'use strict';

/**
 * Step 1 operational verification: wallet-ownership proof, classic DepositAuth +
 * DepositPreauth (Authorize), and permissionless third-party EscrowCancel.
 *
 * Deterministic unit tests always run (no network). Live XRPL Testnet checks run
 * only when RUN_LIVE_TESTNET=1, using ephemeral in-memory faucet wallets that
 * are never written to disk or git.
 *
 *   XRPL_WS_URL=wss://testnet.xrpl-labs.com RUN_LIVE_TESTNET=1 \
 *     node --test tests/ops_step1_testnet_test.js
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { fetchValidatedTx } = require('./helpers/testnetLookup');
const { createConditionalEscrow } = require('../src/escrow');
const proof = require('../src/walletProof');
const gating = require('../src/depositGating');
const { findExpiredEscrows, buildEscrowCancelTx, cancelExpiredEscrow } = require('../src/escrowAutoCancel');
const { evaluateEscrowExpiries, fetchOwnedEscrows } = require('../src/monitoring');

const CODE_HASH = 'a'.repeat(40);
const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const ESCROW_DROPS = '5000000';
const PAYMENT_DROPS = '1000000';
const NOW = Date.UTC(2026, 11, 1, 8, 30, 0);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function txLedgerIndex(result) {
  const index = Number(result?.ledger_index ?? result?.ledgerIndex);
  return Number.isSafeInteger(index) ? index : null;
}

describe('ops step 1 unit: wallet proof, DepositPreauth Authorize, third-party EscrowCancel', () => {
  const owner = xrpl.Wallet.generate();
  const charity = xrpl.Wallet.generate();
  const sweeper = xrpl.Wallet.generate();

  it('proves wallet ownership with VeriChar verification logic and rejects a wrong key', () => {
    const challenge = proof.createOwnershipChallenge({
      address: charity.address, ein: '00-0000001', nowMs: NOW, ttlSeconds: 300,
    });
    const signed = proof.signOwnershipChallenge(challenge, charity);
    const verified = proof.verifyOwnershipProof({ challenge, ...signed, nowMs: NOW + 1000 });
    assert.equal(verified.valid, true);
    assert.equal(verified.address, charity.address);
    assert.equal(verified.reason, null);
    const audit = proof.ownershipProofAuditData(verified);
    const auditText = JSON.stringify(audit);
    assert.equal(audit.kind, 'wallet-ownership');
    assert.ok(!auditText.includes(charity.address));
    assert.ok(!auditText.includes('00-0000001'));
    assert.ok(!auditText.toLowerCase().includes('seed'));
    assert.ok(!auditText.includes(charity.privateKey));
    assert.equal(
      proof.verifyOwnershipProof({ challenge, publicKey: owner.publicKey, signature: signed.signature, nowMs: NOW + 1000 }).reason,
      'address_mismatch',
    );
    assert.equal(
      proof.verifyOwnershipProof({ challenge, ...signed, nowMs: NOW + 301_000 }).reason,
      'expired',
    );
  });

  it('builds a classic DepositPreauth Authorize transaction (charity authorizes a donor address)', () => {
    const tx = {
      TransactionType: 'DepositPreauth',
      Account: charity.address,
      Authorize: owner.address,
    };
    xrpl.validate(tx);
    assert.equal(tx.Authorize, owner.address);
    assert.equal(tx.Account, charity.address);
    assert.ok(!tx.Unauthorize);
    const enable = gating.buildEnableDepositAuthTx({ account: charity.address });
    assert.equal(enable.SetFlag, gating.ASF_DEPOSIT_AUTH);
    assert.equal(enable.Account, charity.address);
  });

  it('builds a permissionless EscrowCancel signed by a third party, not the donor or recipient', () => {
    const tx = buildEscrowCancelTx({ account: sweeper.address, owner: owner.address, offerSequence: 12 });
    assert.equal(tx.TransactionType, 'EscrowCancel');
    assert.equal(tx.Account, sweeper.address);
    assert.equal(tx.Owner, owner.address);
    assert.equal(tx.OfferSequence, 12);
    assert.notEqual(tx.Account, tx.Owner);
    assert.notEqual(tx.Account, charity.address);
  });
});

describe('ops step 1 live XRPL Testnet operational verification', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let donor;
  let charity;
  let sweeper;
  const evidence = { network: null, faucet: 'ephemeral_in_memory', written_to_disk: false, written_to_git: false };

  before(async () => {
    client = await connectClient();
    evidence.network = client.url;
    [donor, charity, sweeper] = await fundTestWallets(client, 3);
  });

  after(async () => {
    if (client?.isConnected()) await client.disconnect();
  });

  it('proves ownership, enforces DepositAuth, and lets a third party cancel an expired escrow', { timeout: 300_000 }, async () => {
    evidence.accounts = {
      donor: donor.address,
      charity: charity.address,
      sweeper: sweeper.address,
    };

    // a) Cryptographic wallet-ownership proof (off-ledger, VeriChar verifier).
    const challenge = proof.createOwnershipChallenge({ address: charity.address, ein: '00-0000001' });
    const signed = proof.signOwnershipChallenge(challenge, charity);
    const verified = proof.verifyOwnershipProof({ challenge, ...signed });
    assert.equal(verified.valid, true);
    assert.equal(verified.address, charity.address);
    const info = await client.request({ command: 'account_info', account: charity.address, ledger_index: 'validated' });
    assert.equal(info.result.account_data.Account, verified.address);
    assert.equal(info.result.validated, true);
    const proofLedger = Number(info.result.ledger_index);
    evidence.wallet_ownership_proof = {
      valid: true,
      address: verified.address,
      challengeHash: verified.challengeHash,
      publicKeyHash: verified.publicKeyHash,
      validated_ledger_index: Number.isSafeInteger(proofLedger) ? proofLedger : null,
    };

    // b) Enable asfDepositAuth; unauthorized Payment is tecNO_PERMISSION;
    //    classic DepositPreauth Authorize; authorized Payment is tesSUCCESS.
    assert.equal(await gating.isDepositAuthEnabled(client, charity.address), false);
    const depAuth = await gating.enableDepositAuth(client, charity, { audit: { codeHash: CODE_HASH } });
    assert.equal(depAuth.result.meta.TransactionResult, 'tesSUCCESS');
    assert.equal(await gating.isDepositAuthEnabled(client, charity.address), true);
    evidence.deposit_auth_enable = {
      hash: depAuth.result.hash,
      result: 'tesSUCCESS',
      ledger_index: txLedgerIndex(depAuth.result),
    };

    assert.equal(
      (await gating.checkDepositAuthorized(client, { source: donor.address, destination: charity.address })).authorized,
      false,
    );
    const denied = await client.submitAndWait({
      TransactionType: 'Payment',
      Account: donor.address,
      Destination: charity.address,
      Amount: PAYMENT_DROPS,
    }, { wallet: donor, autofill: true });
    assert.equal(denied.result.meta.TransactionResult, 'tecNO_PERMISSION');
    evidence.unauthorized_payment = {
      hash: denied.result.hash,
      result: 'tecNO_PERMISSION',
      ledger_index: txLedgerIndex(denied.result),
    };

    const preauth = await client.submitAndWait({
      TransactionType: 'DepositPreauth',
      Account: charity.address,
      Authorize: donor.address,
    }, { wallet: charity, autofill: true });
    assert.equal(preauth.result.meta.TransactionResult, 'tesSUCCESS');
    evidence.deposit_preauth_authorize = {
      hash: preauth.result.hash,
      result: 'tesSUCCESS',
      ledger_index: txLedgerIndex(preauth.result),
      authorized: donor.address,
    };
    assert.equal(
      (await gating.checkDepositAuthorized(client, { source: donor.address, destination: charity.address })).authorized,
      true,
    );

    const allowed = await client.submitAndWait({
      TransactionType: 'Payment',
      Account: donor.address,
      Destination: charity.address,
      Amount: PAYMENT_DROPS,
    }, { wallet: donor, autofill: true });
    assert.equal(allowed.result.meta.TransactionResult, 'tesSUCCESS');
    evidence.authorized_payment = {
      hash: allowed.result.hash,
      result: 'tesSUCCESS',
      ledger_index: txLedgerIndex(allowed.result),
    };

    // c) Short-lived escrow; after CancelAfter, a third-party account (neither
    //    donor nor recipient) submits EscrowCancel; funds return to the donor.
    const escrow = await createConditionalEscrow(client, donor, {
      destination: charity.address,
      amountDrops: ESCROW_DROPS,
      cancelAfterSeconds: 10,
      audit: { codeHash: CODE_HASH },
    });
    assert.equal(escrow.result.meta.TransactionResult, 'tesSUCCESS');
    evidence.escrow_create = {
      hash: escrow.result.hash,
      result: 'tesSUCCESS',
      ledger_index: txLedgerIndex(escrow.result),
      offerSequence: escrow.sequence,
      cancelAfter: escrow.cancelAfter,
    };

    const early = await findExpiredEscrows(client, donor.address);
    assert.equal(early.expired.some((e) => e.offerSequence === escrow.sequence), false);

    const deadline = Date.now() + 120_000;
    const closeTimeOf = async () => {
      const r = await client.request({ command: 'ledger', ledger_index: 'validated' });
      return { closeTime: r.result.ledger.close_time, ledgerIndex: Number(r.result.ledger_index ?? r.result.ledger.ledger_index) };
    };
    let close;
    while ((close = await closeTimeOf()).closeTime <= escrow.cancelAfter) {
      if (Date.now() > deadline) throw new Error('validated ledger never passed CancelAfter');
      await sleep(2000);
    }
    evidence.cancel_after_passed = { validated_ledger_index: close.ledgerIndex, close_time: close.closeTime };

    const owned = await fetchOwnedEscrows(client, donor.address);
    const expiry = evaluateEscrowExpiries(owned, { nowUnixSeconds: Math.floor(Date.now() / 1000) });
    const flagged = expiry.escrows.find((e) => e.id === xrpl.hashes.hashEscrow(donor.address, escrow.sequence).toUpperCase()
      || e.offer_sequence === escrow.sequence
      || e.cancel_after_unix === escrow.cancelAfter + require('../src/monitoring').RIPPLE_EPOCH_UNIX);
    evidence.escrow_expiry_watchdog = {
      severity: expiry.severity,
      flagged_status: flagged ? flagged.status : null,
    };

    const donorBefore = BigInt((await client.request({
      command: 'account_info', account: donor.address, ledger_index: 'validated',
    })).result.account_data.Balance);
    const sweeperBefore = BigInt((await client.request({
      command: 'account_info', account: sweeper.address, ledger_index: 'validated',
    })).result.account_data.Balance);

    const cancelled = await cancelExpiredEscrow(client, sweeper, {
      owner: donor.address,
      offerSequence: escrow.sequence,
      audit: {
        codeHash: CODE_HASH,
        data: {
          cancelAfter: escrow.cancelAfter,
          offerSequence: escrow.sequence,
          owner: donor.address,
          escrowId: xrpl.hashes.hashEscrow(donor.address, escrow.sequence).toUpperCase(),
        },
      },
    });
    assert.equal(cancelled.result, 'tesSUCCESS');
    assert.equal(cancelled.response.result.tx_json?.Account ?? cancelled.response.result.Account, sweeper.address);
    const cancelTx = cancelled.response.result.tx_json || cancelled.response.result;
    assert.ok(cancelTx.Account === sweeper.address || cancelled.response.result.Account === sweeper.address);
    evidence.escrow_cancel = {
      hash: cancelled.hash,
      result: 'tesSUCCESS',
      ledger_index: txLedgerIndex(cancelled.response.result),
      submitter: sweeper.address,
      owner: donor.address,
      offerSequence: escrow.sequence,
    };

    const donorAfter = BigInt((await client.request({
      command: 'account_info', account: donor.address, ledger_index: 'validated',
    })).result.account_data.Balance);
    const sweeperAfter = BigInt((await client.request({
      command: 'account_info', account: sweeper.address, ledger_index: 'validated',
    })).result.account_data.Balance);
    assert.equal(donorAfter - donorBefore, BigInt(ESCROW_DROPS));
    assert.ok(sweeperAfter < sweeperBefore, 'sweeper only paid the network fee');
    evidence.refund = {
      donor_received_drops: String(donorAfter - donorBefore),
      sweeper_did_not_receive_funds: true,
    };

    // Confirm the cancel submitter was neither donor nor recipient, from the validated tx.
    const tx = await fetchValidatedTx(client, {
      command: 'tx', transaction: cancelled.hash, binary: false, api_version: 2,
    });
    assert.equal(tx.result.validated, true);
    const txJson = tx.result.tx_json || tx.result;
    assert.equal(txJson.TransactionType, 'EscrowCancel');
    assert.equal(txJson.Account, sweeper.address);
    assert.equal(txJson.Owner, donor.address);
    assert.notEqual(txJson.Account, donor.address);
    assert.notEqual(txJson.Account, charity.address);
    evidence.escrow_cancel.validated = tx.result.validated === true;
    if (Number.isSafeInteger(Number(tx.result.ledger_index))) {
      evidence.escrow_cancel.ledger_index = Number(tx.result.ledger_index);
    }

    const text = JSON.stringify(evidence);
    assert.ok(!text.includes(donor.seed) && !text.includes(charity.seed) && !text.includes(sweeper.seed));
    assert.ok(!text.toLowerCase().includes('privatekey'));
    assert.ok(!text.includes(escrow.fulfillment), 'fulfillment must never be recorded');
    console.log(JSON.stringify({ ops_step1_live_evidence: evidence }));
  });
});
