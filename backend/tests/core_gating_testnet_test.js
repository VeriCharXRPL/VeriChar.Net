'use strict';

/**
 * Live XRPL Testnet: wallet-ownership proof, DepositAuth + credential DepositPreauth,
 * Permissioned Domain gate, and a permissionless third-party EscrowCancel sweep.
 * Runs only when RUN_LIVE_TESTNET=1. One faucet request (tests/helpers/testnetFaucet.js);
 * the other accounts are funded by XRPL Payments. config.js restricts XRPL_WS_URL to
 * xrpl.org-listed Testnet hosts.
 *   RUN_LIVE_TESTNET=1 node --test tests/core_gating_testnet_test.js
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { createConditionalEscrow } = require('../src/escrow');
const { attachAuditMemo } = require('../src/auditMemo');
const { fetchValidatedAuditMemo } = require('./helpers/testnetLookup');
const { buildCredentialCreateTx } = require('../src/credentialLifecycle');
const proof = require('../src/walletProof');
const gating = require('../src/depositGating');
const { findExpiredEscrows, sweepExpiredEscrows } = require('../src/escrowAutoCancel');

const CODE_HASH = 'f'.repeat(40);
const LIVE = process.env.RUN_LIVE_TESTNET === '1';
// Lab credential type for this protocol exercise (not a product credential).
const LAB_CREDENTIAL_TYPE = xrpl.convertStringToHex('VERICHAR_LAB_DEPOSIT_GATE_V1').toUpperCase();
const ESCROW_DROPS = '5000000';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function submitOk(client, wallet, tx) {
  const response = await client.submitAndWait(tx, { wallet, autofill: true });
  assert.equal(response.result.meta.TransactionResult, 'tesSUCCESS', `${tx.TransactionType}`);
  return response.result;
}

async function validatedBalance(client, account) {
  const r = await client.request({ command: 'account_info', account, ledger_index: 'validated' });
  return BigInt(r.result.account_data.Balance);
}

async function validatedCloseTime(client) {
  const r = await client.request({ command: 'ledger', ledger_index: 'validated' });
  return r.result.ledger.close_time;
}

describe('core gating on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let donor; // escrow owner and credentialed sender
  let org; // recipient (charity / vendor) that gates deposits
  let sweeper; // independent third party with no role in the escrow
  let issuer; // lab credential issuer
  const hashes = {};

  before(async () => {
    client = await connectClient();
    [donor, org, sweeper, issuer] = await fundTestWallets(client, 4);
  });

  after(async () => {
    if (client?.isConnected()) await client.disconnect();
  });

  it('proves wallet ownership, gates deposits by credential, and lets a third party refund the donor', { timeout: 300_000 }, async () => {
    // 1. Cryptographic wallet-ownership proof for the recipient (off-ledger, no fee).
    const challenge = proof.createOwnershipChallenge({ address: org.address, ein: '00-0000001' });
    const signed = proof.signOwnershipChallenge(challenge, org);
    const verified = proof.verifyOwnershipProof({ challenge, ...signed });
    assert.equal(verified.valid, true);
    assert.equal(verified.address, org.address);
    const info = await client.request({ command: 'account_info', account: org.address, ledger_index: 'validated' });
    assert.equal(info.result.account_data.Account, verified.address); // the proven address is a live account
    assert.equal(proof.verifyOwnershipProof({ challenge, publicKey: donor.publicKey, signature: signed.signature }).reason, 'address_mismatch');

    // 2. Recipient enables Deposit Authorization.
    assert.equal(await gating.isDepositAuthEnabled(client, org.address), false);
    const depAuth = await gating.enableDepositAuth(client, org, { audit: { codeHash: CODE_HASH } });
    hashes.accountSetDepositAuth = depAuth.result.hash;
    assert.equal(await gating.isDepositAuthEnabled(client, org.address), true);

    // 3. Issuer issues a lab credential to the donor; the donor accepts it.
    hashes.credentialCreate = (await submitOk(client, issuer, buildCredentialCreateTx({
      issuer: issuer.address, subject: donor.address, credentialType: LAB_CREDENTIAL_TYPE,
    }))).hash;
    hashes.credentialAccept = (await submitOk(client, donor, {
      TransactionType: 'CredentialAccept', Account: donor.address, Issuer: issuer.address, CredentialType: LAB_CREDENTIAL_TYPE,
    })).hash;

    // 4. Recipient preauthorizes that credential (DepositPreauth AuthorizeCredentials).
    const credentials = [{ issuer: issuer.address, credentialType: LAB_CREDENTIAL_TYPE }];
    const preauth = await gating.authorizeCredentialDeposit(client, org, { credentials, audit: { codeHash: CODE_HASH } });
    hashes.depositPreauthAuthorize = preauth.result.hash;
    const preauthMemo = await fetchValidatedAuditMemo(client, preauth.result.hash, {
      event: 'deposit-preauth',
      codeHash: CODE_HASH,
      data: { account: org.address, action: 'authorize', credentials: [{ issuer: issuer.address, credentialType: LAB_CREDENTIAL_TYPE }] },
    });
    assert.equal(preauthMemo.valid, true);
    assert.equal(preauthMemo.validated, true);

    // 5. Permissioned Domain owned by the recipient that accepts the same credential.
    const domainTx = attachAuditMemo({
      TransactionType: 'PermissionedDomainSet',
      Account: org.address,
      AcceptedCredentials: [{ Credential: { Issuer: issuer.address, CredentialType: LAB_CREDENTIAL_TYPE } }],
    }, { codeHash: CODE_HASH, data: { issuer: issuer.address, credentialType: LAB_CREDENTIAL_TYPE } }, 'permissioned-domain-set');
    const domainResult = await submitOk(client, org, domainTx);
    hashes.permissionedDomainSet = domainResult.hash;
    const domainId = domainResult.meta.AffectedNodes
      .find((n) => n.CreatedNode?.LedgerEntryType === 'PermissionedDomain').CreatedNode.LedgerIndex;

    const gate = await gating.verifyDomainAndCredentialGate(client, {
      domainId, account: donor.address, issuer: issuer.address, credentialType: LAB_CREDENTIAL_TYPE,
    });
    assert.equal(gate.allowed, true);
    assert.equal(gate.reason, 'credential_valid');
    assert.equal(gate.domainOwner, org.address);
    const credentialId = gate.matched.credentialId;
    const outsider = await gating.verifyDomainAndCredentialGate(client, { domainId, account: sweeper.address });
    assert.equal(outsider.allowed, false);
    assert.equal(outsider.reason, 'credential_missing');

    // 6. The ledger enforces the gate: deposit_authorized and real Payments.
    assert.equal((await gating.checkDepositAuthorized(client, { source: donor.address, destination: org.address })).authorized, false);
    assert.equal((await gating.checkDepositAuthorized(client, {
      source: donor.address, destination: org.address, credentialIds: [credentialId],
    })).authorized, true);
    const noCreds = await client.submitAndWait({
      TransactionType: 'Payment', Account: donor.address, Destination: org.address, Amount: '1000000',
    }, { wallet: donor, autofill: true });
    assert.equal(noCreds.result.meta.TransactionResult, 'tecNO_PERMISSION');
    hashes.paymentWithoutCredential = noCreds.result.hash;
    hashes.paymentWithCredential = (await submitOk(client, donor, {
      TransactionType: 'Payment', Account: donor.address, Destination: org.address, Amount: '1000000', CredentialIDs: [credentialId],
    })).hash;

    // 7. Donor escrow to the recipient with a short CancelAfter; nobody can cancel early.
    const escrow = await createConditionalEscrow(client, donor, {
      destination: org.address, amountDrops: ESCROW_DROPS, cancelAfterSeconds: 10, audit: { codeHash: CODE_HASH },
    });
    hashes.escrowCreate = escrow.result.hash;
    const early = await findExpiredEscrows(client, donor.address);
    assert.equal(early.expired.some((e) => e.offerSequence === escrow.sequence), false);
    assert.ok(early.pending >= 1);

    const deadline = Date.now() + 120_000;
    while ((await validatedCloseTime(client)) <= escrow.cancelAfter) {
      if (Date.now() > deadline) throw new Error('validated ledger never passed CancelAfter');
      await sleep(2000);
    }

    // 8. An independent third party sweeps; the XRP returns to the donor, not the sweeper.
    const donorBefore = await validatedBalance(client, donor.address);
    const sweeperBefore = await validatedBalance(client, sweeper.address);
    const sweep = await sweepExpiredEscrows(client, donor.address, sweeper, { audit: { codeHash: CODE_HASH } });
    assert.equal(sweep.cancelledCount, 1);
    assert.equal(sweep.failed.length, 0);
    const [cancelled] = sweep.cancelled;
    assert.equal(cancelled.offerSequence, escrow.sequence);
    assert.equal(cancelled.result, 'tesSUCCESS');
    assert.equal(cancelled.escrowId, xrpl.hashes.hashEscrow(donor.address, escrow.sequence).toUpperCase());
    hashes.escrowCancel = cancelled.hash;

    const cancelMemo = await fetchValidatedAuditMemo(client, cancelled.hash, {
      event: 'escrow-cancel',
      codeHash: CODE_HASH,
      data: { cancelAfter: escrow.cancelAfter, escrowId: cancelled.escrowId, offerSequence: escrow.sequence, owner: donor.address },
    });
    assert.equal(cancelMemo.valid, true);
    assert.equal(cancelMemo.validated, true);
    assert.equal(cancelMemo.tx.tx_json.Account, sweeper.address);
    assert.equal(cancelMemo.tx.tx_json.Owner, donor.address);

    const donorAfter = await validatedBalance(client, donor.address);
    const sweeperAfter = await validatedBalance(client, sweeper.address);
    assert.equal(donorAfter - donorBefore, BigInt(ESCROW_DROPS)); // full refund, donor paid no fee
    assert.ok(sweeperAfter < sweeperBefore); // sweeper only paid the network fee

    // 9. Idempotent: a second sweep finds nothing to cancel.
    const again = await sweepExpiredEscrows(client, donor.address, sweeper);
    assert.equal(again.expiredFound, 0);
    assert.equal(again.cancelledCount, 0);

    // 10. Recipient revokes the credential preauthorization; the gate closes again.
    const unauth = await gating.unauthorizeCredentialDeposit(client, org, { credentials, audit: { codeHash: CODE_HASH } });
    hashes.depositPreauthUnauthorize = unauth.result.hash;
    assert.equal((await gating.checkDepositAuthorized(client, {
      source: donor.address, destination: org.address, credentialIds: [credentialId],
    })).authorized, false);

    console.log(JSON.stringify({ ...hashes, donor: donor.address, org: org.address, sweeper: sweeper.address, issuer: issuer.address, domainId }));
  });
});
