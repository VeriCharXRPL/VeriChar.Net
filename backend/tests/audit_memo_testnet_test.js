'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const {
  createConditionalEscrow,
  finishEscrow,
  cancelEscrow,
} = require('../src/escrow');
const { runOrganizationCredentialFlow } = require('../src/organizationCredential');
const {
  hashCanonical,
  extractTxHash,
  fetchAndVerifyAuditMemo,
} = require('../src/auditMemo');

const CODE_HASH = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Public Testnet is load-balanced. submitAndWait can finish on one node while a
// later tx lookup lands on a node that has the transaction but has not marked
// that ledger validated yet. Retry only that lag (or txnNotFound). The lookup
// itself still fails closed: an unvalidated result is never treated as valid.
async function fetchValidatedAuditMemo(client, hash, expected) {
  const deadline = Date.now() + 45000;
  let last;
  for (;;) {
    try {
      last = await fetchAndVerifyAuditMemo(client, hash, expected);
      if (last.validated === true || Date.now() >= deadline) return last;
    } catch (err) {
      const code = err?.data?.error || '';
      const msg = `${code} ${err?.message || ''}`;
      if (!/txnNotFound/.test(msg) || Date.now() >= deadline) throw err;
      last = err;
    }
    await sleep(1500);
  }
}


// Live XRPL Testnet suite: runs only when RUN_LIVE_TESTNET=1 (set in GitHub Actions).
const LIVE = process.env.RUN_LIVE_TESTNET === '1';

describe('audit memos on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let sender;
  let vendor;
  let finisher;

  before(async () => {
    client = await connectClient();
    [sender, vendor, finisher] = await fundTestWallets(client, 3);
  });

  after(async () => {
    if (client && client.isConnected()) {
      await client.disconnect();
    }
  });

  it('submits EscrowCreate and EscrowFinish with memos, then verifies them via tx lookup', async () => {
    const amountDrops = '100000';
    const created = await createConditionalEscrow(client, sender, {
      destination: vendor.address,
      amountDrops,
      cancelAfterSeconds: 600,
      audit: { codeHash: CODE_HASH },
    });

    const createHash = extractTxHash(created.result);
    assert.ok(createHash);
    const createData = {
      amountDrops,
      cancelAfter: created.cancelAfter,
      condition: created.condition,
      destination: vendor.address,
    };
    const createLookup = await fetchValidatedAuditMemo(client, createHash, {
      event: 'escrow-create',
      data: createData,
      codeHash: CODE_HASH,
    });
    assert.equal(createLookup.validated, true);
    assert.equal(createLookup.valid, true);
    assert.equal(createLookup.decoded.payload.dataHash, hashCanonical(createData));
    console.log('Testnet EscrowCreate with memo:', createHash);

    const finished = await finishEscrow(client, finisher, {
      owner: sender.address,
      offerSequence: created.sequence,
      condition: created.condition,
      fulfillment: created.fulfillment,
      audit: { codeHash: CODE_HASH },
    });
    const finishHash = extractTxHash(finished);
    assert.ok(finishHash);
    const finishData = {
      condition: created.condition,
      offerSequence: created.sequence,
      owner: sender.address,
    };
    const finishLookup = await fetchValidatedAuditMemo(client, finishHash, {
      event: 'escrow-finish',
      data: finishData,
      codeHash: CODE_HASH,
    });
    assert.equal(finishLookup.validated, true);
    assert.equal(finishLookup.valid, true);
    console.log('Testnet EscrowFinish with memo:', finishHash);
  });

  it('submits EscrowCancel with a memo, then verifies it via tx lookup', async () => {
    const created = await createConditionalEscrow(client, sender, {
      destination: vendor.address,
      amountDrops: '50000',
      cancelAfterSeconds: 5,
      audit: { codeHash: CODE_HASH },
    });
    await new Promise((resolve) => setTimeout(resolve, 20000));

    const canceled = await cancelEscrow(client, finisher, {
      owner: sender.address,
      offerSequence: created.sequence,
      audit: { codeHash: CODE_HASH },
    });
    const cancelHash = extractTxHash(canceled);
    assert.ok(cancelHash);
    const cancelData = {
      offerSequence: created.sequence,
      owner: sender.address,
    };
    const cancelLookup = await fetchValidatedAuditMemo(client, cancelHash, {
      event: 'escrow-cancel',
      data: cancelData,
      codeHash: CODE_HASH,
    });
    assert.equal(cancelLookup.validated, true);
    assert.equal(cancelLookup.valid, true);
    console.log('Testnet EscrowCancel with memo:', cancelHash);
  });

  it('submits credential and permissioned-domain transactions with memos, then verifies them via tx lookup', async () => {
    const result = await runOrganizationCredentialFlow({ audit: { codeHash: CODE_HASH } });
    assert.equal(result.valid, true);
    assert.ok(result.createHash);
    assert.ok(result.acceptHash);
    assert.ok(result.domainHash);

    const issued = await fetchValidatedAuditMemo(client, result.createHash, {
      event: 'credential-issue',
      data: {
        credentialType: 'VERICHAR_ORGANIZATION_REVIEW_V1',
        subject: result.subject,
      },
      codeHash: CODE_HASH,
    });
    assert.equal(issued.validated, true);
    assert.equal(issued.valid, true);

    const accepted = await fetchValidatedAuditMemo(client, result.acceptHash, {
      event: 'credential-accept',
      data: {
        credentialType: 'VERICHAR_ORGANIZATION_REVIEW_V1',
        issuer: result.issuer,
      },
      codeHash: CODE_HASH,
    });
    assert.equal(accepted.validated, true);
    assert.equal(accepted.valid, true);

    const domain = await fetchValidatedAuditMemo(client, result.domainHash, {
      event: 'permissioned-domain-set',
      data: {
        credentialType: 'VERICHAR_ORGANIZATION_REVIEW_V1',
        issuer: result.issuer,
      },
      codeHash: CODE_HASH,
    });
    assert.equal(domain.validated, true);
    assert.equal(domain.valid, true);

    console.log('Testnet CredentialCreate with memo:', result.createHash);
    console.log('Testnet CredentialAccept with memo:', result.acceptHash);
    console.log('Testnet PermissionedDomainSet with memo:', result.domainHash);
  });
});
