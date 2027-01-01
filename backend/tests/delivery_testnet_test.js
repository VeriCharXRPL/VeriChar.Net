'use strict';

/**
 * Live XRPL Testnet: delivery confirmation end to end, checked against the validated ledger.
 * Runs only when RUN_LIVE_TESTNET=1. One faucet request (tests/helpers/testnetFaucet.js).
 *   RUN_LIVE_TESTNET=1 node --test tests/delivery_testnet_test.js
 * Optional: DELIVERY_E2E_REPORT=/path/report.json writes the transaction hashes.
 *
 * 1. Release: a donor creates a conditional escrow (PREIMAGE-SHA-256, CancelAfter) to the
 *    vendor from the need's terms; the fulfillment is sealed and split 2-of-2 between
 *    custodians, and the plaintext is dropped. The escrow is linked through the API (read
 *    from the ledger), the vendor signs proof of delivery, the charity's wallet confirms,
 *    and a custodian recovers the fulfillment locally and submits the release package.
 *    The ledger shows the escrow gone, the vendor paid exactly the listed drops, the
 *    charity untouched, and the memo hash-matches the gate's audit data.
 * 2. Dispute: the charity reports a problem; confirmation and new proofs are blocked and
 *    the escrow stays locked on the ledger.
 * 3. Refund: an escrow with a short CancelAfter is cancelled after it passes; the API
 *    records the refund from the ledger.
 */

const { locationBody } = require('./helpers/locationFixture');
const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { fetchValidatedTx } = require('./helpers/testnetLookup');
const { generateConditionPair } = require('../src/condition');
const { createConditionalEscrow } = require('../src/escrow');
const { buildNeedMemo } = require('../src/needMemo');
const { cancelExpiredEscrow } = require('../src/escrowAutoCancel');
const custody = require('../src/fulfillmentCustody');
const { releaseFromPackage } = require('../src/releaseEscrow');
const { verifyAuditMemo } = require('../src/auditMemo');
const { signStatement } = require('../src/signStatement');
const { signOwnershipChallenge } = require('../src/walletProof');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const DATA_KEY = Buffer.alloc(32, 4).toString('hex');
const CODE_HASH = 'e'.repeat(40);
const DAY = 86400 * 1000;
const sha = (t) => createHash('sha256').update(t).digest('hex');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function balance(client, account) {
  const r = await client.request({ command: 'account_info', account, ledger_index: 'validated' });
  return BigInt(r.result.account_data.Balance);
}

async function escrowOnLedger(client, owner, seq) {
  try {
    await client.request({ command: 'ledger_entry', escrow: { owner, seq }, ledger_index: 'validated' });
    return true;
  } catch (error) {
    if (error?.data?.error === 'entryNotFound') return false;
    throw error;
  }
}

describe('delivery confirmation on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1', timeout: 600_000 }, () => {
  let client;
  let donor;
  let charity;
  let vendor;
  let custodian;
  let server;
  let base;
  let token;
  const hashes = {};

  const call = async (method, path, { body, auth } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(auth ? { authorization: `Bearer ${auth}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  async function publishNeed(item) {
    const r = await call('POST', '/v1/charity/needs', {
      auth: token,
      body: {
        item, quantity: 3, unitPriceXrp: '0.75', vendorName: 'Testnet Vendor', vendorAddress: vendor.classicAddress,
        description: 'Live Testnet delivery check.', listingExpiresAt: new Date(Date.now() + 2 * DAY).toISOString(), cancelAfterDays: 1,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    return r.body.need;
  }

  async function donorEscrow(need, cancelAfterSeconds) {
    const pair = generateConditionPair();
    const created = await createConditionalEscrow(client, donor, {
      destination: vendor.classicAddress, amountDrops: need.totalDrops, cancelAfterSeconds, condition: pair.condition, fulfillment: pair.fulfillment,
      destinationTag: need.destinationTag, memos: [buildNeedMemo(need.id)],
    });
    const binding = { owner: donor.classicAddress, offerSequence: created.sequence, condition: pair.condition };
    const sealed = custody.sealAndSplitForCustodians({ fulfillmentHex: pair.fulfillment, ...binding });
    pair.fulfillment = null; // the generator keeps nothing in plaintext
    return { ...created, fulfillment: undefined, binding, sealed, hash: String(created.result.hash).toUpperCase() };
  }

  async function link(need, escrow) {
    const r = await call('POST', `/v1/deliveries/needs/${need.id}/escrows`, { body: { owner: donor.classicAddress, sequence: escrow.sequence } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    return r.body.escrow;
  }

  async function vendorProof(escrowId, files) {
    const evidence = Object.entries(files).map(([kind, content]) => ({ kind, sha256: sha(content) }));
    const p = await call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, { body: { evidence, deliveredAt: new Date(Date.now() - 3600_000).toISOString(), location: locationBody() } });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const f = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, {
      body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) },
    });
    assert.equal(f.status, 200, JSON.stringify(f.body));
    return f.body.proof;
  }

  async function decide(proofId, decision, reason) {
    const s = await call('POST', `/v1/charity/deliveries/${proofId}/decision`, { auth: token, body: { decision, ...(reason ? { reason } : { location: locationBody() }) } });
    assert.equal(s.status, 201, JSON.stringify(s.body));
    return call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, {
      auth: token, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) },
    });
  }

  before(async () => {
    client = await connectClient();
    [donor, charity, vendor, custodian] = await fundTestWallets(client, 4);
    const apps = createFakeApplicationStore();
    server = createApiServer({
      applicationStore: apps,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }),
      resolveCharity: (id) => apps.getForReview(id),
      deliveryStore: createMemoryDeliveryStore(),
      codeHash: CODE_HASH,
      rateLimiter: null,
      railsEnv: {},
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const applied = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Testnet Delivery Check', contactName: 'Ops', contactEmail: 'ops@example.org', taxId: '12-3456789',
        xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Testnet check.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(applied.status, 201);
    apps.rows.get(applied.body.application.id).status = 'verified';
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charity.classicAddress, ein: '123456789' } });
    const session = await call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, charity) } });
    assert.equal(session.status, 201);
    token = session.body.session.token;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (client?.isConnected()) await client.disconnect();
    const report = { network: 'testnet', explorer: 'https://testnet.xrpl.org/transactions/', accounts: {
      donor: donor?.classicAddress, charity: charity?.classicAddress, vendor: vendor?.classicAddress, custodian: custodian?.classicAddress,
    }, transactions: hashes };
    console.log(`delivery e2e: ${JSON.stringify(report)}`);
    if (process.env.DELIVERY_E2E_REPORT) fs.writeFileSync(process.env.DELIVERY_E2E_REPORT, `${JSON.stringify(report, null, 2)}\n`);
  });

  it('release: escrow -> proof -> charity confirmation -> custodian EscrowFinish, verified on the ledger', async () => {
    const need = await publishNeed('Testnet need: blankets');
    const escrow = await donorEscrow(need, 86400);
    hashes.release_escrow_create = escrow.hash;

    const cands = await call('GET', `/v1/deliveries/needs/${need.id}/candidates`);
    assert.ok(cands.body.candidates.some((x) => x.sequence === escrow.sequence && x.createTxHash === escrow.hash), JSON.stringify(cands.body));
    const linked = await link(need, escrow);
    assert.equal(linked.amountDrops, need.totalDrops);
    assert.equal(linked.condition, escrow.condition);
    assert.equal(linked.destinationTag, need.destinationTag);
    assert.equal(linked.matchMethod, 'destination_tag');

    const proof = await vendorProof(linked.id, { invoice: 'Invoice 1001: 3 blankets at 0.75 XRP', photo: 'photo bytes of the delivered blankets' });
    assert.equal(proof.status, 'pending');

    const vendorBefore = await balance(client, vendor.classicAddress);
    const charityBefore = await balance(client, charity.classicAddress);
    const confirmed = await decide(proof.id, 'confirm');
    assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
    const pkg = confirmed.body.proof.releasePackage;
    assert.equal(pkg.unsigned_escrow_finish.Fulfillment, undefined);

    // Custodian, on its own machine: recover with both shares, sign, submit.
    const fulfillment = custody.recoverFulfillment({ envelope: escrow.sealed.envelope, keyShares: escrow.sealed.keyShares, ...escrow.binding });
    const released = await releaseFromPackage({ client, wallet: custodian, releasePackage: JSON.parse(JSON.stringify(pkg)), fulfillment });
    hashes.release_escrow_finish = released.hash;
    assert.equal(released.result, 'tesSUCCESS');

    const tx = await fetchValidatedTx(client, { command: 'tx', transaction: released.hash });
    assert.equal(tx.result.validated, true);
    const txj = tx.result.tx_json || tx.result;
    assert.equal(txj.TransactionType, 'EscrowFinish');
    assert.equal(txj.Owner, donor.classicAddress);
    assert.equal(txj.OfferSequence, escrow.sequence);
    const memo = verifyAuditMemo(txj.Memos, { data: pkg.audit_data, codeHash: CODE_HASH, event: 'vendor-pod-verified' });
    assert.equal(memo.valid, true, memo.reasons.join(', '));
    assert.equal(await escrowOnLedger(client, donor.classicAddress, escrow.sequence), false, 'escrow is gone');
    assert.equal(await balance(client, vendor.classicAddress) - vendorBefore, BigInt(need.totalDrops), 'vendor paid exactly the listed drops');
    assert.equal(await balance(client, charity.classicAddress), charityBefore, 'the charity never receives the funds');

    const check = await call('POST', `/v1/deliveries/escrows/${linked.id}/check`, { body: { txHash: released.hash } });
    assert.equal(check.body.escrow.status, 'released', JSON.stringify(check.body));
    const view = await call('GET', `/v1/deliveries/needs/${need.id}`, { auth: token }); // participant-only view: the need's charity
    assert.equal(view.body.stage, 'released');
    assert.equal(view.body.gifts[0].timeline.at(-1).explorerUrl, `https://testnet.xrpl.org/transactions/${released.hash}`);
  });

  it('dispute: the charity reports a problem; nothing can be confirmed and the escrow stays locked', async () => {
    const need = await publishNeed('Testnet need: cots');
    const escrow = await donorEscrow(need, 86400);
    hashes.dispute_escrow_create = escrow.hash;
    const linked = await link(need, escrow);
    const proof = await vendorProof(linked.id, { invoice: 'Invoice 1002: 3 cots', carrier_tracking: 'Tracking 1Z-TEST-0002' });
    const disputed = await decide(proof.id, 'dispute', 'wrong_items');
    assert.equal(disputed.status, 200, JSON.stringify(disputed.body));
    assert.equal(disputed.body.proof.status, 'disputed');
    assert.equal(disputed.body.proof.releasePackage, undefined);
    const again = await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { auth: token, body: { decision: 'confirm', location: locationBody() } });
    assert.equal(again.body.error, 'proof_not_pending');
    const retry = await call('POST', `/v1/deliveries/escrows/${linked.id}/proofs`, { body: { evidence: [{ kind: 'invoice', sha256: sha('x') }, { kind: 'photo', sha256: sha('y') }], deliveredAt: new Date().toISOString(), location: locationBody() } });
    assert.equal(retry.body.error, 'gift_disputed');
    const check = await call('POST', `/v1/deliveries/escrows/${linked.id}/check`, { body: {} });
    assert.equal(check.body.ledger, 'still_locked');
    assert.equal(await escrowOnLedger(client, donor.classicAddress, escrow.sequence), true);
  });

  it('refund: after CancelAfter anyone can return the gift to the donor; the API records it from the ledger', async () => {
    const need = await publishNeed('Testnet need: lanterns');
    const escrow = await donorEscrow(need, 20);
    hashes.refund_escrow_create = escrow.hash;
    const linked = await link(need, escrow);
    for (let i = 0; i < 30; i += 1) {
      const l = await client.request({ command: 'ledger', ledger_index: 'validated' });
      if (l.result.ledger.close_time > escrow.cancelAfter) break;
      await sleep(4000);
    }
    const donorBefore = await balance(client, donor.classicAddress);
    const cancelled = await cancelExpiredEscrow(client, custodian, { owner: donor.classicAddress, offerSequence: escrow.sequence });
    assert.equal(cancelled.result, 'tesSUCCESS');
    hashes.refund_escrow_cancel = String(cancelled.hash).toUpperCase();
    assert.equal(await balance(client, donor.classicAddress) - donorBefore, BigInt(need.totalDrops), 'donor refunded in full');
    const check = await call('POST', `/v1/deliveries/escrows/${linked.id}/check`, { body: { txHash: hashes.refund_escrow_cancel } });
    assert.equal(check.body.escrow.status, 'refunded', JSON.stringify(check.body));
    const view = await call('GET', `/v1/deliveries/needs/${need.id}`, { auth: token }); // participant-only view: the need's charity
    assert.equal(view.body.gifts[0].timeline.at(-1).key, 'refunded');
  });
});
