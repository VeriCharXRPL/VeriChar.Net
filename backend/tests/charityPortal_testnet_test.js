'use strict';

/**
 * Live XRPL Testnet: Charity Portal sign-in and need listing, checked against the ledger.
 * Runs only when RUN_LIVE_TESTNET=1. One faucet request (tests/helpers/testnetFaucet.js).
 *   RUN_LIVE_TESTNET=1 node --test tests/charityPortal_testnet_test.js
 *
 * 1. A funded Testnet charity account signs in with its master key pair through the
 *    wallet-ownership proof, and the session is tied to its charity application.
 * 2. The verified charity lists a need naming a funded Testnet vendor account.
 * 3. A donor builds its own conditional EscrowCreate straight from the need's escrow
 *    terms (Destination, Amount in drops, CancelAfter in Ripple-epoch seconds); the
 *    ledger accepts it, the Escrow entry matches the listing, and an EscrowFinish with
 *    the fulfillment pays exactly the listed drops to the vendor, never to the charity.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { generateConditionPair } = require('../src/condition');
const { finishEscrow } = require('../src/escrow');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { signOwnershipChallenge } = require('../src/walletProof');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const DATA_KEY = Buffer.alloc(32, 9).toString('hex');

function memoryApplications() {
  const rows = new Map();
  return {
    rows,
    async create(a, e) {
      rows.set(a.id, {
        id: a.id, kind: a.kind, status: 'submitted', public_listing: a.publicListing, public_name: '', xrpl_account: null,
        private_data: e.data, private_nonce: e.nonce, private_auth_tag: e.authTag, wallet_link_hash: a.walletLinkHash,
        created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
      });
      return { id: a.id, kind: a.kind, status: 'submitted', created_at: new Date().toISOString() };
    },
    async getForReview(id) { return rows.get(id) || null; },
    async findCharitiesByWalletLink(h) { return [...rows.values()].filter((r) => r.wallet_link_hash === h); },
    async listCharitiesWithoutWalletLink() { return []; },
    async setWalletLinkHash() { return false; },
  };
}

async function balance(client, account) {
  const r = await client.request({ command: 'account_info', account, ledger_index: 'validated' });
  return BigInt(r.result.account_data.Balance);
}

describe('charity portal on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let charity;
  let vendor;
  let donor;
  let server;
  let baseUrl;
  let apps;

  async function call(method, path, { body, token } = {}) {
    const response = await fetch(baseUrl + path, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  }

  before(async () => {
    client = await connectClient();
    [donor, charity, vendor] = await fundTestWallets(client, 3);
    apps = memoryApplications();
    server = createApiServer({
      applicationStore: apps,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }),
      rateLimiter: null,
      railsEnv: {},
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (client?.isConnected()) await client.disconnect();
  });

  it('signs in a funded Testnet charity account and lists a need the ledger can escrow and release to the vendor', async () => {
    // The charity account exists on the validated ledger and signs with its master key.
    const info = await client.request({ command: 'account_info', account: charity.classicAddress, ledger_index: 'validated' });
    assert.equal(info.result.account_data.Account, charity.classicAddress);
    assert.equal(xrpl.deriveAddress(charity.publicKey), charity.classicAddress);

    const applied = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Testnet Charity Portal Check', contactName: 'Ops', contactEmail: 'ops@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Testnet check.',
        privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(applied.status, 201);
    const row = apps.rows.get(applied.body.application.id);
    Object.assign(row, { status: 'verified', public_name: 'Testnet Charity Portal Check', xrpl_account: charity.classicAddress });

    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charity.classicAddress, ein: '123456789' } });
    const session = await call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, charity) } });
    assert.equal(session.status, 201);
    assert.equal(session.body.charity.xrplAccount, charity.classicAddress);
    const token = session.body.session.token;

    const listed = await call('POST', '/v1/charity/needs', {
      token,
      body: {
        item: 'Testnet need: blankets', quantity: 3, unitPriceXrp: '0.75', vendorName: 'Testnet Vendor',
        vendorAddress: vendor.classicAddress,
        description: 'Live Testnet check of need terms.',
        listingExpiresAt: new Date(Date.now() + 2 * 86400 * 1000).toISOString(), cancelAfterDays: 1,
      },
    });
    assert.equal(listed.status, 201);
    const need = listed.body.need;
    assert.equal(need.totalDrops, xrpl.xrpToDrops('2.25'));
    // Stage 5: VeriChar assigns every need its own gift tag; the charity does not send one.
    const giftTag = need.destinationTag;
    assert.ok(Number.isInteger(giftTag) && giftTag >= 1 && giftTag <= 4294967295, 'the need gets its own gift tag');

    const pub = await call('GET', '/v1/public/needs');
    const listedNeed = pub.body.needs.find((n) => n.id === need.id);
    assert.equal(listedNeed.destinationTag, giftTag);
    const terms = listedNeed.escrowTerms;
    assert.equal(terms.destination, vendor.classicAddress);
    assert.equal(terms.destinationTag, giftTag, 'the published escrow terms carry the need gift tag');
    assert.equal(terms.destinationTagRequired, true);

    // Donor's own conditional escrow, built only from the published terms.
    const { condition, fulfillment } = generateConditionPair();
    const ledger = await client.request({ command: 'ledger', ledger_index: 'validated' });
    const closeTime = ledger.result.ledger.close_time; // Ripple-epoch seconds
    assert.ok(Math.abs(terms.cancelAfterIfSignedNow - 86400 - closeTime) < 600,
      'CancelAfter is Ripple-epoch seconds: validated close_time + window (within clock skew)');
    const tx = {
      TransactionType: 'EscrowCreate',
      Account: donor.classicAddress,
      Destination: terms.destination,
      DestinationTag: terms.destinationTag,
      Amount: terms.amountDrops,
      Condition: condition,
      CancelAfter: terms.cancelAfterIfSignedNow,
    };
    xrpl.validate(tx);
    const prepared = await client.autofill(tx);
    const created = await client.submitAndWait(donor.sign(prepared).tx_blob);
    assert.equal(created.result.meta.TransactionResult, 'tesSUCCESS');

    const entries = await client.request({ command: 'account_objects', account: donor.classicAddress, type: 'escrow', ledger_index: 'validated' });
    const escrow = entries.result.account_objects.find((o) => o.PreviousTxnID === created.result.hash);
    assert.ok(escrow, 'Escrow entry exists');
    assert.equal(escrow.Destination, vendor.classicAddress);
    assert.equal(escrow.DestinationTag, giftTag, 'the ledger escrow carries the need gift tag');
    assert.equal(escrow.Amount, need.totalDrops);
    assert.equal(escrow.CancelAfter, terms.cancelAfterIfSignedNow);
    assert.equal(escrow.Condition, condition);

    const vendorBefore = await balance(client, vendor.classicAddress);
    const charityBefore = await balance(client, charity.classicAddress);
    const finished = await finishEscrow(client, donor, { owner: donor.classicAddress, offerSequence: prepared.Sequence, condition, fulfillment });
    assert.equal(await balance(client, vendor.classicAddress) - vendorBefore, BigInt(need.totalDrops), 'vendor receives exactly the listed drops');
    assert.equal(await balance(client, charity.classicAddress), charityBefore, 'the charity never receives the funds');
    console.log(`Testnet charity portal check: charity ${charity.classicAddress}, vendor ${vendor.classicAddress}, EscrowCreate ${created.result.hash}, EscrowFinish ${finished.hash}`);
  });
});
