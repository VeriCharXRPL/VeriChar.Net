'use strict';

/**
 * Participant-only delivery reads (HTTP against the real API server, fake validated ledger):
 * GET /v1/deliveries/needs/:id, GET /v1/custody/needs/:id/release-keys, GET /v1/custody/release-queue.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { generateConditionPair } = require('../src/condition');
const { deriveDeliveryVisualCode } = require('../src/deliveryConfirmation');
const { encryptPrivateData } = require('../src/applicationData');
const { hashSessionToken, createSessionToken } = require('../src/charityPortal');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { fullSession } = require('./helpers/accountSession');

const DATA_KEY = Buffer.alloc(32, 7).toString('hex');
const sha = (t) => createHash('sha256').update(t).digest('hex');

function createFakeLedger() {
  const escrows = new Map();
  const key = (o, s) => `${o}:${s}`;
  return {
    add(f) { escrows.set(key(f.owner, f.sequence), f); },
    async readEscrow({ owner, sequence }) { return escrows.get(key(owner, sequence)) || null; },
    async listEscrowsTo(vendor) { return [...escrows.values()].filter((e) => e.destination === vendor); },
    async accountSettings() { return { exists: true, requireDestTag: true, depositAuth: false }; },
    async validatedLedgerIndex() { return 1000; },
    async historyCovers() { return true; },
    async readEscrowCreateTx() { return null; },
    async findEscrowOutcome() { return { state: 'open' }; },
  };
}

describe('participant-only delivery reads', () => {
  let server;
  let base;
  const ledger = createFakeLedger();
  const apps = createFakeApplicationStore();
  const portalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id), now: () => Date.now() });
  const donor = xrpl.Wallet.generate();
  const strangerVendor = xrpl.Wallet.generate();
  const strangerDonor = xrpl.Wallet.generate();
  const parties = {};

  const call = async (method, path, { token, account, cookie } = {}) => {
    const res = await fetch(base + path, {
      method,
      headers: {
        ...(method !== 'GET' ? { 'content-type': 'application/json', 'x-verichar-csrf': '1' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(account ? { 'x-verichar-account-session': account } : {}),
        ...(cookie ? { cookie } : {}),
      },
      ...(method !== 'GET' ? { body: '{}' } : {}),
    });
    return { status: res.status, body: await res.json() };
  };

  async function charity({ name, protectedCharity }) {
    const wallet = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
    const id = randomUUID();
    const enc = encryptPrivateData({ legalName: name, taxId: '12-' + Math.floor(1e6 + Math.random() * 8e6), contactEmail: 'ops@example.org', xrplAccount: wallet.classicAddress }, Buffer.from(DATA_KEY, 'hex'), { id, kind: 'charity' });
    await apps.create({ id, kind: 'charity', publicListing: true, publicName: name, publicSummary: 'Relief', xrplAccount: wallet.classicAddress }, enc);
    const bio = { areaOnly: protectedCharity, city: 'Austinville', region: 'TX', country: 'US', postalCode: protectedCharity ? '' : '78701' };
    Object.assign(apps.rows.get(id), { status: 'verified', xrpl_account: wallet.classicAddress, public_bio: bio });
    const token = createSessionToken();
    await portalStore.createSession({ tokenHash: hashSessionToken(token), applicationId: id, address: wallet.classicAddress, expiresAt: Date.now() + 3600_000, authMethod: 'wallet' });
    return { id, wallet, token };
  }

  async function setupNeed(c, vendor, sequence) {
    const created = await fetch(base + '/v1/charity/needs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + c.token },
      body: JSON.stringify({
        item: 'Blankets', quantity: 4, unitPriceXrp: '3', vendorName: 'Warm Supply', vendorAddress: vendor.classicAddress,
        description: 'Leave at the side door.', postalCode: '78701',
        listingExpiresAt: new Date(Date.now() + 20 * 86400_000).toISOString(), cancelAfterDays: 21,
      }),
    });
    const body = await created.json();
    assert.equal(created.status, 201, JSON.stringify(body));
    const need = body.need;
    const { condition } = generateConditionPair();
    ledger.add({
      owner: donor.classicAddress, sequence, destination: vendor.classicAddress, destinationTag: need.destinationTag, amount: String(need.totalDrops),
      condition, cancelAfter: xrpl.unixTimeToRippleTime(Date.now()) + 20 * 86400, finishAfter: null,
      createTxHash: sha('c' + sequence).toUpperCase(), createdAt: new Date().toISOString(),
    });
    const linked = await fetch(base + `/v1/deliveries/needs/${need.id}/escrows`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ owner: donor.classicAddress, sequence }),
    });
    assert.equal(linked.status, 201, await linked.text());
    return { need, condition, visualCode: deriveDeliveryVisualCode(condition) };
  }

  before(async () => {
    server = createApiServer({
      corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationStore: apps, applicationDataKey: DATA_KEY,
      charityPortalStore: portalStore, deliveryStore: createMemoryDeliveryStore(), donorStore: createMemoryDonorStore(),
      accountSecurityStore: createMemoryAccountSecurityStore(), resolveCharity: (id) => apps.getForReview(id),
      deliveryLedger: ledger, walletProofNonces: createMemoryNonceStore(),
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${server.address().port}`;
    parties.open = await charity({ name: 'Open Pantry', protectedCharity: false });
    parties.hidden = await charity({ name: 'Hidden Shelter', protectedCharity: true });
    parties.vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
    parties.openGift = await setupNeed(parties.open, parties.vendor, 11);
    parties.hiddenGift = await setupNeed(parties.hidden, parties.vendor, 12);
    parties.vendorSession = (await fullSession(base, 'vendor', parties.vendor, () => Date.now())).token;
    parties.otherVendorSession = (await fullSession(base, 'vendor', strangerVendor, () => Date.now())).token;
    parties.donorSession = (await fullSession(base, 'donor', donor, () => Date.now())).token;
    parties.otherDonorSession = (await fullSession(base, 'donor', strangerDonor, () => Date.now())).token;
  });
  after(async () => { if (server) await new Promise((r) => server.close(r)); });

  const needPath = (g) => `/v1/deliveries/needs/${g.need.id}`;

  it('gives an anonymous caller the public summary only, with no gift, donor wallet, delivery code, or condition', async () => {
    for (const g of [parties.openGift, parties.hiddenGift]) {
      const r = await call('GET', needPath(g));
      assert.equal(r.status, 200);
      assert.deepEqual(r.body.gifts, []);
      assert.equal(r.body.need.id, g.need.id);
      assert.equal(typeof r.body.charity.name, 'string');
      const text = JSON.stringify(r.body);
      for (const secret of [donor.classicAddress, g.condition, g.visualCode, 'Leave at the side door.']) assert.equal(text.includes(secret), false, secret);
    }
  });

  it('gives the assigned vendor, the charity, and the donor the gift with its delivery code', async () => {
    const g = parties.openGift;
    const vendor = await call('GET', needPath(g), { account: parties.vendorSession });
    assert.equal(vendor.body.viewer, 'vendor');
    assert.equal(vendor.body.gifts[0].escrow.visualCode, g.visualCode);
    assert.equal(vendor.body.gifts[0].escrow.owner, donor.classicAddress);
    assert.equal(vendor.body.need.description, 'Leave at the side door.');

    const charityView = await call('GET', needPath(g), { token: parties.open.token });
    assert.equal(charityView.body.viewer, 'charity');
    assert.equal(charityView.body.gifts[0].escrow.visualCode, g.visualCode);

    const donorView = await call('GET', needPath(g), { account: parties.donorSession });
    assert.equal(donorView.body.viewer, 'donor');
    assert.equal(donorView.body.gifts[0].escrow.owner, donor.classicAddress);
  });

  it('treats another vendor, another charity, and another donor as the public', async () => {
    const g = parties.openGift;
    for (const opts of [{ account: parties.otherVendorSession }, { token: parties.hidden.token }, { account: parties.otherDonorSession }]) {
      const r = await call('GET', needPath(g), opts);
      assert.equal(r.status, 200);
      assert.equal(r.body.viewer, null);
      assert.deepEqual(r.body.gifts, []);
      assert.equal(JSON.stringify(r.body).includes(g.visualCode), false);
    }
  });

  it('hides a protected charity signer wallet on release-keys unless the caller is a participant', async () => {
    const path = `/v1/custody/needs/${parties.hiddenGift.need.id}/release-keys`;
    const anon = await call('GET', path);
    assert.equal(anon.status, 200);
    assert.equal(anon.body.signers.charity, null);
    assert.equal(JSON.stringify(anon.body).includes(parties.hidden.wallet.classicAddress), false);
    const other = await call('GET', path, { account: parties.otherVendorSession });
    assert.equal(other.body.signers.charity, null);

    const charityView = await call('GET', path, { token: parties.hidden.token });
    assert.equal(charityView.body.signers.charity, parties.hidden.wallet.classicAddress);
    const vendorView = await call('GET', path, { account: parties.vendorSession });
    assert.equal(vendorView.body.signers.charity, parties.hidden.wallet.classicAddress);

    const open = await call('GET', `/v1/custody/needs/${parties.openGift.need.id}/release-keys`);
    assert.equal(open.body.signers.charity, parties.open.wallet.classicAddress);
  });

  it('lets only the vendor read its own release queue', async () => {
    const path = `/v1/custody/release-queue?vendor=${parties.vendor.classicAddress}`;
    const anon = await call('GET', path);
    assert.equal(anon.status, 401);
    assert.equal(anon.body.error, 'account_session_required');

    const other = await call('GET', path, { account: parties.otherVendorSession });
    assert.equal(other.status, 403);
    const wrongRole = await call('GET', path, { account: parties.donorSession });
    assert.equal(wrongRole.status, 403);
    const charityRole = await call('GET', path, { token: parties.open.token });
    assert.equal(charityRole.status, 401);

    const own = await call('GET', path, { account: parties.vendorSession });
    assert.equal(own.status, 200);
    assert.equal(own.body.vendor, parties.vendor.classicAddress);
    assert.ok(Array.isArray(own.body.gifts));
  });
});
