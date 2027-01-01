'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { randomUUID, createHash } = require('node:crypto');
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');

const { createApiServer } = require('../src/api');
const { createCheckoutQuoteService } = require('../src/checkoutQuote');
const { hashSessionToken, createSessionToken, presentNeed, validateNeedInput } = require('../src/charityPortal');
const { encryptPrivateData } = require('../src/applicationData');
const { createMemoryCharityPortalStore, createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createMemoryReviewStore } = require('../src/reviewStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const partyKeys = require('../src/partyKeys');
const releaseKit = require('../src/releaseKit');
const { toXrplTime } = require('../src/xrplEpoch');
const RIPPLE_EPOCH_UNIX = 946684800;

if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);

const ROOT = path.resolve(__dirname, '../..');
const DATA_KEY = process.env.APPLICATION_DATA_KEY;
const REVIEWER_TOKEN = 'veripro-open-needs-reviewer-token-0123456789';
const sha256 = (v) => createHash('sha256').update(v, 'utf8').digest('hex');

async function req(baseUrl, method, p, { body, headers = {} } = {}) {
  const h = { ...headers };
  let payload;
  if (body !== undefined) {
    h['content-type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const r = await fetch(baseUrl + p, { method, headers: h, body: payload });
  const text = await r.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: r.status, body: json, text };
}

async function createVerifiedCharity({ applicationStore, portalStore, charityWallet, name = 'River Relief Charity', ein = '12-3456789', nowMs = Date.now() }) {
  const appId = randomUUID();
  const enc = encryptPrivateData({
    legalName: name,
    taxId: ein,
    contactEmail: 'ops@riverrelief.org',
    xrplAccount: charityWallet.classicAddress,
  }, Buffer.from(DATA_KEY, 'hex'), { id: appId, kind: 'charity' });
  await applicationStore.create({
    id: appId,
    kind: 'charity',
    publicListing: true,
    publicName: name,
    publicSummary: 'Community relief',
    xrplAccount: charityWallet.classicAddress,
  }, enc);
  Object.assign(applicationStore.rows.get(appId), { status: 'verified', xrpl_account: charityWallet.classicAddress });
  const token = createSessionToken();
  await portalStore.createSession({
    tokenHash: hashSessionToken(token),
    applicationId: appId,
    address: charityWallet.classicAddress,
    expiresAt: nowMs + 3600_000,
    authMethod: 'wallet',
  });
  return { appId, token, address: charityWallet.classicAddress };
}

async function createVerifiedPro({ veriproStore, portalStore, wallet, name, role = 'supplier', trade = 'general_contracting', nowMs = Date.now() }) {
  const member = await veriproStore.createMember({
    id: randomUUID(),
    memberRole: role,
    organizationName: name,
    tradeCategory: trade,
    jurisdiction: 'TX',
    xrplAddress: wallet.classicAddress,
    publicRecordSource: 'state_business_registry',
    publicRecordRef: 'TX-REG-' + randomUUID().slice(0, 8),
    contactEmailEnc: 'enc',
    contactEmailHash: sha256(name + '@example.org'),
    emailVerified: true,
    status: 'verified',
    nowMs,
  });
  const anchorId = await veriproStore.ensureAnchorApplication(member, nowMs);
  const token = createSessionToken();
  await portalStore.createSession({
    tokenHash: hashSessionToken(token),
    applicationId: anchorId,
    address: wallet.classicAddress,
    expiresAt: nowMs + 3600_000,
    authMethod: 'wallet',
  });
  // Existing lifecycle tests use a professional who has already accepted the current agreement.
  const { CURRENT_AGREEMENT } = require('../src/proConfidentiality');
  await veriproStore.recordConfidentialityAcceptance({
    memberId: member.id, account: wallet.classicAddress, version: CURRENT_AGREEMENT.version,
    textSha256: CURRENT_AGREEMENT.textSha256, text: CURRENT_AGREEMENT.text,
    acceptedAt: new Date(nowMs).toISOString(), platform: 'web',
  });
  return { member, token, address: wallet.classicAddress };
}

function futureDateIso(days = 20, nowMs = Date.now()) {
  return new Date(nowMs + days * 86400_000).toISOString();
}

async function registerPqKey(baseUrl, needId, role, wallet) {
  const pair = await releaseKit.generateHybridPartyKeyPair();
  const statement = partyKeys.keyStatement({
    needId,
    role,
    address: wallet.classicAddress,
    publicKeyJwk: pair.publicKeyJwk,
    mlKemPublicKey: pair.mlKemPublicKey,
  });
  const signature = partyKeys.signStatement(statement, wallet);
  const res = await req(baseUrl, 'POST', '/v1/custody/needs/' + needId + '/release-keys', {
    body: {
      role,
      keyProtection: 'zk_vault',
      publicKeyJwk: pair.publicKeyJwk,
      mlKemPublicKey: pair.mlKemPublicKey,
      publicKey: wallet.publicKey,
      signature: typeof signature === 'string' ? signature : signature.signature,
    },
  });
  return { res, pair };
}

const servers = [];
async function boot({ controlledAddresses = new Set() } = {}) {
  const nowMs = Math.floor(Date.now() / 1000) * 1000;
  const clock = { now: nowMs };
  const applicationStore = createFakeApplicationStore();
  const reviewStore = createMemoryReviewStore();
  const resolveCharity = (id) => applicationStore.getForReview(id);
  const portalStore = createMemoryCharityPortalStore({ resolveCharity, now: () => clock.now });
  const veriproStore = createMemoryVeriProStore();
  const deliveryStore = createMemoryDeliveryStore();
  const donorStore = createMemoryDonorStore();
  const vendorStore = createMemoryVendorStore();
  const verinowStore = require('../src/verinowStore').createMemoryVeriNowStore();
  const server = createApiServer({
    corsOrigins: ['https://verichar.net'],
    rateLimiter: null,
    tokenRecords: [{ tenantId: 'rev-1', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] }],
    applicationDataKey: DATA_KEY,
    checkoutQuote: createCheckoutQuoteService({ signingSecret: DATA_KEY.toString('hex'), now: () => clock.now, rateProvider: async () => ({ rateUsdPerXrp: '10', source: 'test_feed' }) }),
    reviewStore,
    applicationStore,
    charityPortalStore: portalStore,
    veriproStore,
    verinowStore,
    verinowEnv: { VERINOW_TESTNET: 'enabled' },
    deliveryStore,
    donorStore,
    vendorStore,
    veriproEnv: { VERIPRO_TESTNET: 'enabled' },
    railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: JSON.stringify([...controlledAddresses]) },
    screeningGate: { async check() { return { ok: true }; } },
    accountSecurityEnforced: false,
    deliveryLedger: {
      async validatedLedgerIndex() { return 5000000; },
      async readRecipientCredential() { return { exists: true, accepted: true, expiration: toXrplTime(nowMs) + 365 * 86400, closeTime: toXrplTime(nowMs) }; },
    },
    now: () => clock.now,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  servers.push(server);
  const { port } = server.address();
  return {
    baseUrl: 'http://127.0.0.1:' + port,
    nowMs,
    applicationStore,
    reviewStore,
    portalStore,
    veriproStore,
    verinowStore,
    donorStore,
    deliveryStore,
    clock,
  };
}


after(async () => {
  for (const s of servers) {
    s.closeAllConnections();
    await new Promise((resolve) => s.close(resolve));
  }
});

const auth = (x) => ({ authorization: 'Bearer ' + x.token });

async function fixture() {
  const c = await boot();
  c.charityWallet = xrpl.Wallet.generate();
  c.charity = await createVerifiedCharity({ applicationStore: c.applicationStore, portalStore: c.portalStore, charityWallet: c.charityWallet, nowMs: c.nowMs });
  c.wallets = [xrpl.Wallet.generate(), xrpl.Wallet.generate()];
  c.pro1 = await createVerifiedPro({ veriproStore: c.veriproStore, portalStore: c.portalStore, wallet: c.wallets[0], name: 'First Supply Pro', nowMs: c.nowMs });
  c.pro2 = await createVerifiedPro({ veriproStore: c.veriproStore, portalStore: c.portalStore, wallet: c.wallets[1], name: 'Second Supply Pro', nowMs: c.nowMs });
  c.body = (extra = {}) => ({
    item: 'Winter coats', quantity: 2, unitPriceXrp: '5', amountUsd: '100.00', currency: 'XRP',
    description: 'Warm coats for families.', listingExpiresAt: futureDateIso(20, c.nowMs), cancelAfterDays: 30, ...extra,
  });
  c.create = async () => {
    const fields = validateNeedInput(c.body(), { nowMs: c.nowMs, charityAddress: c.charity.address });
    return c.portalStore.createNeed({ ...fields, id: randomUUID(), applicationId: c.charity.appId }, { account: c.charity.address, method: 'wallet' }, { nowMs: c.nowMs });
  };
  c.call = (method, p, who, body) => req(c.baseUrl, method, p, { headers: who ? auth(who) : {}, ...(body !== undefined ? { body } : {}) });
  c.accept = (id, who = c.pro1) => c.call('POST', '/v1/veripro/jobs/' + id + '/accept', who, {});
  c.claim = (id, who = c.pro1) => c.portalStore.claimNeed(id,
    { vendorName: who.member.organizationName, vendorAddress: who.address, claimedByMemberId: who.member.id },
    { account: who.address, method: 'wallet' }, c.clock.now);
  c.edit = (id, extra = {}) => c.call('POST', '/v1/charity/needs/' + id, c.charity, c.body(extra));
  return c;
}
function ok(r, status = 200) { assert.equal(r.status, status, JSON.stringify(r.body)); return r; }
function conflict(r, code) { ok(r, 409); assert.equal(r.body.error, code); }

async function gift(c, id, proIndex = 0) {
  const existingKeys = await c.donorStore.getReleaseKeys(id);
  const charityKey = existingKeys.charity ? { res: { status: 200 } } : await registerPqKey(c.baseUrl, id, 'charity', c.charityWallet);
  assert.ok([200, 201].includes(charityKey.res.status), JSON.stringify(charityKey.res.body));
  const vendorKey = await registerPqKey(c.baseUrl, id, 'vendor', c.wallets[proIndex]);
  assert.ok([200, 201].includes(vendorKey.res.status), JSON.stringify(vendorKey.res.body));
  const list = ok(await c.call('GET', '/v1/donor/needs'));
  const n = list.body.needs.find((x) => x.id === id);
  let quote = null;
  if (n.amountUsd) {
    const qr = ok(await c.call('POST', '/v1/donor/needs/' + n.id + '/quote', null, {}));
    quote = qr.body.quote;
  }
  const kit = await releaseKit.createVerifiedReleaseKit({
    need: { id: n.id, vendorAddress: n.vendor.address, destinationTag: n.destinationTag, totalDrops: quote ? quote.amountDrops : n.totalDrops },
    keys: { vendor: n.releaseKeys.vendor, charity: n.releaseKeys.charity },
    network: 'testnet', requirePostQuantum: true,
  });
  return {
    method: 'manual', account: xrpl.Wallet.generate().classicAddress,
    condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
    ...(quote ? { quote } : {}),
  };
}

describe('Open charity needs review regressions', () => {
  it('API and memory store reject payee changes on claimed and funded needs while allowing other edits', async () => {
    const c = await fixture();
    const n = await c.create();
    ok(await c.accept(n.id));
    const swap = { vendorName: 'Other vendor', vendorAddress: c.pro2.address };
    conflict(await c.edit(n.id, swap), 'need_already_claimed');
    conflict(await c.edit(n.id, { vendorName: 'Renamed vendor', vendorAddress: c.pro1.address }), 'need_already_claimed');
    const fields = { ...(await c.portalStore.getNeed(n.id)), vendorName: 'Other vendor', vendorAddress: c.pro2.address };
    const stored = await c.portalStore.updateNeed(n.id, c.charity.appId, fields, { account: c.charity.address, method: 'wallet' }, c.nowMs);
    assert.equal(stored.conflict, 'need_already_claimed');
    ok(await c.edit(n.id, { description: 'Updated description.' }));
    let current = await c.portalStore.getNeed(n.id);
    assert.equal(current.vendorAddress, c.pro1.address);
    assert.equal(current.vendorName, c.pro1.member.organizationName);
    assert.equal(current.description, 'Updated description.');

    ok(await c.call('POST', '/v1/donor/needs/' + n.id + '/gifts', null, await gift(c, n.id)), 201);
    conflict(await c.edit(n.id, swap), 'need_already_claimed');

    const funded = await c.create();
    await c.claim(funded.id, c.pro2);
    await c.deliveryStore.linkEscrow({ id: randomUUID(), needId: funded.id, destination: c.pro2.address, owner: xrpl.Wallet.generate().classicAddress, sequence: 1, createdOnLedgerAt: c.nowMs });
    const otherVendor = { ...swap, vendorAddress: c.pro1.address };
    conflict(await c.edit(funded.id, otherVendor), 'need_already_claimed');
    current = await c.portalStore.getNeed(funded.id);
    assert.equal(current.vendorAddress, c.pro2.address);
  });

  it('an edit racing a claim preserves the claiming professional as payee', async () => {
    const c = await fixture();
    const n = await c.create();
    const original = c.portalStore.updateNeed.bind(c.portalStore);
    let raced = false;
    c.portalStore.updateNeed = async (...args) => {
      if (!raced) { raced = true; ok(await c.accept(n.id)); }
      return original(...args);
    };
    ok(await c.edit(n.id, { description: 'Edited during the claim.' }));
    assert.equal(raced, true);
    const current = await c.portalStore.getNeed(n.id);
    assert.equal(current.vendorAddress, c.pro1.address);
    assert.equal(current.vendorName, c.pro1.member.organizationName);
    assert.equal(current.claimedByMemberId, c.pro1.member.id);
    assert.equal(current.description, 'Edited during the claim.');
  });

  it('masks area-only charities before and after a claim except for the claiming professional', async () => {
    const c = await fixture();
    const n = await c.create();
    c.applicationStore.rows.get(c.charity.appId).public_bio = {
      areaOnly: true, city: 'Austin', region: 'TX', postalCode: '78701', street: 'Private street', internalNote: 'private',
    };
    const publicRows = await c.portalStore.listPublicNeeds({ nowMs: c.nowMs });
    assert.deepEqual(publicRows.find((r) => r.id === n.id).charity.bio,
      { city: 'Austin', region: 'TX', postalCode: '', country: '', areaOnly: true, coarseArea: { kind: 'place', name: 'Austin', state: 'TX' } });

    const views = async (who) => {
      const list = ok(await c.call('GET', '/v1/veripro/jobs', who));
      const one = ok(await c.call('GET', '/v1/veripro/jobs/' + n.id, who));
      return [list.body.jobs.find((j) => j.needId === n.id), one.body.job];
    };
    const masked = (j) => {
      assert.equal(j.preview, true);
      assert.equal(j.posterOrganization, undefined);
      assert.equal(j.jurisdiction, undefined);
      assert.equal(j.postalCode, undefined);
      // Brianne approved showing only the charity's fixed coarse area before acceptance.
      assert.deepEqual(j.area, { kind: 'place', name: 'Austin', state: 'TX' });
      const { area, ...privateRest } = j;
      assert.equal(JSON.stringify(privateRest).includes('Austin'), false);
      assert.equal(j.city, undefined);
      assert.equal(JSON.stringify(j).includes('River Relief Charity'), false);
    };
    (await views(null)).forEach(masked);
    (await views(c.pro1)).forEach(masked);

    const claimed = ok(await c.accept(n.id));
    assert.equal(claimed.body.job.posterOrganization, 'River Relief Charity');
    (await views(null)).forEach(masked);
    (await views(c.pro2)).forEach(masked);
    (await views(c.charity)).forEach(masked);
    for (const j of await views(c.pro1)) {
      assert.equal(j.sensitiveMasked, false);
      assert.equal(j.posterOrganization, 'River Relief Charity');
    }
    const search = ok(await c.call('GET', '/v1/veripro/jobs?q=River%20Relief'));
    assert.equal(search.body.jobs.length, 0);

    const normal = await fixture();
    const m = await normal.create();
    normal.applicationStore.rows.get(normal.charity.appId).public_bio = { areaOnly: false, city: 'Austin', region: 'TX', postalCode: '78701' };
    const before = ok(await normal.call('GET', '/v1/veripro/jobs/' + m.id)).body.job;
    assert.equal(before.preview, true);
    assert.equal(before.jurisdiction, undefined);
    assert.equal(before.posterOrganization, undefined);
    assert.equal(before.postalCode, '78701');
    ok(await normal.accept(m.id));
    const visible = ok(await normal.call('GET', '/v1/veripro/jobs/' + m.id, normal.pro1)).body.job;
    assert.equal(visible.jurisdiction, 'Austin, TX, 78701');
    assert.equal(visible.posterOrganization, 'River Relief Charity');
  });

  it('refuses to show or claim needs of unverified, private, or flagged charities and fails closed without a charity wallet', async () => {
    const c = await fixture();
    const n = await c.create();
    const row = c.applicationStore.rows.get(c.charity.appId);
    const base = { ...row, flagged_at: null };
    for (const change of [{ status: 'rejected' }, { public_listing: false }, { flagged_at: new Date().toISOString() }, { kind: 'vendor' }]) {
      Object.assign(row, base, change);
      ok(await c.call('GET', '/v1/veripro/jobs/' + n.id), 404);
      ok(await c.accept(n.id), 404);
      assert.equal((await c.portalStore.getNeed(n.id)).vendorAddress, null);
    }
    Object.assign(row, base, { xrpl_account: null });
    conflict(await c.accept(n.id), 'charity_wallet_unavailable');
    assert.equal((await c.portalStore.getNeed(n.id)).vendorAddress, null);
    Object.assign(row, base);
    ok(await c.accept(n.id));
  });

  it('caps each professional at 25 active unfunded claims across acceptance paths', async () => {
    const c = await fixture();
    const ids = [];
    for (let i = 0; i < 25; i++) {
      const n = await c.create();
      ids.push(n.id);
      const claimed = await c.claim(n.id);
      assert.equal(claimed.claimedByMemberId, c.pro1.member.id);
    }
    const extra = await c.create();
    conflict(await c.accept(extra.id), 'claim_limit_reached');
    const batch = await c.call('POST', '/v1/veripro/jobs/accept-batch', c.pro1, { needIds: [extra.id] });
    assert.equal(batch.body.failed[0].error, 'claim_limit_reached');

    const native = await c.call('POST', '/v1/veripro/jobs', c.pro2, {
      posterMemberId: c.pro2.member.id, tradeCategory: 'general_contracting', sourceWing: 'veripro',
      jobTitle: 'Panel replacement', jurisdiction: 'TX', scopeSummary: 'Replace an electrical panel.',
      amountUsd: 100, unitPriceXrp: 5, quantity: 1, listingExpiresAt: futureDateIso(14, c.nowMs), cancelAfterDays: 14,
    });
    ok(native, 201);
    conflict(await c.accept(native.body.job.needId), 'claim_limit_reached');

    await c.deliveryStore.linkEscrow({ id: randomUUID(), needId: ids[0], destination: (await c.portalStore.getNeed(ids[0])).vendorAddress, owner: xrpl.Wallet.generate().classicAddress, sequence: 7, createdOnLedgerAt: c.nowMs });
    ok(await c.accept(extra.id));
    const another = await c.create();
    conflict(await c.accept(another.id), 'claim_limit_reached');
  });

  it('rate limits accept and accept-batch together per professional and allows requests after the window', async () => {
    const c = await fixture();
    const missing = randomUUID();
    for (let i = 0; i < 20; i++) {
      if (i % 2 === 0) ok(await c.accept(missing), 404);
      else {
        const r = await c.call('POST', '/v1/veripro/jobs/accept-batch', c.pro1, { needIds: [missing] });
        assert.notEqual(r.status, 429);
      }
    }
    const n = await c.create();
    conflictless429(await c.accept(n.id));
    conflictless429(await c.call('POST', '/v1/veripro/jobs/accept-batch', c.pro1, { needIds: [n.id] }));
    assert.equal((await c.portalStore.getNeed(n.id)).vendorAddress, null);
    ok(await c.accept(n.id, c.pro2));

    c.clock.now += 60_001;
    const next = await c.create();
    ok(await c.accept(next.id));
  });

  it('lets the claiming professional or owning charity release only unfunded claims, and the next professional can register a key', async () => {
    const c = await fixture();
    const n = await c.create();
    ok(await c.accept(n.id));
    ok((await registerPqKey(c.baseUrl, n.id, 'charity', c.charityWallet)).res, 201);
    ok((await registerPqKey(c.baseUrl, n.id, 'vendor', c.wallets[0])).res, 201);

    ok(await c.call('POST', '/v1/veripro/jobs/' + n.id + '/release-claim', null, {}), 401);
    ok(await c.call('POST', '/v1/veripro/jobs/' + n.id + '/release-claim', c.pro2, {}), 403);
    const other = await createVerifiedCharity({ applicationStore: c.applicationStore, portalStore: c.portalStore, charityWallet: xrpl.Wallet.generate(), name: 'Other charity', ein: '98-7654321', nowMs: c.nowMs });
    ok(await c.call('POST', '/v1/charity/needs/' + n.id + '/release-claim', other), 404);

    // Claims have no automatic expiry.
    c.clock.now += 30 * 60_000;
    assert.equal((await c.portalStore.getNeed(n.id)).claimedByMemberId, c.pro1.member.id);

    ok(await c.call('POST', '/v1/veripro/jobs/' + n.id + '/release-claim', c.pro1, {}));
    let current = await c.portalStore.getNeed(n.id);
    assert.equal(current.status, 'open');
    for (const k of ['vendorName', 'vendorAddress', 'claimedByMemberId', 'claimedAt']) assert.equal(current[k], null, k);
    assert.equal(current.destinationTag, n.destinationTag);
    let keys = await c.donorStore.getReleaseKeys(n.id);
    assert.equal(keys.vendor, null);
    assert.ok(keys.charity);
    ok((await registerPqKey(c.baseUrl, n.id, 'vendor', c.wallets[0])).res, 409);

    ok(await c.accept(n.id, c.pro2));
    ok(await c.call('POST', '/v1/charity/needs/' + n.id + '/release-claim', c.charity));
    current = await c.portalStore.getNeed(n.id);
    assert.equal(current.vendorAddress, null);

    ok(await c.accept(n.id, c.pro2));
    const staleGift = await gift(c, n.id, 1);
    ok(await c.call('POST', '/v1/donor/needs/' + n.id + '/gifts', null, staleGift), 201);
    conflict(await c.call('POST', '/v1/veripro/jobs/' + n.id + '/release-claim', c.pro2, {}), 'need_reserved');
    conflict(await c.call('POST', '/v1/charity/needs/' + n.id + '/release-claim', c.charity), 'need_reserved');

    const funded = await c.create();
    ok(await c.accept(funded.id));
    await c.deliveryStore.linkEscrow({ id: randomUUID(), needId: funded.id, destination: c.pro1.address, owner: xrpl.Wallet.generate().classicAddress, sequence: 9, createdOnLedgerAt: c.nowMs });
    conflict(await c.call('POST', '/v1/veripro/jobs/' + funded.id + '/release-claim', c.pro1, {}), 'need_reserved');
    assert.equal((await c.portalStore.getNeed(funded.id)).vendorAddress, c.pro1.address);
  });

  it('applies production cookie and allowed-origin checks to VeriPro sessions', async () => {
    const c = await fixture();
    const previous = process.env.NODE_ENV;
    let prod;
    try {
      process.env.NODE_ENV = 'production';
      prod = await boot();
    } finally {
      if (previous === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = previous;
    }
    const wallet = xrpl.Wallet.generate();
    const charity = await createVerifiedCharity({ applicationStore: prod.applicationStore, portalStore: prod.portalStore, charityWallet: wallet, nowMs: prod.nowMs });
    const pro = await createVerifiedPro({ veriproStore: prod.veriproStore, portalStore: prod.portalStore, wallet: xrpl.Wallet.generate(), name: 'Cookie Pro', nowMs: prod.nowMs });
    const created = ok(await req(prod.baseUrl, 'POST', '/v1/charity/needs', { headers: auth(charity), body: c.body({ listingExpiresAt: futureDateIso(20, prod.nowMs) }) }), 201);
    const p = '/v1/veripro/jobs/' + created.body.need.id + '/accept';

    // In this plain-HTTP production server setup, only the secure host cookie is accepted in production.
    const dev = await req(prod.baseUrl, 'POST', p, { body: {}, headers: { cookie: 'vc_charity_session=' + pro.token, 'x-verichar-csrf': '1', origin: 'https://verichar.net' } });
    ok(dev, 401);
    const wrongOrigin = await req(prod.baseUrl, 'POST', p, { body: {}, headers: { cookie: '__Host-vc_charity_session=' + pro.token, 'x-verichar-csrf': '1', origin: 'https://other.example' } });
    ok(wrongOrigin, 401);
    assert.equal((await prod.portalStore.getNeed(created.body.need.id)).vendorAddress, null);
    ok(await req(prod.baseUrl, 'POST', p, { body: {}, headers: { cookie: '__Host-vc_charity_session=' + pro.token, 'x-verichar-csrf': '1', origin: 'https://verichar.net' } }));

  });

  it('paginates jobs with a default of 50, a maximum of 100, and a stable cursor without per-job reads', async () => {
    const c = await fixture();
    const ids = new Set();
    for (let i = 0; i < 103; i++) ids.add((await c.create()).id);

    let perJob = 0;
    const count = (store, methods) => {
      for (const m of methods) {
        if (typeof store[m] !== 'function') continue;
        const orig = store[m].bind(store);
        store[m] = async (...args) => { perJob += 1; return orig(...args); };
      }
    };
    count(c.donorStore, ['getReleaseKeys']);
    count(c.portalStore, ['getNeed']);
    count(c.deliveryStore, ['listEscrowsForNeeds']);

    const first = ok(await c.call('GET', '/v1/veripro/jobs')).body;
    assert.equal(first.jobs.length, 50);
    assert.ok(first.nextCursor);
    const seen = [];
    let page = first;
    while (page) {
      seen.push(...page.jobs.map((j) => j.needId));
      page = page.nextCursor ? ok(await c.call('GET', '/v1/veripro/jobs?cursor=' + encodeURIComponent(page.nextCursor))).body : null;
    }
    assert.equal(seen.length, ids.size);
    assert.deepEqual(new Set(seen), ids);
    const max = ok(await c.call('GET', '/v1/veripro/jobs?limit=100')).body;
    assert.equal(max.jobs.length, 100);
    for (const q of ['limit=0', 'limit=101', 'limit=abc', 'cursor=bad%21']) ok(await c.call('GET', '/v1/veripro/jobs?' + q), 400);
    // Delivery reads are bulk: at most one per list request, never one per job.
    assert.ok(perJob <= 4, 'bulk delivery reads: ' + perJob);
  });
});

function conflictless429(r) {
  ok(r, 429);
  assert.equal(r.body.error, 'rate_limited');
}

describe('Area-only charity masking in public and donor views', () => {
  const LABEL = 'Protected charity (details after accept)';

  async function protectedFixture() {
    const c = await fixture();
    await c.applicationStore.setPublicBio(c.charity.appId, {
      about: 'River Relief Charity shelter', website: 'https://river-relief.example',
      street: '', postalCode: '', city: 'Austin', region: 'TX', country: 'US', areaOnly: true,
    });
    c.need = await c.create();
    c.noLeak = (value, where) => {
      const text = JSON.stringify(value);
      for (const secret of [c.charity.appId, 'River Relief Charity', 'river-relief.example']) {
        assert.equal(text.includes(secret), false, where + ' exposed ' + secret + ': ' + text);
      }
    };
    return c;
  }

  it('masks an area-only charity on public and donor feeds before and after a pro claims', async () => {
    const c = await protectedFixture();
    const normalWallet = xrpl.Wallet.generate();
    const normal = await createVerifiedCharity({
      applicationStore: c.applicationStore, portalStore: c.portalStore, charityWallet: normalWallet,
      name: 'Visible Charity', ein: '98-7654321', nowMs: c.nowMs,
    });
    const normalNeed = await c.portalStore.createNeed({
      ...validateNeedInput(c.body(), { nowMs: c.nowMs, charityAddress: normal.address }),
      id: randomUUID(), applicationId: normal.appId,
    }, { account: normal.address, method: 'wallet' }, { nowMs: c.nowMs });

    for (const claimed of [false, true]) {
      if (claimed) ok(await c.accept(c.need.id));
      for (const feed of ['/v1/public/needs', '/v1/donor/needs', '/v1/public/needs?charity=' + c.charity.appId]) {
        const body = ok(await c.call('GET', feed)).body;
        const row = body.needs.find((n) => n.id === c.need.id);
        assert.ok(row, feed);
        c.noLeak(row, feed);
        assert.equal(Object.hasOwn(row, 'charityId'), false, feed);
        assert.deepEqual(row.charity, { name: LABEL, walletAddress: c.charity.address }, feed);
        assert.equal(row.claimed, claimed);
        if (!feed.includes('?')) {
          const visible = body.needs.find((n) => n.id === normalNeed.id);
          assert.equal(visible.charity.id, normal.appId);
          assert.equal(visible.charity.name, 'Visible Charity');
          if (feed === '/v1/public/needs') {
            assert.equal(visible.charityId, normal.appId);
            assert.equal(visible.charity.account, normal.address);
          }
        }
      }
    }
    const own = ok(await c.call('GET', '/v1/charity/needs', c.charity)).body;
    assert.equal(own.needs.find((n) => n.id === c.need.id).charityId, c.charity.appId);
  });

  it('masks the same charity in need details, the directory, its public page, and donor history', async () => {
    const c = await protectedFixture();
    const detail = ok(await c.call('GET', '/v1/deliveries/needs/' + c.need.id)).body;
    c.noLeak(detail, 'detail');
    assert.equal(Object.hasOwn(detail.need, 'charityId'), false);
    assert.deepEqual(detail.charity, { name: LABEL });

    const directory = ok(await c.call('GET', '/v1/public/charities')).body;
    c.noLeak(directory, 'directory');
    assert.equal(directory.charities[0].account, undefined);

    const bio = ok(await c.call('GET', '/v1/public/charities/' + c.charity.appId)).body.charity;
    assert.equal(bio.name, LABEL);
    assert.equal(Object.hasOwn(bio, 'id'), false);
    assert.equal(bio.about, '');
    assert.equal(bio.website, '');

    ok(await c.accept(c.need.id));
    const jobs = ok(await c.call('GET', '/v1/veripro/jobs')).body;
    c.noLeak(jobs, 'VeriPro search');
    const beforeFunding = ok(await c.call('GET', '/v1/charity/needs', c.charity)).body;
    assert.equal(beforeFunding.needs.find((n) => n.id === c.need.id).funded, false);
    const donor = xrpl.Wallet.generate().classicAddress;
    await c.deliveryStore.linkEscrow({
      id: randomUUID(), needId: c.need.id, owner: donor, sequence: 1, destination: c.pro1.address,
      destinationTag: c.need.destinationTag, amountDrops: c.need.totalDrops,
      condition: 'A0258020' + '55'.repeat(32) + '810120',
      cancelAfter: toXrplTime(c.nowMs) + 86400 * 2, createTxHash: 'E'.repeat(64), createdOnLedgerAt: c.nowMs,
    }, c.nowMs);
    const afterFunding = ok(await c.call('GET', '/v1/charity/needs', c.charity)).body;
    assert.equal(afterFunding.needs.find((n) => n.id === c.need.id).funded, true);
    const history = ok(await c.call('GET', '/v1/donor/gifts?account=' + donor)).body;
    assert.equal(history.gifts.length, 1);
    c.noLeak(history, 'donor history');
    assert.deepEqual(history.gifts[0].need.charity, { name: LABEL });

    const records = await require('../src/branchRecords').donorGiftRecords({
      portalStore: c.portalStore, deliveryStore: c.deliveryStore,
      resolveCharity: (id) => c.applicationStore.getForReview(id), account: donor, query: {},
    });
    c.noLeak(records, 'donor records');
    assert.equal(JSON.stringify(records).includes(LABEL), true);

  });

  it('renders the masked donor feed on the web page and starts a gift after a pro claims', async () => {
    const c = await protectedFixture();
    const html = fs.readFileSync(path.join(ROOT, 'web/donate.html'), 'utf8');
    const section = (start, end) => {
      const a = html.indexOf(start);
      const b = html.indexOf(end, a + start.length);
      assert.ok(a >= 0 && b > a, start);
      return html.slice(a, b);
    };
    const line = (start) => {
      const found = html.split('\n').find((l) => l.startsWith(start));
      assert.ok(found, start);
      return found;
    };
    const elements = new Map();
    const listeners = new Map();
    const $ = (selector) => {
      if (!elements.has(selector)) elements.set(selector, {
        innerHTML: '', textContent: '', value: '', hidden: false, disabled: false,
        focus() {}, setAttribute() {},
        addEventListener(type, fn) { listeners.set(selector + ':' + type, fn); },
      });
      return elements.get(selector);
    };
    const messages = [];
    let prepared = null;
    const sandbox = {
      $, console, Set, Date, URLSearchParams, encodeURIComponent,
      window: { VeriCharReleaseKit: releaseKit }, PENDING_KEY: 'verichar.donorGift.v2', store: { get() { return null; }, set() {} },
      document: { title: '', querySelector: (selector) => $(selector) }, location: { origin: c.baseUrl },
      showMsg(el, kind, text) { if (text) messages.push({ kind, text }); },
      explorerName: () => 'Testnet',
      applyNetwork() {}, setMethod(m) { vm.runInContext(m === 'manual' ? 'method = "manual"' : 'method = "xaman"', sandbox); }, selectTab() {}, donationQr() { return ''; }, toast() {},
      donorSignedIn: () => true, donorHasPasskey: () => true, donorLinked: () => false,
      errorText: (body) => JSON.stringify(body),
      async api(p, opts = {}) {
        const r = await req(c.baseUrl, opts.method || 'GET', p, { body: opts.body });
        if (opts.method === 'POST') prepared = r;
        return { ok: r.status >= 200 && r.status < 300, status: r.status, body: r.body };
      },
    };
    Object.assign(sandbox, require('./helpers/safeUrl'));
    vm.createContext(sandbox);
    const fmt = ['  const CLASSIC_RE =', '  const esc =', '  const fmtDate =', '  const short =', '  const xrpFmt =', '  const usdLabel ='].map(line).join('\n');
    vm.runInContext([
      fmt,
      section('  const amtHtml =', '  // A gift shows'),
      'const ERRORS = {};',
      section('  let needs = [];', '  function setMethod(m) {'),
      section('  function openGive(id)', "  $('#backToNeeds').addEventListener"),
      section("  $('#prepare').addEventListener('click'", '    // Check what came back before showing it') + '});',
      section('  function qrSvg(text)', "  $('#bioBack').addEventListener"),
      'var network = "testnet";',
      'globalThis.page = { loadNeeds, openGive, openBio };',
    ].join('\n'), sandbox);

    await sandbox.page.loadNeeds();
    assert.ok($('#needList').innerHTML.includes(LABEL));
    assert.equal($('#needList').innerHTML.includes('About this charity'), false);

    ok(await c.accept(c.need.id));
    const registered = await registerPqKey(c.baseUrl, c.need.id, 'charity', c.charityWallet);
    ok(registered.res, registered.res.status === 200 ? 200 : 201);
    const vendor = await registerPqKey(c.baseUrl, c.need.id, 'vendor', c.wallets[0]);
    ok(vendor.res, vendor.res.status === 200 ? 200 : 201);

    await sandbox.page.loadNeeds();
    const card = $('#needList').innerHTML;
    c.noLeak(card, 'web donor card');
    assert.ok(card.includes(LABEL));
    assert.ok(card.includes('data-give="' + c.need.id + '"'));

    await sandbox.page.openBio(c.charity.appId);
    assert.equal($('#bioName').textContent, LABEL);
    assert.ok($('#bioNeeds').innerHTML.includes('data-give="' + c.need.id + '"'));

    sandbox.page.openGive(c.need.id);
    assert.ok($('#giveNeed').innerHTML.includes(LABEL));
    $('#acct').value = xrpl.Wallet.generate().classicAddress;
    await listeners.get('#prepare:click')();
    assert.equal(messages.some((m) => m.kind === 'err'), false, JSON.stringify(messages));
    assert.ok(prepared, JSON.stringify(messages));
    assert.equal(prepared.status, 201, JSON.stringify(prepared.body));
    assert.equal(prepared.body.unsignedTx.Destination, c.pro1.address);
  });
});

describe('Area-only masking across directory, VeriNow, and saved donor gifts', () => {
  const LABEL = 'Protected charity (details after accept)';
  const area = { city: 'Austin', region: 'TX', country: 'US', areaOnly: true };

  it('sorts the public directory by visible names and masks rows whose bio is missing', async () => {
    const c = await fixture();
    let rows = [
      { id: '4', name: 'Zeta Charity', summary: 'z', account: 'rZ', bio: null },
      { id: '3', name: 'Hidden Zebra', summary: 'secret z', account: 'r3', bio: area },
      { id: '2', name: 'Middle Charity', summary: 'm', account: 'rM', bio: { ...area, areaOnly: false } },
      { id: '1', name: 'Hidden Alpha', summary: 'secret a', account: 'r1', bio: area },
      { id: '5', name: 'Unknown Privacy', summary: 'secret missing', account: 'r5' },
      { id: '6', name: 'Undefined Privacy', summary: 'secret undefined', account: 'r6', bio: undefined },
    ];
    c.applicationStore.listPublicCharities = async () => rows;
    const first = ok(await c.call('GET', '/v1/public/charities')).body.charities;
    assert.deepEqual(first.map((r) => r.name), ['Middle Charity', LABEL, LABEL, LABEL, LABEL, 'Zeta Charity']);
    assert.equal(first.some((r) => Object.hasOwn(r, 'bio')), false);
    for (const secret of ['Hidden', 'secret', 'Unknown Privacy', 'Undefined Privacy']) {
      assert.equal(JSON.stringify(first).includes(secret), false, secret);
    }
    for (const row of first.slice(1, 5)) assert.deepEqual(row, { name: LABEL, summary: '' });

    rows = rows.map((r) => (r.id === '1' ? { ...r, name: 'ZZZ hidden' } : r.id === '3' ? { ...r, name: 'AAA hidden' } : r)).reverse();
    const second = ok(await c.call('GET', '/v1/public/charities')).body.charities;
    assert.deepEqual(second, first);
  });

  it('masks area-only charities in VeriNow lists and details by application and by wallet', async () => {
    const c = await fixture();
    await c.applicationStore.setPublicBio(c.charity.appId, area);

    async function relief({ name, address, applicationId = null }) {
      const applicant = await c.verinowStore.createApplicant({
        id: randomUUID(), applicantType: 'relief_charity', applicantKind: 'charity',
        organizationName: name, jurisdiction: 'Texas, US', xrplAddress: address, applicationId,
        status: 'verified', publicRecord: {}, officialEmail: { address: 'ops@example.org', verified: true },
      });
      const anchor = await c.verinowStore.ensureAnchorApplication(applicant);
      const need = await c.portalStore.createNeed({
        ...validateNeedInput(c.body(), { nowMs: c.nowMs, charityAddress: address }),
        id: randomUUID(), applicationId: anchor,
      }, { account: address, method: 'wallet' }, { nowMs: c.nowMs });
      await c.verinowStore.createReliefNeed({
        needId: need.id, applicantId: applicant.id, reliefCategory: 'temporary_housing_shelter',
        incidentName: 'Storm', jurisdiction: 'Texas, US',
      });
      return { applicant, need, anchor };
    }

    const linked = await relief({ name: 'River Relief Charity', address: xrpl.Wallet.generate().classicAddress, applicationId: c.charity.appId });
    const byWallet = await relief({ name: 'River Relief Charity', address: c.charity.address });
    const visible = await relief({ name: 'Visible Relief', address: xrpl.Wallet.generate().classicAddress });

    const list = ok(await c.call('GET', '/v1/verinow/needs'));
    assert.equal(list.body.needs.length, 3);
    c.applicationStore.rows.get(c.charity.appId).public_listing = false;
    const unlisted = ok(await c.call('GET', '/v1/verinow/needs'));
    for (const response of [list, unlisted]) {
      assert.equal(response.text.includes('River Relief Charity'), false, response.text);
      assert.equal(response.text.includes(c.charity.appId), false, response.text);
    }
    for (const item of [linked, byWallet]) {
      const detail = ok(await c.call('GET', '/v1/verinow/needs/' + item.need.id));
      for (const view of [list.body.needs.find((n) => n.id === item.need.id), detail.body.need]) {
        assert.equal(view.applicant.organizationName, LABEL);
        assert.equal(view.applicant.xrplAddress, item.applicant.xrplAddress);
        assert.equal(Object.hasOwn(view, 'charityId'), false);
        assert.equal(Object.hasOwn(view.applicant, 'id'), false);
      }
      assert.equal(detail.text.includes('River Relief Charity'), false);
    }
    const shown = ok(await c.call('GET', '/v1/verinow/needs/' + visible.need.id)).body.need;
    assert.equal(shown.applicant.organizationName, 'Visible Relief');
    assert.equal(shown.charityId, visible.anchor);
  });

  it('migrates a saved donor gift on load without keeping the old charity name', async () => {
    const c = await fixture();
    await c.applicationStore.setPublicBio(c.charity.appId, area);
    c.need = await c.create();
    const feed = ok(await c.call('GET', '/v1/donor/needs')).body;
    const html = fs.readFileSync(path.join(ROOT, 'web/donate.html'), 'utf8');
    const source = /<script id="vc-donate">([\s\S]*?)<[/]script>/.exec(html)[1];

    function memory(initial = {}) {
      const data = new Map(Object.entries(initial));
      return {
        data,
        getItem: (k) => (data.has(k) ? data.get(k) : null),
        setItem: (k, v) => { data.set(k, String(v)); },
        removeItem: (k) => { data.delete(k); },
      };
    }
    const legacy = (needId = c.need.id) => ({
      giftId: randomUUID(), needId, method: 'manual', unsignedTx: { TransactionType: 'EscrowCreate', Account: 'rDonor' },
      title: '2 × Winter coats', charityId: c.charity.appId,
      lock: {
        condition: 'A025', kitBackup: { format: 'backup', condition: 'A025' },
        parties: [{ name: 'Vendor: First Supply Pro', keyId: 'vendor-key' }, { name: 'Charity: River Relief Charity', keyId: 'charity-key' }],
      },
    });

    function open(local, session, online = true) {
      const start = source.indexOf('  const PENDING_KEY');
      const uuid = source.indexOf('  const UUID_RE', start);
      const storeStart = source.indexOf('  const store = {');
      const storeEnd = source.indexOf('  async function api(', storeStart);
      const loadStart = source.indexOf('  async function loadNeeds()');
      const loadEnd = source.indexOf("  $('#needList').addEventListener(", loadStart);
      for (const n of [start, uuid, storeStart, storeEnd, loadStart, loadEnd]) assert.ok(n >= 0);
      const sandbox = {
        window: { localStorage: local, sessionStorage: session }, localStorage: local, sessionStorage: session,
        api: async () => (online ? { ok: true, body: feed } : { ok: false, status: 0, body: null }),
        $: () => ({}), showMsg() {}, errorText() {}, applyNetwork() {}, needCard() { return ''; },
      };
      vm.runInNewContext(
        source.slice(start, uuid) + source.slice(storeStart, storeEnd) +
        'let needs = [], giving = null;' + String.fromCharCode(10) + source.slice(loadStart, loadEnd) +
        String.fromCharCode(10) + 'globalThis.page = { loadNeeds, pending: () => store.get(PENDING_KEY) };',
        sandbox);
      return sandbox.page;
    }

    for (const kind of ['local', 'session']) {
      const saved = legacy();
      const local = memory(kind === 'local' ? { 'verichar.donorGift.v1': JSON.stringify(saved) } : {});
      const session = memory(kind === 'session' ? { 'verichar.donorGift.v1': JSON.stringify(saved) } : {});
      const page = open(local, session);
      const dump = () => JSON.stringify([[...local.data], [...session.data]]);
      assert.equal(dump().includes('River Relief Charity'), false);
      assert.equal(dump().includes(c.charity.appId), false);
      assert.equal(local.getItem('verichar.donorGift.v1'), null);
      assert.equal(session.getItem('verichar.donorGift.v1'), null);
      const migrated = JSON.parse(local.getItem('verichar.donorGift.v2'));
      assert.equal(migrated.lock.parties[1].name, 'Charity: ' + LABEL);
      assert.equal(migrated.lock.parties[0].name, 'Vendor: First Supply Pro');
      assert.equal(migrated.giftId, saved.giftId);
      assert.deepEqual(migrated.unsignedTx, saved.unsignedTx);
      assert.deepEqual(migrated.lock.kitBackup, saved.lock.kitBackup);
      await page.loadNeeds();
      assert.equal(page.pending().lock.parties[1].name, 'Charity: ' + LABEL);
    }

    const local = memory({ 'verichar.donorGift.v1': JSON.stringify(legacy()) });
    feed.needs.find((n) => n.id === c.need.id).charity = { id: 'visible', name: 'Visible Charity' };
    const page = open(local, memory());
    await page.loadNeeds();
    assert.equal(page.pending().lock.parties[1].name, 'Charity: Visible Charity');
    feed.needs.find((n) => n.id === c.need.id).charity = { name: LABEL };
    await page.loadNeeds();
    assert.equal(page.pending().lock.parties[1].name, 'Charity: ' + LABEL);
  });
});

describe('Donor endpoints called by the mobile app', () => {
  it('serves current protected-charity data to mobile donor needs, gift history, and gift records', async () => {
    const c = await fixture();
    const label = 'Protected charity (details after accept)';
    const n = await c.create();
    ok(await c.accept(n.id));
    const donor = xrpl.Wallet.generate().classicAddress;

    const before = ok(await c.call('GET', '/v1/donor/needs')).body;
    assert.equal(before.needs.find((x) => x.id === n.id).charity.name, 'River Relief Charity');

    const bio = { city: 'Austin', region: 'TX', country: 'US', areaOnly: true };
    await c.applicationStore.setPublicBio(c.charity.appId, bio);
    const needs = ok(await c.call('GET', '/v1/donor/needs'));
    const row = needs.body.needs.find((x) => x.id === n.id);
    assert.deepEqual(row.charity, { name: label, walletAddress: c.charity.address });
    assert.equal(row.vendor.address, c.pro1.address);

    await c.deliveryStore.linkEscrow({
      id: randomUUID(), needId: n.id, owner: donor, sequence: 1, destination: c.pro1.address,
      destinationTag: n.destinationTag, amountDrops: n.totalDrops,
      condition: 'A0258020' + '66'.repeat(32) + '810120',
      cancelAfter: toXrplTime(c.nowMs) + 86400 * 2, createTxHash: 'D'.repeat(64), createdOnLedgerAt: c.nowMs,
    }, c.nowMs);

    const gifts = ok(await c.call('GET', '/v1/donor/gifts?account=' + donor));
    assert.equal(gifts.body.gifts.length, 1);
    assert.deepEqual(gifts.body.gifts[0].need.charity, { name: label });

    const branch = require('../src/branchRecords');
    const report = await branch.donorGiftRecords({
      portalStore: c.portalStore, deliveryStore: c.deliveryStore,
      resolveCharity: (id) => c.applicationStore.getForReview(id), account: donor, query: {},
    });
    const csv = branch.donorGiftRecordsCsv(report);
    assert.ok(String(csv).includes(label));

    for (const value of [needs.body, gifts.body, report, String(csv)]) {
      const text = typeof value === 'string' ? value : JSON.stringify(value);
      assert.equal(text.includes('River Relief Charity'), false, text);
      assert.equal(text.includes(c.charity.appId), false, text);
    }

    await c.applicationStore.setPublicBio(c.charity.appId, { ...bio, areaOnly: false });
    const visible = ok(await c.call('GET', '/v1/donor/gifts?account=' + donor));
    assert.equal(visible.body.gifts[0].need.charity.name, 'River Relief Charity');
  });
});


describe('Saved donor gift charity refresh', () => {
  const LABEL = 'Protected charity (details after accept)';
  const KEY = 'verichar.donorGift.v2';

  it('renders the current charity name for migrated gifts and retries unresolved lookups on the next load', async () => {
    const c = await fixture();
    const n = await c.create();
    ok(await c.accept(n.id));
    const withdrawn = await c.portalStore.withdrawNeed(n.id, c.charity.appId, { account: c.charity.address, method: 'wallet' }, c.nowMs);
    assert.ok(withdrawn);
    assert.equal(ok(await c.call('GET', '/v1/donor/needs')).body.needs.some((x) => x.id === n.id), false);

    const html = fs.readFileSync(path.join(ROOT, 'web/donate.html'), 'utf8');
    const source = html.slice(html.indexOf('<script id="vc-donate">'), html.indexOf('<\/script>', html.indexOf('<script id="vc-donate">')));
    const section = (start, end) => {
      const a = source.indexOf(start);
      const b = source.indexOf(end, a + start.length);
      assert.ok(a >= 0 && b > a, start);
      return source.slice(a, b);
    };
    const line = (start) => {
      const found = source.split('\n').find((l) => l.startsWith(start));
      assert.ok(found, start);
      return found;
    };
    const memory = (initial = {}) => {
      const data = new Map(Object.entries(initial));
      return {
        data,
        getItem: (k) => (data.has(k) ? data.get(k) : null),
        setItem: (k, v) => { data.set(k, String(v)); },
        removeItem: (k) => { data.delete(k); },
      };
    };
    const giftId = randomUUID();
    const legacy = () => ({
      giftId, needId: n.id, method: 'manual', heldUntil: new Date(Date.now() + 600000).toISOString(),
      unsignedTx: { TransactionType: 'EscrowCreate' }, title: '2 × Winter coats',
      lock: {
        condition: 'A025', kitBackup: { format: 'backup' },
        parties: [{ name: 'Vendor: First Supply Pro', keyId: 'vendor' }, { name: 'Charity: Old cached charity name', keyId: 'charity' }],
      },
    });

    async function open(local, session, options = {}) {
      const elements = new Map();
      const decode = (v) => v.replace(/&(amp|lt|gt|quot|#39);/g, (_, k) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[k]);
      const $ = (selector) => {
        if (!elements.has(selector)) {
          elements.set(selector, {
            html: '', labels: [], hidden: false,
            get innerHTML() {
              let i = 0;
              return this.html.replace(/(<li><b>)([\s\S]*?)(<\/b>)/g, (all, a, b, z) => a + (this.labels[i++] ? this.labels[i - 1].textContent : b) + z);
            },
            set innerHTML(value) {
              this.html = String(value);
              this.labels = [...this.html.matchAll(/<li><b>([\s\S]*?)<\/b>/g)].map((m) => ({ textContent: decode(m[1]) }));
            },
            get textContent() { return this.innerHTML.replace(/<[^>]*>/g, ' '); },
            set textContent(value) { this.html = String(value); this.labels = []; },
            querySelectorAll(q) { return q === '.lockbox ul.nums > li > b' ? this.labels : []; },
            addEventListener() {},
          });
        }
        return elements.get(selector);
      };
      const requests = [];
      const sandbox = {
        $, window: { localStorage: local, sessionStorage: session }, localStorage: local, sessionStorage: session,
        API: c.baseUrl, AbortController, setTimeout, clearTimeout,
        fetch: async (url, init) => {
          const p = url.slice(c.baseUrl.length);
          requests.push(p);
          const fail = options.fail && (options.fail === 'all' || p.startsWith('/v1/deliveries/needs/'))
            || options.failFeed && p === '/v1/donor/needs';
          if (fail) {
            if (options.status) return new Response(JSON.stringify({ error: 'unavailable' }), { status: options.status });
            throw new Error('offline');
          }
          const response = await fetch(url, init);
          if (options.duringDetail && p.startsWith('/v1/deliveries/needs/')) options.duringDetail(local);
          return response;
        },
        applyNetwork() {}, needCard() { return ''; }, openBio() {},
        fmtTime() { return ''; }, selectTab() {}, loadMine() {}, openGive() {}, setMethod() {},
        wireKitBackup() {}, finish() {}, copy() {}, download() {},
        history: { replaceState() {} }, location: { pathname: '/donate', search: '' },
        back: giftId, charityParam: null, acctParam: null,
      };
      vm.createContext(sandbox);
      const startup = section('  loadNeeds().then(() => {', '})();').replace('  loadNeeds().then(() => {', '  globalThis.loaded = loadNeeds().then(() => {');
      vm.runInContext([
        section('  const PENDING_KEY', '  const UUID_RE'),
        section('  const store = {', '  let healthOk'),
        line('  const esc ='), line('  function showMsg'), line('  const errorText'), line('  const UUID_RE ='),
        'const ERRORS = {}; let needs = [], giving = null, current = null;',
        section('  async function loadNeeds()', "  $('#needList').addEventListener("),
        section('  function lockHtml(p)', '  // Xaman'),
        startup,
        'globalThis.page = { loadNeeds };',
      ].join('\n'), sandbox);
      await sandbox.loaded;
      return {
        $, requests, page: sandbox.page,
        saved: () => JSON.parse(local.getItem(KEY) || 'null'),
        sign: () => $('#signArea').textContent,
        dump: () => JSON.stringify([[...local.data], [...session.data]]),
      };
    }

    for (const kind of ['local', 'session']) {
      const saved = legacy();
      const local = memory(kind === 'local' ? { 'verichar.donorGift.v1': JSON.stringify(saved) } : {});
      const session = memory(kind === 'session' ? { 'verichar.donorGift.v1': JSON.stringify(saved) } : {});

      for (const failure of [{ fail: 'all' }, { fail: 'detail', status: 503 }, { fail: 'detail', status: 404 }]) {
        const p = await open(local, session, failure);
        assert.ok(p.saved(), 'failed fetch must keep the saved gift');
        assert.equal(p.saved().giftId, giftId);
        assert.deepEqual(p.saved().unsignedTx, saved.unsignedTx);
        assert.deepEqual(p.saved().lock.kitBackup, saved.lock.kitBackup);
        assert.equal(p.saved().lock.parties[1].name, 'Charity: ' + LABEL);
        assert.ok(p.sign().includes('Charity: ' + LABEL), p.sign());
        assert.equal(p.dump().includes('Old cached charity name'), false);
        assert.equal(p.sign().includes('Old cached charity name'), false);
        assert.equal(local.getItem('verichar.donorGift.v1'), null);
        assert.equal(session.getItem('verichar.donorGift.v1'), null);
        if (failure.fail === 'detail') assert.equal(p.$('#needsMsg').innerHTML, '');
      }

      const restored = await open(local, session, { failFeed: true });
      assert.equal(restored.saved().lock.parties[1].name, 'Charity: River Relief Charity');
      assert.ok(restored.sign().includes('Charity: River Relief Charity'), restored.sign());
      assert.equal(restored.sign().includes(LABEL), false);
      assert.ok(restored.requests.includes('/v1/deliveries/needs/' + n.id));

      const publicPage = await open(local, session);
      assert.ok(publicPage.sign().includes('Charity: River Relief Charity'));

      await c.applicationStore.setPublicBio(c.charity.appId, { city: 'Austin', region: 'TX', country: 'US', areaOnly: true });
      await publicPage.page.loadNeeds();
      assert.equal(publicPage.saved().lock.parties[1].name, 'Charity: ' + LABEL);
      assert.equal(publicPage.dump().includes('River Relief Charity'), false);
      assert.equal(publicPage.sign().includes('River Relief Charity'), false, publicPage.sign());
      assert.ok(publicPage.sign().includes('Charity: ' + LABEL));

      const fresh = memory({ 'verichar.donorGift.v1': JSON.stringify({ ...legacy(), lock: {
        ...legacy().lock, parties: [legacy().lock.parties[0], { name: 'Charity: River Relief Charity', keyId: 'charity' }],
      } }) });
      const protectedPage = await open(fresh, memory());
      assert.equal(protectedPage.saved().lock.parties[1].name, 'Charity: ' + LABEL);
      assert.ok(protectedPage.sign().includes('Charity: ' + LABEL));
      assert.equal(protectedPage.dump().includes('River Relief Charity'), false);

      await c.applicationStore.setPublicBio(c.charity.appId, { city: 'Austin', region: 'TX', country: 'US', areaOnly: false });

      const txHash = 'A'.repeat(64);
      const changed = await open(local, session, {
        duringDetail(storage) {
          const current = JSON.parse(storage.getItem(KEY));
          storage.setItem(KEY, JSON.stringify({ ...current, txHash }));
        },
      });
      assert.equal(changed.saved().txHash, txHash);
      assert.equal(changed.saved().lock.parties[1].name, 'Charity: River Relief Charity');

      await open(local, session, { duringDetail(storage) { storage.removeItem(KEY); } });
      assert.equal(local.getItem(KEY), null);

      const active = await c.create();
      ok(await c.accept(active.id));
      const activeStore = memory({ 'verichar.donorGift.v1': JSON.stringify({ ...legacy(), needId: active.id }) });
      const feedPage = await open(activeStore, memory());
      assert.equal(feedPage.requests.some((p) => p.startsWith('/v1/deliveries/needs/')), false);
      assert.ok(feedPage.sign().includes('Charity: River Relief Charity'));
    }
  });
});


describe('Relief listings linked to protected charity wallets', () => {
  const LABEL = 'Protected charity (details after accept)';
  const area = { city: 'Austin', region: 'TX', country: 'US', areaOnly: true };

  async function relief(c, name, address) {
    const applicant = await c.verinowStore.createApplicant({
      id: randomUUID(), applicantType: 'relief_charity', applicantKind: 'charity',
      organizationName: name, jurisdiction: 'Texas, US', xrplAddress: address, applicationId: null,
      status: 'verified', publicRecord: {}, officialEmail: { address: 'ops@example.org', verified: true },
    });
    const anchor = await c.verinowStore.ensureAnchorApplication(applicant);
    const need = await c.portalStore.createNeed({
      ...validateNeedInput(c.body(), { nowMs: c.nowMs, charityAddress: address }),
      id: randomUUID(), applicationId: anchor,
    }, { account: address, method: 'wallet' }, { nowMs: c.nowMs });
    await c.verinowStore.createReliefNeed({
      needId: need.id, applicantId: applicant.id, reliefCategory: 'temporary_housing_shelter',
      incidentName: 'Storm', jurisdiction: 'Texas, US',
    });
    return { need, anchor };
  }

  it('masks public delivery details for a relief listing that reuses a protected charity wallet', async () => {
    const c = await fixture();
    const hidden = await relief(c, 'River Relief Charity', c.charity.address);
    const visible = await relief(c, 'Visible Relief', xrpl.Wallet.generate().classicAddress);
    const before = ok(await c.call('GET', '/v1/deliveries/needs/' + hidden.need.id)).body;
    assert.equal(before.charity.name, 'River Relief Charity');

    await c.applicationStore.setPublicBio(c.charity.appId, area);
    c.applicationStore.rows.get(c.charity.appId).public_listing = false;
    const detail = ok(await c.call('GET', '/v1/deliveries/needs/' + hidden.need.id));
    assert.deepEqual(detail.body.charity, { name: LABEL });
    assert.equal(Object.hasOwn(detail.body.need, 'charityId'), false);
    assert.equal(detail.text.includes('River Relief Charity'), false);
    assert.equal(detail.text.includes(hidden.anchor), false);

    const shown = ok(await c.call('GET', '/v1/deliveries/needs/' + visible.need.id)).body;
    assert.equal(shown.charity.name, 'Visible Relief');
    assert.equal(shown.need.charityId, visible.anchor);

    await c.applicationStore.setPublicBio(c.charity.appId, { ...area, areaOnly: false });
    const restored = ok(await c.call('GET', '/v1/deliveries/needs/' + hidden.need.id)).body;
    assert.equal(restored.charity.name, 'River Relief Charity');
  });

  it('masks relief listings when only the protected charity wallet proof matches', async () => {
    const c = await fixture();
    const proofWallet = xrpl.Wallet.generate().classicAddress;
    const matched = await relief(c, 'River Relief Charity', proofWallet);
    const unrelated = await relief(c, 'Visible Relief', xrpl.Wallet.generate().classicAddress);
    const row = c.applicationStore.rows.get(c.charity.appId);
    await c.applicationStore.setPublicBio(c.charity.appId, area);
    row.wallet_proof_account = proofWallet;

    let cleanup = async () => {};
    try {
      const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
      if (url) {
        const { Pool } = require('pg');
        const schema = 'vc_wallet_test_' + randomUUID().replace(/-/g, '');
        const admin = new Pool({ connectionString: url, max: 1 });
        await admin.query('CREATE SCHEMA ' + schema);
        const pool = new Pool({ connectionString: url, max: 2, options: '-c search_path=' + schema });
        cleanup = async () => {
          await pool.end();
          await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
          await admin.end();
        };
        await require('../src/migrate').runMigrations({ pool, log() {} });
        await pool.query(
          "INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status, xrpl_account, wallet_proof_account, public_bio) VALUES ($1, 'charity', 'River Relief Charity', decode('00','hex'), decode('00','hex'), decode('00','hex'), 'verified', $2, $3, $4::jsonb)",
          [c.charity.appId, c.charity.address, proofWallet, JSON.stringify(area)]
        );
        const pg = require('../src/applicationStore').createApplicationStore({ pool });
        c.applicationStore.listCharityBiosForAccount = (account) => pg.listCharityBiosForAccount(account);
        assert.deepEqual(await pg.listCharityBiosForAccount(c.charity.address), [area]);
      }

      const list = ok(await c.call('GET', '/v1/verinow/needs'));
      const listed = list.body.needs.find((n) => n.id === matched.need.id);
      const detail = ok(await c.call('GET', '/v1/verinow/needs/' + matched.need.id));
      for (const view of [listed, detail.body.need]) {
        assert.equal(view.applicant.organizationName, LABEL);
        assert.equal(Object.hasOwn(view, 'charityId'), false);
      }
      assert.equal(list.text.includes('River Relief Charity'), false);
      assert.equal(detail.text.includes('River Relief Charity'), false);
      const other = ok(await c.call('GET', '/v1/verinow/needs/' + unrelated.need.id)).body.need;
      assert.equal(other.applicant.organizationName, 'Visible Relief');
    } finally {
      await cleanup();
    }
  });
});
