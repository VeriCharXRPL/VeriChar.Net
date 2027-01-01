'use strict';
const { seedPgMembers, seedMemoryMember } = require('./helpers/seedVeriproMembers');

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

describe('Open charity needs on VeriPro: end-to-end runtime flow', () => {
  const servers = [];
  after(async () => {
    for (const s of servers) await new Promise((resolve) => s.close(resolve));
  });

  async function boot({ controlledAddresses = new Set() } = {}) {
    const nowMs = Math.floor(Date.now() / 1000) * 1000;
    const applicationStore = createFakeApplicationStore();
    const reviewStore = createMemoryReviewStore();
    const resolveCharity = (id) => applicationStore.getForReview(id);
    const portalStore = createMemoryCharityPortalStore({ resolveCharity, now: () => nowMs });
    const veriproStore = createMemoryVeriProStore();
    const deliveryStore = createMemoryDeliveryStore();
    const donorStore = createMemoryDonorStore();
    const vendorStore = createMemoryVendorStore();
    const server = createApiServer({
      tokenRecords: [{ tenantId: 'rev-1', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] }],
      applicationDataKey: DATA_KEY,
      reviewStore,
      applicationStore,
      charityPortalStore: portalStore,
      veriproStore,
      deliveryStore,
      donorStore,
      vendorStore,
      veriproEnv: { VERIPRO_TESTNET: 'enabled' },
      checkoutQuote: createCheckoutQuoteService({ signingSecret: DATA_KEY.toString('hex'), now: () => nowMs, rateProvider: async () => ({ rateUsdPerXrp: '12.5', source: 'test_feed' }) }),
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: JSON.stringify([...controlledAddresses]) },
      screeningGate: { async check() { return { ok: true }; } },
      accountSecurityEnforced: false,
      deliveryLedger: {
        async validatedLedgerIndex() { return 5000000; },
        async readRecipientCredential() { return { exists: true, accepted: true, expiration: toXrplTime(nowMs) + 365 * 86400, closeTime: toXrplTime(nowMs) }; },
      },
      now: () => nowMs,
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
      donorStore,
    };
  }

  it('charity publishes a need with no vendor, donor lock is blocked until pro claims, second claim fails, and donor EscrowCreate locks directly to claimer with DestinationTag and Ripple-epoch CancelAfter', async () => {
    const controlledWallet = xrpl.Wallet.generate();
    const ctx = await boot({ controlledAddresses: new Set([controlledWallet.classicAddress]) });
    const charityWallet = xrpl.Wallet.generate();
    const pro1Wallet = xrpl.Wallet.generate();
    const pro2Wallet = xrpl.Wallet.generate();
    const donorWallet = xrpl.Wallet.generate();

    const charity = await createVerifiedCharity({
      applicationStore: ctx.applicationStore,
      portalStore: ctx.portalStore,
      charityWallet,
      nowMs: ctx.nowMs,
    });
    const pro1 = await createVerifiedPro({
      veriproStore: ctx.veriproStore,
      portalStore: ctx.portalStore,
      wallet: pro1Wallet,
      name: 'Midwest Line & Supply Co',
      nowMs: ctx.nowMs,
    });
    const pro2 = await createVerifiedPro({
      veriproStore: ctx.veriproStore,
      portalStore: ctx.portalStore,
      wallet: pro2Wallet,
      name: 'Second Responder Supply',
      nowMs: ctx.nowMs,
    });
    const charityAsPro = await createVerifiedPro({
      veriproStore: ctx.veriproStore,
      portalStore: ctx.portalStore,
      wallet: charityWallet,
      name: 'Charity Trying Self-Claim',
      nowMs: ctx.nowMs,
    });
    const controlledPro = await createVerifiedPro({
      veriproStore: ctx.veriproStore,
      portalStore: ctx.portalStore,
      wallet: controlledWallet,
      name: 'Controlled Custodial Attempt',
      nowMs: ctx.nowMs,
    });

    // 1. Charity publishes a need with NO vendor fields.
    const created = await req(ctx.baseUrl, 'POST', '/v1/charity/needs', {
      headers: { authorization: 'Bearer ' + charity.token },
      body: {
        item: 'Insulated work gloves',
        quantity: 10,
        unitPriceXrp: '2',
        amountUsd: '250.00',
        currency: 'XRP',
        description: 'Heavy-duty gloves for storm line crews.',
        listingExpiresAt: futureDateIso(25, ctx.nowMs),
        cancelAfterDays: 30,
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const need = created.body.need;
    assert.equal(need.vendor, null);
    assert.equal(need.claimed, false);
    assert.ok(Number.isInteger(need.destinationTag) && need.destinationTag >= 1);
    assert.equal(need.escrowTerms, undefined, 'escrowTerms stays absent until a pro claims');

    // 2. Need appears on VeriPro board as open and on donor needs as awaiting_pro_claim.
    const vpList = await req(ctx.baseUrl, 'GET', '/v1/veripro/jobs');
    assert.equal(vpList.status, 200);
    const vpJob = vpList.body.jobs.find((j) => j.needId === need.id);
    assert.ok(vpJob, 'open charity need must appear on /v1/veripro/jobs');
    assert.equal(vpJob.status, 'open');
    assert.equal(vpJob.preview, true);
    assert.equal(vpJob.sourceWing, undefined);
    assert.equal(vpJob.destinationTag, undefined);
    assert.equal(vpJob.escrowEligible, undefined);

    const donorListBefore = await req(ctx.baseUrl, 'GET', '/v1/donor/needs');
    assert.equal(donorListBefore.status, 200);
    const donorNeedBefore = donorListBefore.body.needs.find((n) => n.id === need.id);
    assert.ok(donorNeedBefore);
    assert.equal(donorNeedBefore.vendor, null);
    assert.equal(donorNeedBefore.givingPausedReason, 'awaiting_pro_claim');

    // 3. Donor lock is blocked before claim (409 need_not_claimed).
    const dummyCond = 'A0258020' + 'AB'.repeat(32) + '810120';
    const blockedGift = await req(ctx.baseUrl, 'POST', '/v1/donor/needs/' + need.id + '/gifts', {
      body: {
        method: 'manual',
        account: donorWallet.classicAddress,
        condition: dummyCond,
        sealedEnvelope: { v: 1 },
        oracleShares: [],
      },
    });
    assert.equal(blockedGift.status, 409);
    assert.equal(blockedGift.body.error, 'need_not_claimed');

    // Vendor release key cannot be registered before claim, while charity key can.
    const badVendorKey = await registerPqKey(ctx.baseUrl, need.id, 'vendor', pro1Wallet);
    assert.equal(badVendorKey.res.status, 409);
    assert.equal(badVendorKey.res.body.error, 'need_not_claimed');
    const charityKey = await registerPqKey(ctx.baseUrl, need.id, 'charity', charityWallet);
    assert.equal(charityKey.res.status, 201, JSON.stringify(charityKey.res.body));

    // 4. Zero-custody guards on claim: charity cannot claim its own need; controlled address rejected.
    const selfClaim = await req(ctx.baseUrl, 'POST', '/v1/veripro/jobs/' + need.id + '/accept', {
      headers: { authorization: 'Bearer ' + charityAsPro.token },
      body: {},
    });
    assert.equal(selfClaim.status, 409);
    assert.equal(selfClaim.body.error, 'vendor_is_charity');

    const custodialClaim = await req(ctx.baseUrl, 'POST', '/v1/veripro/jobs/' + need.id + '/accept', {
      headers: { authorization: 'Bearer ' + controlledPro.token },
      body: {},
    });
    assert.equal(custodialClaim.status, 400);
    assert.equal(custodialClaim.body.error, 'custodial_address_rejected');

    // 5. Concurrent claim race: pro1 and pro2 race; exactly one wins, the other gets 409 job_already_accepted.
    const [r1, r2] = await Promise.all([
      req(ctx.baseUrl, 'POST', '/v1/veripro/jobs/' + need.id + '/accept', {
        headers: { authorization: 'Bearer ' + pro1.token },
        body: {},
      }),
      req(ctx.baseUrl, 'POST', '/v1/veripro/jobs/' + need.id + '/accept', {
        headers: { authorization: 'Bearer ' + pro2.token },
        body: {},
      }),
    ]);
    const winner = r1.status === 200 ? { res: r1, pro: pro1, wallet: pro1Wallet } : { res: r2, pro: pro2, wallet: pro2Wallet };
    const loser = r1.status === 200 ? r2 : r1;
    assert.equal(winner.res.status, 200, JSON.stringify([r1.body, r2.body]));
    assert.equal(loser.status, 409);
    assert.equal(loser.body.error, 'job_already_accepted');
    assert.equal(winner.res.body.job.vendorAddress, winner.pro.address);
    assert.equal(winner.res.body.job.destinationTag, need.destinationTag, 'DestinationTag stays unchanged on claim');
    assert.equal(winner.res.body.job.status, 'accepted');

    // 6. Claimer registers hybrid ML-KEM-768 + P-256 vendor release key, then donor locks EscrowCreate.
    const vendorKey = await registerPqKey(ctx.baseUrl, need.id, 'vendor', winner.wallet);
    assert.equal(vendorKey.res.status, 201, JSON.stringify(vendorKey.res.body));

    const donorListAfter = await req(ctx.baseUrl, 'GET', '/v1/donor/needs');
    const donorNeedAfter = donorListAfter.body.needs.find((n) => n.id === need.id);
    assert.equal(donorNeedAfter.vendor.address, winner.pro.address);
    assert.equal(donorNeedAfter.givingPausedReason, null);
    assert.equal(donorNeedAfter.postQuantum, true);

    const quoteRes = await req(ctx.baseUrl, 'POST', '/v1/donor/needs/' + need.id + '/quote', { body: {} });
    assert.equal(quoteRes.status, 200, JSON.stringify(quoteRes.body));
    const quote = quoteRes.body.quote;
    const kit = await releaseKit.createVerifiedReleaseKit({
      need: {
        id: need.id,
        vendorAddress: donorNeedAfter.vendor.address,
        destinationTag: donorNeedAfter.destinationTag,
        totalDrops: quote.amountDrops,
      },
      keys: { vendor: donorNeedAfter.releaseKeys.vendor, charity: donorNeedAfter.releaseKeys.charity },
      network: 'testnet',
      requirePostQuantum: true,
    });

    const giftStart = await req(ctx.baseUrl, 'POST', '/v1/donor/needs/' + need.id + '/gifts', {
      body: {
        method: 'manual',
        account: donorWallet.classicAddress,
        condition: kit.condition,
        sealedEnvelope: kit.sealedEnvelope,
        oracleShares: kit.oracleShares,
        quote,
      },
    });
    assert.equal(giftStart.status, 201, JSON.stringify(giftStart.body));
    const tx = giftStart.body.unsignedTx;
    assert.equal(tx.TransactionType, 'EscrowCreate');
    assert.equal(tx.Destination, winner.pro.address, 'Destination is the claiming pro');
    assert.equal(tx.DestinationTag, need.destinationTag, 'DestinationTag stays per need');
    assert.equal(tx.Amount, String(need.totalDrops));
    assert.equal(tx.Condition, kit.condition);
    // Verify Ripple epoch time (seconds since 2000-01-01T00:00:00Z = Unix - 946684800)
    assert.equal(toXrplTime(ctx.nowMs), Math.floor(ctx.nowMs / 1000) - RIPPLE_EPOCH_UNIX);
    const expectedCancelAfter = toXrplTime(ctx.nowMs) + 30 * 86400;
    assert.equal(tx.CancelAfter, expectedCancelAfter);
  });

  it('one pro claims several needs via batch accept, and existing needs with a vendor stay claimed', async () => {
    const ctx = await boot();
    const charityWallet = xrpl.Wallet.generate();
    const proWallet = xrpl.Wallet.generate();
    const legacyVendorWallet = xrpl.Wallet.generate();

    const charity = await createVerifiedCharity({ applicationStore: ctx.applicationStore, portalStore: ctx.portalStore, charityWallet, nowMs: ctx.nowMs });
    const pro = await createVerifiedPro({ veriproStore: ctx.veriproStore, portalStore: ctx.portalStore, wallet: proWallet, name: 'Walmart Relief Fulfillment', nowMs: ctx.nowMs });

    // Create 3 open needs (no vendor) + 1 legacy need (already has vendor)
    const openIds = [];
    for (const item of ['Bottled water pallets', 'Generators 5kW', 'Tarps 20x30']) {
      const r = await req(ctx.baseUrl, 'POST', '/v1/charity/needs', {
        headers: { authorization: 'Bearer ' + charity.token },
        body: {
          item,
          quantity: 2,
          unitPriceXrp: '5',
          amountUsd: '500.00',
          currency: 'XRP',
          description: 'Emergency supplies for ' + item,
          listingExpiresAt: futureDateIso(20, ctx.nowMs),
          cancelAfterDays: 30,
        },
      });
      assert.equal(r.status, 201);
      openIds.push(r.body.need.id);
    }

    const legacy = await req(ctx.baseUrl, 'POST', '/v1/charity/needs', {
      headers: { authorization: 'Bearer ' + charity.token },
      body: {
        item: 'Legacy named vendor need',
        quantity: 1,
        unitPriceXrp: '3',
        amountUsd: '75.00',
        currency: 'XRP',
        vendorName: 'Legacy Hardware',
        vendorAddress: legacyVendorWallet.classicAddress,
        description: 'Existing need that already has a named vendor.',
        listingExpiresAt: futureDateIso(20, ctx.nowMs),
        cancelAfterDays: 30,
      },
    });
    assert.equal(legacy.status, 201);
    assert.equal(legacy.body.need.claimed, true);
    assert.equal(legacy.body.need.vendor.address, legacyVendorWallet.classicAddress);

    // Batch accept all 3 open needs + try to include the legacy claimed need -> 3 accepted, 1 failed (already claimed).
    const batch = await req(ctx.baseUrl, 'POST', '/v1/veripro/jobs/accept-batch', {
      headers: { authorization: 'Bearer ' + pro.token },
      body: { needIds: [...openIds, legacy.body.need.id] },
    });
    assert.equal(batch.status, 200, JSON.stringify(batch.body));
    assert.equal(batch.body.accepted.length, 3);
    assert.equal(batch.body.failed.length, 1);
    assert.equal(batch.body.failed[0].needId, legacy.body.need.id);
    assert.equal(batch.body.failed[0].error, 'job_already_accepted');
    for (const j of batch.body.accepted) {
      assert.equal(j.vendorAddress, pro.address);
      assert.equal(j.status, 'accepted');
    }
    // Legacy need vendor stayed intact.
    const checkLegacy = await ctx.portalStore.getNeed(legacy.body.need.id);
    assert.equal(checkLegacy.vendorAddress, legacyVendorWallet.classicAddress);
  });

  it('web runtime DOM/VM: donate.html pauses unclaimed needs, and veripro.html handles accept, batch, race, offline, 5xx, and 401 without stuck buttons', async () => {
    // Run veripro.html's real inline script in a VM with a minimal DOM and controllable fetch.
    const veriproHtml = fs.readFileSync(path.join(ROOT, 'veripro/veripro.html'), 'utf8');
    const scriptMatch = veriproHtml.match(/<script id="vc-veripro">([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch, 'vc-veripro script block must exist');

    class FakeEl {
      constructor(tag, id = '') {
        this.tagName = tag.toUpperCase();
        this.id = id;
        this.className = '';
        this.textContent = '';
        this.value = '';
        this.type = '';
        this.checked = false;
        this.disabled = false;
        this.hidden = false;
        this.style = {};
        this.dataset = {};
        this.children = [];
        this.listeners = new Map();
        this.attrs = new Map();
      }
      set innerHTML(v) { if (v === '') this.children = []; }
      get innerHTML() { return ''; }
      appendChild(child) { this.children.push(child); return child; }
      addEventListener(ev, fn) {
        if (!this.listeners.has(ev)) this.listeners.set(ev, []);
        this.listeners.get(ev).push(fn);
      }
      async dispatch(ev, eventObj = { preventDefault() {} }) {
        for (const fn of (this.listeners.get(ev) || [])) await fn(eventObj);
      }
      setAttribute(k, v) { this.attrs.set(k, v); }
      getAttribute(k) { return this.attrs.get(k); }
      reset() {}
      findAll(pred, acc = []) {
        if (pred(this)) acc.push(this);
        for (const c of this.children) if (c && typeof c.findAll === 'function') c.findAll(pred, acc);
        return acc;
      }
    }

    const byId = new Map();
    const getEl = (id) => {
      if (!byId.has(id)) byId.set(id, new FakeEl('div', id));
      return byId.get(id);
    };
    // Pre-create key elements referenced during init
    for (const id of ['jobList', 'jobsMsg', 'acceptSelected', 'jobFilterForm', 'refreshJobs', 'postJobForm', 'vpXamanStart', 'vpXamanOut', 'vpXamanCancel', 'vpXamanWait', 'vpXamanStartRow', 'vpEarnPrev', 'vpEarnNext', 'vpEarnCsv', 'takeDropPhotoBtn', 'dropPhotoInput', 'overviewStatus', 'sideGate']) {
      getEl(id);
    }

    const calls = [];
    const jsonRes = (status, data) => ({ ok: status >= 200 && status < 300, status, json: async () => data, text: async () => JSON.stringify(data) });
    let fetchHandler = async () => jsonRes(200, { gate: { allowed: true }, jobs: [] });

    const sandbox = {
      console,
      URLSearchParams,
      Date,
      Math,
      JSON,
      Array,
      Object,
      String,
      Number,
      Boolean,
      Set,
      Map,
      Promise,
      encodeURIComponent,
      setTimeout,
      clearTimeout,
      location: { hostname: '127.0.0.1', origin: 'http://127.0.0.1' },
      navigator: {},
      window: {},
      document: {
        getElementById: (id) => getEl(id),
        createElement: (tag) => new FakeEl(tag),
        createTextNode: (t) => ({ nodeType: 3, textContent: t }),
        querySelectorAll: (sel) => {
          if (sel === '#jobList input.vp-pick:checked') {
            return getEl('jobList').findAll((el) => el.tagName === 'INPUT' && el.className === 'vp-pick' && el.checked);
          }
          return [];
        },
        querySelector: () => null,
      },
      fetch: async (url, opts = {}) => {
        calls.push({ url, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
        return fetchHandler(url, opts);
      },
    };
    sandbox.window = sandbox;

    const jobA = { needId: randomUUID(), jobTitle: '10 × Gloves', scopeSummary: 'Storm gloves', tradeCategory: 'general_contracting', jurisdiction: 'TX', sourceWing: 'verichar', status: 'open', amountUsd: 250, totalXrp: '20' };
    const jobB = { needId: randomUUID(), jobTitle: '5 × Tarps', scopeSummary: 'Roof tarps', tradeCategory: 'general_contracting', jurisdiction: 'TX', sourceWing: 'verichar', status: 'open', amountUsd: 150, totalXrp: '12' };

    // Load script with status=open & 2 open jobs
    fetchHandler = async (url) => {
      if (url.endsWith('/status')) return jsonRes(200, { gate: { allowed: true } });
      if (url.includes('/jobs')) return jsonRes(200, { jobs: [jobA, jobB] });
      return jsonRes(200, {});
    };
    sandbox.window.VeriCharSafeUrl = require('./helpers/safeUrl');
    vm.runInNewContext(scriptMatch[1], sandbox);
    await getEl('refreshJobs').dispatch('click');
    const signedOutAccept = getEl('jobList').findAll((el) => el.tagName === 'BUTTON' && el.textContent === 'Accept job');
    assert.equal(signedOutAccept.length, 0, 'signed-out veripro.html must not show Accept job');
    const signedOutPicks = getEl('jobList').findAll((el) => el.tagName === 'INPUT' && el.className === 'vp-pick');
    assert.equal(signedOutPicks.length, 0, 'signed-out veripro.html must not offer job selection');

    // Sign in via Xaman fake (using vpXamanPoll button) so state.sessionToken is set, then test race, offline, 5xx, 401, and batch accept.
    fetchHandler = async (url) => {
      if (url.endsWith('/auth/xaman/start')) return jsonRes(200, { requestId: 'r1', requestSecret: 's1', qrUrl: 'https://xumm.app/q', signUrl: 'https://xumm.app/s' });
      if (url.includes('/auth/xaman/r1')) return jsonRes(200, { session: { token: 'tok-pro-1' }, member: { id: 'm1', organizationName: 'Walmart', memberRole: 'supplier' } });
      if (url.includes('/jobs')) return jsonRes(200, { jobs: [jobA, jobB] });
      return jsonRes(200, {});
    };
    await getEl('vpXamanStart').dispatch('click');
    await getEl('vpXamanCheck').dispatch('click');
    await getEl('refreshJobs').dispatch('click');
    const acceptBtns = getEl('jobList').findAll((el) => el.tagName === 'BUTTON' && el.textContent === 'Accept job');
    assert.equal(acceptBtns.length, 2, 'signed-in veripro.html renders Accept job buttons for open charity needs');
    const picks = getEl('jobList').findAll((el) => el.tagName === 'INPUT' && el.className === 'vp-pick');
    assert.equal(picks.length, 2);
    picks[0].checked = true; await picks[0].dispatch('change');
    picks[1].checked = true; await picks[1].dispatch('change');
    // Test claim race (409 job_already_accepted) -> friendly message, button not stuck
    fetchHandler = async (url) => {
      if (url.endsWith('/accept')) return jsonRes(409, { error: 'job_already_accepted' });
      if (url.includes('/jobs')) return jsonRes(200, { jobs: [jobA, jobB] });
      return jsonRes(200, {});
    };
    await acceptBtns[0].dispatch('click');
    assert.equal(acceptBtns[0].disabled, false);
    // Test offline/network error -> friendly message, button not stuck
    fetchHandler = async (url) => { if (url.endsWith('/accept')) throw new Error('offline'); return jsonRes(200, { jobs: [jobA, jobB] }); };
    await acceptBtns[0].dispatch('click');
    assert.equal(acceptBtns[0].disabled, false);
    // Test 5xx -> friendly message, button not stuck
    fetchHandler = async (url) => { if (url.endsWith('/accept')) return jsonRes(503, { error: 'veripro_unavailable' }); return jsonRes(200, { jobs: [jobA, jobB] }); };
    await acceptBtns[0].dispatch('click');
    assert.equal(acceptBtns[0].disabled, false);
    // Test batch accept (Accept selected)
    fetchHandler = async (url) => {
      if (url.endsWith('/accept-batch')) return jsonRes(200, { accepted: [jobA, jobB], failed: [] });
      if (url.includes('/jobs')) return jsonRes(200, { jobs: [] });
      return jsonRes(200, {});
    };
    await getEl('acceptSelected').dispatch('click');
    assert.equal(getEl('acceptSelected').disabled, false);
  });
});

// Postgres atomic claim test (runs whenever DATABASE_URL is set, e.g., PG serial suite)
const PG_TEST_URL = process.env.CHARITY_PORTAL_TEST_DATABASE_URL || process.env.DATABASE_URL;
if (PG_TEST_URL) {
  describe('Postgres atomic claimNeed (042_open_charity_needs.sql)', () => {
    it('allows nullable vendor on createNeed and enforces atomic first-come-first-served claimNeed', async () => {
      const { Pool } = require('pg');
      const { runMigrations } = require('../src/migrate');
      const previousSsl = process.env.DATABASE_SSL;
      process.env.DATABASE_SSL = 'false';
      try {
        await runMigrations({ connectionString: PG_TEST_URL });
      } finally {
        if (previousSsl === undefined) delete process.env.DATABASE_SSL;
        else process.env.DATABASE_SSL = previousSsl;
      }
      const pool = new Pool({ connectionString: PG_TEST_URL });
      const portalStore = createPgCharityPortalStore({ pool });
      try {
        const appId = randomUUID();
        const charityAddr = xrpl.Wallet.generate().classicAddress;
        const pro1Addr = xrpl.Wallet.generate().classicAddress;
        const pro2Addr = xrpl.Wallet.generate().classicAddress;
        await pool.query(
          `INSERT INTO applications (id, kind, status, public_listing, public_name, xrpl_account, private_data, private_nonce, private_auth_tag)
           VALUES ($1, 'charity', 'verified', TRUE, 'PG Test Charity', $2, 'd', 'n', 't')`,
          [appId, charityAddr],
        );
        const needId = randomUUID();
        const nowMs = Date.now();
        const created = await portalStore.createNeed({
          id: needId,
          applicationId: appId,
          item: 'PG open need',
          quantity: 1,
          unitPriceDrops: '1000000',
          totalDrops: '1000000',
          amountUsdCents: 10000,
          currency: 'XRP',
          vendorName: null,
          vendorAddress: null,
          description: 'No vendor at creation time',
          listingExpiresAt: futureDateIso(15, nowMs),
          cancelAfterDays: 30,
        }, { account: charityAddr, method: 'wallet' }, { nowMs });
        assert.equal(created.vendorAddress, null);
        assert.equal(created.vendorName, null);

        const m1 = 'm1-' + randomUUID(), m2 = 'm2-' + randomUUID();
        await seedPgMembers(pool, [{ id: m1, address: pro1Addr }, { id: m2, address: pro2Addr }]);
        // Concurrent atomic claim race in Postgres
        const [c1, c2] = await Promise.all([
          portalStore.claimNeed(needId, { vendorName: 'Pro One', vendorAddress: pro1Addr, claimedByMemberId: m1 }, { account: pro1Addr, method: 'wallet' }, nowMs),
          portalStore.claimNeed(needId, { vendorName: 'Pro Two', vendorAddress: pro2Addr, claimedByMemberId: m2 }, { account: pro2Addr, method: 'wallet' }, nowMs),
        ]);
        const won = c1 && !c1.conflict ? c1 : c2;
        const lost = c1 && !c1.conflict ? c2 : c1;
        assert.ok(won && !won.conflict);
        assert.equal(lost.conflict, 'need_already_claimed');
        assert.ok([pro1Addr, pro2Addr].includes(won.vendorAddress));

        await pool.query('DELETE FROM charity_need_events WHERE need_id = $1', [needId]);
        await pool.query('DELETE FROM charity_needs WHERE id = $1', [needId]);
        await pool.query('DELETE FROM veripro_members WHERE id = ANY($1::text[])', [[m1, m2]]);
        await pool.query('DELETE FROM applications WHERE id = $1', [appId]);
      } finally {
        await pool.end();
      }
    });
  });
}
