'use strict';

// Mobile Companion M5: delivery state -> push outbox, end to end over HTTP. The real routes (vendor proof
// activation, charity confirmation, charity dispute, release check) run against memory stores and a fake
// read-only ledger (no network). Each transition must enqueue exactly the closed-contract event for the
// right role's phone, and what a phone would receive is the generic text only: no names, items, amounts,
// addresses, tags, hashes or location.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const vv = require('../src/vendorVerification');
const C = require('../src/mobilePushContract');
const S = require('../src/mobilePushStore');
const { signStatement } = require('../src/signStatement');
const { signOwnershipChallenge } = require('../src/walletProof');
const { generateConditionPair } = require('../src/condition');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { jsonCall, fullSession } = require('./helpers/accountSession');
const { locationBody, assertNoLocationLeak } = require('./helpers/locationFixture');

const DATA_KEY = Buffer.alloc(32, 5).toString('hex');
const CODE_HASH = 'c'.repeat(40);
const DAY = 86_400_000;
const ORG = 'Push Check Shelter';
const VENDOR_NAME = 'Push Check Supply';
const sha = (t) => createHash('sha256').update(t).digest('hex');
const APNS = 'a1'.repeat(32);
const FCM = 'fcm001:' + 'B'.repeat(120);

describe('delivery transitions enqueue generic-text-only pushes (real routes, memory stores)', () => {
  const donor = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();
  const charity = xrpl.Wallet.generate();
  const escrows = new Map(); // owner:sequence -> ledger facts
  const outcomes = new Map(); // owner:sequence -> outcome
  let server; let base; let portalToken; let vendorAccountToken = null; let pushStore; let seq = 10;
  const secrets = [];

  const ledger = {
    readEscrow: async ({ owner, sequence }) => escrows.get(owner + ':' + sequence) || null,
    escrowFacts: async ({ owner, sequence }) => {
      const f = escrows.get(owner + ':' + sequence);
      if (!f) return null;
      const raw = { owner: f.owner, sequence: f.sequence, condition: f.condition, destination: f.destination, cancel_after: f.cancelAfter, destination_tag: f.destinationTag };
      return typeof vv.normalizeEscrowFacts === 'function' ? vv.normalizeEscrowFacts(raw) : raw;
    },
    findEscrowOutcome: async ({ owner, sequence }) => outcomes.get(owner + ':' + sequence) || { state: 'open' },
    listEscrowsTo: async () => [],
    accountSettings: async () => ({}),
  };
  const call = (method, p, { body, auth } = {}) => jsonCall(base, method, p, { body, token: auth });
  /** New outbox rows since the last look, as the worker would claim them. */
  const drain = () => pushStore.claimDue({ limit: 100 }, Date.now());

  async function publishNeed(item, extra = {}) {
    const r = await call('POST', '/v1/charity/needs', { auth: portalToken, body: {
      ...extra, item, quantity: 2, unitPriceXrp: '1.25', vendorName: VENDOR_NAME, vendorAddress: vendor.classicAddress,
      description: 'Push integration check.', listingExpiresAt: new Date(Date.now() + 2 * DAY).toISOString(), cancelAfterDays: 1,
    } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    secrets.push(item, r.body.need.totalDrops, r.body.need.totalXrp, String(r.body.need.destinationTag));
    return r.body.need;
  }
  async function fundAndLink(need) {
    const sequence = (seq += 1);
    const { condition } = generateConditionPair();
    escrows.set(donor.classicAddress + ':' + sequence, {
      owner: donor.classicAddress, sequence, destination: vendor.classicAddress, destinationTag: need.destinationTag, amount: String(need.totalDrops),
      condition: condition.toUpperCase(), cancelAfter: xrpl.unixTimeToRippleTime(Date.now()) + 86_400, finishAfter: null,
      createTxHash: sha('create' + sequence).toUpperCase(), createdAt: new Date().toISOString(), needMemo: null, createLedgerIndex: 1000 + sequence,
    });
    const r = await call('POST', '/v1/deliveries/needs/' + need.id + '/escrows', { body: { owner: donor.classicAddress, sequence } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    return r.body.escrow;
  }
  async function vendorProof(escrowId) {
    const p = await call('POST', '/v1/deliveries/escrows/' + escrowId + '/proofs', { body: {
      evidence: [{ kind: 'invoice', sha256: sha('invoice ' + escrowId) }, { kind: 'photo', sha256: sha('photo ' + escrowId) }],
      deliveredAt: new Date(Date.now() - 3_600_000).toISOString(), location: locationBody(),
    } });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const f = await call('POST', '/v1/deliveries/signatures/' + p.body.requestId + '/finish', { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(f.status, 200, JSON.stringify(f.body));
    return f.body.proof;
  }
  async function decide(proofId, decision, reason) {
    const s = await call('POST', '/v1/charity/deliveries/' + proofId + '/decision', { auth: portalToken, body: { decision, ...(reason ? { reason } : { location: locationBody() }) } });
    assert.equal(s.status, 201, JSON.stringify(s.body));
    const f = await call('POST', '/v1/charity/deliveries/signatures/' + s.body.requestId + '/finish', { auth: portalToken, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) } });
    assert.equal(f.status, 200, JSON.stringify(f.body));
    return f.body;
  }
  /** Exactly the expected jobs, and what each phone would show passes the outbound guard with no private data. */
  function expectJobs(jobs, expected) {
    assert.deepEqual(jobs.map((j) => [j.role, j.eventType, j.resourceId]).sort(), expected.map(([r, e, id]) => [r, e, id.toLowerCase()]).sort());
    for (const j of jobs) {
      assert.deepEqual(Object.keys(j).sort(), ['attempts', 'deliveryId', 'deviceActive', 'deviceId', 'eventType', 'platform', 'provider', 'resourceId', 'role', 'sealed', 'sessionLive']);
      const payload = C.buildGenericPush(j.eventType, j.resourceId);
      C.assertGenericPushPayload(payload, j.role);
      const wire = JSON.stringify([payload, C.apnsBody(payload), C.fcmMessage(payload, 'fcm001:' + 'B'.repeat(120))]);
      for (const s of [...secrets, donor.classicAddress, vendor.classicAddress, charity.classicAddress, ORG, VENDOR_NAME, '12-3456789', 'ops@example.org']) {
        assert.ok(!wire.includes(s), 'push wire carries ' + s);
      }
      assert.doesNotMatch(payload.title + ' ' + payload.body, /\d|\$/, 'no digits or amounts in the alert text');
      assert.doesNotMatch(payload.title + ' ' + payload.body, /xrp|escrow|drops|wallet|ledger|crypto|token/i, 'no crypto jargon in the alert text');
      assertNoLocationLeak(assert, wire, 'push');
    }
  }

  before(async () => {
    const apps = createFakeApplicationStore();
    const accountStore = createMemoryAccountSecurityStore();
    pushStore = S.createMemoryMobilePushStore({ getSession: (h) => accountStore.getSession(h) });
    server = createApiServer({
      applicationStore: apps, applicationDataKey: DATA_KEY, verifyApplication: async () => true, walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }), resolveCharity: (id) => apps.getForReview(id),
      deliveryStore: createMemoryDeliveryStore(), deliveryLedger: ledger, codeHash: CODE_HASH, rateLimiter: null, railsEnv: {}, tokenRecords: [],
      accountSecurityStore: accountStore, mobilePushStore: pushStore, mobilePushEnv: { MOBILE_PUSH_ENABLED: 'true', MIN_MOBILE_APP_VERSION: '0.1.0' },
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = 'http://127.0.0.1:' + server.address().port;
    const applied = await call('POST', '/v1/applications', { body: {
      kind: 'charity', organizationName: ORG, contactName: 'Ops', contactEmail: 'ops@example.org', taxId: '12-3456789',
      xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Push check.', privacyConsent: true, challengeToken: 'ok',
    } });
    assert.equal(applied.status, 201, JSON.stringify(applied.body));
    apps.rows.get(applied.body.application.id).status = 'verified';
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charity.classicAddress, ein: '123456789' } });
    const session = await call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, charity) } });
    assert.equal(session.status, 201, JSON.stringify(session.body));
    portalToken = session.body.session.token;
    // One phone per side, registered with a full account session of the same wallet (the companion app's path).
    for (const [role, wallet, device] of [['vendor', vendor, { platform: 'ios', provider: 'apns', pushToken: APNS }], ['charity', charity, { platform: 'android', provider: 'fcm', pushToken: FCM }]]) {
      const s = await fullSession(base, role, wallet, () => Date.now());
      if (role === 'vendor') vendorAccountToken = s.token;
      const reg = await call('POST', '/v1/mobile/devices', { auth: s.token, body: { deviceInstallId: randomUUID(), appVersion: '0.1.0', ...device } });
      assert.equal(reg.status, 201, JSON.stringify(reg.body));
    }
    await drain(); // registration alerts (if any) are not part of these checks
  });
  after(() => new Promise((r) => (server ? server.close(r) : r())));

  it('proof activation -> charity_confirmation_requested to the charity phone only', async () => {
    const need = await publishNeed('Push check: blankets');
    const escrow = await fundAndLink(need);
    assert.deepEqual(await drain(), [], 'linking a gift alone sends nothing');
    const proof = await vendorProof(escrow.id);
    expectJobs(await drain(), [['charity', 'charity_confirmation_requested', proof.id]]);
  });

  it('charity confirmation -> vendor_delivery_confirmed; release check -> escrow_release_confirmed to both sides', async () => {
    const need = await publishNeed('Push check: cots');
    const escrow = await fundAndLink(need);
    const proof = await vendorProof(escrow.id);
    await drain();
    const confirmed = await decide(proof.id, 'confirm');
    assert.equal(confirmed.proof.status, 'confirmed');
    expectJobs(await drain(), [['vendor', 'vendor_delivery_confirmed', proof.id]]);
    const still = await call('POST', '/v1/deliveries/escrows/' + escrow.id + '/check', { body: {} });
    assert.equal(still.body.ledger, 'still_locked');
    assert.deepEqual(await drain(), [], 'nothing while the gift is still locked');
    const txHash = sha('finish ' + escrow.id).toUpperCase();
    outcomes.set(donor.classicAddress + ':' + escrow.sequence, { state: 'released', txHash, closedAt: new Date().toISOString(), account: vendor.classicAddress, ledgerIndex: 5000 });
    secrets.push(txHash);
    const check = await call('POST', '/v1/deliveries/escrows/' + escrow.id + '/check', { body: { txHash } });
    assert.equal(check.status, 200, JSON.stringify(check.body));
    assert.equal(check.body.escrow.status, 'released');
    expectJobs(await drain(), [['vendor', 'escrow_release_confirmed', escrow.id], ['charity', 'escrow_release_confirmed', escrow.id]]);
    const again = await call('POST', '/v1/deliveries/escrows/' + escrow.id + '/check', { body: { txHash } });
    assert.equal(again.body.changed, false);
    assert.deepEqual(await drain(), [], 'a repeated check enqueues nothing');
  });

  it('charity dispute -> vendor_delivery_disputed to the vendor phone only', async () => {
    const need = await publishNeed('Push check: pillows');
    const escrow = await fundAndLink(need);
    const proof = await vendorProof(escrow.id);
    await drain();
    const disputed = await decide(proof.id, 'dispute', 'wrong_items');
    assert.equal(disputed.proof.status, 'disputed');
    expectJobs(await drain(), [['vendor', 'vendor_delivery_disputed', proof.id]]);
  });

  it('mobile-consumed order / delivery reads: (a) no stored dollars -> no made-up amount; (b) stored dollars -> that exact amount', async () => {
    // mobile/src/ui/money.ts shows dollars only from these keys and otherwise "Invoice total pending".
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'mobile', 'src', 'ui', 'money.ts'), 'utf8');
    const keys = JSON.parse(src.match(/USD_KEYS = (\[[^\]]+\])/)[1].replace(/'/g, '"'));
    assert.deepEqual(keys, ['amountUsd', 'totalUsd', 'invoiceTotalUsd', 'invoiceUsd']);
    // (b) M6: a need with a stored dollar invoice total; its gift is linked like any other.
    const priced = await publishNeed('Push check: mattresses', { amountUsd: '250' });
    assert.equal(priced.amountUsd, '250.00');
    const pricedEscrow = await fundAndLink(priced);
    await drain();
    const usdValues = (body) => { const out = []; JSON.stringify(body, (k, v) => { if (keys.includes(k)) out.push(v); return v; }); return out; };
    const charityList = await call('GET', '/v1/charity/deliveries', { auth: portalToken });
    const queue = await call('GET', '/v1/custody/release-queue?vendor=' + vendor.classicAddress, { auth: vendorAccountToken });
    for (const r of [charityList, queue]) assert.equal(r.status, 200, JSON.stringify(r.body));
    // Only amountUsd is ever emitted, and only as the stored value or null.
    for (const v of [...usdValues(charityList.body), ...usdValues(queue.body)]) assert.ok(v === null || v === '250.00', 'unexpected dollar value ' + v);
    for (const k of keys.slice(1)) assert.ok(!JSON.stringify([charityList.body, queue.body]).includes('"' + k + '"'), 'no ' + k);
    const pricedEntry = charityList.body.needs.find((n) => n.need.id === priced.id);
    assert.equal(pricedEntry.need.amountUsd, '250.00');
    assert.equal(pricedEntry.need.totalXrp, priced.totalXrp, 'the XRP total rides along for tap / hover reveal');
    assert.ok(pricedEntry.gifts.some((g) => g.escrow.id === pricedEscrow.id));
    // (the vendor release queue with real donor release kits is covered in helpers/donorApiSuite.js)
    // (a) every need published without a dollar amount stays null: nothing is converted from XRP.
    const unpriced = charityList.body.needs.filter((n) => n.need.id !== priced.id);
    assert.ok(unpriced.length >= 3 && unpriced.every((n) => n.gifts.length >= 1), 'the charity list has the gifts above');
    assert.ok(unpriced.every((n) => n.need.amountUsd === null && n.need.amountUsdCents === null));
  });
});
