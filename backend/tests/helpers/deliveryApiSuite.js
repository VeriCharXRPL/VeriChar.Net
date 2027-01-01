'use strict';

/**
 * Shared delivery confirmation API contract (fake validated ledger, fake Xaman): link a
 * donor escrow, vendor proof (Xaman or manual), charity confirm or dispute with a wallet
 * signature, the unsigned release package, and the ledger re-check. Run on the memory
 * stores (deliveryApi_test.js) and on Postgres (deliveryStore_pg_test.js).
 */

const { locationBody, assertNoLocationLeak, SENTINEL } = require('./locationFixture');
const { CONSENT_VERSION, openLocationEvidence } = require('../../src/deliveryLocation');
const { createMemoryAccountSecurityStore } = require('../../src/accountSecurityStore');
const partyKeys = require('../../src/partyKeys');
const sec = require('../../src/accountSecurity');
const Vault = require('../../src/keyVault');
const { createSoftAuthenticator } = require('./softAuthenticator');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const { createMemoryNonceStore } = require('../../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../../src/deliveryStore');
const { generateConditionPair } = require('../../src/condition');
const { signStatement } = require('../../src/signStatement');
const { decodeAuditMemo } = require('../../src/auditMemo');
const vv = require('../../src/vendorVerification');
const { createFakeApplicationStore } = require('./fakeApplicationStore');
const { createFakeXamanClient } = require('./xamanFake');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const EMAIL = 'office@example.org';
const CODE_HASH = 'c'.repeat(40);
const sha = (t) => createHash('sha256').update(t).digest('hex');
const tick = () => new Promise((resolve) => setImmediate(resolve));

/** Validated-ledger stand-in with the deliveryLedger interface. */
function createFakeLedger() {
  const escrows = new Map();
  const outcomes = new Map();
  const key = (o, s) => `${o}:${s}`;
  return {
    escrows,
    outcomes,
    reads: 0,
    add(facts) { escrows.set(key(facts.owner, facts.sequence), facts); },
    close(owner, sequence, outcome) { escrows.delete(key(owner, sequence)); outcomes.set(key(owner, sequence), outcome); },
    async readEscrow({ owner, sequence }) { this.reads += 1; return escrows.get(key(owner, sequence)) || null; },
    async listEscrowsTo(vendor) { return [...escrows.values()].filter((e) => e.destination === vendor); },
    async escrowFacts({ owner, sequence }) {
      const e = escrows.get(key(owner, sequence));
      return e ? { owner: e.owner, sequence: e.sequence, condition: e.condition, destination: e.destination, cancel_after: e.cancelAfter,
        ...(e.destinationTag == null ? {} : { destination_tag: e.destinationTag }) } : null;
    },
    accounts: new Map(),
    async accountSettings(address) { return this.accounts.get(address) || { exists: false, requireDestTag: false, depositAuth: false }; },
    txs: new Map(),
    ledgerIndex: 1000,
    async validatedLedgerIndex() { return this.ledgerIndex; },
    async historyCovers() { return this.historyComplete !== false; },
    async readEscrowCreateTx(hash) { return this.txs.get(String(hash).toUpperCase()) || null; },
    async findEscrowOutcome({ owner, sequence }) {
      if (escrows.has(key(owner, sequence))) return { state: 'open' };
      return outcomes.get(key(owner, sequence)) || { state: 'closed_unknown' };
    },
  };
}

/**
 * The delivery API contract, run against a storage backend. makeBackend() resolves to
 * { applicationStore, charityPortalStore, deliveryStore, walletProofNonces, verify(id), close() }.
 */
function deliveryApiSuite(label, makeBackend, { skip = false } = {}) {
describe(`delivery confirmation API (${label})`, { skip }, () => {
  let server;
  let base;
  let backend;
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const sentMail = [];
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  const stranger = xrpl.Wallet.generate();
  const { condition, fulfillment } = generateConditionPair();
  let applicationId;
  let walletToken;
  let need;

  const call = async (method, path, { body, token } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };
  const rippleIn = (days) => xrpl.unixTimeToRippleTime(clock) + Math.round(days * 86400);
  // A donor escrow on the fake ledger; it carries the target need's tag unless overridden.
  const escrowFacts = (sequence, o = {}, forNeed = need) => ({
    owner: donor.classicAddress, sequence, destination: vendor.classicAddress, destinationTag: forNeed ? forNeed.destinationTag : null, amount: '42000000',
    condition, cancelAfter: rippleIn(30), finishAfter: null, createTxHash: sha(`create${sequence}`).toUpperCase(),
    createdAt: new Date(clock).toISOString(), ...o,
  });
  const evidence = [{ kind: 'invoice', sha256: sha('invoice.pdf') }, { kind: 'photo', sha256: sha('dock.jpg') }];

  async function walletSession(wallet = charity) {
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, wallet);
    const r = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(r.status, 201);
    return r.body.session.token;
  }

  async function emailSession() {
    await call('POST', '/v1/charity/email/start', { body: { email: EMAIL, challengeToken: 'human' } });
    await tick();
    const code = /(\d{6})/.exec(sentMail[sentMail.length - 1].subject)[1];
    const r = await call('POST', '/v1/charity/email/verify', { body: { email: EMAIL, code } });
    assert.equal(r.status, 201);
    return r.body.session.token;
  }

  async function publishNeed(o = {}) {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Insulin cooler bags', quantity: 10, unitPriceXrp: '4.2', vendorName: 'Lakeside Medical Supply',
        vendorAddress: vendor.classicAddress, description: 'Cooler bags for the mobile clinic.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21, ...o,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    return r.body.need;
  }

  const evidenceFor = (tag) => [{ kind: 'invoice', sha256: sha(`invoice-${tag}.pdf`) }, { kind: 'photo', sha256: sha(`dock-${tag}.jpg`) }];
  async function startProof(escrowId, body = { evidence: evidenceFor(escrowId), deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) }) {
    return call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, { body });
  }

  async function fundedGift(sequence, customCondition) {
    const n = await publishNeed();
    ledger.add(escrowFacts(sequence, customCondition ? { condition: customCondition } : {}, n));
    const linked = await call('POST', `/v1/deliveries/needs/${n.id}/escrows`, { body: { owner: donor.classicAddress, sequence } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    return { need: n, escrow: linked.body.escrow };
  }

  async function provenProof(escrowId) {
    const p = await startProof(escrowId);
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const signed = signStatement(p.body.statement, vendor.seed);
    const f = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signed } });
    assert.equal(f.status, 200, JSON.stringify(f.body));
    return f.body.proof;
  }

  before(async () => {
    backend = await makeBackend();
    const apps = backend.applicationStore;
    server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: backend.walletProofNonces,
      charityPortalStore: backend.charityPortalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman,
      emailSender: { name: 'test', send: async (m) => { sentMail.push(m); } },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: CODE_HASH,
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore,
      deliveryLedger: ledger,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Lakeside Community Health', contactName: 'Pantry Coordinator', contactEmail: EMAIL,
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Mobile clinic serving the lake region.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    applicationId = created.body.application.id;
    await backend.verify(applicationId, charity.classicAddress);
    walletToken = await walletSession();
    need = await publishNeed();
  });
  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (backend) await backend.close();
  });

  it('shows a listed need with an honest timeline before any gift', async () => {
    const r = await call('GET', `/v1/deliveries/needs/${need.id}`);
    assert.equal(r.status, 200);
    assert.equal(r.body.network, 'testnet');
    assert.equal(r.body.gifts.length, 0);
    assert.deepEqual(r.body.timeline.map((s) => s.key), ['listed', 'funded', 'delivered', 'confirmed', 'released']);
    assert.match(r.body.labels.custody, /never holds funds, keys, or the release secret/);
    assert.equal((await call('GET', `/v1/deliveries/needs/${'0'.repeat(8)}-0000-4000-8000-${'0'.repeat(12)}`)).status, 404);
  });

  it('links only an escrow that funds the need exactly, read from the ledger', async () => {
    ledger.add(escrowFacts(11, { amount: '41000000' }));
    ledger.add(escrowFacts(12));
    ledger.add(escrowFacts(13, { condition: null }));
    const cands = await call('GET', `/v1/deliveries/needs/${need.id}/candidates`);
    assert.deepEqual(cands.body.candidates.map((c) => c.sequence), [12]);
    assert.match(cands.body.candidates[0].createTxUrl, /^https:\/\/testnet\.xrpl\.org\/transactions\//);

    const link = (sequence, o = {}) => call('POST', `/v1/deliveries/needs/${need.id}/escrows`, { body: { owner: donor.classicAddress, sequence, ...o } });
    assert.deepEqual([(await link(11)).status, (await link(11)).body.error], [409, 'escrow_amount_mismatch']);
    assert.deepEqual((await link(13)).body.error, 'escrow_has_no_condition');
    assert.deepEqual([(await link(99)).status], [404]);
    assert.equal((await link(0)).body.error, 'invalid_escrow_sequence');
    assert.equal((await link(12, { owner: 'rNope' })).body.error, 'invalid_escrow_owner');
    assert.equal((await link(12, { fulfillment })).body.error, 'secret_fields_not_accepted');
    ledger.add(escrowFacts(15, { createdAt: new Date(clock - 3 * DAY).toISOString() }));
    assert.equal((await link(15)).body.error, 'escrow_predates_need', 'an older escrow with the same terms is not this gift');
    assert.ok(!(await call('GET', `/v1/deliveries/needs/${need.id}/candidates`)).body.candidates.some((c) => c.sequence === 15));

    const ok = await link(12);
    assert.equal(ok.status, 201);
    assert.equal(ok.body.escrow.status, 'funded');
    assert.equal((await link(12)).status, 409, 'linked once');
    ledger.add(escrowFacts(14));
    assert.equal((await link(14)).body.error, 'need_already_funded', 'one live gift per need');

    const view = await call('GET', `/v1/deliveries/needs/${need.id}`);
    assert.equal(view.body.stage, 'funded');
    assert.deepEqual(view.body.gifts[0].timeline.map((s) => `${s.key}:${s.state}`).slice(0, 3), ['listed:done', 'funded:done', 'delivered:current']);
    need.escrowId = ok.body.escrow.id;
  });

  it('requires the need\'s own destination tag, and checks the need memo when present', async () => {
    const n = await publishNeed();
    assert.ok(Number.isInteger(n.destinationTag) && n.destinationTag >= 1 && n.destinationTag <= 4294967295);
    assert.equal(n.escrowTerms.destinationTag, n.destinationTag);
    assert.equal(n.escrowTerms.destinationTagRequired, true);
    const link = (sequence) => call('POST', `/v1/deliveries/needs/${n.id}/escrows`, { body: { owner: donor.classicAddress, sequence } });
    ledger.add(escrowFacts(61, { destinationTag: null }, n));
    ledger.add(escrowFacts(62, { destinationTag: n.destinationTag === 1 ? 2 : n.destinationTag - 1 }, n));
    ledger.add(escrowFacts(63, { needMemo: { needId: need.id } }, n));
    ledger.add(escrowFacts(64, { needMemo: { invalid: true } }, n));
    const missing = await link(61);
    assert.deepEqual([missing.status, missing.body.error, missing.body.destinationTag], [409, 'escrow_missing_destination_tag', n.destinationTag]);
    assert.equal((await link(62)).body.error, 'escrow_wrong_destination_tag');
    assert.equal((await link(63)).body.error, 'escrow_memo_names_other_need');
    assert.equal((await link(64)).body.error, 'escrow_need_memo_invalid');
    const cands = await call('GET', `/v1/deliveries/needs/${n.id}/candidates`);
    assert.equal(cands.body.destinationTag, n.destinationTag);
    assert.deepEqual(cands.body.candidates, []);
    assert.deepEqual(cands.body.refused.map((r) => `${r.sequence}:${r.reason}`).sort(),
      ['61:escrow_missing_destination_tag', '62:escrow_wrong_destination_tag', '63:escrow_memo_names_other_need']);
    ledger.add(escrowFacts(65, { needMemo: { needId: n.id } }, n));
    const ok = await link(65);
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.deepEqual([ok.body.escrow.destinationTag, ok.body.escrow.matchMethod, ok.body.escrow.matchNote], [n.destinationTag, 'destination_tag', null]);
    const view = await call('GET', `/v1/deliveries/needs/${n.id}`);
    assert.match(view.body.gifts[0].timeline.find((st) => st.key === 'funded').note, new RegExp(`destination tag ${n.destinationTag}`));
  });

  it('legacy fallback: an untagged gift locked before the need got its tag, only when unambiguous', async () => {
    const store = backend.charityPortalStore;
    if (typeof store.markLegacy !== 'function') return; // Postgres: covered by the migration test
    const unique = await publishNeed({ unitPriceXrp: '4.7' }); // 47 XRP: no other need pays this vendor this amount
    store.markLegacy(unique.id, { destinationTagAssignedAt: clock + 60_000 });
    ledger.add(escrowFacts(71, { destinationTag: null, amount: '47000000' }, unique));
    const r = await call('POST', `/v1/deliveries/needs/${unique.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 71 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.escrow.matchMethod, 'legacy_pre_tag');
    assert.match(r.body.escrow.matchNote, /before VeriChar gave each need its own tag/);

    const shared = await publishNeed(); // 42 XRP to the same vendor as many other needs
    store.markLegacy(shared.id, { destinationTagAssignedAt: clock + 60_000 });
    ledger.add(escrowFacts(72, { destinationTag: null }, shared));
    assert.equal((await call('POST', `/v1/deliveries/needs/${shared.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 72 } })).body.error, 'legacy_escrow_ambiguous');

    const fresh = await publishNeed({ unitPriceXrp: '4.9' }); // tagged from the start: no fallback
    ledger.add(escrowFacts(73, { destinationTag: null, amount: '49000000' }, fresh));
    assert.equal((await call('POST', `/v1/deliveries/needs/${fresh.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 73 } })).body.error, 'escrow_missing_destination_tag');
  });

  it('reports the vendor account settings that make the ledger enforce the tag', async () => {
    let r = await call('GET', `/v1/deliveries/needs/${need.id}/vendor-account`);
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.exists, r.body.requireDestTag, r.body.destinationTag], [false, false, need.destinationTag]);
    assert.deepEqual(r.body.requireDestTx, { TransactionType: 'AccountSet', Account: vendor.classicAddress, SetFlag: 1 });
    ledger.accounts.set(vendor.classicAddress, { exists: true, requireDestTag: true, depositAuth: false });
    r = await call('GET', `/v1/deliveries/needs/${need.id}/vendor-account`);
    assert.deepEqual([r.body.requireDestTag, r.body.requireDestTx], [true, null]);
    ledger.accounts.delete(vendor.classicAddress);
  });

  it('requires an invoice and delivery evidence, and never accepts files or secrets', async () => {
    assert.equal((await startProof(need.escrowId, { evidence: [evidence[1]], deliveredAt: new Date(clock).toISOString() })).body.error, 'invoice_required');
    assert.equal((await startProof(need.escrowId, { evidence: [evidence[0]], deliveredAt: new Date(clock).toISOString() })).body.error, 'delivery_evidence_required');
    assert.equal((await startProof(need.escrowId, { evidence, deliveredAt: new Date(clock).toISOString(), seed: vendor.seed })).body.error, 'secret_fields_not_accepted');
    assert.equal((await startProof(need.escrowId, { evidence: [{ kind: 'invoice', sha256: 'zz' }, evidence[1]], deliveredAt: new Date(clock).toISOString() })).status, 400);
  });

  it('vendor signs with Xaman: wrong wallet refused, the escrow vendor accepted once', async () => {
    const p = await startProof(need.escrowId);
    assert.equal(p.status, 201);
    assert.equal(p.body.signer, vendor.classicAddress);
    assert.match(p.body.statement, /^VeriChar vendor delivery statement v1\n/);
    const sent = xaman.last().body;
    assert.equal(sent.options.return_url.app, `https://verichar.net/vendor?need=${need.id}&sign=${p.body.requestId}`);
    assert.equal(Buffer.from(sent.txjson.Memos[0].Memo.MemoType, 'hex').toString(), 'verichar/statement');
    const finish = (secret = p.body.requestSecret) => call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: secret } });

    assert.deepEqual((await finish()).body, { state: 'pending', payloadResolved: false });
    assert.equal((await finish('f'.repeat(64))).status, 404);
    xaman.sign(xaman.last().uuid, stranger);
    const wrong = await finish();
    assert.deepEqual([wrong.status, wrong.body], [403, { error: 'wrong_wallet' }]);
    xaman.sign(xaman.last().uuid, vendor);
    const ok = await finish();
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.proof.status, 'pending');
    assert.equal((await finish()).status, 409, 'single use');
    assert.equal((await startProof(need.escrowId)).body.error, 'gift_has_live_proof');
  });

  it('an email session can follow deliveries but cannot confirm or dispute', async () => {
    const emailToken = await emailSession();
    const list = await call('GET', '/v1/charity/deliveries', { token: emailToken });
    assert.equal(list.status, 200);
    assert.equal(list.body.canDecide, false);
    const gift = list.body.needs.find((n) => n.need.id === need.id).gifts[0];
    assert.equal(gift.canConfirm, false);
    assert.equal(gift.proof.status, 'pending');
    assert.equal(gift.proof.evidence.length, 2);
    const decide = await call('POST', `/v1/charity/deliveries/${gift.proof.id}/decision`, { token: emailToken, body: { decision: 'confirm' } });
    assert.deepEqual([decide.status, decide.body.error], [403, 'wallet_signature_required']);
    need.proofId = gift.proof.id;
    assert.equal((await call('GET', '/v1/charity/deliveries')).status, 401);
  });

  it('charity confirms with its wallet; the result is an unsigned EscrowFinish with no fulfillment', async () => {
    const list = await call('GET', '/v1/charity/deliveries', { token: walletToken });
    const gift = list.body.needs.find((n) => n.need.id === need.id).gifts[0];
    assert.deepEqual([gift.canConfirm, gift.canDispute], [true, true]);

    assert.equal((await call('POST', `/v1/charity/deliveries/${need.proofId}/decision`, { token: walletToken, body: { decision: 'approve' } })).body.error, 'invalid_decision');
    {
      const store = backend.deliveryStore;
      const original = store.getProof;
      store.getProof = async function (...args) {
        const value = await original.apply(this, args);
        return value ? { ...value, receiverAddress: stranger.classicAddress } : value;
      };
      try {
        const mismatch = await call('POST', `/v1/charity/deliveries/${need.proofId}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
        assert.deepEqual([mismatch.status, mismatch.body], [403, { error: 'wrong_wallet' }]);
      } finally {
        store.getProof = original;
      }
    }
    const s = await call('POST', `/v1/charity/deliveries/${need.proofId}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
    assert.equal(s.status, 201);
    assert.match(s.body.statement, /^VeriChar charity delivery decision v1\ndecision: confirm\n/);
    assert.equal(xaman.last().body.options.return_url.app, `https://verichar.net/charity?decision=${s.body.requestId}`);
    const finish = (body) => call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { token: walletToken, body: { requestSecret: s.body.requestSecret, ...body } });

    const forged = signStatement(s.body.statement, stranger.seed);
    assert.deepEqual([(await finish({ signature: forged })).status], [403]);
    const ok = await finish({ signature: signStatement(s.body.statement, charity.seed) });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.proof.status, 'confirmed');
    const pkg = ok.body.proof.releasePackage;
    assert.equal(pkg.network, 'testnet');
    assert.equal(pkg.signing, 'not_signed_by_verichar');
    assert.equal(pkg.fulfillment_required, true);
    assert.equal(pkg.unsigned_escrow_finish.TransactionType, 'EscrowFinish');
    assert.equal(pkg.unsigned_escrow_finish.Owner, donor.classicAddress);
    assert.equal(pkg.unsigned_escrow_finish.OfferSequence, 12);
    assert.equal(pkg.unsigned_escrow_finish.Condition, condition);
    assert.equal(pkg.unsigned_escrow_finish.Fulfillment, undefined);
    assert.deepEqual([pkg.escrow.destination_tag, pkg.escrow.match_method], [need.destinationTag, 'destination_tag']);
    assert.ok(!JSON.stringify(pkg).includes(fulfillment));
    const memo = decodeAuditMemo(pkg.unsigned_escrow_finish.Memos[0]);
    assert.equal(memo.payload.event, 'vendor-pod-verified');
    assert.equal(memo.payload.codeHash, CODE_HASH);
    assert.equal(ok.body.timeline.find((x) => x.key === 'confirmed').state, 'done');
    assert.equal((await finish({ signature: signStatement(s.body.statement, charity.seed) })).status, 409, 'single use');

    const audit = (await call('GET', '/v1/charity/deliveries', { token: walletToken })).body.needs.find((n) => n.need.id === need.id).audit;
    const DELIVERY_ACTIONS = ['escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed', 'delivery_disputed', 'released', 'refunded'];
    assert.deepEqual(audit.map((e) => e.action).filter((a) => DELIVERY_ACTIONS.includes(a)), ['escrow_linked', 'proof_submitted', 'delivery_confirmed']);
    assert.ok(audit.every((e) => !JSON.stringify(e).includes(EIN)));
  });

  it('re-reads the ledger: released after EscrowFinish', async () => {
    const check = () => call('POST', `/v1/deliveries/escrows/${need.escrowId}/check`, { body: {} });
    const open = await check();
    assert.deepEqual([open.body.changed, open.body.ledger], [false, 'still_locked']);
    const finishHash = sha('finish12').toUpperCase();
    ledger.close(donor.classicAddress, 12, { state: 'released', txHash: finishHash, closedAt: new Date(clock).toISOString(), account: vendor.classicAddress });
    const done = await check();
    assert.equal(done.body.changed, true);
    assert.equal(done.body.escrow.status, 'released');
    const view = await call('GET', `/v1/deliveries/needs/${need.id}`);
    assert.equal(view.body.stage, 'released');
    const last = view.body.gifts[0].timeline.at(-1);
    assert.deepEqual([last.key, last.state, last.explorerUrl], ['released', 'done', `https://testnet.xrpl.org/transactions/${finishHash}`]);
    assert.equal((await startProof(need.escrowId)).body.error, 'gift_closed');
    assert.equal((await call('POST', `/v1/deliveries/escrows/${need.escrowId}/check`, { body: { txHash: 'zz' } })).body.error, 'invalid_tx_hash');
  });

  it('a dispute freezes the gift: no confirmation, no new proof, refund window shown, refund recorded', async () => {
    const { need: n2, escrow } = await fundedGift(21);
    const proof = await provenProof(escrow.id);
    assert.equal((await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'dispute' } })).body.error, 'invalid_reason');
    const s = await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'dispute', reason: 'wrong_items' } });
    assert.equal(s.status, 201);
    assert.match(s.body.statement, /\nreason: wrong_items\n/);
    xaman.sign(xaman.last().uuid, charity);
    const d = await call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { token: walletToken, body: { requestSecret: s.body.requestSecret } });
    assert.equal(d.status, 200, JSON.stringify(d.body));
    assert.equal(d.body.proof.status, 'disputed');
    assert.equal(d.body.proof.releasePackage, undefined);
    assert.match(d.body.timeline.find((x) => x.key === 'disputed').note, /Wrong items/);
    assert.equal(d.body.timeline.at(-1).key, 'refund_window');

    assert.equal((await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'confirm' } })).body.error, 'proof_not_pending');
    assert.equal((await startProof(escrow.id)).body.error, 'gift_disputed');

    ledger.close(donor.classicAddress, 21, { state: 'refunded', txHash: sha('cancel21').toUpperCase(), closedAt: new Date(clock).toISOString(), account: donor.classicAddress });
    const c = await call('POST', `/v1/deliveries/escrows/${escrow.id}/check`, { body: {} });
    assert.equal(c.body.escrow.status, 'refunded');
    const view = await call('GET', `/v1/deliveries/needs/${n2.id}`);
    assert.equal(view.body.gifts[0].timeline.at(-1).key, 'refunded');
  });

  it('a stale signature request, an expired proof, and a closing refund window are refused', async () => {
    const { escrow } = await fundedGift(31);
    const proof = await provenProof(escrow.id);
    const s = await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
    clock += 11 * 60 * 1000;
    const late = await call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { token: walletToken, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) } });
    assert.equal(late.status, 410);

    clock += 2 * DAY; // the 24-hour proof window passes (and the session with it)
    walletToken = await walletSession();
    const list = await call('GET', '/v1/charity/deliveries', { token: walletToken });
    const gift = list.body.needs.flatMap((n) => n.gifts).find((g) => g.escrow.id === escrow.id);
    assert.equal(gift.proof.status, 'expired');
    assert.equal(gift.canConfirm, false);

    const n4 = await publishNeed();
    // C-2: an escrow already inside the start buffer can still be linked (so its refund can be
    // recorded), but the vendor cannot start a new proof on it.
    ledger.add(escrowFacts(41, { cancelAfter: rippleIn(0.005) }, n4));
    const tooSoon = await call('POST', `/v1/deliveries/needs/${n4.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 41 } });
    assert.equal(tooSoon.status, 201, JSON.stringify(tooSoon.body));
    assert.equal((await startProof(tooSoon.body.escrow.id)).body.error, 'refund_window_too_close');
  });

  it('vendor proof resume cookie requires CSRF, clears once used, and ends cleanly after cancel or expiry', async () => {
    walletToken = await walletSession();
    let sequence = 600;
    async function request(url, body, { cookie, csrf = true, https = false } = {}) {
      const headers = { 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      if (csrf) headers['x-verichar-csrf'] = '1';
      if (https) headers['x-forwarded-proto'] = 'https';
      const r = await fetch(base + url, { method: 'POST', headers, body: JSON.stringify(body), redirect: 'manual' });
      return { status: r.status, body: await r.json(), cookies: r.headers.getSetCookie() };
    }
    async function start(https = false) {
      sequence += 1;
      const { escrow } = await fundedGift(sequence);
      const r = await request('/v1/deliveries/escrows/' + escrow.id + '/proofs',
        { evidence: evidenceFor(escrow.id), deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) }, { https });
      assert.equal(r.status, 201, JSON.stringify(r.body));
      const set = r.cookies.find((c) => c.startsWith((https ? '__Host-' : '') + 'vc_xaman_proof='));
      assert.ok(set, JSON.stringify(r.cookies));
      assert.match(set, /HttpOnly/);
      if (https) assert.match(set, /Secure/);
      assert.ok(!set.includes(r.body.requestSecret), 'cookie does not carry the request secret');
      return { ...r.body, cookie: set.split(';')[0], uuid: xaman.last().uuid };
    }
    const finish = (p, body = {}, opts = { cookie: p.cookie }) => request('/v1/deliveries/signatures/' + p.requestId + '/finish', body, opts);
    const cleared = (r) => r.cookies.some((c) => /^(__Host-)?vc_xaman_proof=;.*Max-Age=0/.test(c));

    const cancelled = await start();
    let r = await finish(cancelled);
    assert.deepEqual([r.status, r.body.state], [202, 'pending']);
    assert.equal(cleared(r), false);
    xaman.reject(cancelled.uuid);
    r = await finish(cancelled);
    assert.equal(r.status, 409, JSON.stringify(r.body));
    assert.match(r.body.error, /^signature_/);
    assert.equal(cleared(r), true);
    r = await finish(cancelled);
    assert.ok(r.status >= 400 && r.status < 500, JSON.stringify(r.body));

    const expired = await start();
    xaman.expire(expired.uuid);
    r = await finish(expired, {}, { cookie: expired.cookie, csrf: false });
    assert.deepEqual([r.status, r.body.error], [404, 'signature_request_not_found']);
    assert.equal(cleared(r), false);
    r = await finish(expired);
    assert.deepEqual([r.status, r.body.error], [409, 'signature_expired']);
    assert.equal(cleared(r), true);

    const late = await start();
    xaman.sign(late.uuid, vendor);
    const savedClock = clock;
    clock = Date.parse(late.expiresAt);
    r = await finish(late);
    assert.deepEqual([r.status, r.body.error], [410, 'signature_request_expired']);
    assert.equal(cleared(r), true);
    // The browser has dropped the expired cookie: still a final error, never a redirect.
    r = await finish(late, {}, {});
    assert.deepEqual([r.status, r.body.error], [404, 'signature_request_not_found']);
    clock = savedClock;

    const good = await start(true);
    xaman.sign(good.uuid, vendor);
    r = await finish(good, {}, { cookie: good.cookie, csrf: false, https: true });
    assert.deepEqual([r.status, r.body.error], [404, 'signature_request_not_found']);
    r = await finish(good, {}, { cookie: '__Host-vc_xaman_proof=' + good.requestId + '.' + good.requestSecret, https: true });
    assert.deepEqual([r.status, r.body.error], [404, 'signature_request_not_found'], 'old plaintext cookie is refused');
    r = await finish(good, {}, { cookie: cancelled.cookie });
    assert.deepEqual([r.status, r.body.error], [404, 'signature_request_not_found']);
    r = await finish(good, {}, { cookie: good.cookie, https: true });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(cleared(r), true, JSON.stringify(r.cookies));
    r = await finish(good, {}, { cookie: good.cookie, https: true });
    assert.deepEqual([r.status, r.body.error], [409, 'signature_request_used']);
    assert.equal(cleared(r), true);

    const mobile = await start();
    xaman.sign(mobile.uuid, vendor);
    r = await finish(mobile, { requestSecret: mobile.requestSecret }, { csrf: false });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await finish(mobile, { requestSecret: mobile.requestSecret }, { csrf: false });
    assert.deepEqual([r.status, r.body.error], [409, 'signature_request_used']);
  });

  it('charity and vendor resume cookies clear on every terminal signature outcome', async () => {
    walletToken = await walletSession();
    let sequence = 700;
    const send = async (url, body, { cookie, csrf = true, token } = {}) => {
      const headers = { 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      if (csrf) headers['x-verichar-csrf'] = '1';
      if (token) headers.authorization = 'Bearer ' + token;
      const res = await fetch(base + url, { method: 'POST', headers, body: JSON.stringify(body), redirect: 'manual' });
      return { status: res.status, body: await res.json(), cookies: res.headers.getSetCookie() };
    };
    for (const flow of ['vendor', 'charity']) {
      const name = flow === 'vendor' ? 'vc_xaman_proof' : 'vc_xaman_charity_decision';
      const clearsCookie = (r) => r.cookies.some((c) => c.startsWith(name + '=;') && c.includes('Max-Age=0'));
      for (const outcome of ['declined', 'expired', 'wrong_wallet', 'invalid', 'stale', 'success']) {
        clock += 60_000;
        walletToken = await walletSession();
        sequence += 1;
        const { escrow } = await fundedGift(sequence);
        let start;
        if (flow === 'vendor') {
          start = await send('/v1/deliveries/escrows/' + escrow.id + '/proofs',
            { evidence: evidenceFor(escrow.id), deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) });
        } else {
          const proof = await provenProof(escrow.id);
          start = await send('/v1/charity/deliveries/' + proof.id + '/decision', { decision: 'dispute', reason: 'wrong_items' }, { token: walletToken });
        }
        assert.equal(start.status, 201, JSON.stringify(start.body));
        const set = start.cookies.find((c) => c.startsWith(name + '='));
        assert.ok(set, JSON.stringify(start.cookies));
        const cookie = set.split(';')[0];
        const uuid = xaman.last().uuid;
        const url = (flow === 'vendor' ? '/v1/deliveries/signatures/' : '/v1/charity/deliveries/signatures/') + start.body.requestId + '/finish';
        const token = flow === 'charity' ? walletToken : undefined;
        const label = flow + ' ' + outcome;
        let r = await send(url, {}, { cookie, token });
        assert.equal(r.status, 202, label + ' ' + JSON.stringify(r.body));
        assert.equal(clearsCookie(r), false, label + ': pending keeps cookie');

        const stale = name + '=' + start.body.requestId + '.' + 'f'.repeat(64);
        r = await send(url, {}, { cookie, csrf: false, token });
        assert.equal(r.status, 404, label);
        assert.equal(clearsCookie(r), false, label + ': no CSRF');
        if (outcome === 'stale') {
          r = await send(url, {}, { cookie: stale, token });
          assert.equal(r.status, 404, label);
          assert.equal(clearsCookie(r), true, label);
          const missing = '0b6f3c1e-6a7d-4c55-9d0e-2f1a3b4c5d6e';
          const missingUrl = (flow === 'vendor' ? '/v1/deliveries/signatures/' : '/v1/charity/deliveries/signatures/') + missing + '/finish';
          r = await send(missingUrl, {}, { cookie: name + '=' + missing + '.' + 'f'.repeat(64), token });
          assert.equal(r.status, 404, label);
          assert.equal(clearsCookie(r), true, label + ': missing request');
          continue;
        }
        const signer = flow === 'vendor' ? vendor : charity;
        if (outcome === 'declined') xaman.reject(uuid);
        else if (outcome === 'expired') xaman.expire(uuid);
        else if (outcome === 'wrong_wallet') xaman.sign(uuid, stranger);
        else if (outcome === 'invalid') xaman.sign(uuid, signer, { memoText: 'different statement' });
        else xaman.sign(uuid, signer);
        r = await send(url, {}, { cookie, token });
        if (outcome === 'success') assert.equal(r.status, 200, label + ' ' + JSON.stringify(r.body));
        else assert.ok(r.status >= 400 && r.status < 500, label + ' ' + r.status + ' ' + JSON.stringify(r.body));
        assert.equal(clearsCookie(r), true, label + ' ' + JSON.stringify(r));
        r = await send(url, {}, { cookie, token });
        if (outcome === 'wrong_wallet' || outcome === 'invalid') assert.ok(r.status >= 400 && r.status < 500, label + ': replay');
        else assert.equal(r.status, 409, label + ': replay');
        assert.equal(clearsCookie(r), true, label + ': replay clears');
      }
    }
  });

  it('public link route returns 409 for an escrow whose CancelAfter has passed', async () => {
    const n = await publishNeed();
    for (const [sequence, delta] of [[431, -3600], [432, 0]]) {
      ledger.add(escrowFacts(sequence, { cancelAfter: xrpl.unixTimeToRippleTime(clock) + delta }, n));
      const res = await call('POST', '/v1/deliveries/needs/' + n.id + '/escrows', { body: { owner: donor.classicAddress, sequence } });
      assert.deepEqual([res.status, res.body.error], [409, 'escrow_cancel_after_passed']);
    }
    ledger.add(escrowFacts(433, { cancelAfter: xrpl.unixTimeToRippleTime(clock) + 20 }, n));
    const ok = await call('POST', '/v1/deliveries/needs/' + n.id + '/escrows', { body: { owner: donor.classicAddress, sequence: 433 } });
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
  });

  it('CancelAfter start buffer: inside rejected, outside allowed, already-delivered confirm still works', async () => {
    const startedAt = clock;
    try {
      const insideNeed = await publishNeed();
      // C-2: an escrow already inside the 15-minute buffer can be linked, but a new proof is refused.
      ledger.add(escrowFacts(42, { cancelAfter: xrpl.unixTimeToRippleTime(clock) + 15 * 60 }, insideNeed));
      const tooSoonLink = await call('POST', `/v1/deliveries/needs/${insideNeed.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 42 } });
      assert.equal(tooSoonLink.status, 201, JSON.stringify(tooSoonLink.body));
      assert.equal((await startProof(tooSoonLink.body.escrow.id)).body.error, 'refund_window_too_close');
      // Linking just outside the buffer succeeds, and once time advances into the buffer, starting a new proof is refused.
      const laterNeed = await publishNeed();
      ledger.add(escrowFacts(420, { cancelAfter: xrpl.unixTimeToRippleTime(clock) + 20 * 60 }, laterNeed));
      const inside = await call('POST', `/v1/deliveries/needs/${laterNeed.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 420 } });
      assert.equal(inside.status, 201);
      clock += 5 * 60 * 1000;
      assert.equal((await startProof(inside.body.escrow.id)).body.error, 'refund_window_too_close');

      const outsideNeed = await publishNeed();
      ledger.add(escrowFacts(43, { cancelAfter: xrpl.unixTimeToRippleTime(clock) + 15 * 60 + 2 }, outsideNeed));
      const outside = await call('POST', `/v1/deliveries/needs/${outsideNeed.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 43 } });
      assert.equal(outside.status, 201);
      const started = await startProof(outside.body.escrow.id);
      assert.equal(started.status, 201, JSON.stringify(started.body));

      const deliveredNeed = await publishNeed();
      ledger.add(escrowFacts(44, { cancelAfter: xrpl.unixTimeToRippleTime(clock) + 20 * 60 }, deliveredNeed));
      const delivered = await call('POST', `/v1/deliveries/needs/${deliveredNeed.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 44 } });
      assert.equal(delivered.status, 201);
      const proof = await provenProof(delivered.body.escrow.id);
      clock += 10 * 60 * 1000; // 10 minutes remain: inside the start buffer, proof still live
      walletToken = await walletSession();
      assert.equal((await startProof(delivered.body.escrow.id)).body.error, 'gift_has_live_proof');
      const confirm = await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
      assert.equal(confirm.status, 201, JSON.stringify(confirm.body));
      const finished = await call('POST', `/v1/charity/deliveries/signatures/${confirm.body.requestId}/finish`, {
        token: walletToken,
        body: { requestSecret: confirm.body.requestSecret, signature: signStatement(confirm.body.statement, charity.seed) },
      });
      assert.equal(finished.status, 200, JSON.stringify(finished.body));
      assert.equal(finished.body.proof.status, 'confirmed');
    } finally {
      clock = startedAt;
      walletToken = await walletSession();
    }
  });

  it('refuses to prepare a release without a deployed code hash, before using the signature', async () => {
    const apps2 = createFakeApplicationStore();
    const x2 = createFakeXamanClient();
    const l2 = createFakeLedger();
    const s2 = createApiServer({
      tokenRecords: [], corsOrigins: [], applicationStore: apps2, applicationDataKey: DATA_KEY, verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(), charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps2.getForReview(id) }),
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => apps2.getForReview(id),
      xamanClient: x2, portalUrl: 'https://verichar.net/charity', now: () => clock, codeHash: undefined,
      deliveryStore: createMemoryDeliveryStore(), deliveryLedger: l2,
    });
    await new Promise((resolve) => s2.listen(0, '127.0.0.1', resolve));
    const b2 = `http://127.0.0.1:${s2.address().port}`;
    const c2 = async (method, path, body, token) => {
      const r = await fetch(b2 + path, { method, headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, body: await r.json() };
    };
    try {
      const app = await c2('POST', '/v1/applications', { kind: 'charity', organizationName: 'Lakeside Community Health', contactName: 'Pantry Coordinator', contactEmail: EMAIL, taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Clinic.', privacyConsent: true, challengeToken: 'ok' });
      apps2.rows.get(app.body.application.id).status = 'verified';
      const st = await c2('POST', '/v1/charity/xaman/start', { ein: EIN });
      x2.sign(x2.last().uuid, charity);
      const token = (await c2('POST', '/v1/charity/xaman/finalize', { requestId: st.body.requestId, requestSecret: st.body.requestSecret })).body.session.token;
      const n = (await c2('POST', '/v1/charity/needs', { item: 'Cots', quantity: 10, unitPriceXrp: '4.2', vendorName: 'Lakeside Medical Supply', vendorAddress: vendor.classicAddress, description: 'Cots.', listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21 }, token)).body.need;
      l2.add(escrowFacts(51, {}, n));
      const e = (await c2('POST', `/v1/deliveries/needs/${n.id}/escrows`, { owner: donor.classicAddress, sequence: 51 })).body.escrow;
      const p = await c2('POST', `/v1/deliveries/escrows/${e.id}/proofs`, { evidence, deliveredAt: new Date(clock - 60_000).toISOString(), location: locationBody(clock) });
      await c2('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) });
      const s = await c2('POST', `/v1/charity/deliveries/${p.body.proof.id}/decision`, { decision: 'confirm', location: locationBody(clock) }, token);
      const sig = signStatement(s.body.statement, charity.seed);
      const r = await c2('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { requestSecret: s.body.requestSecret, signature: sig }, token);
      assert.deepEqual([r.status, r.body.error], [503, 'release_preparation_unavailable']);
    } finally {
      await new Promise((resolve) => s2.close(resolve));
    }
  });

  it('t56u: a proof and a confirmation need GPS + photo-metadata consent; the evidence is sealed and never served', async () => {
    const { need: n5, escrow } = await fundedGift(51);
    const base5 = { evidence, deliveredAt: new Date(clock - 3600_000).toISOString() };
    const refused = async (location, code) => {
      const r = await startProof(escrow.id, { ...base5, ...(location === undefined ? {} : { location }) });
      assert.equal(r.status, 400, JSON.stringify(r.body));
      assert.equal(r.body.error, code);
      assert.equal(r.body.consentVersion, CONSENT_VERSION);
    };
    const good = locationBody(clock);
    await refused(undefined, 'location_consent_required');
    await refused(null, 'location_consent_required');
    await refused({ ...good, consent: { ...good.consent, granted: false } }, 'location_consent_required');
    await refused({ ...good, consent: { ...good.consent, granted: 'yes' } }, 'location_consent_required');
    await refused({ ...good, consent: { ...good.consent, version: 'v0' } }, 'location_consent_required');
    await refused({ ...good, consent: { granted: true, version: CONSENT_VERSION } }, 'location_consent_required');
    await refused({ consent: good.consent, photoMetadataSha256: good.photoMetadataSha256 }, 'gps_required');
    await refused({ ...good, gps: { ...good.gps, latitude: 91 } }, 'gps_required');
    await refused({ ...good, gps: { ...good.gps, longitude: '-87.6' } }, 'gps_required');
    await refused({ ...good, gps: { ...good.gps, accuracyMeters: 0 } }, 'gps_required');
    await refused({ ...good, gps: { latitude: 1, longitude: 2, accuracyMeters: 5 } }, 'gps_required');
    await refused({ ...good, gps: { ...good.gps, capturedAt: new Date(clock + DAY).toISOString() } }, 'gps_required');
    await refused({ ...good, photoMetadataSha256: undefined }, 'photo_metadata_required');
    await refused({ ...good, photoMetadataSha256: 'zz' }, 'photo_metadata_required');
    await refused({ ...good, street: '100 Harbor Rd' }, 'location_invalid');
    assert.equal((await backend.deliveryStore.listProofsForEscrows([escrow.id])).length, 0, 'a refused proof stores nothing');

    const proof = await provenProof(escrow.id);
    const vendorEvidence = await backend.deliveryStore.listLocationEvidence(proof.id);
    assert.equal(vendorEvidence.length, 1);
    assert.equal(vendorEvidence[0].role, 'vendor');
    assert.equal(vendorEvidence[0].consentVersion, CONSENT_VERSION);
    assertNoLocationLeak(assert, vendorEvidence, 'the stored record (sealed only)');
    const opened = openLocationEvidence(vendorEvidence[0], DATA_KEY);
    assert.deepEqual([opened.latitude, opened.longitude, opened.accuracyMeters, opened.photoMetadataSha256, opened.role],
      [SENTINEL.latitude, SENTINEL.longitude, SENTINEL.accuracyMeters, SENTINEL.photoMetadataSha256, 'vendor']);

    // The charity's confirmation: the same consent rules (a dispute never needs a location).
    const decide = (body) => call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body });
    assert.equal((await decide({ decision: 'confirm' })).body.error, 'location_consent_required');
    assert.equal((await decide({ decision: 'confirm', location: { ...good, consent: { ...good.consent, granted: false } } })).body.error, 'location_consent_required');
    assert.equal((await decide({ decision: 'confirm', location: { consent: good.consent, photoMetadataSha256: good.photoMetadataSha256 } })).body.error, 'gps_required');
    assert.equal((await decide({ decision: 'confirm', location: { ...good, photoMetadataSha256: undefined } })).body.error, 'photo_metadata_required');
    assert.equal((await backend.deliveryStore.listLocationEvidence(proof.id)).length, 1, 'a refused confirmation stores nothing');
    const s = await decide({ decision: 'confirm', location: locationBody(clock) });
    assert.equal(s.status, 201, JSON.stringify(s.body));
    assertNoLocationLeak(assert, s.body, 'decision start');
    assert.doesNotMatch(s.body.statement, /41\.87|87\.62|abab/, 'the signed statement carries no location');
    const all = await backend.deliveryStore.listLocationEvidence(proof.id);
    assert.deepEqual(all.map((x) => x.role).sort(), ['charity', 'vendor']);
    assert.equal(all.find((x) => x.role === 'charity').signatureRequestId, s.body.requestId);
    const done = await call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { token: walletToken, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) } });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    assertNoLocationLeak(assert, done.body, 'charity finish (release package)');

    // No public, need, or charity read serves it.
    for (const [where, r] of [
      ['need view', await call('GET', `/v1/deliveries/needs/${n5.id}`)],
      ['charity deliveries', await call('GET', '/v1/charity/deliveries', { token: walletToken })],
      ['public needs', await call('GET', '/v1/public/needs')],
      ['public charities', await call('GET', '/v1/public/charities')],
      ['public charity page', await call('GET', `/v1/public/charities/${applicationId}`)],
    ]) {
      assert.ok([200, 404].includes(r.status), where + ' ' + r.status);
      assertNoLocationLeak(assert, r.body, where);
    }
    assert.match(done.body.labels ? JSON.stringify(done.body.labels) : (await call('GET', `/v1/deliveries/needs/${n5.id}`)).body.labels.location, /encrypted and kept private/);
  });

  it('t56u: the charity confirmation needs a fresh step-up when account security is enforced', async () => {
    const { escrow } = await fundedGift(52);
    const proof = await provenProof(escrow.id);
    const accounts = createMemoryAccountSecurityStore();
    const enforced = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: backend.applicationStore, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: backend.walletProofNonces, charityPortalStore: backend.charityPortalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman, emailSender: { name: 'test', send: async (m) => { sentMail.push(m); } }, verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity', now: () => clock, codeHash: CODE_HASH, vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore, deliveryLedger: ledger, accountSecurityStore: accounts, accountSecurityEnforced: true, screeningGate: null,
    });
    await new Promise((resolve) => enforced.listen(0, '127.0.0.1', resolve));
    const base2 = `http://127.0.0.1:${enforced.address().port}`;
    let acct = null;
    const call2 = async (method, path, { body, token } = {}) => {
      const response = await fetch(base2 + path, {
        method,
        headers: {
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...(acct ? { 'x-verichar-account-session': acct } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: response.status, body: await response.json() };
    };
    const asAccount = (method, path, body) => fetch(base2 + path, {
      method, headers: { authorization: `Bearer ${acct}`, ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then(async (r) => { const b = await r.json(); if (r.ok && b && b.sessionToken) acct = b.sessionToken; return { status: r.status, body: b }; });
    try {
      const decide = () => call2('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
      assert.equal((await decide()).body.error, 'account_security_required');

      // Account session for the charity wallet: passcode, then TOTP (a full session).
      const ch = await asAccount('POST', '/v1/account/signin/challenge', { role: 'charity', address: charity.classicAddress });
      acct = null;
      const fin = await fetch(base2 + '/v1/account/signin/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, charity) }) }).then((r) => r.json());
      acct = fin.token;
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
      assert.equal((await asAccount('POST', '/v1/account/passcode', { authVerifier, kdf })).status, 200);
      assert.equal((await decide()).body.error, 'second_factor_required', 'a passcode alone is not enough');
      const en = await asAccount('POST', '/v1/account/2fa/totp/enroll', {});
      assert.equal((await asAccount('POST', '/v1/account/2fa/totp/confirm', { code: sec.totpCode(en.body.secret, clock) })).status, 200);
      let security = await asAccount('GET', '/v1/account/session');
      assert.equal(security.body.session.stepUpFresh, true);

      // Stale: more than 5 minutes since the last passcode / second-factor check.
      clock += 6 * 60_000;
      security = await asAccount('GET', '/v1/account/session');
      assert.equal(security.body.session.stepUpFresh, false);
      const stale = await decide();
      assert.equal(stale.status, 403);
      assert.equal(stale.body.error, 'step_up_required');
      assert.equal(stale.body.maxAgeSeconds, 300);
      // A dispute is never blocked by step-up (it only pauses the gift) - checked without sending one.

      // Fresh: re-check the passcode on the full session, then confirm.
      assert.equal((await asAccount('POST', '/v1/account/passcode/verify', { authVerifier, grant: { action: 'delivery_confirm', resourceId: proof.id } })).body.steppedUp, true);
      const s = await decide();
      assert.equal(s.status, 201, JSON.stringify(s.body));

      // The finish is gated too: stale again within the signature window, refused; fresh, accepted.
      clock += 6 * 60_000;
      const finish = () => call2('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { token: walletToken, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) } });
      assert.equal((await finish()).body.error, 'step_up_required');
      clock += 30_000;
      assert.equal((await asAccount('POST', '/v1/account/2fa/verify', { method: 'totp', code: sec.totpCode(en.body.secret, clock), grant: { action: 'delivery_confirm', resourceId: proof.id } })).status, 200);
      const done = await finish();
      assert.equal(done.status, 200, JSON.stringify(done.body));
      assert.equal(done.body.proof.status, 'confirmed');

      // Another wallet's full session cannot step up for this charity.
      const other = xrpl.Wallet.generate();
      const ch2 = await asAccount('POST', '/v1/account/signin/challenge', { role: 'charity', address: other.classicAddress });
      acct = (await fetch(base2 + '/v1/account/signin/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challengeId: ch2.body.challengeId, ...partyKeys.signStatement(ch2.body.statement, other) }) }).then((r) => r.json())).token;
      assert.equal((await finish()).body.error, 'second_factor_required');
    } finally {
      await new Promise((resolve) => enforced.close(resolve));
    }
  });

  it('vendor delivery proof: a fresh, SINGLE-USE vendor step-up when account security is enforced (Brianne: every time)', async () => {
    const accounts = createMemoryAccountSecurityStore();
    const enforced = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: backend.applicationStore, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: backend.walletProofNonces, charityPortalStore: backend.charityPortalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman, emailSender: { name: 'test', send: async (m) => { sentMail.push(m); } }, verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity', now: () => clock, codeHash: CODE_HASH, vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore, deliveryLedger: ledger, accountSecurityStore: accounts, accountSecurityEnforced: true, screeningGate: null,
    });
    await new Promise((resolve) => enforced.listen(0, '127.0.0.1', resolve));
    const base2 = `http://127.0.0.1:${enforced.address().port}`;
    let acct = null;
    const json = (r) => r.json().then((body) => ({ status: r.status, body }));
    const proofBody = (o = {}) => ({ evidence, deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock), ...o });
    // The vendor page's api(): the account session rides in X-VeriChar-Account-Session.
    const propose = (escrowId, body = proofBody({ evidence: evidenceFor(escrowId) }), session = acct) => fetch(base2 + '/v1/deliveries/escrows/' + escrowId + '/proofs', {
      method: 'POST', headers: { 'content-type': 'application/json', ...(session ? { 'x-verichar-account-session': session } : {}) }, body: JSON.stringify(body),
    }).then(json);
    const asAccount = (method, path, body, session = acct) => fetch(base2 + path, {
      method, headers: { ...(session ? { authorization: 'Bearer ' + session } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then(json).then((r) => { if (r.status < 300 && r.body && r.body.sessionToken && session === acct) acct = r.body.sessionToken; return r; });
    // A full vendor session (wallet sign-in, passcode, TOTP) for this wallet.
    async function fullSession(wallet, role = 'vendor') {
      const ch = await asAccount('POST', '/v1/account/signin/challenge', { role, address: wallet.classicAddress }, null);
      const fin = await fetch(base2 + '/v1/account/signin/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) }) }).then(json);
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      let token = fin.body.token;
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets('vendor passcode 42', kdf);
      const sp = await asAccount('POST', '/v1/account/passcode', { authVerifier, kdf }, token);
      assert.equal(sp.status, 200); if (sp.body.sessionToken) token = sp.body.sessionToken;
      const en = await asAccount('POST', '/v1/account/2fa/totp/enroll', {}, token);
      const cf = await asAccount('POST', '/v1/account/2fa/totp/confirm', { code: sec.totpCode(en.body.secret, clock) }, token);
      assert.equal(cf.status, 200); if (cf.body.sessionToken) token = cf.body.sessionToken;
      return { token, authVerifier, totpSecret: en.body.secret };
    }
    const proofsFor = (escrowId) => backend.deliveryStore.listProofsForEscrows([escrowId]);
    try {
      const g1 = (await fundedGift(61)).escrow;
      const g2 = (await fundedGift(62)).escrow;
      const g3 = (await fundedGift(63)).escrow;
      const g4 = (await fundedGift(64)).escrow;

      // 1. Fail closed: no account session at all (a direct API call) is refused, nothing stored.
      const bare = await propose(g1.id);
      assert.deepEqual([bare.status, bare.body.error], [403, 'account_security_required']);
      assert.equal((await proofsFor(g1.id)).length, 0);

      const me = await fullSession(vendor);
      acct = me.token;

      // 4. Another wallet's full, freshly stepped-up vendor session, or the right wallet in the
      // wrong role, cannot prove for this vendor's escrow.
      const other = await fullSession(xrpl.Wallet.generate());
      const theirs = await propose(g1.id, proofBody(), other.token);
      assert.deepEqual([theirs.status, theirs.body.error, theirs.body.expectedRole], [403, 'account_mismatch', 'vendor']);
      const asCharity = await fullSession(vendor, 'charity');
      assert.equal((await propose(g1.id, proofBody(), asCharity.token)).body.error, 'account_mismatch');
      assert.equal((await proofsFor(g1.id)).length, 0);

      // 2. Stale: the last passcode / 2-step check is more than 5 minutes old.
      clock += 6 * 60_000;
      const stale = await propose(g1.id);
      assert.deepEqual([stale.status, stale.body.error, stale.body.maxAgeSeconds], [403, 'step_up_required', 300]);
      assert.equal((await proofsFor(g1.id)).length, 0);

      // 5a. Valid (passcode path): the vendor page re-checks the passcode after the vault unlock.
      assert.equal((await asAccount('POST', '/v1/account/passcode/verify', { authVerifier: me.authVerifier, grant: { action: 'proof_submit', resourceId: g1.id } })).body.steppedUp, true);
      const ok1 = await propose(g1.id);
      assert.equal(ok1.status, 201, JSON.stringify(ok1.body));
      assert.equal((await proofsFor(g1.id)).length, 1);
      assert.equal((await asAccount('GET', '/v1/account/session')).body.session.stepUpFresh, false, 'the check was spent');

      // 3. Replay: the same unlock cannot send a second proof, for another gift or the same one.
      const replay = await propose(g2.id);
      assert.deepEqual([replay.status, replay.body.error], [403, 'step_up_required']);
      assert.equal((await propose(g1.id)).body.error, 'step_up_required', 'checked before the live-proof 409');
      assert.equal((await proofsFor(g2.id)).length, 0);

      // A refused proof (bad evidence) does not burn the check; the next valid one uses it.
      clock += 30_000;
      assert.equal((await asAccount('POST', '/v1/account/2fa/verify', { method: 'totp', code: sec.totpCode(me.totpSecret, clock), grant: { action: 'proof_submit', resourceId: g2.id } })).status, 200);
      const bad = await propose(g2.id, proofBody({ evidence: [] }));
      assert.equal(bad.status, 400);
      // 5b. Valid (2-step code path, e.g. after Face ID / fingerprint opened the vault).
      const ok2 = await propose(g2.id);
      assert.equal(ok2.status, 201, JSON.stringify(ok2.body));
      assert.equal((await propose(g3.id)).body.error, 'step_up_required');

      // Parallel replay: two proofs racing on ONE check; exactly one is stored.
      assert.equal((await asAccount('POST', '/v1/account/passcode/verify', { authVerifier: me.authVerifier, grant: { action: 'proof_submit', resourceId: g3.id } })).body.steppedUp, true);
      const race = await Promise.all([propose(g3.id), propose(g4.id)]);
      assert.deepEqual(race.map((r) => r.status).sort(), [201, 403], JSON.stringify(race.map((r) => r.body)));
      const lost = race.find((r) => r.status === 403);
      assert.equal(lost.body.error, 'step_up_required');
      assert.equal((await proofsFor(g3.id)).length + (await proofsFor(g4.id)).length, 1);

      // A signed-out (revoked) session can never prove again.
      assert.equal((await asAccount('POST', '/v1/account/passcode/verify', { authVerifier: me.authVerifier })).body.steppedUp, true);
      await accounts.revokeSession(createHash('sha256').update(acct).digest('hex'), clock);
      const lastGift = race[0].status === 201 ? g4 : g3;
      assert.equal((await propose(lastGift.id)).body.error, 'account_security_required');

      // The vendor's signature finish still works with the request secret (no second check needed).
      const signed = signStatement(ok1.body.statement, vendor.seed);
      const f = await fetch(base2 + '/v1/deliveries/signatures/' + ok1.body.requestId + '/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ requestSecret: ok1.body.requestSecret, signature: signed }) }).then(json);
      assert.equal(f.status, 200, JSON.stringify(f.body));
    } finally {
      await new Promise((resolve) => enforced.close(resolve));
    }
  });

  it('one passkey tap (server-verified WebAuthn) satisfies the charity confirmation AND the vendor proof, which still spends it single use', async () => {
    const accounts = createMemoryAccountSecurityStore();
    const enforced = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: backend.applicationStore, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: backend.walletProofNonces, charityPortalStore: backend.charityPortalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman, emailSender: { name: 'test', send: async (m) => { sentMail.push(m); } }, verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity', now: () => clock, codeHash: CODE_HASH, vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore, deliveryLedger: ledger, accountSecurityStore: accounts, accountSecurityEnforced: true, screeningGate: null,
    });
    await new Promise((resolve) => enforced.listen(0, '127.0.0.1', resolve));
    const base2 = `http://127.0.0.1:${enforced.address().port}`;
    const json = (r) => r.json().then((body) => ({ status: r.status, body }));
    const post = (path, body, headers = {}) => fetch(base2 + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) }).then(json);
    const asAccount = (token, path, body) => post(path, body, { authorization: 'Bearer ' + token });
    async function fullSession(wallet, role) {
      const ch = await asAccount(null, '/v1/account/signin/challenge', { role, address: wallet.classicAddress });
      const fin = await post('/v1/account/signin/finish', { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) });
      let tok = fin.body.token;
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets('passkey test 42', kdf);
      const sp = await asAccount(tok, '/v1/account/passcode', { authVerifier, kdf });
      assert.equal(sp.status, 200); if (sp.body.sessionToken) tok = sp.body.sessionToken;
      const en = await asAccount(tok, '/v1/account/2fa/totp/enroll', {});
      const cf = await asAccount(tok, '/v1/account/2fa/totp/confirm', { code: sec.totpCode(en.body.secret, clock) });
      assert.equal(cf.status, 200); if (cf.body.sessionToken) tok = cf.body.sessionToken;
      return tok;
    }
    async function addPasskey(token, a) {
      const o = await asAccount(token, '/v1/account/security/webauthn/register/options', {});
      const r = await asAccount(token, '/v1/account/security/webauthn/register/verify', { challengeId: o.body.challengeId, credential: a.register({ challenge: o.body.publicKey.challenge }) });
      assert.equal(r.status, 201, JSON.stringify(r.body));
      return r.body.sessionToken || token;
    }
    async function tap(token, a, grant) {
      const o = await asAccount(token, '/v1/account/security/webauthn/step-up/options', grant ? { grant } : {});
      const v = await asAccount(token, '/v1/account/security/webauthn/step-up/verify', { challengeId: o.body.challengeId, credential: a.assert({ challenge: o.body.publicKey.challenge }), grant });
      assert.equal(v.status, 200, JSON.stringify(v.body));
      return v.body.sessionToken || token;
    }
    try {
      const { escrow: e1 } = await fundedGift(81);
      const { escrow: e2 } = await fundedGift(82);
      const proof = await provenProof((await fundedGift(83)).escrow.id);

      // Vendor: ES256 passkey; RS256 for the charity.
      const vendorKey = createSoftAuthenticator({ alg: -7 });
      let vendorAcct = await fullSession(vendor, 'vendor');
      vendorAcct = await addPasskey(vendorAcct, vendorKey);
      const propose = (escrowId) => post('/v1/deliveries/escrows/' + escrowId + '/proofs', { evidence: evidenceFor(escrowId), deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) }, { 'x-verichar-account-session': vendorAcct });
      clock += 6 * 60_000;
      assert.equal((await propose(e1.id)).body.error, 'step_up_required', 'stale');
      vendorAcct = await tap(vendorAcct, vendorKey, { action: 'proof_submit', resourceId: e1.id });
      const p1 = await propose(e1.id);
      assert.equal(p1.status, 201, JSON.stringify(p1.body));
      assert.equal((await propose(e2.id)).body.error, 'step_up_required', 'the tap was spent on one proof');
      vendorAcct = await tap(vendorAcct, vendorKey, { action: 'proof_submit', resourceId: e2.id });
      assert.equal((await propose(e2.id)).status, 201, 'a new tap, a new proof');

      const charityKey = createSoftAuthenticator({ alg: -257 });
      let charityAcct = await fullSession(charity, 'charity');
      charityAcct = await addPasskey(charityAcct, charityKey);
      const decide = () => post('/v1/charity/deliveries/' + proof.id + '/decision', { decision: 'confirm', location: locationBody(clock) }, { authorization: 'Bearer ' + walletToken, 'x-verichar-account-session': charityAcct });
      clock += 6 * 60_000;
      assert.equal((await decide()).body.error, 'step_up_required');
      charityAcct = await tap(charityAcct, charityKey, { action: 'delivery_confirm', resourceId: proof.id });
      const d = await decide();
      assert.equal(d.status, 201, JSON.stringify(d.body));
    } finally {
      await new Promise((resolve) => enforced.close(resolve));
    }
  });

  let freshActionSequence = 170;
  require('./passkeyFreshActions').registerFreshActionTests({
    charity, vendor, xaman, get backend() { return backend; }, ledger, fundedGift, provenProof, evidenceFor,
    sequence: () => { freshActionSequence += 1; return freshActionSequence; },
    withdrawNeed: async (id) => {
      const r = await call('POST', '/v1/charity/needs/' + id + '/withdraw', { token: walletToken, body: {} });
      assert.equal(r.status, 200, JSON.stringify(r.body));
    },
    now: () => clock, walletToken: () => walletToken, DATA_KEY, codeHash: CODE_HASH,
  });

  it('the bundle and countersign hashes match the Tier 2 module (no parallel format)', async () => {
    const r = await call('GET', `/v1/deliveries/needs/${need.id}`);
    const proof = r.body.gifts[0].proof;
    const { bundle, vendorSignature, decisionSignature } = proof.verification;
    assert.equal(proof.bundleHash, vv.podBundleHash(bundle));
    const gate = vv.verifyPodBundle({ bundle, vendor_signature: vendorSignature, receiver_signature: decisionSignature },
      { trustedReceivers: [charity.classicAddress], nowMs: Date.parse(bundle.issued_at) + 1000 });
    assert.equal(gate.valid, true, gate.reason);
  });
});
}

module.exports = { createFakeLedger, deliveryApiSuite };
