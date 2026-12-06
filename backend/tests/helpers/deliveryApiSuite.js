'use strict';

/**
 * Shared delivery confirmation API contract (fake validated ledger, fake Xaman): link a
 * donor escrow, vendor proof (Xaman or manual), charity confirm or dispute with a wallet
 * signature, the unsigned release package, and the ledger re-check. Run on the memory
 * stores (deliveryApi_test.js) and on Postgres (deliveryStore_pg_test.js).
 */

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
      return e ? { owner: e.owner, sequence: e.sequence, condition: e.condition, destination: e.destination, cancel_after: e.cancelAfter } : null;
    },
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
  const escrowFacts = (sequence, o = {}) => ({
    owner: donor.classicAddress, sequence, destination: vendor.classicAddress, destinationTag: null, amount: '42000000',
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

  async function startProof(escrowId, body = { evidence, deliveredAt: new Date(clock - 3600_000).toISOString() }) {
    return call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, { body });
  }

  async function fundedGift(sequence) {
    ledger.add(escrowFacts(sequence));
    const n = await publishNeed();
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

    assert.deepEqual((await finish()).body, { state: 'pending' });
    assert.equal((await finish('f'.repeat(64))).status, 404);
    xaman.sign(xaman.last().uuid, stranger);
    const wrong = await finish();
    assert.deepEqual([wrong.status, wrong.body.error], [403, 'wrong_wallet']);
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
    const s = await call('POST', `/v1/charity/deliveries/${need.proofId}/decision`, { token: walletToken, body: { decision: 'confirm' } });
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
    const s = await call('POST', `/v1/charity/deliveries/${proof.id}/decision`, { token: walletToken, body: { decision: 'confirm' } });
    clock += 11 * 60 * 1000;
    const late = await call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { token: walletToken, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) } });
    assert.equal(late.status, 410);

    clock += 2 * DAY; // the 24-hour proof window passes (and the session with it)
    walletToken = await walletSession();
    const list = await call('GET', '/v1/charity/deliveries', { token: walletToken });
    const gift = list.body.needs.flatMap((n) => n.gifts).find((g) => g.escrow.id === escrow.id);
    assert.equal(gift.proof.status, 'expired');
    assert.equal(gift.canConfirm, false);

    ledger.add(escrowFacts(41, { cancelAfter: rippleIn(0.005) }));
    const n4 = await publishNeed();
    const linked = await call('POST', `/v1/deliveries/needs/${n4.id}/escrows`, { body: { owner: donor.classicAddress, sequence: 41 } });
    assert.equal(linked.status, 201);
    assert.equal((await startProof(linked.body.escrow.id)).body.error, 'refund_window_too_close');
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
      l2.add(escrowFacts(51));
      const e = (await c2('POST', `/v1/deliveries/needs/${n.id}/escrows`, { owner: donor.classicAddress, sequence: 51 })).body.escrow;
      const p = await c2('POST', `/v1/deliveries/escrows/${e.id}/proofs`, { evidence, deliveredAt: new Date(clock - 60_000).toISOString() });
      await c2('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) });
      const s = await c2('POST', `/v1/charity/deliveries/${p.body.proof.id}/decision`, { decision: 'confirm' }, token);
      const sig = signStatement(s.body.statement, charity.seed);
      const r = await c2('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, { requestSecret: s.body.requestSecret, signature: sig }, token);
      assert.deepEqual([r.status, r.body.error], [503, 'release_preparation_unavailable']);
    } finally {
      await new Promise((resolve) => s2.close(resolve));
    }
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

module.exports = { deliveryApiSuite, createFakeLedger };
