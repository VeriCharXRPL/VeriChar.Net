'use strict';

/**
 * Vendor Portal v2 + Corporate audit trail API contract (December 2026), run on the memory
 * stores (vendorCorpApi_test.js) and on Postgres 17 (vendorCorpApi_pg_test.js):
 *   - enterprise universal search and JSON / CSV / IRS-ready CSV exports, behind a FULL
 *     enterprise account session, strictly scoped to escrows the enterprise account owns;
 *   - vendor profile (catalog, radius, website, payout method), plain-English analytics;
 *   - UPS / USPS / FedEx tracking, the carrier verifier and adapter webhook, the idempotent
 *     charity delivery notification, and that none of it ever releases a gift by itself or
 *     leaks on public endpoints.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const { NETWORK_CONFIG } = require('../../src/config');
const { createMemoryAccountSecurityStore } = require('../../src/accountSecurityStore');
const { createMemoryReviewStore } = require('../../src/reviewStore');
const { generateConditionPair } = require('../../src/condition');
const { signStatement } = require('../../src/signStatement');
const shipping = require('../../src/shippingTracking');
const trail = require('../../src/enterpriseTrail');
const { createFakeXamanClient } = require('./xamanFake');
const { createFakeLedger } = require('./deliveryApiSuite');
const { fullSession, walletSession } = require('./accountSession');
const { locationBody, assertNoLocationLeak } = require('./locationFixture');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const CODE_HASH = 'c'.repeat(40);
const WEBHOOK_SECRET = 'w'.repeat(48);
const sha = (t) => createHash('sha256').update(t).digest('hex');
const UPS = '1Z999AA10123456784';
const USPS = '9400100000000000000000';
const FEDEX = '123456789012';

function vendorCorpApiSuite(label, makeBackend, { skip = false } = {}) {
describe(`vendor portal v2 + enterprise audit trail API (${label})`, { skip }, () => {
  let server;
  let base;
  let backend;
  let clock = Math.floor(Date.now() / 1000) * 1000;
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const reviewStore = createMemoryReviewStore();
  let carrierReport = null; // what the injected carrier verifier answers
  const carrierCalls = [];
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const badVendor = xrpl.Wallet.generate();
  const idleVendor = xrpl.Wallet.generate();
  const entA = xrpl.Wallet.generate();
  const entB = xrpl.Wallet.generate();
  const { condition } = generateConditionPair();
  let walletToken;
  let applicationId;
  const s = {}; // sessions
  const gifts = {}; // label -> { need, escrow }

  const call = async (method, path, { body, token, account, headers = {} } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(account ? { 'x-verichar-account-session': account } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return { status: response.status, body: json, text, headers: response.headers };
  };
  const rippleIn = (days) => xrpl.unixTimeToRippleTime(clock) + Math.round(days * 86400);

  // Charity wallet session (short-lived; signed in again after the test clock jumps days).
  async function charitySignIn() {
    const st = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const fin = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: st.body.requestId, requestSecret: st.body.requestSecret } });
    assert.equal(fin.status, 201);
    walletToken = fin.body.session.token;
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

  async function fund(labelName, owner, sequence, needOverrides = {}, { createLedgerIndex = 7000 + sequence } = {}) {
    const need = await publishNeed(needOverrides);
    clock += 1000;
    ledger.add({
      owner: owner.classicAddress, sequence, destination: needOverrides.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag,
      amount: need.totalDrops, condition, cancelAfter: rippleIn(30), finishAfter: null, createTxHash: sha(`create${sequence}`).toUpperCase(),
      createdAt: new Date(clock).toISOString(), createLedgerIndex,
    });
    clock += 1000;
    const linked = await call('POST', `/v1/deliveries/needs/${need.id}/escrows`, { body: { owner: owner.classicAddress, sequence } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    gifts[labelName] = { need, escrow: linked.body.escrow };
    return gifts[labelName];
  }

  async function prove(escrowId) {
    const p = await call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, {
      body: { evidence: [{ kind: 'invoice', sha256: sha(`invoice-${escrowId}.pdf`) }, { kind: 'photo', sha256: sha(`dock-${escrowId}.jpg`) }], deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) },
    });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const f = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(f.status, 200, JSON.stringify(f.body));
    return f.body.proof;
  }

  async function confirm(proofId) {
    await charitySignIn();
    const d = await call('POST', `/v1/charity/deliveries/${proofId}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
    assert.equal(d.status, 201, JSON.stringify(d.body));
    const f = await call('POST', `/v1/charity/deliveries/signatures/${d.body.requestId}/finish`, { token: walletToken, body: { requestSecret: d.body.requestSecret, signature: signStatement(d.body.statement, charity.seed) } });
    assert.equal(f.status, 200, JSON.stringify(f.body));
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
      reviewStore,
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: CODE_HASH,
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore,
      deliveryLedger: ledger,
      vendorStore: backend.vendorStore,
      accountSecurityStore: createMemoryAccountSecurityStore(),
      accountSecurityEnforced: false,
      screeningGate: {
        async check({ vendorAddress, vendorName, addressOnly = false }) {
          if (vendorAddress === badVendor.classicAddress) return { ok: false, status: 403, error: 'vendor_screening_hit', list: 'sam_exclusions' };
          // Mirrors screeningGate.js: addressOnly with no name screens the wallet address only.
          if (addressOnly && !vendorName) return { ok: true };
          return vendorName ? { ok: true } : { ok: false, status: 503, error: 'screening_unavailable' };
        },
      },
      getScreeningDatasets: async () => ({ datasets: [
        { key: 'eo_bmf', label: 'IRS EO BMF', loaded: true, fetchedAt: '2026-11-30T06:00:00.000Z', state: 'fresh' },
        { key: 'ofac_sdn', label: 'OFAC SDN', loaded: true, fetchedAt: '2026-11-30T06:05:00.000Z', state: 'fresh' },
        { key: 'sam_exclusions', label: 'SAM.gov Exclusions', loaded: true, fetchedAt: '2026-11-30T06:10:00.000Z', state: 'fresh' },
      ] }),
      carrierVerifier: { async track(q) { carrierCalls.push(q); if (carrierReport instanceof Error) throw carrierReport; return carrierReport; } },
      carrierWebhookSecret: WEBHOOK_SECRET,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;

    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Lakeside Community Health', contactName: 'Pantry Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Mobile clinic serving the lake region.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    applicationId = created.body.application.id;
    await backend.verify(applicationId, charity.classicAddress);
    await reviewStore.addEvent(applicationId, {
      eventType: 'screening', reviewerId: 'reviewer-test', at: Date.parse('2026-11-30T07:00:00.000Z'),
      details: { eligible: true, reasons: [], datasetProblems: [], checks: {
        eoBmf: { found: true, subsectionCode: '03' }, pub78: { listed: true, deductibilityStatus: 'PC' },
        autoRevocation: { listed: false, activeRevocations: 0 }, ofacSdn: { nameMatches: [], xrplAddressMatches: [] },
      } },
    });
    await charitySignIn();

    // Gifts: A1 (released after confirmation), A2 (formula-injection text, proof pending),
    // A3 (bad vendor, funded), B1 (another company's gift with the same vendor).
    await fund('A1', entA, 101);
    await fund('A2', entA, 102, { item: '=HYPERLINK("http://evil.example")', vendorName: '+SUM(1,2) Supply' });
    await fund('A3', entA, 103, { vendorName: 'Shady Exclusions LLC', vendorAddress: badVendor.classicAddress, unitPriceXrp: '1.5' });
    clock += 3 * DAY;
    await charitySignIn();
    await fund('B1', entB, 201);


    // A1: vendor proves delivery (upload), charity confirms, the ledger shows EscrowFinish.
    clock += DAY;
    await charitySignIn();
    const p1 = await prove(gifts.A1.escrow.id);
    clock += 2 * 3600_000;
    await confirm(p1.id);
    clock += 3600_000;
    const finishHash = sha('finish101').toUpperCase();
    ledger.close(entA.classicAddress, 101, { state: 'released', txHash: finishHash, closedAt: new Date(clock).toISOString(), account: vendor.classicAddress, ledgerIndex: 9101 });
    const chk = await call('POST', `/v1/deliveries/escrows/${gifts.A1.escrow.id}/check`, { body: {} });
    assert.equal(chk.body.escrow.status, 'released', JSON.stringify(chk.body));
    gifts.A1.finishHash = finishHash;
    // A2: proof uploaded later and still waiting for the charity.
    clock += 2 * DAY;
    await prove(gifts.A2.escrow.id);
    await charitySignIn();
    // Account sessions last hours, so they are opened after the clock moved through the setup.
    const nowFn = () => clock;
    s.entA = (await fullSession(base, 'enterprise', entA, nowFn)).token;
    s.entB = (await fullSession(base, 'enterprise', entB, nowFn)).token;
    s.vendor = (await fullSession(base, 'vendor', vendor, nowFn)).token;
    s.idleVendor = (await fullSession(base, 'vendor', idleVendor, nowFn)).token;
    s.badVendor = (await fullSession(base, 'vendor', badVendor, nowFn)).token;
    s.vendorWalletOnly = (await walletSession(base, 'vendor', vendor)).token;
  });
  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (backend) await backend.close();
  });

  const search = (account, qs = '') => call('GET', `/v1/enterprise/trail/search${qs ? `?${qs}` : ''}`, { account });
  const exportAs = (account, qs) => call('GET', `/v1/enterprise/trail/export?${qs}`, { account });
  const ids = (r) => r.body.results.map((x) => x.escrow.sequence);

  // ------------------------------------------------------------------ enterprise

  it('enterprise trail needs a FULL enterprise session (passcode + 2-step), always', async () => {
    for (const path of ['/v1/enterprise/trail/search', '/v1/enterprise/trail/export?format=csv']) {
      const none = await call('GET', path);
      assert.deepEqual([none.status, none.body.error], [403, 'account_security_required']);
      const vendorTry = await call('GET', path, { account: s.vendor });
      assert.deepEqual([vendorTry.status, vendorTry.body.error], [403, 'account_mismatch']);
      const partial = await call('GET', path, { account: (await walletSession(base, 'enterprise', entA)).token });
      assert.deepEqual([partial.status, partial.body.error], [403, 'second_factor_required']);
    }
    assert.equal((await call('POST', '/v1/enterprise/trail/search', { account: s.entA, body: {} })).status, 405);
  });

  it('search is tenant-isolated: each company sees only escrows its own account owns', async () => {
    const a = await search(s.entA);
    assert.equal(a.status, 200);
    assert.equal(a.body.organizationAccount, entA.classicAddress);
    assert.deepEqual(ids(a).sort(), [101, 102, 103]);
    const b = await search(s.entB);
    assert.deepEqual(ids(b), [201]);
    // Company B cannot find company A's gift by hash, sequence, or need.
    for (const q of [gifts.A1.escrow.createTxHash, gifts.A1.finishHash, '101', gifts.A1.need.id]) {
      assert.equal((await search(s.entB, `q=${encodeURIComponent(q)}`)).body.total, 0, q);
    }
    assert.ok(!JSON.stringify(b.body).includes(entA.classicAddress));
  });

  it('masks area-only charities in enterprise search and every export format', async () => {
    const apps = backend.applicationStore;
    const before = structuredClone(await apps.getForReview(applicationId));
    const visible = await search(s.entA);
    assert.equal(visible.body.results[0].charity.id, applicationId);
    assert.ok(visible.body.results[0].charity.legalName);
    assert.ok(visible.body.results[0].charity.ein);
    try {
      await apps.setPublicBio(applicationId, { city: 'Austin', region: 'TX', country: 'US', areaOnly: true });
      const found = await search(s.entA);
      assert.equal(found.status, 200);
      assert.equal(found.body.results.length, 3);
      const label = 'Protected charity (details after accept)';
      for (const row of found.body.results) {
        assert.equal(Object.hasOwn(row.charity, 'id'), false);
        assert.equal(row.charity.name, label);
        assert.equal(row.charity.legalName, null);
        assert.equal(row.charity.ein, null);
      }
      const responses = [found];
      for (const format of ['json', 'csv', 'irs_csv']) {
        const exported = await exportAs(s.entA, 'format=' + format);
        assert.equal(exported.status, 200, exported.text);
        assert.ok(exported.text.includes(label), format);
        if (format === 'json') assert.equal(exported.body.records.length, 3);
        responses.push(exported);
      }
      for (const response of responses) {
        for (const secret of [applicationId, 'Lakeside Community Health', '12-3456789', '123456789']) {
          assert.equal(response.text.includes(secret), false, 'exposed ' + secret);
        }
      }
      for (const q of ['Lakeside Community Health', '12-3456789', '123456789']) {
        assert.equal((await search(s.entA, 'q=' + encodeURIComponent(q))).body.total, 0, q);
        const exported = await exportAs(s.entA, 'format=json&q=' + encodeURIComponent(q));
        assert.equal(exported.status, 200);
        assert.equal(exported.body.records.length, 0, q);
      }
    } finally {
      await apps.setPublicBio(applicationId, before.public_bio || before.bio || { city: 'Austin', region: 'TX', country: 'US', areaOnly: false });
    }
  });

  it('universal q matches charity name, EIN, vendor, need, tx hashes, sequence, status, and amount', async () => {
    const q = async (text) => ids(await search(s.entA, `q=${encodeURIComponent(text)}`)).sort();
    assert.deepEqual(await q('lakeside community'), [101, 102, 103]);
    assert.deepEqual(await q('12-3456789'), [101, 102, 103]);
    assert.deepEqual(await q('123456789'), [101, 102, 103]);
    assert.deepEqual(await q('Shady Exclusions'), [103]);
    assert.deepEqual(await q(badVendor.classicAddress), [103]);
    assert.deepEqual(await q(gifts.A2.need.id), [102]);
    assert.deepEqual(await q('HYPERLINK'), [102]);
    assert.deepEqual(await q(gifts.A1.escrow.createTxHash.toLowerCase()), [101]);
    assert.deepEqual(await q(gifts.A1.finishHash), [101]);
    assert.deepEqual(await q('103'), [103]);
    assert.deepEqual(await q('released'), [101]);
    assert.deepEqual(await q('awaiting_charity_confirmation'), [102]);
    assert.deepEqual(await q('15 xrp'), [103]);
    assert.deepEqual(await q('42000000'), [101, 102]);
    assert.deepEqual(await q('cooler released'), [101], 'every term must match');
    assert.deepEqual(await q('nothing-matches-this'), []);
    assert.deepEqual(ids(await search(s.entA, 'status=funded')).sort(), [102, 103]);
    assert.deepEqual(ids(await search(s.entA, 'status=released_after_charity_confirmation')), [101]);
  });

  it('created-date and upload-date filters, pagination, and deterministic sorting', async () => {
    const created = (await search(s.entA)).body.results.map((r) => r.giftCreatedAt);
    assert.deepEqual(created, created.slice().sort().reverse(), 'default sort: newest gift first');
    const a3At = Date.parse((await search(s.entA, 'q=103')).body.results[0].giftCreatedAt);
    assert.deepEqual(ids(await search(s.entA, `created_from=${encodeURIComponent(new Date(a3At).toISOString())}`)), [103]);
    assert.deepEqual(ids(await search(s.entA, `to=${encodeURIComponent(new Date(a3At - 1).toISOString())}`)).sort(), [101, 102]);
    const day = new Date(a3At).toISOString().slice(0, 10);
    assert.deepEqual(ids(await search(s.entA, `from=${day}&to=${day}`)).sort(), [101, 102, 103], 'date-only to is inclusive');
    // Upload dates: A2's proof was uploaded last; A1's proof two days earlier; A3 has only its record.
    const a2 = (await search(s.entA, 'q=102')).body.results[0];
    assert.ok(a2.uploads.proofUploadedAt && a2.uploads.proofSignedAt);
    assert.equal(a2.uploadedAt, [a2.uploads.proofUploadedAt, a2.uploads.proofSignedAt].sort()[1]);
    const lastUpload = Date.parse(a2.uploads.proofUploadedAt);
    assert.deepEqual(ids(await search(s.entA, `uploaded_from=${encodeURIComponent(new Date(lastUpload).toISOString())}`)), [102]);
    assert.deepEqual(ids(await search(s.entA, `uploaded_from=${encodeURIComponent(new Date(lastUpload - 3 * DAY).toISOString())}`)).sort(), [101, 102]);
    assert.deepEqual(ids(await search(s.entA, 'sort=uploaded_desc')), [102, 101, 103]);
    assert.deepEqual(ids(await search(s.entA, 'sort=amount_asc')), [103, 101, 102], 'ties broken by escrow sequence');
    const page1 = await search(s.entA, 'sort=created_asc&limit=2');
    const page2 = await search(s.entA, 'sort=created_asc&limit=2&offset=2');
    assert.deepEqual([page1.body.total, ids(page1), ids(page2)], [3, [101, 102], [103]]);
    for (const [qs, code] of [['limit=0', 'invalid_limit'], ['limit=201', 'invalid_limit'], ['offset=-1', 'invalid_offset'], ['from=2026-13-40', 'invalid_date'],
      ['from=2026-12-05&to=2026-12-01', 'invalid_date_range'], ['sort=random', 'invalid_sort'], ['status=paid', 'invalid_status'],
      ['from=2026-12-01&created_from=2026-12-02', 'conflicting_parameters'], ['format=csv', 'unknown_parameter'], ['evil=1', 'unknown_parameter'],
      [`q=${'x'.repeat(201)}`, 'query_too_long']]) {
      const r = await search(s.entA, qs);
      assert.deepEqual([r.status, r.body.error], [400, code], qs);
    }
  });

  it('JSON export: compliance stamps, upload timestamps, ledger indexes, NETWORK_CONFIG proof links, nothing private', async () => {
    const r = await exportAs(s.entA, 'format=json');
    assert.equal(r.status, 200);
    assert.equal(r.body.policy, trail.POLICY);
    assert.equal(r.body.network, NETWORK_CONFIG.name);
    assert.equal(r.body.record_count, 3);
    assert.match(r.body.export_hash, /^[0-9a-f]{64}$/);
    assert.equal(r.body.stored, false);
    const a1 = r.body.records.find((x) => x.escrow.sequence === 101);
    assert.equal(a1.charity.legalName, 'Lakeside Community Health');
    assert.equal(a1.charity.ein, '12-3456789');
    assert.equal(a1.delivery.status, 'released_after_charity_confirmation');
    assert.deepEqual([a1.escrow.createLedgerIndex, a1.escrow.closeLedgerIndex, a1.escrow.closeTxType], [7101, 9101, 'EscrowFinish']);
    assert.equal(a1.giftCreatedAtSource, 'ledger_close_time');
    assert.ok(a1.completedAt && a1.uploads.proofUploadedAt && a1.uploads.charityDecidedAt && a1.uploads.giftRecordedAt);
    assert.equal(a1.proofLinks.createTx, `${NETWORK_CONFIG.explorer}transactions/${a1.escrow.createTxHash}`);
    assert.equal(a1.proofLinks.closeTx, `${NETWORK_CONFIG.explorer}transactions/${gifts.A1.finishHash}`);
    assert.equal(a1.proofLinks.closeLedger, `${NETWORK_CONFIG.explorer}ledgers/9101`);
    assert.deepEqual(
      [a1.compliance.charity.irsEoBmf, a1.compliance.charity.pub78, a1.compliance.charity.ofacSdn, a1.compliance.charity.autoRevocation, a1.compliance.charity.screenedAt],
      ['listed_501c3', 'listed', 'clear', 'not_revoked', '2026-11-30T07:00:00.000Z']
    );
    assert.equal(a1.compliance.vendor.status, 'clear');
    assert.deepEqual(a1.compliance.datasets.map((d) => d.key), ['eo_bmf', 'ofac_sdn', 'sam_exclusions']);
    const a3 = r.body.records.find((x) => x.escrow.sequence === 103);
    assert.deepEqual([a3.compliance.vendor.status, a3.compliance.vendor.list], ['hit_review', 'sam_exclusions']);
    // Each need keeps its own escrow, DestinationTag, and CancelAfter.
    const tags = r.body.records.map((x) => x.escrow.destinationTag);
    assert.equal(new Set(tags).size, 3);
    assert.ok(r.body.records.every((x) => Number.isInteger(x.escrow.cancelAfter) && x.escrow.destinationTag >= 1));
    assertNoLocationLeak(assert, r.body, 'enterprise export');
    for (const banned of ['office@example.org', 'Pantry Coordinator', 'fulfillment', 'preimage', 'seed']) assert.ok(!r.text.includes(banned), banned);
    const b = await exportAs(s.entB, 'format=json');
    assert.deepEqual(b.body.records.map((x) => x.escrow.sequence), [201]);
    const filtered = await exportAs(s.entA, 'format=json&q=103');
    assert.deepEqual([filtered.body.record_count, filtered.body.filters.q], [1, '103']);
  });

  it('CSV export: RFC 4180, formula injection neutralized, download headers', async () => {
    const r = await exportAs(s.entA, 'format=csv&sort=created_asc');
    assert.equal(r.status, 200);
    assert.equal(r.headers.get('content-type'), 'text/csv; charset=utf-8');
    assert.match(r.headers.get('content-disposition'), /^attachment; filename="verichar-audit-trail-[a-z]+-\d{8}\.csv"$/);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    const lines = r.text.split('\r\n');
    assert.equal(lines[0], trail.CSV_COLUMNS.join(','));
    assert.equal(lines.length, 5, 'header + 3 rows + trailing CRLF');
    assert.ok(r.text.includes('"\'=HYPERLINK(""http://evil.example"")"'), 'leading = is prefixed and quotes doubled');
    assert.ok(r.text.includes('"\'+SUM(1,2) Supply"'));
    assert.ok(!/(^|,)[=+@]/m.test(r.text.replace(/"[^"]*"/g, '')), 'no unquoted cell starts with a formula character');
    assert.ok(r.text.includes(`${NETWORK_CONFIG.explorer}transactions/${gifts.A1.finishHash}`));
    assert.ok(!r.text.includes(gifts.B1.escrow.createTxHash), 'tenant isolation in CSV');
    assertNoLocationLeak(assert, r.text, 'audit csv');
  });

  it('IRS-ready CSV (format=irs_csv): exact columns, values, notice, escaping, isolation', async () => {
    const r = await exportAs(s.entA, 'format=irs_csv&sort=created_asc');
    assert.equal(r.status, 200);
    assert.equal(r.headers.get('content-type'), 'text/csv; charset=utf-8');
    assert.match(r.headers.get('content-disposition'), /^attachment; filename="verichar-irs-substantiation-[a-z]+-\d{8}\.csv"$/);
    const lines = r.text.split('\r\n');
    assert.equal(lines[0], [
      'Charity Legal Name', 'Verified EIN', 'IRS EO BMF Subsection/Deductibility Status', 'Gift Created Date', 'Release/Completion Date',
      'Upload/Ingest Date', 'Amount', 'Delivery Verification Status', 'OFAC/IRS/SAM Screening Timestamp & Status',
      'XRPL EscrowCreate/EscrowFinish Tx Hashes & Ledger Indexes', 'Substantiation Notice',
    ].join(','));
    assert.equal(lines.length, 5);
    const row1 = lines[1];
    assert.ok(row1.startsWith('Lakeside Community Health,12-3456789,'), row1);
    assert.ok(row1.includes('501(c)(3) (EO BMF subsection 03); Pub 78: listed (deductibility PC); auto-revocation: none'));
    assert.ok(row1.includes('42 XRP (42000000 drops)'));
    assert.ok(row1.includes('Delivered, confirmed by the charity, and released to the vendor'));
    assert.ok(row1.includes('Charity IRS/OFAC screen 2026-11-30T07:00:00.000Z: eligible (OFAC SDN clear)'));
    assert.ok(row1.includes('Vendor OFAC/SAM.gov'));
    assert.ok(row1.includes('sam_exclusions fresh 2026-11-30T06:10:00.000Z'));
    assert.ok(row1.includes(`EscrowCreate ${gifts.A1.escrow.createTxHash} (ledger 7101) ${NETWORK_CONFIG.explorer}transactions/${gifts.A1.escrow.createTxHash}`));
    assert.ok(row1.includes(`EscrowFinish ${gifts.A1.finishHash} (ledger 9101)`));
    const notice = `"${trail.SUBSTANTIATION_NOTICE.replace(/"/g, '""')}"`;
    for (const line of lines.slice(1, 4)) assert.ok(line.endsWith(notice), 'every row carries the notice');
    assert.match(trail.SUBSTANTIATION_NOTICE, /not tax advice/);
    assert.ok(lines[2].includes('EscrowFinish: not yet (still locked on the ledger)'));
    assert.ok(lines[3].includes('Vendor OFAC/SAM.gov') && lines[3].includes('hit_review (sam_exclusions)'));
    // Formula injection: the need item is not an IRS column, but a crafted legal name would be.
    assert.equal(trail.csvCell('=1+1'), "'=1+1");
    assert.equal(trail.csvCell('\tcmd'), "'\tcmd");
    assert.equal(trail.csvCell('\r=x'), '"\'\r=x"');
    const b = await exportAs(s.entB, 'format=irs_csv');
    assert.equal(b.text.split('\r\n').length, 3);
    assert.ok(!b.text.includes(gifts.A1.escrow.createTxHash) && !b.text.includes(gifts.A1.finishHash));
    assertNoLocationLeak(assert, r.text, 'irs csv');
    assert.equal((await exportAs(s.entA, 'format=xlsx')).body.error, 'invalid_format');
  });

  it('X-VeriChar-Export-Hash on JSON, CSV and IRS CSV (also with 0 rows); 0-row IRS CSV keeps the §170(f)(8) notice', async () => {
    const HASH = /^[0-9a-f]{64}$/;
    const json = await exportAs(s.entA, 'format=json');
    assert.equal(json.headers.get('x-verichar-export-hash'), json.body.export_hash, 'header equals the JSON export_hash field');
    for (const format of ['csv', 'irs_csv']) {
      const r = await exportAs(s.entA, `format=${format}`);
      assert.match(r.headers.get('x-verichar-export-hash'), HASH, format);
      assert.equal(r.headers.get('x-verichar-export-hash'), sha(r.text), `${format}: SHA-256 of the exact CSV bytes`);
    }
    // Zero rows: another company with no gifts, and a filter that matches nothing.
    const entC = xrpl.Wallet.generate();
    const sessC = (await fullSession(base, 'enterprise', entC, () => clock)).token;
    for (const [account, qs] of [[sessC, ''], [s.entA, '&q=zzz-no-such-gift']]) {
      const j = await exportAs(account, `format=json${qs}`);
      assert.equal(j.body.record_count, 0);
      assert.equal(j.headers.get('x-verichar-export-hash'), j.body.export_hash);
      assert.match(j.headers.get('x-verichar-export-hash'), HASH);
      const c = await exportAs(account, `format=csv${qs}`);
      assert.equal(c.text.split('\r\n').length, 2, 'plain CSV: header only');
      assert.equal(c.headers.get('x-verichar-export-hash'), sha(c.text));
      const irs = await exportAs(account, `format=irs_csv${qs}`);
      assert.equal(irs.status, 200);
      assert.equal(irs.headers.get('x-verichar-export-hash'), sha(irs.text));
      const lines = irs.text.split('\r\n');
      assert.equal(lines.length, 3, 'header + one notice row + trailing CRLF');
      assert.equal(lines[2], '');
      assert.ok(lines[1].startsWith('No gifts matched this export,'));
      assert.ok(lines[1].endsWith(`"${trail.SUBSTANTIATION_NOTICE.replace(/"/g, '""')}"`));
      assert.match(lines[1], /IRC §170\(f\)\(8\)/);
      assert.match(lines[1], /not a tax receipt/);
      assert.equal(lines[1].split(',').length > 10, true);
    }
    // Different content, different hash; the same export twice is byte-identical.
    const [x, y] = [await exportAs(s.entA, 'format=irs_csv'), await exportAs(s.entB, 'format=irs_csv')];
    assert.notEqual(x.headers.get('x-verichar-export-hash'), y.headers.get('x-verichar-export-hash'));
    // CORS: a browser on an allowed origin may read the hash and the file name.
    const cors = await call('GET', '/v1/enterprise/trail/export?format=csv', { account: s.entA, headers: { origin: 'https://verichar.net' } });
    assert.match(cors.headers.get('access-control-expose-headers'), /x-verichar-export-hash/);
    assert.equal(cors.headers.get('x-verichar-export-hash'), sha(cors.text));
  });

  // ------------------------------------------------------------------ vendor profile + analytics

  it('vendor profile: defaults to bank off-ramp (no crypto), validates every field, scoped to the vendor', async () => {
    assert.equal((await call('GET', '/v1/vendor/profile')).body.error, 'account_security_required');
    assert.equal((await call('GET', '/v1/vendor/profile', { account: s.vendorWalletOnly })).body.error, 'second_factor_required');
    assert.equal((await call('GET', '/v1/vendor/profile', { account: s.entA })).body.error, 'account_mismatch');
    const g = await call('GET', '/v1/vendor/profile', { account: s.vendor });
    assert.equal(g.status, 200);
    assert.deepEqual([g.body.profile.preferredPayoutMethod, g.body.profile.cryptoRequired, g.body.profile.saved], ['bank_offramp', false, false]);
    assert.deepEqual(g.body.payoutMethods.map((m) => m.code), ['bank_offramp', 'paypal', 'xrp_wallet']);
    const patch = (body, account = s.vendor) => call('PATCH', '/v1/vendor/profile', { account, body });
    const ok = await patch({ serviceRadiusMiles: 75, websiteUrl: 'https://lakeside-medical.example/shop', preferredPayoutMethod: 'paypal',
      catalog: [{ name: 'Insulin cooler bags', kind: 'goods', unit: 'bag' }, { name: 'Same-day delivery', kind: 'services', description: 'Within 75 miles.' }] });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.deepEqual([ok.body.profile.serviceRadiusMiles, ok.body.profile.preferredPayoutMethod, ok.body.profile.catalog.length], [75, 'paypal', 2]);
    assert.equal(ok.body.profile.catalog[0].description, null);
    const partial = await patch({ preferredPayoutMethod: 'xrp_wallet' });
    assert.deepEqual([partial.body.profile.serviceRadiusMiles, partial.body.profile.cryptoRequired], [75, true], 'PATCH keeps unsent fields; xrp_wallet is opt-in');
    for (const [body, code] of [
      [{ preferredPayoutMethod: 'venmo' }, 'invalid_payout_method'], [{ serviceRadiusMiles: -1 }, 'invalid_service_radius'],
      [{ serviceRadiusMiles: 5001 }, 'invalid_service_radius'], [{ serviceRadiusMiles: 2.5 }, 'invalid_service_radius'],
      [{ websiteUrl: 'javascript:alert(1)' }, 'invalid_website_url'], [{ websiteUrl: 'ftp://files.example.com' }, 'invalid_website_url'],
      [{ websiteUrl: 'https://user:pw@example.com' }, 'invalid_website_url'],
      [{ websiteUrl: 'http://shop.example.com' }, 'invalid_website_url'], [{ websiteUrl: 'data:text/html,hi' }, 'invalid_website_url'],
      [{ websiteUrl: 'file:///etc/passwd' }, 'invalid_website_url'], [{ websiteUrl: 'https://localhost/x' }, 'invalid_website_url'],
      [{ websiteUrl: 'https://printer.local' }, 'invalid_website_url'], [{ websiteUrl: 'https://127.0.0.1/' }, 'invalid_website_url'],
      [{ websiteUrl: 'https://10.0.0.5/' }, 'invalid_website_url'], [{ websiteUrl: 'https://[::1]/' }, 'invalid_website_url'],
      [{ websiteUrl: 'https://shop.example.com:8443/' }, 'invalid_website_url'], [{ catalog: [{ name: 'A', kind: 'goods' }, { name: 'a', kind: 'goods' }] }, 'duplicate_catalog_item'],
      [{ catalog: [{ name: 'A', kind: 'weapons' }] }, 'invalid_catalog_kind'], [{ catalog: [{ name: '', kind: 'goods' }] }, 'required'],
      [{ catalog: [{ name: 'A', kind: 'goods', price: 3 }] }, 'unknown_field'], [{ payout: 'paypal' }, 'unknown_field'],
    ]) {
      const r = await patch(body);
      assert.deepEqual([r.status, r.body.error], [400, code], JSON.stringify(body));
    }
    assert.equal((await patch({ seed: vendor.seed })).body.error, 'secret_fields_not_accepted');
    const put = await call('PUT', '/v1/vendor/profile', { account: s.vendor, body: { serviceRadiusMiles: 10 } });
    assert.deepEqual([put.body.profile.serviceRadiusMiles, put.body.profile.preferredPayoutMethod, put.body.profile.catalog, put.body.profile.websiteUrl], [10, 'bank_offramp', [], null], 'PUT resets');
    const other = await call('GET', '/v1/vendor/profile', { account: s.idleVendor });
    assert.equal(other.body.profile.saved, false, 'one vendor never sees another vendor\'s profile');
    assert.equal((await call('DELETE', '/v1/vendor/profile', { account: s.vendor })).status, 405);
  });

  it('vendor analytics: plain English, exact numbers, only this vendor\'s gifts; empty state', async () => {
    const empty = await call('GET', '/v1/vendor/analytics', { account: s.idleVendor });
    assert.equal(empty.status, 200);
    assert.deepEqual([empty.body.analytics.totalDeliveries, empty.body.analytics.releasedPayouts.count, empty.body.analytics.averageReleaseTime.seconds], [0, 0, null]);
    assert.match(empty.body.analytics.summary, /No gifts yet/);
    const r = await call('GET', '/v1/vendor/analytics', { account: s.vendor });
    const a = r.body.analytics;
    // vendor: A1 (released), A2 (pending), B1 (funded, no proof). A3 pays another vendor.
    assert.deepEqual([a.totalGifts, a.totalDeliveries, a.pendingConfirmations, a.awaitingDelivery], [3, 2, 1, 1]);
    assert.deepEqual(a.releasedPayouts, { count: 1, totalDrops: '42000000', totalXrp: '42' });
    assert.equal(a.averageReleaseTime.seconds, 3 * 3600);
    assert.equal(a.averageReleaseTime.hours, 3);
    assert.equal(a.averageReleaseTime.label, 'about 3 hours');
    assert.match(a.summary, /You have delivered 2 orders\. 1 delivery is waiting for the charity to confirm\. 1 payout released, 42 XRP in total\. Payouts arrive about 3 hours after you prove delivery/);
    assert.match(a.feeNote, /0% fee/);
    const bad = await call('GET', '/v1/vendor/analytics', { account: s.badVendor });
    assert.deepEqual([bad.body.analytics.totalGifts, bad.body.analytics.totalDeliveries], [1, 0]);
  });

  // ------------------------------------------------------------------ shipping

  it('tracking numbers: UPS / USPS / FedEx formats, own gifts only, open gifts only', async () => {
    const attach = (escrowId, body, account = s.vendor) => call('POST', `/v1/vendor/shipments/${escrowId}`, { account, body });
    const id = gifts.B1.escrow.id;
    for (const [carrier, n, code] of [['ontrac', UPS, 'invalid_carrier'], ['ups', '1Z123', 'invalid_tracking_number'], ['usps', '12345', 'invalid_tracking_number'],
      ['fedex', '1234567890123', 'invalid_tracking_number'], ['ups', USPS, 'invalid_tracking_number']]) {
      const r = await attach(id, { carrier, trackingNumber: n });
      assert.deepEqual([r.status, r.body.error], [400, code], `${carrier} ${n}`);
    }
    assert.equal((await attach(id, { carrier: 'ups', trackingNumber: UPS }, s.idleVendor)).status, 404, 'another vendor\'s gift is not found');
    assert.equal((await attach(gifts.A1.escrow.id, { carrier: 'ups', trackingNumber: UPS })).body.error, 'gift_closed');
    assert.equal((await attach(id, { carrier: 'ups', trackingNumber: UPS, note: 'x' })).body.error, 'unknown_field');
    const fx = await attach(id, { carrier: 'FedEx', trackingNumber: '1234 5678 9012' });
    assert.equal(fx.status, 201, JSON.stringify(fx.body));
    assert.deepEqual([fx.body.shipment.carrier, fx.body.shipment.trackingNumber, fx.body.shipment.status], ['fedex', FEDEX, 'pending']);
    const ups = await attach(id, { carrier: 'ups', trackingNumber: '1z999aa10123456784' });
    assert.deepEqual([ups.body.shipment.carrier, ups.body.shipment.trackingNumber], ['ups', UPS], 'replaced while not delivered');
    assert.match(ups.body.shipment.trackingUrl, /^https:\/\/www\.ups\.com\/track\?tracknum=1Z999AA10123456784$/);
    const us = await attach(gifts.A2.escrow.id, { carrier: 'usps', trackingNumber: '9400 1000 0000 0000 0000 00' });
    assert.equal(us.body.shipment.trackingNumber, USPS);
    // One (carrier, tracking number) belongs to ONE gift: a different vendor, or the same vendor on a
    // different gift, gets 409 tracking_number_in_use and the holder keeps its shipment untouched.
    for (const [escrowId, body, account] of [
      [gifts.A3.escrow.id, { carrier: 'ups', trackingNumber: UPS }, s.badVendor],
      [gifts.A3.escrow.id, { carrier: 'UPS', trackingNumber: '1z 999 aa1 01 2345 6784' }, s.badVendor],
      [gifts.A2.escrow.id, { carrier: 'ups', trackingNumber: UPS }, s.vendor],
      [gifts.B1.escrow.id, { carrier: 'usps', trackingNumber: USPS }, s.vendor],
    ]) {
      const r = await attach(escrowId, body, account);
      assert.deepEqual([r.status, r.body.error], [409, 'tracking_number_in_use'], JSON.stringify(body));
      assert.ok(!r.text.includes(gifts.B1.escrow.id) && !r.text.includes(vendor.classicAddress), 'the 409 names nobody');
    }
    assert.equal((await attach(gifts.A2.escrow.id, { carrier: 'usps', trackingNumber: USPS })).body.shipment.trackingNumber, USPS, 're-attaching the same gift is idempotent');
    assert.equal((await attach(id, { carrier: 'ups', trackingNumber: UPS })).status, 201, 're-attaching the same gift is idempotent');
    assert.equal((await call('GET', '/v1/vendor/shipments', { account: s.badVendor })).body.shipments.length, 0, 'the refused attach left nothing behind');
    const list = await call('GET', '/v1/vendor/shipments', { account: s.vendor });
    assert.deepEqual(list.body.shipments.map((x) => x.carrier).sort(), ['ups', 'usps']);
    assert.deepEqual((await call('GET', '/v1/vendor/shipments', { account: s.idleVendor })).body.shipments, []);
  });

  it('carrier verifier: delivered queues ONE charity notification and never releases the gift', async () => {
    const id = gifts.B1.escrow.id;
    const verify = (account = s.vendor) => call('POST', `/v1/vendor/shipments/${id}/verify`, { account, body: {} });
    carrierReport = new Error('carrier down');
    assert.deepEqual([(await verify()).status, (await verify()).body.error], [502, 'carrier_unavailable']);
    carrierReport = { status: 'delivered' };
    assert.deepEqual((await verify()).body, { error: 'carrier_response_invalid', reason: 'carrier_delivery_time_required' });
    carrierReport = { status: 'in_transit', events: [{ status: 'in_transit', at: new Date(clock - 3600_000).toISOString(), city: 'Chicago', signedBy: 'J. Doe' }] };
    let r = await verify();
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual([r.body.shipment.status, r.body.charityNotified, r.body.releasedAutomatically], ['in_transit', false, false]);
    assert.deepEqual(r.body.shipment.events, [{ status: 'in_transit', at: new Date(clock - 3600_000).toISOString() }], 'carrier PII dropped');
    assert.deepEqual(carrierCalls[carrierCalls.length - 1], { carrier: 'ups', trackingNumber: UPS });
    const deliveredAt = new Date(clock - 60_000).toISOString();
    carrierReport = { status: 'delivered', deliveredAt };
    r = await verify();
    assert.deepEqual([r.body.shipment.status, r.body.shipment.carrierDeliveredAt, r.body.charityNotified, r.body.notificationQueuedNow], ['delivered', deliveredAt, true, true]);
    r = await verify();
    assert.deepEqual([r.status, r.body.notificationQueuedNow], [200, false], 'idempotent: queued once per gift');
    carrierReport = { status: 'in_transit' };
    assert.deepEqual([(await verify()).status, (await verify()).body.error], [409, 'shipment_already_delivered']);
    assert.equal((await verify(s.idleVendor)).status, 404);
    assert.equal((await call('POST', `/v1/vendor/shipments/${id}`, { account: s.vendor, body: { carrier: 'usps', trackingNumber: USPS } })).body.error, 'shipment_already_delivered');

    // Zero custody: the carrier scan changed nothing on the gift.
    const view = await call('GET', `/v1/deliveries/needs/${gifts.B1.need.id}`, { account: s.vendor });
    assert.equal(view.body.gifts[0].escrow.status, 'funded');
    assert.equal(view.body.stage, 'funded');
    assert.ok(!view.text.includes(UPS) && !view.text.includes('carrier'), 'no tracking data on the public need page');
    for (const path of ['/v1/public/needs', `/v1/deliveries/needs/${gifts.A2.need.id}`]) {
      const p = await call('GET', path);
      assert.ok(!p.text.includes(UPS) && !p.text.includes(USPS), path);
    }
  });

  it('charity sees the carrier-delivered notice (masked number) and still decides with the slider', async () => {
    assert.equal((await call('GET', '/v1/charity/delivery-notifications')).status, 401);
    const r = await call('GET', '/v1/charity/delivery-notifications', { token: walletToken });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.notifications.length, 1);
    const n = r.body.notifications[0];
    assert.deepEqual([n.needId, n.state, n.shipment.carrier, n.shipment.trackingNumberLast4, n.shipment.status], [gifts.B1.need.id, 'queued', 'ups', '••••6784', 'delivered']);
    assert.ok(!r.text.includes(UPS), 'charity never gets the full tracking number');
    assert.match(n.nextStep, /slide to confirm/);
    assert.match(r.body.labels.carrier, /never pays out by itself/);
    const seen = await call('POST', `/v1/charity/delivery-notifications/${n.id}/seen`, { token: walletToken, body: {} });
    assert.deepEqual([seen.status, seen.body.notification.state], [200, 'seen']);
    assert.equal((await call('POST', `/v1/charity/delivery-notifications/${gifts.B1.escrow.id}/seen`, { token: walletToken, body: {} })).status, 404);
    // Enterprise B sees carrier status on its own gift, masked.
    const b = await exportAs(s.entB, 'format=json');
    assert.deepEqual([b.body.records[0].delivery.shipment.status, b.body.records[0].delivery.shipment.trackingNumberLast4], ['delivered', '••••6784']);
    assert.ok(b.body.records[0].uploads.trackingAttachedAt);
    assert.ok(!b.text.includes(UPS));
    assert.equal(b.body.records[0].delivery.status, 'awaiting_vendor_proof', 'a carrier scan is not a charity confirmation');
  });

  it('carrier webhook replay protection: signed timestamp within 300 s, each signed request accepted once', async () => {
    const path = '/v1/shipping/carrier-events';
    const nowSec = () => Math.floor(clock / 1000);
    const post = (b, ts, sig) => call('POST', path, { body: b, headers: { 'x-verichar-timestamp': ts, 'x-verichar-carrier-signature': sig === undefined ? shipping.webhookSignature(WEBHOOK_SECRET, ts, b) : sig } });
    // A parcel no gift holds: every accepted request answers matched 0, so nothing else changes.
    const mk = (n) => ({ carrier: 'fedex', trackingNumber: String(100000000000 + n), status: 'in_transit' });
    const idle = { received: true, matched: 0, updated: 0, conflicts: 0, notificationsQueued: 0 };
    // No timestamp header, malformed timestamp, unsigned timestamp: all closed with 401 invalid_signature.
    const b0 = mk(0);
    const noTs = await call('POST', path, { body: b0, headers: { 'x-verichar-carrier-signature': shipping.webhookSignature(WEBHOOK_SECRET, String(nowSec()), b0) } });
    assert.deepEqual([noTs.status, noTs.body.error], [401, 'invalid_signature']);
    for (const bad of ['yesterday', '', '1796000000123', '2026-12-12T07:00:00', String(nowSec()).slice(0, 9)]) {
      const r = await post(b0, bad);
      assert.deepEqual([r.status, r.body.error], [401, 'invalid_signature'], JSON.stringify(bad));
    }
    // Tampering with the timestamp (signature was made over another one) breaks the signature.
    const t0 = String(nowSec());
    const tampered = await post(b0, String(nowSec() - 1), shipping.webhookSignature(WEBHOOK_SECRET, t0, b0));
    assert.deepEqual([tampered.status, tampered.body.error], [401, 'invalid_signature']);
    // Stale (> 300 s old) and future (> 300 s ahead): rejected even though correctly signed.
    const stale = await post(mk(1), String(nowSec() - 301));
    assert.deepEqual([stale.status, stale.body.error], [401, 'timestamp_expired']);
    const future = await post(mk(2), String(nowSec() + 301));
    assert.deepEqual([future.status, future.body.error], [401, 'timestamp_in_future']);
    const staleIso = await post(mk(3), new Date(clock - 301_000).toISOString());
    assert.deepEqual([staleIso.status, staleIso.body.error], [401, 'timestamp_expired']);
    // Exactly at the edges of the window, and ISO-8601 with an offset, are accepted.
    assert.deepEqual((await post(mk(4), String(nowSec() - 300))).body, idle);
    assert.deepEqual((await post(mk(5), String(nowSec() + 300))).body, idle);
    assert.deepEqual((await post(mk(6), new Date(clock).toISOString())).body, idle);
    assert.deepEqual((await post(mk(7), new Date(clock).toISOString().replace('Z', '+00:00'))).body, idle);
    // Replay: the exact same signed request is accepted once, then 409 webhook_replay.
    const b = mk(8);
    const ts = String(nowSec());
    assert.deepEqual((await post(b, ts)).body, idle);
    for (let i = 0; i < 2; i += 1) {
      const r = await post(b, ts);
      assert.deepEqual([r.status, r.body], [409, { error: 'webhook_replay' }]);
    }
    // Replaying an old capture after the window is a timestamp failure, not a second acceptance.
    clock += 301_000;
    const late = await post(b, ts);
    assert.deepEqual([late.status, late.body.error], [401, 'timestamp_expired']);
    // A genuine retry is a new signed request (new timestamp), which is accepted.
    assert.deepEqual((await post(b, String(nowSec()))).body, idle);
    // A wrong-secret request never consumes a replay slot.
    const evil = shipping.webhookSignature('z'.repeat(48), String(nowSec()), mk(9));
    assert.equal((await post(mk(9), String(nowSec()), evil)).status, 401);
    assert.deepEqual((await post(mk(9), String(nowSec()))).body, idle);
  });

  it('carrier adapter webhook: HMAC required, counts only, queues idempotently', async () => {
    const body = { carrier: 'usps', trackingNumber: USPS, status: 'delivered', deliveredAt: new Date(clock - 120_000).toISOString(), events: [{ status: 'delivered', at: new Date(clock - 120_000).toISOString(), address: '1 Main St' }] };
    const hook = (b, sig, ts) => call('POST', '/v1/shipping/carrier-events', { body: b, headers: {
      ...(sig === undefined ? {} : { 'x-verichar-carrier-signature': sig }), ...(ts === undefined ? {} : { 'x-verichar-timestamp': ts }) } });
    const stamp = () => String(Math.floor(clock / 1000));
    const sign = (b, ts, secret = WEBHOOK_SECRET) => hook(b, shipping.webhookSignature(secret, ts, b), ts);
    assert.equal((await hook(body)).status, 401);
    assert.equal((await sign(body, stamp(), 'x'.repeat(48))).status, 401);
    assert.equal((await hook({ ...body, status: 'in_transit' }, shipping.webhookSignature(WEBHOOK_SECRET, stamp(), body), stamp())).status, 401, 'signature covers the body');
    const bad = { ...body, trackingNumber: '123' };
    assert.equal((await sign(bad, stamp())).body.error, 'invalid_tracking_number');
    clock += 1000;
    const ok = await sign(body, stamp());
    assert.deepEqual(ok.body, { received: true, matched: 1, updated: 1, conflicts: 0, notificationsQueued: 1 });
    clock += 1000; // a carrier retry is a NEW signed request (new timestamp); processing stays idempotent
    const again = await sign(body, stamp());
    assert.equal(again.body.notificationsQueued, 0);
    const shipments = await call('GET', '/v1/vendor/shipments', { account: s.vendor });
    const usps = shipments.body.shipments.find((x) => x.carrier === 'usps');
    assert.deepEqual(usps.events, [{ status: 'delivered', at: body.deliveredAt }]);
    assert.equal(usps.lastSource, 'carrier_webhook');
    const notes = await call('GET', '/v1/charity/delivery-notifications', { token: walletToken });
    assert.equal(notes.body.notifications.length, 2);
    // A2's proof is still pending: no release without the charity's confirmation.
    const a2 = (await search(s.entA, 'q=102')).body.results[0];
    assert.deepEqual([a2.escrow.status, a2.delivery.status], ['funded', 'awaiting_charity_confirmation']);
  });
});
}

module.exports = { vendorCorpApiSuite };
