'use strict';

/**
 * Phase 2 care vouchers, end to end (fake validated ledger, fake Xaman, fake CMS NPPES, the REAL
 * fail-closed care screening gate over in-memory registry / LEIE sources). Zero PHI, zero
 * custody, no pool, 0% fee:
 *   clinician (gated account) -> profile + NPPES + reviewer license -> charity block of k
 *   vouchers (commitments only) -> donor's own wallet funds ONE escrow to the clinician (hybrid
 *   ML-KEM-768 release keys, donor-device condition, own DestinationTag and CancelAfter) ->
 *   single-use redemptions (week only) -> wallet-signed fixed-template attestation -> charity
 *   confirms with a FRESH step-up -> charity half -> the clinician's own engine submits
 *   EscrowFinish.
 * Runs on memory (careApi_test.js) and Postgres (careStore_pg_test.js).
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const kitLib = require('../../src/releaseKit');
const partyKeys = require('../../src/partyKeys');
const vv = require('../../src/vendorVerification');
const care = require('../../src/careVouchers');
const { createCareGate } = require('../../src/careApi');
const { createMemoryLeieIndex, parseLeieCsv, LEIE_HEADER } = require('../../src/careScreening');
const { DATASET_KEYS } = require('../../src/registryDatasets');
const { charityHalfBody } = require('../../src/oracleKeys');
const { createReleaseEngine, createHttpApi } = require('../../src/releaseEngine');
const { validateFulfillment } = require('../../src/condition');
const { createFakeXrplClient } = require('./fakeXrplClient');
const { readNeedMemo } = require('../../src/needMemo');
const { createFakeXamanClient } = require('./xamanFake');
const { signCareMessage } = require('../../src/signCareMessage');
const { createFakeLedger } = require('./deliveryApiSuite');
const { jsonCall, fullSession } = require('./accountSession');
const Vault = require('../../src/keyVault');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const REVIEWER_TOKEN = 'care-reviewer-token-0123456789abcdefghijkl';
const sha = (t) => createHash('sha256').update(t).digest('hex');

/** A Luhn-valid NPI (CMS: prefix 80840) from 9 digits. */
function npiFrom(nine) {
  for (let d = 0; d <= 9; d += 1) if (care.npiLuhnOk(nine + d)) return nine + d;
  throw new Error('no check digit');
}
const NPI_OK = npiFrom('128435679');
const NPI_EXCLUDED = npiFrom('199999999');
const NPI_NAME_MATCH = npiFrom('177777777');

function nppesRecord(npi, { first, last, state = 'TX', status = 'A', taxonomy = '1223P0221X', type = 'NPI-1' }) {
  return {
    result_count: 1,
    results: [{
      number: npi, enumeration_type: type, basic: { first_name: first, last_name: last, status },
      addresses: [{ address_purpose: 'LOCATION', state }, { address_purpose: 'MAILING', state: 'ZZ' }],
      taxonomies: [{ code: taxonomy, primary: true }],
    }],
  };
}

/** LEIE file ids the suite uses (Postgres backends seed matching registry_sync_runs rows). */
const LEIE_SYNC_1 = '6f0c7a52-56c1-4f8e-9a2e-0d6f1c3b4a59';
const LEIE_SYNC_2 = '7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';

function careApiSuite(label, makeBackend, { skip = false, extra = null } = {}) {
describe('care vouchers API (' + label + ')', { skip }, () => {
  let server;
  let base;
  let backend;
  let clock = Date.UTC(2026, 11, 9, 15, 0, 0); // a Wednesday (ISO week 2026-W50)
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const clinician = xrpl.Wallet.generate();
  const donor = xrpl.Wallet.generate();
  const nppes = new Map();
  const sources = { fresh: true, ofacNameHits: new Set() };
  let leieIndex;
  let walletToken;
  let charityAppId;
  let charityFull;
  let clinicianFull;
  let clinicianId;
  let vendorKey;
  let charityKey;
  let seq = 500;

  const call = async (method, path, { body, token, account, headers = {} } = {}) => {
    const h = { ...headers };
    if (body !== undefined && !h['content-type']) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    if (account) h['x-verichar-account-session'] = account;
    const response = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)) });
    let json = null; try { json = await response.json(); } catch { json = null; }
    return { status: response.status, body: json };
  };
  const asCharity = (o = {}) => ({ token: walletToken, account: charityFull.token, ...o });
  const asClinician = (o = {}) => ({ account: clinicianFull.token, ...o });
  const reviewer = { authorization: 'Bearer ' + REVIEWER_TOKEN };
  const stepUp = async (session) => {
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', session.kdf);
    const r = await call('POST', '/v1/account/passcode/verify', { body: { authVerifier }, headers: { authorization: 'Bearer ' + session.token } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    if (r.body.sessionToken) session.token = r.body.sessionToken;
  };

  /** Account sessions last 30 minutes: sign in again with the wallet, passcode and a fresh TOTP step. */
  async function relogin(role, wallet, session) {
    clock += 31_000;
    const { walletSession } = require('./accountSession');
    const sec = require('../../src/accountSecurity');
    const s = await walletSession(base, role, wallet);
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', session.kdf);
    const p = await call('POST', '/v1/account/passcode/verify', { body: { authVerifier }, headers: { authorization: 'Bearer ' + s.token } });
    assert.equal(p.status, 200, JSON.stringify(p.body));
    if (p.body.sessionToken) s.token = p.body.sessionToken;
    const t = await call('POST', '/v1/account/2fa/verify', { body: { method: 'totp', code: sec.totpCode(session.totpSecret, clock) }, headers: { authorization: 'Bearer ' + s.token } });
    assert.equal(t.status, 200, JSON.stringify(t.body));
    if (t.body.sessionToken) s.token = t.body.sessionToken;
    return { ...session, token: s.token };
  }
  let lastLogin = 0;
  async function freshSessions() {
    if (clock - lastLogin < 20 * 60_000) return;
    walletToken = await newWalletSession();
    charityFull = await relogin('charity', charity, charityFull);
    clinicianFull = await relogin('clinician', clinician, clinicianFull);
    lastLogin = clock;
  }

  function landOnLedger(tx, { owner = donor.classicAddress } = {}) {
    seq += 1;
    const hash = sha('care-tx' + seq).toUpperCase();
    ledger.add({
      owner, sequence: seq, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, amount: tx.Amount,
      condition: tx.Condition, cancelAfter: tx.CancelAfter, finishAfter: null, createTxHash: hash,
      createdAt: new Date(clock).toISOString(), needMemo: tx.Memos ? readNeedMemo(tx.Memos) : null,
    });
    ledger.txs.set(hash, { owner, sequence: seq, hash });
    return { hash, sequence: seq };
  }

  async function makeServer(o = {}) {
    const s = createApiServer({
      tokenRecords: [{ tenantId: 'care-reviewer', scopes: ['applications:review'], keyHash: sha(REVIEWER_TOKEN) }],
      corsOrigins: ['https://verichar.net'],
      applicationStore: backend.applicationStore,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: backend.walletProofNonces,
      charityPortalStore: backend.charityPortalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore,
      deliveryLedger: ledger,
      donorStore: backend.donorStore,
      accountSecurityStore: backend.accountSecurityStore,
      careStore: backend.careStore,
      nppesClient: { lookup: async (npi) => { if (!nppes.has(npi)) throw new Error('down'); return nppes.get(npi); } },
      careScreeningGate: createCareGate({
        careStore: backend.careStore,
        nppesClient: { lookup: async (npi) => { if (!nppes.has(npi)) throw new Error('down'); return nppes.get(npi); } },
        now: () => clock,
        getStatus: async () => ({ datasets: DATASET_KEYS.map((key) => ({ key, loaded: true, state: sources.fresh ? 'fresh' : 'stale' })) }),
        getLeieStatus: async (nowMs) => leieIndex.status(nowMs),
        screenAddresses: async (list) => ({ loaded: true, hits: [] }),
        screenOfacNames: async (names) => ({ loaded: true, nameHits: names.filter((n) => sources.ofacNameHits.has(n)) }),
        screenSamExclusions: async () => ({ loaded: true, nameHits: [], ueiHits: [] }),
        screenLeie: (q) => leieIndex.screen(q),
      }),
      // Dentistry has its own door (VeriCare BL-3): the dental fixtures below need both flags.
      careEnv: { CARE_VOUCHERS_TESTNET: 'enabled', VERICARE_DENTAL_TESTNET: 'enabled' },
      ...o,
    });
    await new Promise((resolve) => s.listen(0, '127.0.0.1', resolve));
    return { server: s, base: 'http://127.0.0.1:' + s.address().port };
  }

  async function newWalletSession() {
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(f.status, 201);
    return f.body.session.token;
  }

  const profileBody = (o = {}) => ({
    npi: NPI_OK, npiType: 'NPI-1', displayName: 'Harbor Kids Dental', legalName: 'Ada Lovelace', practiceState: 'TX',
    taxonomyCodes: ['1223P0221X'], certifications: { noRelatedParty: true, noOtherPayerBilling: true }, ...o,
  });

  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    backend = await makeBackend();
    const csv = [LEIE_HEADER.join(','),
      'EXCLUDED,PERSON,,,,,,' + NPI_EXCLUDED + ',19700101,1 Main,Austin,TX,78701,1128a1,20200101,,,',
      'BABBAGE,CHARLES,,,,,,0000000000,19700101,2 Main,Austin,TX,78701,1128a1,20200101,,,',
    ].join('\r\n');
    leieIndex = createMemoryLeieIndex(parseLeieCsv(csv), { fetchedAtMs: clock - DAY, syncId: LEIE_SYNC_1 });
    nppes.set(NPI_OK, nppesRecord(NPI_OK, { first: 'Ada', last: 'Lovelace' }));
    ({ server, base } = await makeServer());
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Family shelter by the harbor.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    charityAppId = created.body.application.id;
    await backend.verify(charityAppId, charity.classicAddress);
    walletToken = await newWalletSession();
    charityFull = await fullSession(base, 'charity', charity, () => clock);
    clinicianFull = await fullSession(base, 'clinician', clinician, () => clock);
    lastLogin = clock;
  });
  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (backend) await backend.close();
  });

  async function newBlock({ count = 3, category = 'pediatric_dental_exam', state = 'TX', cap = 15000 } = {}) {
    const ids = await call('POST', '/v1/care/voucher-ids', asCharity({ body: { count } }));
    assert.equal(ids.status, 201, JSON.stringify(ids.body));
    const codes = ids.body.voucherIds.map(() => care.newVoucherCode());
    const vouchers = ids.body.voucherIds.map((voucherId, i) => ({ voucherId, commitment: care.commitmentFor(voucherId, codes[i]) }));
    const r = await call('POST', '/v1/care/blocks', asCharity({ body: {
      clinicianId, serviceCategory: category, serviceState: state, unitPriceXrp: '10', capUsdCentsPerVoucher: cap,
      listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 30, vouchers,
      issuedAt: ids.body.issuedAt, idsToken: ids.body.idsToken,
    } }));
    return { r, codes, ids: ids.body.voucherIds };
  }

  const keyBody = (needId, role, pair, wallet) => {
    const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
    return { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) };
  };
  const hybridKeys = () => ({ vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } });

  async function fundBlock(need) {
    for (const [role, pair, wallet] of [['vendor', vendorKey, clinician], ['charity', charityKey, charity]]) {
      const k = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', { body: keyBody(need.id, role, pair, wallet) });
      assert.equal(k.status, 201, JSON.stringify(k.body));
    }
    const kit = await kitLib.createReleaseKit({ need: { id: need.id, vendorAddress: need.vendor.address, destinationTag: need.destinationTag, totalDrops: need.totalDrops }, keys: hybridKeys() });
    const g = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', account: donor.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(g.status, 201, JSON.stringify(g.body));
    const landed = landOnLedger(g.body.unsignedTx);
    const linked = await call('POST', '/v1/donor/gifts/' + g.body.gift.id + '/finish', { body: { txHash: landed.hash, requestSecret: g.body.requestSecret } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    return { kit, tx: g.body.unsignedTx, landed, escrowId: linked.body.gift.escrowId };
  }

  it('publishes a public config; every care route stays closed unless the Testnet door is on, and closed on Mainnet', async () => {
    const cfg = await call('GET', '/v1/care/config');
    assert.equal(cfg.status, 200);
    assert.equal(cfg.body.open, true);
    assert.equal(cfg.body.feePercent, 0);
    assert.deepEqual(cfg.body.categories.find((c) => c.code === 'behavioral_health_session').enabled, false);
    assert.ok(cfg.body.excludedServices.includes('substance_use_disorder_treatment'));
    const closed = await makeServer({ careEnv: {} });
    try {
      const c = await jsonCall(closed.base, 'GET', '/v1/care/config');
      assert.deepEqual([c.status, c.body.open, c.body.closedReason], [200, false, 'care_vouchers_disabled']);
      const r = await jsonCall(closed.base, 'GET', '/v1/clinician/profile');
      assert.deepEqual([r.status, r.body.error], [503, 'care_vouchers_disabled']);
    } finally { await new Promise((resolve) => closed.server.close(resolve)); }
    const noGate = await makeServer({ careScreeningGate: null });
    try {
      const r = await jsonCall(noGate.base, 'POST', '/v1/clinician/blocks/' + '6f0c7a52-56c1-4f8e-9a2e-0d6f1c3b4a59' + '/redemptions', { body: { vouchers: [] }, headers: { 'x-verichar-account-session': clinicianFull.token } });
      assert.equal(r.status, 400, 'bad input is refused before anything else');
    } finally { await new Promise((resolve) => noGate.server.close(resolve)); }
  });

  it('layer 1 / 3: PHI keys (any depth, any spelling, query string), uploads, photos, multipart and GPS are refused with 400 / 415', async () => {
    const put = (body, o = {}) => call('PUT', '/v1/clinician/profile' + (o.qs || ''), asClinician({ body, ...o }));
    for (const [body, code] of [
      [{ ...profileBody(), patientName: 'x' }, 'phi_field_forbidden'],
      [{ ...profileBody(), certifications: { noRelatedParty: true, noOtherPayerBilling: true, 'Date-Of-Birth': '2010-01-01' } }, 'phi_field_forbidden'],
      [{ ...profileBody(), taxonomyCodes: [{ diagnosis: 'x' }] }, 'phi_field_forbidden'],
      [{ ...profileBody(), latitude: 30.2 }, 'phi_field_forbidden'],
      [{ ...profileBody(), photo: 'AAAA' }, 'phi_field_forbidden'],
      [{ ...profileBody(), attachment: 'AAAA' }, 'upload_field_forbidden'],
      [{ ...profileBody(), exif: {} }, 'upload_field_forbidden'],
    ]) {
      const r = await put(body);
      assert.deepEqual([r.status, r.body.error], [400, code], JSON.stringify(body));
      assert.doesNotMatch(JSON.stringify(r.body), /2010-01-01|AAAA/, 'values are never echoed');
    }
    const q = await call('GET', '/v1/clinician/profile?dob=2010-01-01', asClinician());
    assert.deepEqual([q.status, q.body.error, q.body.paths], [400, 'phi_field_forbidden', ['?dob']]);
    const multipart = await call('PUT', '/v1/clinician/profile', asClinician({ body: '--x\r\nContent-Disposition: form-data; name="file"\r\n\r\nAAAA\r\n--x--', headers: { 'content-type': 'multipart/form-data; boundary=x' } }));
    assert.deepEqual([multipart.status, multipart.body.error], [415, 'uploads_forbidden']);
    const image = await call('POST', '/v1/care/blocks', asCharity({ body: 'AAAA', headers: { 'content-type': 'image/jpeg' } }));
    assert.deepEqual([image.status, image.body.error], [415, 'uploads_forbidden']);
    const dated = await put(profileBody({ displayName: 'Seen 03/14/2026' }));
    assert.deepEqual([dated.status, dated.body.error], [400, 'phi_value_forbidden']);
  });

  it('clinician accounts are gated: no session, a half session, or another role is refused', async () => {
    assert.equal((await call('GET', '/v1/clinician/profile')).body.error, 'account_security_required');
    assert.equal((await call('GET', '/v1/clinician/profile', { account: charityFull.token })).body.error, 'account_mismatch');
    const r = await call('GET', '/v1/clinician/profile', asClinician());
    assert.deepEqual([r.status, r.body.profile], [200, null]);
  });

  it('onboards a clinician: profile (legal name sealed, bank_offramp default), CMS NPPES v2.1, and a primary-source license', async () => {
    clock += 6 * 60_000; // the TOTP step-up from sign-in is now stale
    const stale = await call('PUT', '/v1/clinician/profile', asClinician({ body: profileBody() }));
    assert.deepEqual([stale.status, stale.body.error], [403, 'step_up_required']);
    await stepUp(clinicianFull);
    assert.equal((await call('PUT', '/v1/clinician/profile', asClinician({ body: profileBody({ npi: '1234567890' }) }))).body.error, 'invalid_npi');
    assert.equal((await call('PUT', '/v1/clinician/profile', asClinician({ body: profileBody({ certifications: { noRelatedParty: true, noOtherPayerBilling: false } }) }))).body.error, 'certification_required');
    const p = await call('PUT', '/v1/clinician/profile', asClinician({ body: profileBody() }));
    assert.equal(p.status, 201, JSON.stringify(p.body));
    assert.deepEqual([p.body.profile.payeeAddress, p.body.profile.preferredPayoutMethod, p.body.profile.legalNameOnFile], [clinician.classicAddress, 'bank_offramp', true]);
    assert.doesNotMatch(JSON.stringify(p.body), /Lovelace/, 'the legal name is never returned');
    clinicianId = p.body.profile.id;
    const stored = await backend.careStore.getClinician(clinicianId);
    assert.doesNotMatch(JSON.stringify(stored), /Lovelace/, 'the legal name is stored sealed (AES-256-GCM)');

    const v = await call('POST', '/v1/clinician/npi/verify', asClinician({ body: {} }));
    assert.equal(v.status, 200, JSON.stringify(v.body));
    assert.deepEqual(v.body.nppes.taxonomyCodes, ['1223P0221X']);

    const lic = (o = {}) => ({ state: 'TX', profession: 'dds_dmd', licenseNumber: 'D-12345', status: 'active', expiresOn: '2027-12-31', sourceUrl: 'https://tsbde.texas.gov/verify', evidenceSha256: sha('board page'), ...o });
    assert.equal((await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/licenses', { body: lic() })).status, 401);
    assert.equal((await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/licenses', { body: lic({ sourceUrl: 'http://x.test' }), headers: reviewer })).body.error, 'invalid_source_url');
    const l = await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/licenses', { body: lic(), headers: reviewer });
    assert.equal(l.status, 201, JSON.stringify(l.body));
    const view = await call('GET', '/v1/reviewer/clinicians/' + clinicianId, { headers: reviewer });
    assert.equal(view.body.screening.nppes.outcome, 'clear');
    assert.doesNotMatch(JSON.stringify(view.body), /D-12345/, 'license numbers stay sealed');
  });

  it('BL-3: CARE_VOUCHERS_TESTNET alone cannot create a dental block or enable the dental category; every other category is unaffected', async () => {
    const clinicalOnly = await makeServer({ careEnv: { CARE_VOUCHERS_TESTNET: 'enabled' } });
    const dentalOnly = await makeServer({ careEnv: { VERICARE_DENTAL_TESTNET: 'enabled' } });
    try {
      const cfg = await jsonCall(clinicalOnly.base, 'GET', '/v1/care/config');
      assert.deepEqual([cfg.status, cfg.body.open], [200, true]);
      assert.deepEqual(Object.fromEntries(cfg.body.categories.map((c) => [c.code, c.enabled])), {
        pediatric_dental_exam: false, vision_screening_exam: true, eyeglasses_pair: true, primary_care_visit: true, nutrition_consult: true, behavioral_health_session: false,
      });
      const full = await call('GET', '/v1/care/config');
      assert.equal(full.body.categories.find((c) => c.code === 'pediatric_dental_exam').enabled, true, 'both flags: dental enabled');
      const ids = await call('POST', '/v1/care/voucher-ids', asCharity({ body: { count: 3 } }));
      assert.equal(ids.status, 201, JSON.stringify(ids.body));
      const codes = ids.body.voucherIds.map(() => care.newVoucherCode());
      const vouchers = ids.body.voucherIds.map((voucherId, i) => ({ voucherId, commitment: care.commitmentFor(voucherId, codes[i]) }));
      const body = (serviceCategory) => ({ clinicianId, serviceCategory, serviceState: 'TX', unitPriceXrp: '10', capUsdCentsPerVoucher: 15000, listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 30, vouchers, issuedAt: ids.body.issuedAt, idsToken: ids.body.idsToken });
      const headers = { 'x-verichar-account-session': charityFull.token };
      const dental = await jsonCall(clinicalOnly.base, 'POST', '/v1/care/blocks', { body: body('pediatric_dental_exam'), token: walletToken, headers });
      assert.deepEqual([dental.status, dental.body.error], [503, 'dental_care_disabled'], 'the Clinical door alone must not create a dental block');
      const vision = await jsonCall(clinicalOnly.base, 'POST', '/v1/care/blocks', { body: body('vision_screening_exam'), token: walletToken, headers });
      assert.notEqual(vision.body.error, 'dental_care_disabled', 'a non-dental category never meets the dental door');
      const closed = await jsonCall(dentalOnly.base, 'GET', '/v1/care/config');
      assert.deepEqual([closed.status, closed.body.open, closed.body.closedReason], [200, false, 'care_vouchers_disabled'], 'the dental flag alone does not open the care-voucher routes');
      assert.deepEqual(closed.body.categories.filter((c) => c.enabled).map((c) => c.code), [], 'no category is enabled while the care-voucher door is closed');
      const dentalRoute = await jsonCall(dentalOnly.base, 'POST', '/v1/care/blocks', { body: body('pediatric_dental_exam'), token: walletToken, headers });
      assert.deepEqual([dentalRoute.status, dentalRoute.body.error], [503, 'care_vouchers_disabled']);
    } finally {
      await new Promise((resolve) => clinicalOnly.server.close(resolve));
      await new Promise((resolve) => dentalOnly.server.close(resolve));
    }
  });

  it('charity block: server-made UUIDv4 ids, browser commitments only, fixed public text, closed categories, ceilings, related party', async () => {
    const closedCat = await newBlock({ category: 'behavioral_health_session', cap: 10000 });
    assert.deepEqual([closedCat.r.status, closedCat.r.body.error], [403, 'care_category_closed']);
    const tooHigh = await newBlock({ cap: 30001 });
    assert.equal(tooHigh.r.body.error, 'cap_above_category_ceiling');
    const ids = await call('POST', '/v1/care/voucher-ids', asCharity({ body: { count: 11 } }));
    assert.equal(ids.body.error, 'invalid_voucher_count');
    const forged = await call('POST', '/v1/care/voucher-ids', asCharity({ body: { count: 2 } }));
    const forgedBody = {
      clinicianId, serviceCategory: 'pediatric_dental_exam', serviceState: 'TX', unitPriceXrp: '10', capUsdCentsPerVoucher: 100,
      listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 30,
      vouchers: forged.body.voucherIds.map((voucherId) => ({ voucherId, commitment: sha(voucherId) })), issuedAt: forged.body.issuedAt, idsToken: 'A'.repeat(43),
    };
    assert.equal((await call('POST', '/v1/care/blocks', asCharity({ body: forgedBody }))).body.error, 'voucher_ids_invalid');
    assert.equal((await call('POST', '/v1/care/blocks', { token: walletToken, body: forgedBody })).body.error, 'account_security_required', 'charity block creation needs the full account session');

    // No care screening gate configured: fail closed (503) before anything is created.
    const noGate = await makeServer({ careScreeningGate: null });
    try {
      const ids2 = await call('POST', '/v1/care/voucher-ids', asCharity({ body: { count: 1 } }));
      const body = { ...forgedBody, vouchers: [{ voucherId: ids2.body.voucherIds[0], commitment: sha('c' + ids2.body.voucherIds[0]) }], issuedAt: ids2.body.issuedAt, idsToken: ids2.body.idsToken };
      const r0 = await jsonCall(noGate.base, 'POST', '/v1/care/blocks', { body, token: walletToken, headers: { 'x-verichar-account-session': charityFull.token } });
      assert.deepEqual([r0.status, r0.body.error], [503, 'screening_unavailable']);
    } finally { await new Promise((resolve) => noGate.server.close(resolve)); }

    const { r } = await newBlock();
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const b = r.body.block;
    assert.deepEqual([b.vouchers, b.redeemed, b.category.code, b.clinician.payeeAddress], [3, 0, 'pediatric_dental_exam', clinician.classicAddress]);
    assert.equal(b.need.item, 'Care voucher: pediatric dental exam');
    assert.match(b.need.description, /No patient information is collected by VeriChar/);
    assert.equal(b.need.vendor.address, clinician.classicAddress);
    assert.ok(Number.isInteger(b.need.destinationTag), 'each block has its own gift tag');
    const pub = (await call('GET', '/v1/public/needs')).body.needs.find((n) => n.id === b.needId);
    assert.equal(pub.item, 'Care voucher: pediatric dental exam');
    const edit = await call('PUT', '/v1/charity/needs/' + b.needId, { token: walletToken, body: { item: 'x' } });
    assert.deepEqual([edit.status, edit.body.error], [409, 'care_block_immutable']);
  });

  it('end to end: donor escrow (hybrid PQ keys) -> single-use redemptions -> signed attestation -> fresh step-up confirm -> charity half -> automatic EscrowFinish', async () => {
    const { r, codes, ids } = await newBlock({ count: 2 });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const need = r.body.block.need;
    // Care blocks need hybrid ML-KEM-768 release keys.
    const classic = await kitLib.generatePartyKeyPair();
    const weak = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', { body: keyBody(need.id, 'vendor', classic, clinician) });
    assert.deepEqual([weak.status, weak.body.error], [400, 'release_key_not_post_quantum']);
    // A related party (the charity's own wallet) cannot fund its block.
    for (const [role, pair, wallet] of [['vendor', vendorKey, clinician], ['charity', charityKey, charity]]) {
      assert.equal((await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', { body: keyBody(need.id, role, pair, wallet) })).status, 201);
    }
    const kit0 = await kitLib.createReleaseKit({ need: { id: need.id, vendorAddress: need.vendor.address, destinationTag: need.destinationTag, totalDrops: need.totalDrops }, keys: hybridKeys() });
    const related = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', account: charity.classicAddress, condition: kit0.condition, sealedEnvelope: kit0.sealedEnvelope, oracleShares: kit0.oracleShares } });
    assert.deepEqual([related.status, related.body.error], [403, 'related_party_gift']);

    const redeemUrl = '/v1/clinician/blocks/' + need.id + '/redemptions';
    const early = await call('POST', redeemUrl, asClinician({ body: { vouchers: [{ voucherId: ids[0], code: codes[0] }] } }));
    assert.deepEqual([early.status, early.body.error], [409, 'block_not_funded']);

    const kit = await kitLib.createReleaseKit({ need: { id: need.id, vendorAddress: need.vendor.address, destinationTag: need.destinationTag, totalDrops: need.totalDrops }, keys: hybridKeys() });
    const g = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', account: donor.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(g.status, 201, JSON.stringify(g.body));
    const tx = g.body.unsignedTx;
    assert.deepEqual([tx.TransactionType, tx.Account, tx.Destination, tx.DestinationTag, tx.Condition], ['EscrowCreate', donor.classicAddress, clinician.classicAddress, need.destinationTag, kit.condition]);
    assert.equal(tx.CancelAfter, xrpl.unixTimeToRippleTime(clock) + 30 * 86400, 'its own refund date');
    assert.deepEqual(readNeedMemo(tx.Memos), { needId: need.id }, 'on-ledger memo: the need UUID only');
    const landed = landOnLedger(tx);
    const linked = await call('POST', '/v1/donor/gifts/' + g.body.gift.id + '/finish', { body: { txHash: landed.hash, requestSecret: g.body.requestSecret } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const condition = kit.condition;
    const kitUrl = '/v1/custody/release-kits/' + condition;

    // The goods paths are closed for care.
    const goods = await call('POST', '/v1/deliveries/escrows/' + linked.body.gift.escrowId + '/proofs', { body: { evidence: [] } });
    assert.deepEqual([goods.status, goods.body.error], [409, 'care_uses_clinician_attestation']);
    const ship = await call('POST', '/v1/vendor/shipments/' + linked.body.gift.escrowId, { body: { carrier: 'ups', trackingNumber: '1Z999AA10123456784' } });
    assert.deepEqual([ship.status, ship.body.error], [409, 'care_shipping_forbidden']);

    // Redemptions: id + code only, single use, a wrong code is refused, the code is never echoed.
    const bad = await call('POST', redeemUrl, asClinician({ body: { vouchers: [{ voucherId: ids[0], code: care.newVoucherCode() }] } }));
    assert.deepEqual(bad.body.results, [{ voucherId: ids[0], outcome: 'invalid_code' }]);
    const one = await call('POST', redeemUrl, asClinician({ body: { vouchers: [{ voucherId: ids[0], code: codes[0].toUpperCase().replace(/(.{8})/g, '$1-').slice(0, -1) }] } }));
    assert.deepEqual([one.status, one.body.results[0].outcome, one.body.redeemed, one.body.of], [200, 'redeemed', 1, 2]);
    assert.doesNotMatch(JSON.stringify(one.body), new RegExp(codes[0], 'i'));
    const again = await call('POST', redeemUrl, asClinician({ body: { vouchers: [{ voucherId: ids[0], code: codes[0] }] } }));
    assert.equal(again.body.results[0].outcome, 'already_redeemed');
    const v0 = await backend.careStore.getVoucher(ids[0]);
    assert.deepEqual([v0.status, v0.redeemedWeek], ['redeemed', '2026-12-07'], 'week granularity only (a Monday)');

    const attestUrl = '/v1/clinician/blocks/' + need.id + '/attestation';
    const certs = { certifications: { noOtherPayerBilling: true, noRelatedParty: true, noPatientInformation: true } };
    clock += 6 * 60_000;
    assert.equal((await call('POST', attestUrl, asClinician({ body: certs }))).body.error, 'step_up_required');
    await stepUp(clinicianFull);
    const outstanding = await call('POST', attestUrl, asClinician({ body: certs }));
    assert.deepEqual([outstanding.status, outstanding.body.error, outstanding.body.redeemed], [409, 'vouchers_outstanding', 1]);
    assert.equal((await call('POST', redeemUrl, asClinician({ body: { vouchers: [{ voucherId: ids[1], code: codes[1] }] } }))).body.redeemed, 2);
    const noCert = await call('POST', attestUrl, asClinician({ body: { certifications: { ...certs.certifications, noOtherPayerBilling: false } } }));
    assert.equal(noCert.body.error, 'certification_required', 'the no-double-billing certification is mandatory');
    const a = await call('POST', attestUrl, asClinician({ body: certs }));
    assert.equal(a.status, 201, JSON.stringify(a.body));
    assert.match(a.body.attestation.text, /^VeriChar care completion attestation v1\n/);
    assert.match(a.body.attestation.text, /certify: No part of these services has been or will be billed to Medicare/);
    assert.match(a.body.attestation.text, /attested_week: 2026-W50/);
    assert.equal(a.body.attestation.sha256, sha(a.body.attestation.text));
    assert.deepEqual(a.body.bundle.evidence_hashes, [{ kind: 'other', sha256: a.body.attestation.sha256 }], 'the only evidence is the attestation hash');
    assert.equal(a.body.bundle.delivered_at, '2026-12-07T00:00:00.000Z', 'week granularity');
    assert.equal((await call('POST', attestUrl, asClinician({ body: certs }))).body.error, 'attestation_exists');

    // A reload mid-window: the same live attestation comes back from the server (own block only, no vouchers).
    const restored = await call('GET', attestUrl, asClinician());
    assert.equal(restored.status, 200, JSON.stringify(restored.body));
    assert.deepEqual(
      [restored.body.attestation.id, restored.body.attestation.status, restored.body.attestation.text, restored.body.attestation.signingExpiresAt, restored.body.signMessageHex, restored.body.signer],
      [a.body.attestation.id, 'awaiting_signature', a.body.attestation.text, a.body.attestation.signingExpiresAt, a.body.signMessageHex, clinician.classicAddress]
    );
    assert.deepEqual(restored.body.bundle, a.body.bundle);
    assert.doesNotMatch(JSON.stringify(restored.body), new RegExp(ids[0] + '|' + ids[1] + '|' + codes[0] + '|redeemedWeek|commitment', 'i'));
    assert.equal((await call('GET', '/v1/clinician/blocks/' + randomUUID() + '/attestation', asClinician())).body.error, 'care_block_not_found');
    assert.equal((await call('GET', attestUrl)).body.error, 'account_security_required');
    assert.equal((await call('GET', attestUrl, asCharity())).body.error, 'account_mismatch');

    const finishUrl = '/v1/clinician/attestations/' + a.body.attestation.id + '/finish';
    const wrong = vv.signPodBundleAsVendor({ ...a.body.bundle }, clinician);
    assert.equal((await call('POST', finishUrl, asClinician({ body: { signature: { ...wrong, signature: (wrong.signature.slice(0, 2) === '00' ? '01' : '00') + wrong.signature.slice(2) } } }))).body.error, 'bad_signature');
    // The zero-custody CLI helper (npm run care:sign) signs what the page restored; the server accepts it.
    const helper = signCareMessage(restored.body.signMessageHex, clinician.seed);
    const vendorSig = { public_key: helper.public_key, signature: helper.signature };
    assert.deepEqual(vendorSig, vv.signPodBundleAsVendor(a.body.bundle, clinician), 'same signature as the reference signer');
    const otherSigner = xrpl.Wallet.generate();
    const wrongSigner = await call('POST', finishUrl, asClinician({ body: { signature: { ...vendorSig, public_key: otherSigner.publicKey.toUpperCase() } } }));
    assert.deepEqual([wrongSigner.status, wrongSigner.body], [403, { error: 'wrong_wallet' }]);
    const f = await call('POST', finishUrl, asClinician({ body: { signature: vendorSig } }));
    assert.equal(f.status, 200, JSON.stringify(f.body));
    const afterFinish = await call('GET', attestUrl, asClinician());
    assert.deepEqual([afterFinish.body.attestation.status, afterFinish.body.signMessageHex], ['pending', undefined], 'nothing left to sign once the signature is in');
    const payoutsMid = await call('GET', '/v1/clinician/payouts', asClinician());
    assert.equal(payoutsMid.status, 200, JSON.stringify(payoutsMid.body));
    const midRow = payoutsMid.body.settlements.find((s) => s.needId === need.id);
    assert.deepEqual([midRow.status, midRow.escrowStatus, midRow.currency, midRow.finishTxHash, midRow.week, midRow.rail], ['awaiting_charity_confirmation', 'funded', 'XRP', null, '2026-W50', 'bank_offramp']);
    assert.equal(Number(midRow.amountXrp), Number(xrpl.dropsToXrp(midRow.amountDrops)));
    assert.equal(BigInt(Math.round(Number(midRow.amountXrp) * 1e6)), BigInt(midRow.amountDrops));
    assert.equal(midRow.createTxHash, landed.hash);
    assert.doesNotMatch(JSON.stringify(payoutsMid.body), new RegExp(ids[0] + '|' + ids[1] + '|' + codes[0] + '|voucher|commitment|redeemedWeek|Lovelace', 'i'), 'settlements carry no voucher or patient data');
    assert.equal((await call('GET', kitUrl)).body.release.state, 'waiting_for_charity_confirmation');

    // The charity sees k/k redeemed and the countersignature text; never voucher ids or weeks.
    const view = await call('GET', '/v1/care/blocks/' + need.id, asCharity());
    assert.equal(view.status, 200, JSON.stringify(view.body));
    assert.deepEqual([view.body.block.redeemed, view.body.block.vouchers, view.body.block.completion.status], [2, 2, 'pending']);
    assert.doesNotMatch(JSON.stringify(view.body), new RegExp(ids[0] + '|' + ids[1] + '|2026-W50|2026-12-07'));
    assert.equal(view.body.block.completion.countersignMessage, vv.podCountersignMessage(a.body.bundle, vendorSig));

    // Confirm = slide + device unlock + passcode / 2-step: a FRESH step-up, always.
    const countersig = vv.countersignPodBundle(a.body.bundle, vendorSig, charity);
    clock += 6 * 60_000;
    walletToken = await newWalletSession();
    const notFresh = await call('POST', '/v1/care/blocks/' + need.id + '/decision', asCharity({ body: { decision: 'confirm', signature: countersig } }));
    assert.deepEqual([notFresh.status, notFresh.body.error], [403, 'step_up_required']);
    const proofId = (await backend.careStore.getAttestation(view.body.block.completion.id)).proofId;
    const goodsDecision = await call('POST', '/v1/charity/deliveries/' + proofId + '/decision', { token: walletToken, body: { decision: 'confirm' } });
    assert.deepEqual([goodsDecision.status, goodsDecision.body.error], [409, 'care_uses_care_confirmation'], 'the goods confirmation path is closed for care');
    await stepUp(charityFull);
    {
      const store = backend.deliveryStore;
      const original = store.getProof;
      store.getProof = async function (...args) {
        const value = await original.apply(this, args);
        return value ? { ...value, receiverAddress: donor.classicAddress } : value;
      };
      try {
        const mismatch = await call('POST', '/v1/care/blocks/' + need.id + '/decision', asCharity({ body: { decision: 'confirm', signature: countersig } }));
        assert.deepEqual([mismatch.status, mismatch.body], [403, { error: 'wrong_wallet' }]);
      } finally {
        store.getProof = original;
      }
    }
    const conf = await call('POST', '/v1/care/blocks/' + need.id + '/decision', asCharity({ body: { decision: 'confirm', signature: countersig } }));
    assert.equal(conf.status, 200, JSON.stringify(conf.body));
    assert.equal(conf.body.block.completion.status, 'confirmed');
    assert.equal((await call('GET', kitUrl)).body.release.state, 'waiting_for_charity_half');

    // The charity re-locks its half to the clinician key; the clinician's engine releases.
    const half = await charityHalfBody({ kit: (await call('GET', kitUrl)).body, vendorKey: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charityPrivateKeyJwk: charityKey.privateKeyJwk, wallet: charity });
    const posted = await call('POST', kitUrl + '/charity-half', { body: half.body });
    assert.deepEqual([posted.status, posted.body.release && posted.body.release.state], [201, 'ready'], JSON.stringify(posted.body));
    const fakeClient = createFakeXrplClient(ledger, { closeTime: () => xrpl.unixTimeToRippleTime(clock) });
    const engine = createReleaseEngine({ api: createHttpApi(base, undefined, { accountSession: clinicianFull.token }), client: fakeClient, wallet: clinician, vendorPrivateKeyJwk: vendorKey.privateKeyJwk });
    const res = (await engine.runOnce()).find((x) => x.condition === condition);
    assert.equal(res && res.outcome, 'released', JSON.stringify(res));
    const finished = fakeClient.submitted.at(-1);
    assert.deepEqual([finished.TransactionType, finished.Account, finished.Owner, finished.OfferSequence], ['EscrowFinish', clinician.classicAddress, donor.classicAddress, landed.sequence]);
    assert.ok(validateFulfillment(finished.Fulfillment, condition));
    const memoText = JSON.stringify(finished.Memos);
    for (const leak of ['pediatric', 'dental', NPI_OK, 'Lovelace', ids[0], '2026-W50']) assert.ok(!memoText.includes(leak) && !memoText.includes(Buffer.from(leak).toString('hex').toUpperCase()), 'memo leaks ' + leak);
    assert.equal((await call('GET', kitUrl)).body.release.state, 'released');
    const payoutsEnd = await call('GET', '/v1/clinician/payouts', asClinician());
    const endRow = payoutsEnd.body.settlements.find((s) => s.needId === need.id);
    assert.ok(['release_pending', 'released'].includes(endRow.status), endRow.status);
  });

  it('screening fails closed: LEIE NPI hit, LEIE name match (until a reviewer clears it), OFAC name review, stale data, missing NPPES, expired license', async () => {
    lastLogin = 0;
    await freshSessions();
    const { r } = await newBlock({ count: 1 });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const needId = r.body.block.needId;
    const redeem = async () => { await freshSessions(); return call('POST', '/v1/clinician/blocks/' + needId + '/redemptions', asClinician({ body: { vouchers: [{ voucherId: '0b7a4f3e-6d0c-4a5b-9e1f-2c3d4e5f6a7b', code: care.newVoucherCode() }] } })); };
    await fundBlock(r.body.block.need);
    assert.equal((await redeem()).status, 200, 'baseline: the gate is clear');

    sources.fresh = false;
    const stale = await redeem();
    assert.deepEqual([stale.status, stale.body.error], [503, 'screening_stale']);
    sources.fresh = true;
    sources.ofacNameHits.add('Ada Lovelace');
    const ofac = await redeem();
    assert.deepEqual([ofac.status, ofac.body.error, ofac.body.list], [403, 'clinician_screening_review', 'ofac_sdn']);
    sources.ofacNameHits.clear();

    const c = await backend.careStore.getClinician(clinicianId);
    await backend.careStore.saveClinician({ ...c, npi: NPI_EXCLUDED });
    const hit = await redeem();
    assert.deepEqual([hit.status, hit.body.error, hit.body.list], [403, 'clinician_screening_hit', 'leie']);
    await backend.careStore.saveClinician({ ...c, npi: NPI_OK });

    // A LEIE name + state match blocks until a reviewer clears it for THIS LEIE file.
    const sealed = await backend.careStore.getClinician(clinicianId);
    const { sealSecret } = require('../../src/accountSecurity');
    const { deriveClinicianDataKey } = require('../../src/careScreening');
    const key = deriveClinicianDataKey(Buffer.from(DATA_KEY, 'hex'));
    await backend.careStore.saveClinician({ ...sealed, legalNameEnc: sealSecret(key, 'Charles Babbage', 'clinician:' + sealed.accountId + ':legal_name') });
    const review = await redeem();
    assert.deepEqual([review.status, review.body.error, review.body.list], [403, 'clinician_screening_review', 'leie']);
    const cleared = await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/leie-review', { body: { outcome: 'clear', leieSyncId: LEIE_SYNC_1 }, headers: reviewer });
    assert.equal(cleared.status, 201, JSON.stringify(cleared.body));
    nppes.set(NPI_OK, nppesRecord(NPI_OK, { first: 'Charles', last: 'Babbage' }));
    clock += 25 * 3600_000; // NPPES result older than 24 h: re-queried live
    assert.equal((await redeem()).status, 200, 'cleared for this LEIE file');
    await backend.careStore.saveClinician({ ...sealed });
    nppes.set(NPI_OK, nppesRecord(NPI_OK, { first: 'Ada', last: 'Lovelace' }));
    clock += 25 * 3600_000;

    nppes.delete(NPI_OK);
    const down = await redeem();
    assert.deepEqual([down.status, down.body.error, down.body.datasets], [503, 'screening_unavailable', ['nppes']]);
    nppes.set(NPI_OK, nppesRecord(NPI_OK, { first: 'Ada', last: 'Lovelace', status: 'D' }));
    clock += 25 * 3600_000;
    const inactive = await redeem();
    assert.deepEqual([inactive.status, inactive.body.error, inactive.body.reason], [403, 'clinician_npi_inactive', 'npi_inactive']);
    nppes.set(NPI_OK, nppesRecord(NPI_OK, { first: 'Ada', last: 'Lovelace' }));
    clock += 25 * 3600_000;

    const lic = { state: 'TX', profession: 'dds_dmd', licenseNumber: 'D-12345', status: 'expired', expiresOn: '2026-01-31', sourceUrl: 'https://tsbde.texas.gov/verify', evidenceSha256: sha('board page 2') };
    assert.equal((await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/licenses', { body: lic, headers: reviewer })).status, 201);
    const expired = await redeem();
    assert.deepEqual([expired.status, expired.body.error], [403, 'clinician_license_expired']);
    const back = await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/licenses', { body: { ...lic, status: 'active', expiresOn: '2028-12-31' }, headers: reviewer });
    assert.equal(back.status, 201);
    clock += 91 * DAY;
    const oldLeie = await redeem();
    assert.deepEqual([oldLeie.status, oldLeie.body.error, oldLeie.body.datasets], [503, 'screening_stale', ['leie']], 'LEIE file older than 45 days');
    leieIndex = createMemoryLeieIndex(parseLeieCsv(LEIE_HEADER.join(',') + '\nA,B,,,,,,0000000000,,,,TX,,,,,,'), { fetchedAtMs: clock, syncId: LEIE_SYNC_2 });
    const oldLicense = await redeem();
    assert.deepEqual([oldLicense.status, oldLicense.body.error], [503, 'screening_stale'], 'primary-source license check older than 90 days');
  });

  it('a charity dispute pauses the gift (closed care reasons only); nothing is released', async () => {
    clock = Date.UTC(2027, 3, 7, 15, 0, 0);
    // Fresh evidence after the clock jump.
    leieIndex = createMemoryLeieIndex(parseLeieCsv(LEIE_HEADER.join(',') + '\nA,B,,,,,,0000000000,,,,TX,,,,,,'), { fetchedAtMs: clock, syncId: LEIE_SYNC_2 });
    assert.equal((await call('POST', '/v1/reviewer/clinicians/' + clinicianId + '/licenses', { body: { state: 'TX', profession: 'dds_dmd', licenseNumber: 'D-12345', status: 'active', expiresOn: '2028-12-31', sourceUrl: 'https://tsbde.texas.gov/verify', evidenceSha256: sha('board page 3') }, headers: reviewer })).status, 201);
    lastLogin = 0;
    await freshSessions();
    const { r, codes, ids } = await newBlock({ count: 1 });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const need = r.body.block.need;
    const funded = await fundBlock(need);
    assert.equal((await call('POST', '/v1/clinician/blocks/' + need.id + '/redemptions', asClinician({ body: { vouchers: [{ voucherId: ids[0], code: codes[0] }] } }))).body.redeemed, 1);
    const a = await call('POST', '/v1/clinician/blocks/' + need.id + '/attestation', asClinician({ body: { certifications: { noOtherPayerBilling: true, noRelatedParty: true, noPatientInformation: true } } }));
    assert.equal(a.status, 201, JSON.stringify(a.body));
    const f = await call('POST', '/v1/clinician/attestations/' + a.body.attestation.id + '/finish', asClinician({ body: { signature: vv.signPodBundleAsVendor(a.body.bundle, clinician) } }));
    assert.equal(f.status, 200, JSON.stringify(f.body));
    const bad = await call('POST', '/v1/care/blocks/' + need.id + '/decision', asCharity({ body: { decision: 'dispute', reason: 'other' } }));
    assert.equal(bad.body.error, 'invalid_reason');
    const free = await call('POST', '/v1/care/blocks/' + need.id + '/decision', asCharity({ body: { decision: 'dispute', reason: 'wrong_clinician', note: 'x' } }));
    assert.deepEqual([free.status, free.body.error], [400, 'phi_field_forbidden'], 'no free text');
    const d = await call('POST', '/v1/care/blocks/' + need.id + '/decision', asCharity({ body: { decision: 'dispute', reason: 'wrong_clinician' } }));
    assert.equal(d.status, 200, JSON.stringify(d.body));
    assert.deepEqual([d.body.block.completion.status, d.body.block.completion.disputeReason], ['disputed', 'wrong_clinician']);
    assert.equal((await call('GET', '/v1/custody/release-kits/' + funded.kit.condition)).body.release.state, 'disputed');
  });

  it('clinician lists its blocks without beneficiary data', async () => {
    await freshSessions();
    const r = await call('GET', '/v1/clinician/blocks', asClinician());
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.blocks.length >= 3);
    assert.doesNotMatch(JSON.stringify(r.body), /voucherId|redeemedWeek|commitment/);
  });

  it('payout preference changes only the rail: legal name stays sealed and untouched, fresh step-up, exact fields, no PHI', async () => {
    await freshSessions();
    clock += 6 * 60_000;
    const url = '/v1/clinician/payout-preference';
    const before = await backend.careStore.getClinician(clinicianId);
    const stale = await call('PATCH', url, asClinician({ body: { preferredPayoutMethod: 'paypal' } }));
    assert.deepEqual([stale.status, stale.body.error], [403, 'step_up_required']);
    await stepUp(clinicianFull);
    assert.equal((await call('GET', url, asClinician())).status, 405);
    assert.equal((await call('PATCH', url, asClinician({ body: { preferredPayoutMethod: 'cash' } }))).body.error, 'invalid_payout_method');
    assert.equal((await call('PATCH', url, asClinician({ body: { preferredPayoutMethod: 'paypal', legalName: 'Someone Else' } }))).body.error, 'unknown_field');
    assert.equal((await call('PATCH', url, asClinician({ body: { preferredPayoutMethod: 'paypal', patientName: 'x' } }))).status, 400);
    assert.equal((await call('PATCH', url, asClinician({ body: {} }))).body.error, 'missing_field');
    const ok = await call('PATCH', url, asClinician({ body: { preferredPayoutMethod: 'xrp_wallet' } }));
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.deepEqual([ok.body.profile.preferredPayoutMethod, ok.body.profile.legalNameOnFile], ['xrp_wallet', true]);
    assert.doesNotMatch(JSON.stringify(ok.body), /Lovelace/);
    const after = await backend.careStore.getClinician(clinicianId);
    assert.deepEqual(after.legalNameEnc, before.legalNameEnc, 'the sealed legal name is exactly as it was');
    assert.deepEqual([after.npi, after.payeeAddress, after.practiceState], [before.npi, before.payeeAddress, before.practiceState]);
    const list = await call('GET', '/v1/clinician/payouts', asClinician());
    assert.equal(list.body.preferredPayoutMethod, 'xrp_wallet');
    assert.ok(list.body.settlements.length >= 1 && list.body.settlements.every((s) => s.rail === 'xrp_wallet'));
    assert.deepEqual([list.body.payeeAddress, typeof list.body.totals.releasedXrp], [clinician.classicAddress, 'string']);
    assert.equal((await call('PATCH', url, asClinician({ body: { preferredPayoutMethod: 'bank_offramp' } }))).status, 200);
    assert.equal((await call('GET', '/v1/clinician/payouts')).body.error, 'account_security_required');
    assert.equal((await call('GET', '/v1/clinician/payouts', asCharity())).body.error, 'account_mismatch');
  });

  it('one clinician can never reach another clinician\'s block, attestation or settlements (cross-clinician 404s)', async () => {
    await freshSessions();
    const other = xrpl.Wallet.generate();
    const otherFull = await fullSession(base, 'clinician', other, () => clock);
    await stepUp(otherFull);
    const asOther = (o = {}) => ({ account: otherFull.token, ...o });
    const prof = await call('PUT', '/v1/clinician/profile', asOther({ body: profileBody({ npi: npiFrom('144444444'), displayName: 'Other Eye Clinic', legalName: 'Grace Hopper' }) }));
    assert.equal(prof.status, 201, JSON.stringify(prof.body));

    // A's block that has a (finished) attestation, as the first clinician sees it.
    const mine = await call('GET', '/v1/clinician/blocks', asClinician());
    let target = null;
    for (const b of mine.body.blocks) {
      const live = await backend.careStore.getLiveAttestation(b.needId);
      if (live) { target = { needId: b.needId, att: live }; break; }
    }
    assert.ok(target, 'the end-to-end block has an attestation');
    const { needId, att } = target;
    assert.equal((await call('GET', '/v1/clinician/blocks/' + needId + '/attestation', asClinician())).status, 200);

    const redemption = await call('POST', '/v1/clinician/blocks/' + needId + '/redemptions', asOther({ body: { vouchers: [{ voucherId: randomUUID(), code: care.newVoucherCode() }] } }));
    assert.deepEqual([redemption.status, redemption.body.error], [404, 'care_block_not_found']);
    const certs = { certifications: { noOtherPayerBilling: true, noRelatedParty: true, noPatientInformation: true } };
    const getAtt = await call('GET', '/v1/clinician/blocks/' + needId + '/attestation', asOther());
    assert.deepEqual([getAtt.status, getAtt.body.error], [404, 'care_block_not_found']);
    const postAtt = await call('POST', '/v1/clinician/blocks/' + needId + '/attestation', asOther({ body: certs }));
    assert.deepEqual([postAtt.status, postAtt.body.error], [404, 'care_block_not_found']);
    // The helper itself refuses to sign A's attestation with the other clinician's key.
    assert.throws(() => signCareMessage(vv.podBundleMessage(att.bundle), other.seed), { reason: 'key_does_not_match_message_address' });
    const finish = await call('POST', '/v1/clinician/attestations/' + att.id + '/finish', asOther({ body: { signature: { public_key: other.publicKey.toUpperCase(), signature: 'AB'.repeat(32) } } }));
    assert.deepEqual([finish.status, finish.body.error], [404, 'attestation_not_found']);
    assert.doesNotMatch(JSON.stringify([redemption.body, getAtt.body, postAtt.body, finish.body]), new RegExp(att.id + '|' + att.attestationSha256 + '|' + clinician.classicAddress));

    // Settlements and the payout rail are per clinician too.
    const theirs = await call('GET', '/v1/clinician/payouts', asOther());
    assert.deepEqual([theirs.status, theirs.body.settlements, theirs.body.payeeAddress], [200, [], other.classicAddress]);
    const before = (await call('GET', '/v1/clinician/profile', asClinician())).body.profile.preferredPayoutMethod;
    assert.equal((await call('PATCH', '/v1/clinician/payout-preference', asOther({ body: { preferredPayoutMethod: 'paypal' } }))).status, 200);
    assert.equal((await call('GET', '/v1/clinician/profile', asClinician())).body.profile.preferredPayoutMethod, before, 'the other clinician\'s rail did not change');
  });

  it('locks a block for 15 minutes after 5 wrong codes (brute force), without echoing codes', async () => {
    await freshSessions();
    const { r, ids } = await newBlock({ count: 1 });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    await fundBlock(r.body.block.need);
    const url = '/v1/clinician/blocks/' + r.body.block.needId + '/redemptions';
    for (let i = 0; i < 5; i += 1) {
      const bad = await call('POST', url, asClinician({ body: { vouchers: [{ voucherId: ids[0], code: care.newVoucherCode() }] } }));
      assert.equal(bad.body.results[0].outcome, 'invalid_code');
    }
    const locked = await call('POST', url, asClinician({ body: { vouchers: [{ voucherId: ids[0], code: care.newVoucherCode() }] } }));
    assert.deepEqual([locked.status, locked.body.error], [429, 'too_many_bad_codes']);
    assert.equal((await backend.careStore.getVoucher(ids[0])).status, 'issued');
  });

  // Store-specific checks (e.g. Postgres constraints) run last, against the data this suite made.
  if (extra) extra({ backend: () => backend });
});
}

module.exports = { careApiSuite, npiFrom, LEIE_SYNC_IDS: [LEIE_SYNC_1, LEIE_SYNC_2] };
