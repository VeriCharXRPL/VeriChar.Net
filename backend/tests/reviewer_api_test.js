'use strict';

const { createHash } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryReviewStore } = require('../src/reviewStore');
const { createRegistryService } = require('../src/reviewerApi');
const { signOwnershipChallenge } = require('../src/walletProof');
const { registriesFromLookups, loadOfacSnapshots } = require('../src/publicRegistryCheck');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');

const DATA_KEY = Buffer.alloc(32, 9);
const DAY = 86400 * 1000;
const REVIEWER = 'reviewer-test-token-0123456789abcdef-xyz';
const TENANT = 'tenant-test-token-0123456789abcdef-xyz';
const EIN = '123456789';
const hash = (t) => createHash('sha256').update(t).digest('hex');
const SDN_CLEAN = '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n';
const ALT = '36,12,"aka","AERO-CARIBBEAN",-0- \r\n';
const COMMENTS = '36,"x"\r\n';

/** Registry stand-in: per-EIN facts the test can change, shaped like registryDatasets.js. */
function createFakeRegistry() {
  const facts = { loaded: false, revoked: false, sdnName: null, pub78: true };
  let syncCalls = 0;
  let release;
  const lookup = {
    async forEin(ein) {
      if (!facts.loaded) return { registries: registriesFromLookups({}), eoBmfRecord: null };
      const sdn = facts.sdnName
        ? `${SDN_CLEAN}99,"${facts.sdnName}","entity","SDGT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n` : SDN_CLEAN;
      return {
        eoBmfRecord: { ein, name: 'COMMUNITY AID', state: 'NY', subsectionCode: '03' },
        registries: registriesFromLookups({
          eoBmf: { checksums: { 1: 'a'.repeat(64), 2: 'b'.repeat(64), 3: 'c'.repeat(64), 4: 'd'.repeat(64) }, record: { ein, subsectionCode: '03' } },
          pub78: new Map(facts.pub78 ? [[ein, 'PC']] : []),
          autoRevocation: new Map(facts.revoked ? [[ein, [{ revocationDate: '15-MAY-2026', reinstatementDate: null }]]] : []),
          ofacSnapshots: loadOfacSnapshots({ ofacSdn: sdn, ofacAlt: ALT, ofacSdnComments: COMMENTS }),
          hashes: { pub78: 'e'.repeat(64), autoRevocation: 'f'.repeat(64) },
        }),
      };
    },
  };
  const service = createRegistryService({
    pool: {},
    sync: async () => { syncCalls += 1; await new Promise((r) => { release = r; }); return { results: [{ dataset: 'ofac_sdn', status: 'success' }] }; },
    getStatus: async () => ({ datasets: [], allLoaded: facts.loaded, allFresh: facts.loaded, syncRunning: false }),
    lookup,
  });
  return { facts, service, finishSync: () => release && release(), syncCalls: () => syncCalls };
}

describe('reviewer workflow API (in-memory stores)', () => {
  let server;
  let baseUrl;
  let apps;
  let reviewStore;
  let registry;
  let applicationId;
  let charityToken;
  const charityWallet = xrpl.Wallet.generate();
  const vendorWallet = xrpl.Wallet.generate();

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
  const rv = (method, path, body) => call(method, path, { body, token: REVIEWER });
  const appPath = (suffix) => `/v1/reviewer/applications/${applicationId}/${suffix}`;
  const check = (item, result = 'pass', extra = {}) => rv('POST', appPath('checks'), {
    item, result, evidenceUrl: 'https://www.example.gov/records/123', note: `Checked ${item} on the official site`, ...extra,
  });
  const needBody = () => ({
    item: 'Insulin cooler bags',
    quantity: 2,
    unitPriceXrp: '4',
    vendorName: 'Lakeside Medical Supply',
    vendorAddress: vendorWallet.classicAddress,
    description: 'Cooler bags.',
    listingExpiresAt: new Date(Date.now() + 20 * DAY).toISOString(),
    cancelAfterDays: 21,
  });

  before(async () => {
    apps = createFakeApplicationStore();
    reviewStore = createMemoryReviewStore({
      listVerifiedCharities: async () => [...apps.rows.values()].filter((a) => a.kind === 'charity' && a.status === 'verified'),
    });
    registry = createFakeRegistry();
    const resolveCharity = async (id) => {
      const a = await apps.getForReview(id);
      if (!a) return null;
      const s = await reviewStore.getReviewState(id);
      return { ...a, flagged_at: s?.flaggedAt || null };
    };
    server = createApiServer({
      tokenRecords: [
        { keyHash: hash(REVIEWER), tenantId: 'reviewer-1', scopes: ['applications:review'] },
        { keyHash: hash(TENANT), tenantId: 'tenant-1', scopes: ['tenant:read'] },
      ],
      corsOrigins: [],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      reviewStore,
      resolveCharity,
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity }),
      registryService: registry.service,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity',
        organizationName: 'Community Aid',
        contactName: 'A. Officer',
        contactEmail: 'officer@example.org',
        website: 'https://example.org',
        taxId: '12-3456789',
        xrplAccount: charityWallet.classicAddress,
        publicListing: true,
        publicSummary: 'Local community support.',
        privacyConsent: true,
        challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    applicationId = created.body.application.id;
  });

  after(async () => {
    registry.finishSync();
    await registry.service.idle();
    await new Promise((resolve) => server.close(resolve));
  });

  it('fails closed without a reviewer token or scope on every reviewer route', async () => {
    const routes = [
      ['GET', '/v1/reviewer/whoami'], ['GET', '/v1/reviewer/registry/status'], ['POST', '/v1/reviewer/registry/sync'],
      ['POST', '/v1/reviewer/rescreen'], ['GET', appPath('review')], ['POST', appPath('screen')], ['POST', appPath('checks')],
      ['POST', appPath('status')], ['POST', appPath('flag/clear')], ['GET', '/v1/reviewer/applications'],
    ];
    for (const [method, path] of routes) {
      const body = method === 'POST' ? {} : undefined;
      assert.equal((await call(method, path, { body })).status, 401, `${method} ${path} no token`);
      assert.equal((await call(method, path, { body, token: 'x'.repeat(40) })).status, 401, `${method} ${path} wrong token`);
      assert.equal((await call(method, path, { body, token: TENANT })).status, 403, `${method} ${path} wrong scope`);
    }
    const who = await rv('GET', '/v1/reviewer/whoami');
    assert.equal(who.status, 200);
    assert.equal(who.body.reviewer, 'reviewer-1');
  });

  it('starts one background dataset sync at a time and validates the dataset list', async () => {
    assert.equal((await rv('POST', '/v1/reviewer/registry/sync', { datasets: ['sam'] })).status, 400);
    const first = await rv('POST', '/v1/reviewer/registry/sync', {});
    assert.equal(first.status, 202);
    assert.deepEqual(first.body.datasets, ['ofac_sdn', 'pub78', 'auto_revocation', 'eo_bmf', 'sam_exclusions']);
    assert.equal((await rv('POST', '/v1/reviewer/registry/sync', { datasets: ['pub78'] })).status, 409);
    const status = await rv('GET', '/v1/reviewer/registry/status');
    assert.equal(status.status, 200);
    assert.equal(status.body.registry.syncRunning, true);
    registry.finishSync();
    await registry.service.idle();
    assert.equal(registry.syncCalls(), 1);
  });

  it('enforces status transitions and requires a note to reject', async () => {
    assert.equal((await rv('POST', appPath('status'), { status: 'verified' })).status, 409);
    assert.equal((await rv('POST', appPath('status'), { status: 'in_review', extra: 1 })).status, 400);
    const r = await rv('POST', appPath('status'), { status: 'in_review', note: 'Starting the VeriChar Verified review.' });
    assert.equal(r.status, 200);
    assert.equal((await rv('POST', appPath('status'), { status: 'rejected' })).status, 400);
  });

  it('blocks verification until every checklist item is complete, then publishes', async () => {
    let v = await rv('POST', appPath('status'), { status: 'verified' });
    assert.equal(v.status, 409);
    assert.equal(v.body.error, 'verification_checklist_incomplete');
    assert.equal(v.body.missing.length, 11);

    // Screen before the datasets are loaded: recorded, but fails closed.
    let s = await rv('POST', appPath('screen'), {});
    assert.equal(s.status, 200);
    assert.equal(s.body.checklist.screeningState, 'datasets_not_loaded');
    assert.ok(s.body.screening.datasetProblems.includes('dataset_missing:pub78'));

    registry.facts.loaded = true;
    s = await rv('POST', appPath('screen'), {});
    assert.equal(s.body.screening.eligible, true);
    assert.equal(s.body.eoBmfRecord.name, 'COMMUNITY AID');
    const registryItems = s.body.checklist.items.filter((i) => i.kind === 'registry');
    assert.ok(registryItems.every((i) => i.status === 'complete'));
    assert.equal(JSON.stringify(s.body.screening).includes(EIN), false, 'EIN never stored in the trail');

    // Manual checks: strict validation, then one record per item (latest wins).
    assert.equal((await check('form_990', 'pass', { evidenceUrl: 'http://irs.gov/x' })).status, 400);
    assert.equal((await check('eo_bmf')).status, 400);
    assert.equal((await check('form_990', 'fail')).status, 201);
    for (const item of ['legal_name', 'website_domain', 'sos_good_standing', 'form_990', 'officer_contact']) {
      assert.equal((await check(item)).status, 201, item);
    }
    const exempt = await check('state_ag_registration', 'exempt');
    assert.equal(exempt.status, 201);
    assert.deepEqual(exempt.body.checklist.missing, ['wallet']);

    v = await rv('POST', appPath('status'), { status: 'verified' });
    assert.equal(v.status, 409);
    assert.deepEqual(v.body.missing, ['wallet']);

    // The charity proves wallet ownership by signing in to the Charity Portal.
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charityWallet.classicAddress, ein: EIN } });
    const session = await call('POST', '/v1/charity/session', {
      body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, charityWallet) },
    });
    assert.equal(session.status, 201);
    charityToken = session.body.session.token;

    v = await rv('POST', appPath('status'), { status: 'verified', note: 'All checklist items complete.' });
    assert.equal(v.status, 200);
    assert.equal(apps.rows.get(applicationId).status, 'verified');
    assert.deepEqual(apps.statusEvents.at(-1).publicProfile, {
      name: 'Community Aid', summary: 'Local community support.', account: charityWallet.classicAddress,
    });
  });

  it('keeps an encrypted, timestamped audit trail with reviewer ids', async () => {
    const review = await rv('GET', appPath('review'));
    assert.equal(review.status, 200);
    assert.equal(review.body.application.privateData.taxId, EIN);
    assert.equal(review.body.checklist.complete, true);
    const types = review.body.events.map((e) => e.eventType);
    for (const t of ['status_change', 'screening', 'manual_check']) assert.ok(types.includes(t), t);
    const verified = review.body.events.find((e) => e.toStatus === 'verified');
    assert.equal(verified.note, 'All checklist items complete.');
    assert.equal(verified.reviewerId, 'reviewer-1');
    assert.ok(Date.parse(verified.createdAt));
    const form990 = review.body.events.filter((e) => e.itemKey === 'form_990').map((e) => e.result);
    assert.deepEqual(form990, ['fail', 'pass']);
    const raw = await reviewStore.listEvents(applicationId);
    const stored = raw.find((e) => e.toStatus === 'verified');
    assert.ok(Buffer.isBuffer(stored.note.data));
    assert.equal(stored.note.data.toString('utf8').includes('checklist'), false, 'notes are encrypted at rest');
    assert.ok(review.body.labels.verification.includes('Not an IRS determination'));
  });

  it('re-screening flags a change, hides public needs, and pauses listing until cleared', async () => {
    const created = await call('POST', '/v1/charity/needs', { body: needBody(), token: charityToken });
    assert.equal(created.status, 201);
    const needId = created.body.need.id;
    let pub = await call('GET', '/v1/public/needs');
    assert.equal(pub.body.needs.length, 1);

    let run = await rv('POST', '/v1/reviewer/rescreen', {});
    assert.equal(run.status, 200);
    assert.equal(run.body.run.status, 'clean');
    assert.equal(run.body.run.counts.screened, 1);

    registry.facts.revoked = true;
    run = await rv('POST', '/v1/reviewer/rescreen', {});
    assert.equal(run.body.run.status, 'flagged');
    assert.equal(run.body.run.counts.flaggedNew, 1);
    assert.equal(apps.rows.get(applicationId).status, 'verified', 'status is never changed by re-screening');
    pub = await call('GET', '/v1/public/needs');
    assert.equal(pub.body.needs.length, 0, 'flagged charity needs are hidden');
    const list = await rv('GET', '/v1/reviewer/applications');
    assert.equal(list.body.applications[0].status, 'verified');

    const blocked = await call('POST', '/v1/charity/needs', { body: needBody(), token: charityToken });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.body.error, 'charity_under_review');
    const edit = await call('POST', `/v1/charity/needs/${needId}`, { body: { quantity: 3 }, token: charityToken });
    assert.equal(edit.status, 403);
    assert.equal((await call('GET', '/v1/charity/needs', { token: charityToken })).status, 200);
    const session = await call('GET', '/v1/charity/session', { token: charityToken });
    assert.equal(session.body.charity.underReview, true);
    assert.equal(session.body.charity.canListNeeds, false);
    assert.equal((await call('POST', `/v1/charity/needs/${needId}/withdraw`, { body: {}, token: charityToken })).status, 200);

    run = await rv('POST', '/v1/reviewer/rescreen', {});
    assert.equal(run.body.run.counts.alreadyFlagged, 1);
    assert.equal(run.body.run.counts.flaggedNew, 0);
    const flagEvents = (await reviewStore.listEvents(applicationId)).filter((e) => e.eventType === 'flag_raised');
    assert.equal(flagEvents.length, 1);
    assert.deepEqual(flagEvents[0].details.reasons, ['irs_auto_revoked']);

    // Clearing needs a note and accepts exactly the latest screen's reasons.
    assert.equal((await rv('POST', appPath('flag/clear'), {})).status, 400);
    const cleared = await rv('POST', appPath('flag/clear'), { note: 'IRS reinstatement letter seen; list lags.' });
    assert.equal(cleared.status, 200);
    assert.deepEqual(cleared.body.acceptedReasons, ['irs_auto_revoked']);
    assert.equal((await rv('POST', appPath('flag/clear'), { note: 'again please' })).status, 409);
    assert.equal((await call('POST', '/v1/charity/needs', { body: needBody(), token: charityToken })).status, 201);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 1);

    run = await rv('POST', '/v1/reviewer/rescreen', {});
    assert.equal(run.body.run.status, 'clean', 'accepted reasons do not flag again');
    registry.facts.sdnName = 'COMMUNITY AID';
    run = await rv('POST', '/v1/reviewer/rescreen', {});
    assert.equal(run.body.run.counts.flaggedNew, 1, 'a new reason flags again');
    const state = await reviewStore.getReviewState(applicationId);
    assert.deepEqual(state.flagReasons, ['ofac_sdn_name_match']);
  });

  it('fails closed when datasets are missing: no flag is raised or cleared', async () => {
    registry.facts.sdnName = null;
    await rv('POST', appPath('flag/clear'), { note: 'temporary for test' });
    const before = await reviewStore.getReviewState(applicationId);
    registry.facts.loaded = false;
    const run = await rv('POST', '/v1/reviewer/rescreen', {});
    assert.equal(run.body.run.status, 'failed_closed');
    assert.equal(run.body.run.counts.failedClosed, 1);
    assert.deepEqual(await reviewStore.getReviewState(applicationId), before);
    const last = await rv('GET', '/v1/reviewer/registry/status');
    assert.equal(last.body.lastRescreen.status, 'failed_closed');
    registry.facts.loaded = true;
  });

  it('moving back to review unpublishes; product doors stay closed', async () => {
    const back = await rv('POST', appPath('status'), { status: 'in_review', note: 'Re-review.' });
    assert.equal(back.status, 200);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    assert.equal((await call('POST', '/v1/charity/needs', { body: needBody(), token: charityToken })).status, 403);
    const rej = await rv('POST', appPath('status'), { status: 'rejected', note: 'Documentation not provided.' });
    assert.equal(rej.status, 200);
    for (const path of ['/v1/charities/abc/verify', '/v1/donations', '/v1/receipts']) {
      const r = await rv('POST', path, {});
      assert.equal(r.status, 403, path);
      assert.equal(r.body.error, 'compliance_closed');
    }
  });

  it('answers registry_unavailable when the API has no registry database', async () => {
    const bare = createApiServer({
      tokenRecords: [{ keyHash: hash(REVIEWER), tenantId: 'reviewer-1', scopes: ['applications:review'] }],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      reviewStore,
      registryService: null,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
    });
    await new Promise((resolve) => bare.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${bare.address().port}`;
    for (const [method, path] of [['GET', '/v1/reviewer/registry/status'], ['POST', appPath('screen')], ['POST', '/v1/reviewer/rescreen']]) {
      const r = await fetch(url + path, { method, headers: { authorization: `Bearer ${REVIEWER}`, 'content-type': 'application/json' }, body: method === 'POST' ? '{}' : undefined });
      assert.equal(r.status, 503, path);
      assert.equal((await r.json()).error, 'registry_unavailable');
    }
    await new Promise((resolve) => bare.close(resolve));
  });
});
