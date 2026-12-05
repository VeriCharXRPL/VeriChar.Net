'use strict';

/**
 * Postgres integration for the reviewer workflow and registry datasets: migration 005,
 * the four dataset syncs (with fixture copies of the official file formats served by a
 * fake fetch), freshness, advisory locking, fail-closed rollback, the checklist-gated
 * verification through the API, re-screen flags, and the public gates.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema that is
 * dropped afterwards.
 */

const { createHash, randomBytes } = require('node:crypto');
const { Readable } = require('node:stream');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createPgReviewStore } = require('../src/reviewStore');
const { createRegistryService } = require('../src/reviewerApi');
const {
  ADVISORY_LOCK_KEY, createRegistryLookup, getRegistryStatus, syncRegistryDatasets,
} = require('../src/registryDatasets');
const { rescreenVerifiedCharities } = require('../src/charityRescreen');
const { createApiServer } = require('../src/api');
const { signOwnershipChallenge } = require('../src/walletProof');
const { main: runRegistrySync } = require('../src/runRegistrySync');
const { makeZip } = require('./helpers/zip');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const DATA_KEY = randomBytes(32);
const DAY = 86400 * 1000;
const REVIEWER = 'pg-reviewer-token-0123456789abcdef0123456789';
const sha = (s) => createHash('sha256').update(s).digest('hex');
const EIN = '361234567';

function fixtures() {
  const eoHeader = 'EIN,NAME,ICO,STREET,CITY,STATE,ZIP,GROUP,SUBSECTION,AFFILIATION,CLASSIFICATION,RULING,DEDUCTIBILITY,FOUNDATION,ACTIVITY,ORGANIZATION,STATUS,TAX_PERIOD,ASSET_CD,INCOME_CD,FILING_REQ_CD,PF_FILING_REQ_CD,ACCT_PD,ASSET_AMT,INCOME_AMT,REVENUE_AMT,NTEE_CD,SORT_NAME\n';
  const eoRow = (ein, name, sub) => `${ein},${name},,1 MAIN ST,SPRINGFIELD,IL,60042,0000,${sub},3,1000,200001,1,15,000000000,1,01,202312,0,0,01,0,12,0,0,0,P20,\n`;
  return {
    revoked: false,
    'https://www.irs.gov/pub/irs-soi/eo1.csv': eoHeader + eoRow('000019818', 'PALMER SECOND BAPTIST CHURCH', '03'),
    'https://www.irs.gov/pub/irs-soi/eo2.csv': eoHeader + eoRow(EIN, 'LAKESIDE FOOD PANTRY', '03'),
    'https://www.irs.gov/pub/irs-soi/eo3.csv': eoHeader + eoRow('222222222', 'SOCIAL CLUB', '07'),
    'https://www.irs.gov/pub/irs-soi/eo4.csv': eoHeader + eoRow('333333333', 'ABROAD ORG', '03'),
    pub78: `\r\n\r\n${EIN}|Lakeside Food Pantry|Springfield|IL|United States|PC\r\n000587764|Iglesia Bethesda Inc.|Lowell|MA|United States|PC\r\n${EIN}|Lakeside Food Pantry|Springfield|IL|United States|PC\r\n`,
    revocation(revoked) {
      return `\r\n000003154|OAKLEAF FOREST TENANT MANAGEMENT ||1706 GREENLEAF DR|NORFOLK|VA|23523-2112|US|03|15-NOV-2017|12-MAR-2018|\r\n`
        + (revoked ? `${EIN}|LAKESIDE FOOD PANTRY||1 MAIN ST|SPRINGFIELD|IL|60042|US|03|15-MAY-2026|10-JUN-2026|\r\n` : '');
    },
    SDN: '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n'
      + '33854,"BAD ACTOR LLC","entity","CYBER",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Digital Currency Address - XRP rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66;"\r\n',
    ALT: '36,12,"aka","AERO-CARIBBEAN",-0- \r\n',
    COMMENTS: '33854,"see remarks"\r\n',
  };
}

function createFakeFetch(fx) {
  const opts = { corruptPub78: false };
  async function fakeFetch(url) {
    const respond = (body, { lastModified = 'Mon, 09 Nov 2026 05:10:54 GMT', finalUrl = url } = {}) => {
      const buf = Buffer.from(body);
      return {
        ok: true,
        status: 200,
        url: finalUrl,
        headers: { get: (n) => (n.toLowerCase() === 'last-modified' ? lastModified : n.toLowerCase() === 'content-length' ? String(buf.length) : null) },
        body: Readable.from([buf]),
        arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length),
      };
    };
    if (fx[url]) return respond(fx[url]);
    if (url.endsWith('data-download-pub78.zip')) return respond(makeZip([['data-download-pub78.txt', fx.pub78]], { corruptCrc: opts.corruptPub78 }));
    if (url.endsWith('data-download-revocation.zip')) return respond(makeZip([['data-download-revocation.txt', fx.revocation(fx.revoked)]]));
    const name = url.split('/').pop();
    const presigned = `https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/x/${name}?X-Amz-Expires=3600`;
    if (name === 'SDN.CSV') return respond(fx.SDN, { finalUrl: presigned });
    if (name === 'ALT.CSV') return respond(fx.ALT, { finalUrl: presigned });
    if (name === 'SDN_COMMENTS.CSV') return respond(fx.COMMENTS, { finalUrl: presigned });
    return { ok: false, status: 404, headers: { get: () => null } };
  }
  return { fakeFetch, opts };
}

describe('reviewer workflow and registry datasets on Postgres', { skip: !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, () => {
  const schema = `vc_review_test_${randomBytes(6).toString('hex')}`;
  let admin;
  let pool;
  let server;
  let baseUrl;
  let apps;
  let reviewStore;
  let registryService;
  const fx = fixtures();
  const { fakeFetch, opts } = createFakeFetch(fx);
  const charity = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();

  async function call(method, path, { body, token } = {}) {
    const response = await fetch(baseUrl + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  }
  const rv = (method, path, body) => call(method, path, { body, token: REVIEWER });

  before(async () => {
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query(`CREATE SCHEMA ${schema}`);
    pool = new Pool({ connectionString: URL_ENV, max: 6, options: `-c search_path=${schema}` });
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} });
    apps = createApplicationStore({ pool });
    reviewStore = createPgReviewStore({ pool });
    const lookup = createRegistryLookup(pool);
    registryService = createRegistryService({
      pool,
      fetchImpl: fakeFetch,
      sync: syncRegistryDatasets,
      getStatus: getRegistryStatus,
      lookup,
      afterSync: () => rescreenVerifiedCharities({ reviewStore, lookup, dataKey: DATA_KEY, trigger: 'after_sync' }),
    });
    server = createApiServer({
      tokenRecords: [{ keyHash: sha(REVIEWER), tenantId: 'reviewer-founder', scopes: ['applications:review'] }],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createPgNonceStore({ pool }),
      reviewStore,
      charityPortalStore: createPgCharityPortalStore({ pool }),
      registryService,
      rateLimiter: null,
      railsEnv: {},
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (registryService) await registryService.idle();
    if (server) await new Promise((resolve) => server.close(resolve));
    if (pool) await pool.end();
    if (admin) {
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    }
  });

  it('reports every dataset as not loaded on an empty database, and screens fail closed', async () => {
    const status = await getRegistryStatus(pool);
    assert.equal(status.allLoaded, false);
    assert.ok(status.datasets.every((d) => d.state === 'not_loaded' && d.loaded === false));
    const { registries } = await createRegistryLookup(pool).forEin(EIN);
    assert.ok(registries.problems.includes('dataset_missing:pub78'));
    assert.ok(registries.problems.includes('dataset_missing:eoBmf'));
  });

  it('loads all four official formats atomically and records SHA-256 provenance', async () => {
    const result = await syncRegistryDatasets({ pool, trigger: 'test', fetchImpl: fakeFetch });
    assert.deepEqual(result.results.map((r) => [r.dataset, r.status]), [
      ['ofac_sdn', 'success'], ['pub78', 'success'], ['auto_revocation', 'success'], ['eo_bmf', 'success'],
    ]);
    const status = await getRegistryStatus(pool);
    assert.equal(status.allLoaded, true);
    assert.equal(status.allFresh, true);
    const byKey = Object.fromEntries(status.datasets.map((d) => [d.key, d]));
    assert.equal(byKey.pub78.recordCount, 2, 'repeated EIN kept once');
    assert.equal(byKey.pub78.checksums['data-download-pub78.txt'], sha(fx.pub78));
    assert.equal(byKey.auto_revocation.recordCount, 1);
    assert.equal(byKey.eo_bmf.recordCount, 4);
    assert.equal(byKey.ofac_sdn.recordCount, 1, 'one listed XRP address');
    assert.equal(byKey.ofac_sdn.checksums.ofacSdn, sha(fx.SDN));
    const { rows } = await pool.query("SELECT ein FROM irs_pub78_records WHERE ein = 587764");
    assert.equal(rows.length, 1, 'leading zeros survive the integer EIN column');
    const { registries, eoBmfRecord } = await createRegistryLookup(pool).forEin(EIN);
    assert.deepEqual(registries.problems, []);
    assert.equal(eoBmfRecord.name, 'LAKESIDE FOOD PANTRY');
  });

  it('keeps the previous snapshot when a download fails, and never runs two syncs at once', async () => {
    opts.corruptPub78 = true;
    const failed = await syncRegistryDatasets({ pool, datasets: ['pub78'], trigger: 'test', fetchImpl: fakeFetch });
    opts.corruptPub78 = false;
    assert.deepEqual(failed.results, [{ dataset: 'pub78', status: 'failed', errorCode: 'zip_crc_mismatch' }]);
    assert.equal(Number((await pool.query('SELECT COUNT(*) FROM irs_pub78_records')).rows[0].count), 2);
    const status = await getRegistryStatus(pool);
    const pub78 = status.datasets.find((d) => d.key === 'pub78');
    assert.equal(pub78.loaded, true);
    assert.equal(pub78.lastAttempt.status, 'failed');
    assert.equal(pub78.lastAttempt.errorCode, 'zip_crc_mismatch');

    const holder = await pool.connect();
    try {
      await holder.query('SELECT pg_advisory_lock($1)', [ADVISORY_LOCK_KEY]);
      const skipped = await syncRegistryDatasets({ pool, datasets: ['ofac_sdn'], trigger: 'test', fetchImpl: fakeFetch });
      assert.equal(skipped.skipped, 'sync_in_progress');
      const cli = await runRegistrySync(['--datasets', 'ofac_sdn', '--no-rescreen'], { pool, fetchImpl: fakeFetch, log: () => {} });
      assert.equal(cli.code, 1);
    } finally {
      await holder.query('SELECT pg_advisory_unlock($1)', [ADVISORY_LOCK_KEY]);
      holder.release();
    }
    const cli = await runRegistrySync(['--datasets', 'ofac_sdn', '--no-rescreen'], { pool, fetchImpl: fakeFetch, log: () => {} });
    assert.equal(cli.code, 0);
  });

  it('verifies a charity only with the full checklist, then re-screening flags and hides it', async () => {
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Lakeside Food Pantry', contactName: 'Pat', contactEmail: 'pat@example.org',
        website: 'https://pantry.example.org', taxId: '36-1234567', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Weekly groceries for families.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    const id = created.body.application.id;
    const p = (s) => `/v1/reviewer/applications/${id}/${s}`;
    assert.equal((await rv('POST', p('status'), { status: 'in_review' })).status, 200);
    const screen = await rv('POST', p('screen'), {});
    assert.equal(screen.status, 200);
    assert.equal(screen.body.screening.eligible, true);
    for (const item of ['legal_name', 'website_domain', 'state_ag_registration', 'sos_good_standing', 'form_990', 'officer_contact']) {
      const r = await rv('POST', p('checks'), { item, result: 'pass', evidenceUrl: 'https://www.ilsos.gov/corporatellc/', note: `Confirmed ${item}` });
      assert.equal(r.status, 201, item);
    }
    let verify = await rv('POST', p('status'), { status: 'verified' });
    assert.deepEqual(verify.body.missing, ['wallet']);
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charity.classicAddress, ein: EIN } });
    const session = await call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, charity) } });
    assert.equal(session.status, 201);
    const proof = await pool.query('SELECT wallet_proof_at, wallet_proof_account FROM applications WHERE id = $1', [id]);
    assert.equal(proof.rows[0].wallet_proof_account, charity.classicAddress);
    verify = await rv('POST', p('status'), { status: 'verified', note: 'Checklist complete.' });
    assert.equal(verify.status, 200);
    assert.equal((await apps.listPublicCharities()).length, 1);

    const token = session.body.session.token;
    const need = await call('POST', '/v1/charity/needs', {
      token,
      body: {
        item: 'Canned vegetables', quantity: 40, unitPriceXrp: '1.5', vendorName: 'Lake County Foods', vendorAddress: vendor.classicAddress,
        description: 'For the weekly pantry.', listingExpiresAt: new Date(Date.now() + 10 * DAY).toISOString(), cancelAfterDays: 14,
      },
    });
    assert.equal(need.status, 201);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 1);

    const events = await pool.query('SELECT event_type, reviewer_id, note_data FROM application_review_events WHERE application_id = $1 ORDER BY id', [id]);
    assert.ok(events.rows.length >= 9);
    assert.ok(events.rows.every((r) => r.reviewer_id === 'reviewer-founder'));
    assert.ok(events.rows.filter((r) => r.note_data).every((r) => !r.note_data.toString('utf8').includes('Confirmed')));
    const statusEvents = await pool.query('SELECT to_status FROM application_status_events WHERE application_id = $1 ORDER BY id', [id]);
    assert.deepEqual(statusEvents.rows.map((r) => r.to_status), ['in_review', 'verified']);

    // The IRS publishes a revocation; the reviewer refreshes datasets; the re-screen flags it.
    fx.revoked = true;
    const started = await rv('POST', '/v1/reviewer/registry/sync', { datasets: ['auto_revocation'] });
    assert.equal(started.status, 202);
    await registryService.idle();
    const flagged = await pool.query('SELECT status, flagged_at, flag_reasons FROM applications WHERE id = $1', [id]);
    assert.equal(flagged.rows[0].status, 'verified');
    assert.ok(flagged.rows[0].flagged_at);
    assert.deepEqual(flagged.rows[0].flag_reasons, ['irs_auto_revoked']);
    assert.equal((await apps.listPublicCharities()).length, 0);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    const blocked = await call('POST', '/v1/charity/needs', { token, body: {} });
    assert.equal(blocked.body.error, 'charity_under_review');
    const run = await rv('GET', '/v1/reviewer/registry/status');
    assert.equal(run.body.lastRescreen.trigger, 'after_sync');
    assert.equal(run.body.lastRescreen.status, 'flagged');

    const cleared = await rv('POST', p('flag/clear'), { note: 'Reinstatement letter reviewed.' });
    assert.equal(cleared.status, 200);
    assert.equal((await apps.listPublicCharities()).length, 1);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 1);
  });

  it('enforces the new constraints in the database', async () => {
    const appId = (await pool.query('SELECT id FROM applications LIMIT 1')).rows[0].id;
    await assert.rejects(pool.query(
      `INSERT INTO application_review_events (application_id, event_type, evidence_url, reviewer_id)
       VALUES ($1, 'manual_check', 'http://insecure.example', 'x')`, [appId]
    ));
    await assert.rejects(pool.query(
      "INSERT INTO application_review_events (application_id, event_type, reviewer_id) VALUES ($1, 'deleted', 'x')", [appId]
    ));
    await assert.rejects(pool.query("INSERT INTO irs_pub78_records (ein, deductibility_status) VALUES (1000000000, 'PC')"));
    await assert.rejects(pool.query("UPDATE applications SET wallet_proof_account = 'not-an-address' WHERE id = $1", [appId]));
  });
});
