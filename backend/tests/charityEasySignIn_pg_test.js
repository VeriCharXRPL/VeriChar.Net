'use strict';

/**
 * Postgres integration for migration 006 (Xaman requests, email codes, drafts) through the
 * API with a fake Xaman client and a capturing email sender. Runs only when
 * CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a throwaway schema.
 */

const { randomBytes } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createApiServer } = require('../src/api');
const { createFakeXamanClient } = require('./helpers/xamanFake');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const DATA_KEY = randomBytes(32);
const DAY = 86400 * 1000;
const tick = () => new Promise((resolve) => setImmediate(resolve));

describe('charity easy sign-in on Postgres', { skip: !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, () => {
  const schema = `vc_signin_test_${randomBytes(6).toString('hex')}`;
  let admin;
  let pool;
  let server;
  let baseUrl;
  let apps;
  const xaman = createFakeXamanClient();
  const sent = [];
  const charity = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();
  let applicationId;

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

  const needBody = (o = {}) => ({
    item: 'School backpacks', quantity: 40, unitPriceXrp: '3.5', vendorName: 'Springfield Supply Co.',
    vendorAddress: vendor.classicAddress, description: 'Backpacks for the January term.',
    listingExpiresAt: new Date(Date.now() + 10 * DAY).toISOString(), cancelAfterDays: 14, ...o,
  });

  before(async () => {
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query(`CREATE SCHEMA ${schema}`);
    pool = new Pool({ connectionString: URL_ENV, max: 4, options: `-c search_path=${schema}` });
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} }); // idempotent on re-run
    apps = createApplicationStore({ pool });
    server = createApiServer({
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createPgNonceStore({ pool }),
      charityPortalStore: createPgCharityPortalStore({ pool }),
      rateLimiter: null,
      railsEnv: {},
      xamanClient: xaman,
      emailSender: { name: 'test', send: async (m) => { sent.push(m); } },
      verifyEmailChallenge: async () => true,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Springfield Food Pantry', contactName: 'Pantry Coordinator', contactEmail: 'pantry@example.org',
        taxId: '36-1234567', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Weekly groceries for families.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    applicationId = created.body.application.id;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (pool) await pool.end();
    if (admin) {
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    }
  });

  it('migration 006 adds hashed-only columns and tables with tight constraints', async () => {
    const { rows } = await pool.query('SELECT contact_email_hash FROM applications WHERE id = $1', [applicationId]);
    assert.match(rows[0].contact_email_hash, /^[0-9a-f]{64}$/);
    await assert.rejects(pool.query("UPDATE applications SET contact_email_hash = 'pantry@example.org' WHERE id = $1", [applicationId]));
    const defs = await pool.query(
      `SELECT c.conname, pg_get_constraintdef(c.oid) AS def FROM pg_constraint c
       JOIN pg_namespace n ON n.oid = c.connamespace
       WHERE n.nspname = $1 AND c.conname IN ('charity_needs_status_check', 'charity_need_events_action_check',
         'charity_sessions_auth_method_check')`,
      [schema]
    );
    const def = Object.fromEntries(defs.rows.map((r) => [r.conname, r.def]));
    assert.match(def.charity_needs_status_check, /'draft'.*'open'.*'withdrawn'/);
    assert.doesNotMatch(def.charity_needs_status_check, /paid|funded/);
    assert.match(def.charity_need_events_action_check, /'published'/);
    assert.match(def.charity_sessions_auth_method_check, /'wallet'.*'email'/);
    const cols = await pool.query(
      `SELECT table_name, column_name FROM information_schema.columns
       WHERE table_schema = $1 AND table_name IN ('charity_email_codes', 'charity_xaman_requests')`,
      [schema]
    );
    const names = cols.rows.map((r) => `${r.table_name}.${r.column_name}`);
    assert.ok(names.includes('charity_email_codes.code_hash'));
    assert.ok(!names.some((n) => /\.(code|email|ein|seed|secret)$/.test(n)), 'no plaintext code, email, EIN, or secret columns');
  });

  it('Xaman sign-in, drafts, and publish work end to end on Postgres', async () => {
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: '361234567' } });
    assert.equal(s.status, 201);
    const stored = await pool.query('SELECT secret_hash, ein_data FROM charity_xaman_requests WHERE id = $1', [s.body.requestId]);
    assert.notEqual(stored.rows[0].secret_hash, s.body.requestSecret);
    assert.ok(!stored.rows[0].ein_data.toString('utf8').includes('361234567'), 'EIN is encrypted');
    xaman.sign(xaman.last().uuid, charity);
    const fin = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(fin.status, 201);
    assert.equal((await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } })).status, 409);
    const walletToken = fin.body.session.token;

    await apps.review(applicationId, 'in_review', 'reviewer-test');
    await apps.review(applicationId, 'verified', 'reviewer-test', { name: 'Springfield Food Pantry', summary: 'Weekly groceries.', account: charity.classicAddress });

    await call('POST', '/v1/charity/email/start', { body: { email: 'Pantry@Example.org', challengeToken: 'ok' } });
    await tick();
    const code = /(\d{6})/.exec(sent[sent.length - 1].subject)[1];
    const codeRows = await pool.query('SELECT code_hash FROM charity_email_codes');
    assert.ok(codeRows.rows.every((r) => r.code_hash !== code));
    const email = await call('POST', '/v1/charity/email/verify', { body: { email: 'pantry@example.org', code } });
    assert.equal(email.status, 201);
    assert.equal((await call('POST', '/v1/charity/email/verify', { body: { email: 'pantry@example.org', code } })).status, 401);
    const emailToken = email.body.session.token;

    const draft = await call('POST', '/v1/charity/needs', { token: emailToken, body: { ...needBody(), draft: true } });
    assert.deepEqual([draft.status, draft.body.need.status], [201, 'draft']);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    assert.equal((await call('POST', `/v1/charity/needs/${draft.body.need.id}/publish`, { token: emailToken })).status, 403);
    const published = await call('POST', `/v1/charity/needs/${draft.body.need.id}/publish`, { token: walletToken });
    assert.deepEqual([published.status, published.body.need.status], [200, 'open']);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 1);

    const events = await pool.query('SELECT action, actor_method FROM charity_need_events WHERE need_id = $1 ORDER BY id', [draft.body.need.id]);
    assert.deepEqual(events.rows.map((r) => `${r.action}:${r.actor_method}`), ['created:email', 'published:wallet']);
    const sessions = await pool.query('SELECT auth_method FROM charity_sessions ORDER BY created_at');
    assert.deepEqual(sessions.rows.map((r) => r.auth_method), ['wallet', 'email']);
  });

  it('locks an email code after 5 wrong tries', async () => {
    await pool.query('DELETE FROM charity_email_codes');
    await call('POST', '/v1/charity/email/start', { body: { email: 'pantry@example.org', challengeToken: 'ok' } });
    await tick();
    const code = /(\d{6})/.exec(sent[sent.length - 1].subject)[1];
    const wrong = code === '000000' ? '000001' : '000000';
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await call('POST', '/v1/charity/email/verify', { body: { email: 'pantry@example.org', code: wrong } })).status, 401);
    }
    assert.equal((await call('POST', '/v1/charity/email/verify', { body: { email: 'pantry@example.org', code } })).status, 401);
    const { rows } = await pool.query('SELECT attempts FROM charity_email_codes');
    assert.equal(rows[0].attempts, 5);
  });
});
