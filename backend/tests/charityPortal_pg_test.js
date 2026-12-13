'use strict';

/**
 * Postgres integration for the Charity Portal: migrations, applicationStore wallet links,
 * and the Postgres session/need store, end to end through the API.
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set. Everything happens inside a
 * fresh, uniquely named schema that is dropped afterwards; no existing table is touched.
 *   CHARITY_PORTAL_TEST_DATABASE_URL=postgres://user@127.0.0.1:5432/db node --test tests/charityPortal_pg_test.js
 */

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createApiServer } = require('../src/api');
const { signOwnershipChallenge } = require('../src/walletProof');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const DATA_KEY = randomBytes(32);
const DAY = 86400 * 1000;

describe('charity portal on Postgres', { skip: !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, () => {
  const schema = `vc_portal_test_${randomBytes(6).toString('hex')}`;
  let admin;
  let pool;
  let server;
  let baseUrl;
  let apps;
  let portalStore;
  const charity = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();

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

  async function signIn(wallet, ein) {
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: wallet.classicAddress, ein } });
    return call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, wallet) } });
  }

  const needBody = (o = {}) => ({
    item: 'School backpacks', quantity: 100, unitPriceXrp: '3.333333', vendorName: 'Springfield Supply Co.',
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
    portalStore = createPgCharityPortalStore({ pool });
    server = createApiServer({
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createPgNonceStore({ pool }),
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: {},
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (pool) await pool.end();
    if (admin) {
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    }
  });

  it('runs the full flow: apply, verify, sign in, list, edit, publish, withdraw', async () => {
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Lakeside Food Pantry', contactName: 'Pantry Coordinator', contactEmail: 'office@example.org',
        taxId: '36-1234567', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Weekly groceries for families.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    const id = created.body.application.id;
    const { rows } = await pool.query('SELECT wallet_link_hash, xrpl_account FROM applications WHERE id = $1', [id]);
    assert.match(rows[0].wallet_link_hash, /^[0-9a-f]{64}$/);
    assert.equal(rows[0].xrpl_account, null);

    const pending = await signIn(charity, '361234567');
    assert.equal(pending.status, 201);
    assert.equal(pending.body.charity.status, 'submitted');
    assert.equal((await call('GET', '/v1/charity/needs', { token: pending.body.session.token })).status, 403);

    await apps.review(id, 'in_review', 'reviewer-test');
    await apps.review(id, 'verified', 'reviewer-test', { name: 'Lakeside Food Pantry', summary: 'Weekly groceries for families.', account: charity.classicAddress });
    const me = await call('GET', '/v1/charity/session', { token: pending.body.session.token });
    assert.equal(me.body.charity.status, 'verified', 'status is re-read on every request');
    assert.equal(me.body.registryCheck.status, 'dataset_not_loaded');

    const token = pending.body.session.token;
    const need = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    assert.equal(need.status, 201);
    assert.equal(need.body.need.unitPriceDrops, '3333333');
    assert.equal(need.body.need.totalDrops, '333333300');
    const pub = await call('GET', '/v1/public/needs');
    assert.equal(pub.body.needs.length, 1);
    assert.equal(pub.body.needs[0].charity.name, 'Lakeside Food Pantry');
    assert.equal(pub.body.needs[0].charity.account, charity.classicAddress);

    const tag = need.body.need.destinationTag;
    assert.ok(Number.isInteger(tag) && tag >= 1 && tag <= 4294967295, 'every need gets its own tag');
    assert.equal(pub.body.needs[0].destinationTag, tag);
    const retired = await call('POST', `/v1/charity/needs/${need.body.need.id}`, {
      token, body: needBody({ vendorDestinationTag: 4294967295 }),
    });
    assert.equal(retired.body.error, 'vendor_destination_tag_retired');
    const max = await call('POST', `/v1/charity/needs/${need.body.need.id}`, {
      token, body: needBody({ unitPriceXrp: '100000000000', quantity: 1 }),
    });
    assert.equal(max.status, 200);
    assert.equal(max.body.need.totalDrops, '100000000000000000');
    assert.equal(max.body.need.destinationTag, tag, 'the tag is stable across edits');
    assert.equal(max.body.need.amountUsd, null, 'no dollar amount entered -> null, never invented');

    // M6: the real dollar invoice total is stored in cents and read back exactly; clearing it stores NULL.
    const usd = await call('POST', `/v1/charity/needs/${need.body.need.id}`, { token, body: needBody({ amountUsd: '250.5' }) });
    assert.equal(usd.status, 200, JSON.stringify(usd.body));
    assert.equal(usd.body.need.amountUsd, '250.50');
    assert.equal(usd.body.need.amountUsdCents, 25050);
    assert.equal(usd.body.need.totalXrp, '333.3333', 'the XRP total is unchanged');
    assert.equal((await pool.query('SELECT amount_usd_cents FROM charity_needs WHERE id = $1', [need.body.need.id])).rows[0].amount_usd_cents, '25050');
    assert.equal((await call('GET', '/v1/public/needs')).body.needs[0].amountUsd, '250.50');
    assert.equal((await portalStore.getNeed(need.body.need.id)).amountUsdCents, 25050);
    const badUsd = await call('POST', `/v1/charity/needs/${need.body.need.id}`, { token, body: needBody({ amountUsd: '-1' }) });
    assert.equal(badUsd.status, 400);
    assert.equal(badUsd.body.error, 'invalid_amount_usd');
    const cleared = await call('POST', `/v1/charity/needs/${need.body.need.id}`, { token, body: needBody() });
    assert.equal(cleared.body.need.amountUsd, null);
    assert.equal((await pool.query('SELECT amount_usd_cents FROM charity_needs WHERE id = $1', [need.body.need.id])).rows[0].amount_usd_cents, null);

    assert.equal((await call('POST', `/v1/charity/needs/${need.body.need.id}/withdraw`, { token })).status, 200);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    const events = await pool.query('SELECT action, actor_account FROM charity_need_events WHERE need_id = $1 ORDER BY id', [need.body.need.id]);
    assert.deepEqual(events.rows.map((r) => r.action), ['created', 'updated', 'updated', 'updated', 'withdrawn']);
    assert.ok(events.rows.every((r) => r.actor_account === charity.classicAddress));

    const sessions = await pool.query('SELECT token_hash FROM charity_sessions');
    assert.ok(sessions.rows.every((r) => /^[0-9a-f]{64}$/.test(r.token_hash) && !r.token_hash.startsWith('vcs_')));
    assert.equal((await call('POST', '/v1/charity/session/logout', { token })).status, 200);
    assert.equal((await call('GET', '/v1/charity/session', { token })).status, 401);
  });

  it('enforces the open-need cap under concurrent creates', async () => {
    const wallet = xrpl.Wallet.generate();
    const created = await call('POST', '/v1/applications', {
      body: { kind: 'charity', organizationName: 'Cap Test', contactName: 'C', contactEmail: 'c@example.org', taxId: '111111111',
        xrplAccount: wallet.classicAddress, privacyConsent: true, challengeToken: 'ok' },
    });
    const id = created.body.application.id;
    await apps.review(id, 'in_review', 'r');
    await apps.review(id, 'verified', 'r');
    const { body: { session: { token } } } = await signIn(wallet, '111111111');
    const results = await Promise.all(Array.from({ length: 60 }, () => call('POST', '/v1/charity/needs', { token, body: needBody() })));
    assert.equal(results.filter((r) => r.status === 201).length, 50);
    assert.ok(results.filter((r) => r.status !== 201).every((r) => r.status === 409 && r.body.error === 'open_need_limit'));
    // Not publicly listed: needs stay private.
    assert.equal((await call('GET', `/v1/public/needs?charity=${id}`)).body.needs.length, 0);
  });

  it('backfills wallet links for applications created before the portal', async () => {
    const wallet = xrpl.Wallet.generate();
    const created = await call('POST', '/v1/applications', {
      body: { kind: 'charity', organizationName: 'Legacy Org', contactName: 'L', contactEmail: 'l@example.org', taxId: '222222222',
        xrplAccount: wallet.classicAddress, privacyConsent: true, challengeToken: 'ok' },
    });
    const id = created.body.application.id;
    await pool.query('UPDATE applications SET wallet_link_hash = NULL WHERE id = $1', [id]);
    const noAccount = await call('POST', '/v1/applications', {
      body: { kind: 'charity', organizationName: 'No Wallet Org', contactName: 'N', contactEmail: 'n@example.org', taxId: '333333333',
        privacyConsent: true, challengeToken: 'ok' },
    });
    const r = await signIn(wallet, '222222222');
    assert.equal(r.status, 201);
    assert.equal(r.body.charity.id, id);
    const linked = await pool.query('SELECT id, wallet_link_hash FROM applications WHERE id = ANY($1::uuid[])', [[id, noAccount.body.application.id]]);
    assert.ok(linked.rows.every((row) => /^[0-9a-f]{64}$/.test(row.wallet_link_hash)), 'both rows processed once');
  });

  it('rejects out-of-range rows at the database too', async () => {
    const appId = (await pool.query('SELECT id FROM applications LIMIT 1')).rows[0].id;
    const insertNeed = (total, currency) => pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, currency, vendor_name,
         vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'x', 1, 1, $3, $4, 'v', $5, 'd', now() + interval '1 day', 30, $6, 'assigned', now()) RETURNING id`,
      [randomUUID(), appId, total, currency, vendor.classicAddress, 1000 + Math.floor(Math.random() * 1e9)]
    );
    assert.equal((await insertNeed('1', 'XRP')).rows.length, 1, 'control row is accepted');
    await assert.rejects(insertNeed('100000000000000001', 'XRP'), /check constraint/);
    await assert.rejects(insertNeed('1', 'RLUSD'), /check constraint/);
    // M6 (migration 023): a stored dollar amount is positive and at most $100,000,000.00.
    const setUsd = (cents) => pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, currency, vendor_name,
         vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at, amount_usd_cents)
       VALUES ($1, $2, 'x', 1, 1, 1, 'XRP', 'v', $3, 'd', now() + interval '1 day', 30, $4, 'assigned', now(), $5)`,
      [randomUUID(), appId, vendor.classicAddress, 2000 + Math.floor(Math.random() * 1e9), cents]
    );
    await setUsd(25000);
    await setUsd(null);
    await assert.rejects(setUsd(0), /check constraint/);
    await assert.rejects(setUsd(-100), /check constraint/);
    await assert.rejects(setUsd('10000000001'), /check constraint/);
    await assert.rejects(pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, currency, vendor_name,
         vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'x', 1, 1, 100000000000000001, 'XRP', 'v', $3, 'd', now() + interval '1 day', 30, 11, 'assigned', now())`,
      [randomUUID(), appId, vendor.classicAddress]
    ));
    await assert.rejects(pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, currency, vendor_name,
         vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'x', 1, 1, 1, 'RLUSD', 'v', $3, 'd', now() + interval '1 day', 30, 12, 'assigned', now())`,
      [randomUUID(), appId, vendor.classicAddress]
    ));
  });
});
