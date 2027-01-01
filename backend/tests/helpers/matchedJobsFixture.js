'use strict';

const { randomUUID, createHash } = require('node:crypto');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const { hashSessionToken, createSessionToken } = require('../../src/charityPortal');
const { encryptPrivateData } = require('../../src/applicationData');
const portal = require('../../src/charityPortalStore');
const veripro = require('../../src/veriproStore');
const { createMemoryDeliveryStore } = require('../../src/deliveryStore');
const { createMemoryDonorStore } = require('../../src/donorStore');
const { createMemoryVendorStore } = require('../../src/vendorStore');
const { createMemoryReviewStore } = require('../../src/reviewStore');
const { createFakeApplicationStore } = require('./fakeApplicationStore');

if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);
const DATA_KEY = process.env.APPLICATION_DATA_KEY;
const sha256 = (v) => createHash('sha256').update(v, 'utf8').digest('hex');

async function matchedJobsFixture({ pgUrl = null } = {}) {
  const now = () => Date.now();
  const applicationStore = createFakeApplicationStore();
  const resolveCharity = (id) => applicationStore.getForReview(id);
  let pool = null;
  let admin = null;
  let schema = null;
  let portalStore;
  let veriproStore;
  if (pgUrl) {
    const { Pool } = require('pg');
    const { runMigrations } = require('../../src/migrate');
    admin = new Pool({ connectionString: pgUrl });
    schema = 'matched_' + randomUUID().replace(/-/g, '');
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: pgUrl, options: '-c search_path=' + schema + ',public' });
    await runMigrations({ pool, log() {} });
    portalStore = portal.createPgCharityPortalStore({ pool });
    veriproStore = veripro.createPgVeriProStore({ pool });
  } else {
    portalStore = portal.createMemoryCharityPortalStore({ resolveCharity, now });
    veriproStore = veripro.createMemoryVeriProStore();
  }
  const servers = [];
  async function start(extra = {}) {
    const server = createApiServer({
      corsOrigins: ['https://verichar.net'],
      rateLimiter: null,
      applicationDataKey: DATA_KEY,
      reviewStore: createMemoryReviewStore(),
      applicationStore,
      charityPortalStore: portalStore,
      veriproStore,
      deliveryStore: createMemoryDeliveryStore(),
      donorStore: createMemoryDonorStore(),
      vendorStore: createMemoryVendorStore(),
      veriproEnv: { VERIPRO_TESTNET: 'enabled' },
      screeningGate: { async check() { return { ok: true }; } },
      accountSecurityEnforced: false,
      now,
      ...extra,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    return 'http://127.0.0.1:' + server.address().port;
  }
  const c = { baseUrl: await start(), applicationStore, portalStore, veriproStore, pool, start };
  let sequence = 0;
  c.charity = async ({ name = 'River Relief Charity', protectedCharity = false, postalCode = '78701' } = {}) => {
    const wallet = xrpl.Wallet.generate();
    const id = randomUUID();
    const enc = encryptPrivateData({
      legalName: name, taxId: '12-' + String(3456700 + (++sequence)), contactEmail: 'ops@riverrelief.org',
      xrplAccount: wallet.classicAddress,
    }, Buffer.from(DATA_KEY, 'hex'), { id, kind: 'charity' });
    await applicationStore.create({
      id, kind: 'charity', publicListing: true, publicName: name, publicSummary: 'Community relief',
      xrplAccount: wallet.classicAddress,
    }, enc);
    const bio = { areaOnly: protectedCharity, city: 'Austinville', region: 'TX', country: 'US', postalCode: protectedCharity ? '' : postalCode };
    Object.assign(applicationStore.rows.get(id), { status: 'verified', xrpl_account: wallet.classicAddress, public_bio: bio });
    if (pool) {
      await pool.query(
        "INSERT INTO applications (id, kind, status, public_listing, public_name, xrpl_account, private_data, private_nonce, private_auth_tag, public_bio) VALUES ($1,'charity','verified',TRUE,$2,$3,'d','n','t',$4::jsonb)",
        [id, name, wallet.classicAddress, JSON.stringify(bio)]);
    }
    const token = createSessionToken();
    await portalStore.createSession({
      tokenHash: hashSessionToken(token), applicationId: id, address: wallet.classicAddress,
      expiresAt: Date.now() + 3600_000, authMethod: 'wallet',
    });
    return { appId: id, token, address: wallet.classicAddress };
  };
  c.pro = async ({ trade = 'plumbing', name = 'Matching Plumbing Pro', role = 'professional' } = {}) => {
    const wallet = xrpl.Wallet.generate();
    const member = await veriproStore.createMember({
      id: randomUUID(), memberRole: role, organizationName: name, tradeCategory: trade, jurisdiction: 'TX',
      xrplAddress: wallet.classicAddress,
      publicRecord: { source: 'state_business_registry', matchResult: 'matched', recordId: 'TX-' + randomUUID() },
      contactEmail: { address: randomUUID() + '@example.org', verified: true },
      status: 'verified',
    });
    await veriproStore.updateMember(member.id, {
      publicRecord: { source: 'state_business_registry', matchResult: 'matched', recordId: 'TX-' + randomUUID() },
      contactEmail: { address: randomUUID() + '@example.org', verified: true },
    });
    const anchor = await veriproStore.ensureAnchorApplication(member, Date.now());
    const token = createSessionToken();
    await portalStore.createSession({
      tokenHash: hashSessionToken(token), applicationId: anchor, address: wallet.classicAddress,
      expiresAt: Date.now() + 3600_000, authMethod: 'wallet',
    });
    return { id: member.id, token, address: wallet.classicAddress };
  };
  c.call = async (method, p, who, body, base = c.baseUrl) => {
    const headers = {};
    if (who) headers.authorization = 'Bearer ' + who.token;
    if (body !== undefined) headers['content-type'] = 'application/json';
    const r = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON */ }
    return { status: r.status, body: json, text };
  };
  c.body = (extra = {}) => ({
    item: 'Water filters', quantity: 3, unitPriceXrp: '5', amountUsd: '100.00', currency: 'XRP',
    description: 'Deliver to the private rear entrance.',
    listingExpiresAt: new Date(Date.now() + 20 * 86400_000).toISOString(),
    cancelAfterDays: 30, tradeCategory: 'plumbing', ...extra,
  });
  c.need = async (charity, extra = {}) => {
    const r = await c.call('POST', '/v1/charity/needs', charity, c.body(extra));
    assert.equal(r.status, 201, r.text);
    return r.body.need;
  };
  c.accept = (need, pro, base = c.baseUrl) => c.call('POST', '/v1/veripro/jobs/' + need.id + '/accept', pro, {}, base);
  c.close = async () => {
    for (const s of servers) {
      s.closeAllConnections();
      await new Promise((resolve) => s.close(resolve));
    }
    if (pool) await pool.end();
    if (admin) {
      await admin.query('DROP SCHEMA ' + schema + ' CASCADE');
      await admin.end();
    }
  };
  return c;
}

module.exports = { matchedJobsFixture, sha256 };
