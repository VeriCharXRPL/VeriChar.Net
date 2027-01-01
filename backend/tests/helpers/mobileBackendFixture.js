'use strict';

const { randomBytes, randomUUID, createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const { createMemoryAccountSecurityStore, createPgAccountSecurityStore } = require('../../src/accountSecurityStore');
const { createMemoryReviewStore } = require('../../src/reviewStore');
const { createMemoryNonceStore, createPgNonceStore } = require('../../src/walletProofNonces');
const { createMemoryCharityPortalStore, createPgCharityPortalStore } = require('../../src/charityPortalStore');
const { createMemoryDeliveryStore, createPgDeliveryStore } = require('../../src/deliveryStore');
const { createMemoryDonorStore, createPgDonorStore } = require('../../src/donorStore');
const { createMemoryVendorStore, createPgVendorStore } = require('../../src/vendorStore');
const { createMemoryVeriProStore, createPgVeriProStore } = require('../../src/veriproStore');
const { createApplicationStore } = require('../../src/applicationStore');
const { encryptPrivateData } = require('../../src/applicationData');
const { createSessionToken, hashSessionToken } = require('../../src/charityPortal');
const { generateConditionPair } = require('../../src/condition');
const { runMigrations } = require('../../src/migrate');
const { createFakeApplicationStore } = require('./fakeApplicationStore');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const sha = (v) => createHash('sha256').update(v).digest('hex');
const DAY = 86400000;

async function fixture(t, { postgres = false } = {}) {
  const clock = Date.now();
  const charity = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();
  const donor = xrpl.Wallet.generate();
  let pool = null;
  let admin = null;
  let schema = null;
  let apps, portal, delivery, donors, accounts, vendors, veripro;
  const reviewStore = createMemoryReviewStore();

  if (postgres) {
    const { Pool } = require('pg');
    const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
    schema = 'vc_mobile_backend_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: url, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: url, max: 4, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    apps = createApplicationStore({ pool });
    portal = createPgCharityPortalStore({ pool });
    delivery = createPgDeliveryStore({ pool });
    donors = createPgDonorStore({ pool });
    accounts = createPgAccountSecurityStore({ pool });
    vendors = createPgVendorStore({ pool, applicationDataKey: DATA_KEY });
    veripro = createPgVeriProStore({ pool });
  } else {
    apps = createFakeApplicationStore();
    portal = createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) });
    delivery = createMemoryDeliveryStore();
    donors = createMemoryDonorStore();
    accounts = createMemoryAccountSecurityStore();
    vendors = createMemoryVendorStore();
    veripro = createMemoryVeriProStore();
  }

  const resolveCharity = async (id) => {
    const app = await apps.getForReview(id);
    if (!app) return null;
    const state = await reviewStore.getReviewState(id);
    return { ...app, flagged_at: app.flagged_at || state?.flaggedAt || null };
  };
  const server = createApiServer({
    tokenRecords: [],
    corsOrigins: ['https://verichar.net'],
    applicationStore: apps,
    applicationDataKey: DATA_KEY,
    verifyApplication: async () => true,
    walletProofNonces: postgres ? createPgNonceStore({ pool }) : createMemoryNonceStore(),
    charityPortalStore: portal,
    rateLimiter: null,
    railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
    resolveCharity,
    reviewStore,
    xamanClient: null,
    now: () => clock,
    codeHash: 'c'.repeat(40),
    vendorTrust: { trustedReceivers: new Set() },
    deliveryStore: delivery,
    donorStore: donors,
    vendorStore: vendors,
    accountSecurityStore: accounts,
    accountSecurityEnforced: false,
    veriproStore: veripro,
    veriproEnv: { VERIPRO_TESTNET: 'enabled' },
    screeningGate: { async check() { return { ok: true }; } },
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    if (pool) {
      await pool.end();
      await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
      await admin.end();
    }
  });

  async function call(method, path, { body, headers = {}, account, bearer } = {}) {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (account) h['x-verichar-account-session'] = account;
    if (bearer) h.authorization = 'Bearer ' + bearer;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return { status: res.status, body: json, text, headers: res.headers };
  }

  async function addCharity(o = {}) {
    const id = randomUUID();
    const address = o.address || charity.classicAddress;
    const status = o.status || 'verified';
    const privateData = {
      organizationName: o.name || 'Lakeside Community Health',
      contactName: 'Private Contact Person',
      contactEmail: 'private-contact@example.org',
      website: '',
      taxId: o.ein || '123456789',
      xrplAccount: address,
      publicSummary: '',
    };
    await apps.create({
      id, kind: o.kind || 'charity', publicName: '', publicSummary: '', xrplAccount: null, publicListing: false,
    }, encryptPrivateData(privateData, Buffer.from(DATA_KEY, 'hex'), { id, kind: o.kind || 'charity' }));
    await setApp(id, { status });
    return id;
  }

  async function setApp(id, patch) {
    if (postgres) {
      for (const [key, value] of Object.entries(patch)) {
        if (!['status', 'flagged_at', 'public_listing', 'public_name', 'xrpl_account'].includes(key)) throw new Error('unsupported field');
        await pool.query('UPDATE applications SET ' + key + ' = $2 WHERE id = $1', [id, value]);
      }
    } else {
      Object.assign(apps.rows.get(id), patch);
    }
  }

  async function account(role = 'charity', address = role === 'vendor' ? vendor.classicAddress : charity.classicAddress, o = {}) {
    let a = address ? await accounts.getAccount(role, address) : null;
    if (!a) {
      a = address
        ? await accounts.createAccount({ id: randomUUID(), role, address }, clock)
        : await accounts.createContactAccount({ id: randomUUID(), role, contactMethod: 'email', contactHash: sha(randomUUID()), contactEnc: { sealed: true } }, clock);
    }
    const token = 'vcas_' + randomBytes(32).toString('hex');
    await accounts.createSession({
      tokenHash: sha(token),
      accountId: a.id,
      expiresAt: new Date(clock + (o.expiresIn ?? 3600000)).toISOString(),
      passcodeOk: o.passcodeOk ?? true,
      secondFactorOk: o.secondFactorOk ?? true,
    });
    return { token, id: a.id, hash: sha(token) };
  }

  async function walletSession(applicationId, address = charity.classicAddress, authMethod = 'wallet') {
    const token = createSessionToken();
    await portal.createSession({
      tokenHash: hashSessionToken(token), applicationId, address,
      expiresAt: new Date(clock + 3600000).toISOString(), authMethod,
    });
    return token;
  }

  function needBody(o = {}) {
    return {
      item: 'Winter blankets', quantity: 2, unitPriceXrp: '1.5', vendorName: 'Warm Goods Co',
      vendorAddress: vendor.classicAddress, description: 'Private delivery description',
      listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21, ...o,
    };
  }

  let sequence = 0;
  async function addNeed(applicationId, o = {}) {
    return portal.createNeed({
      id: randomUUID(), applicationId, item: 'Winter blankets', quantity: 2,
      unitPriceDrops: '1500000', totalDrops: '3000000', currency: 'XRP',
      vendorName: 'Warm Goods Co', vendorAddress: vendor.classicAddress,
      description: 'Private delivery description',
      listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21,
      amountUsdCents: 25000, ...o,
    }, { account: charity.classicAddress, method: 'wallet' }, { nowMs: clock });
  }

  async function addEscrow(applicationId, o = {}) {
    sequence += 1;
    const destination = o.destination || vendor.classicAddress;
    const need = o.need || await addNeed(applicationId, {
      vendorAddress: destination,
      ...(Object.hasOwn(o, 'usd') ? { amountUsdCents: o.usd } : {}),
      ...(o.item !== undefined ? { item: o.item } : {}),
    });
    const id = randomUUID();
    const linked = await delivery.linkEscrow({
      id, needId: need.id, owner: donor.classicAddress, sequence,
      condition: generateConditionPair().condition, destination,
      destinationTag: need.destinationTag, amountDrops: o.amountDrops || '3000001',
      cancelAfter: 900000000, finishAfter: null,
      createTxHash: sha('create' + id).toUpperCase(),
      createdOnLedgerAt: '2025-11-01T00:00:00.000Z',
      ...(postgres ? {} : {
        gps: { latitude: 41.123456, longitude: -87.654321 },
        trackingNumber: 'SECRET-TRACKING-123',
        contactEmail: 'private-contact@example.org',
        privateKey: 'SECRET-PRIVATE-KEY',
      }),
    }, clock);
    if (linked.conflict) throw new Error(linked.conflict);
    const status = o.status || 'released';
    if (status === 'released' || status === 'refunded') {
      await delivery.closeEscrow(id, {
        status, closeTxHash: sha('close' + id).toUpperCase(),
        closedAt: o.closedAt || '2026-06-01T00:00:00.000Z',
        closedBy: destination, releasedWithConfirmedProof: true,
      }, clock);
    } else if (status !== 'funded') {
      if (postgres) throw new Error('unsupported database status');
      await delivery.closeEscrow(id, {
        status, closeTxHash: null, closedAt: o.closedAt || '2026-06-01T00:00:00.000Z', closedBy: destination,
      }, clock);
    }
    if (o.undated) {
      if (postgres) await pool.query('UPDATE charity_need_escrows SET closed_at = NULL WHERE id = $1', [id]);
      else {
        // Memory store closes with a timestamp; tests use the pure helper for undated memory records.
        throw new Error('undated fixture requires Postgres');
      }
    }
    return { id, need };
  }

  return {
    clock, charity, vendor, donor, apps, portal, delivery, donors, accounts, vendors, veripro,
    reviewStore, pool, call, addCharity, setApp, account, walletSession, needBody, addNeed, addEscrow, resolveCharity,
  };
}

module.exports = { fixture, sha };
