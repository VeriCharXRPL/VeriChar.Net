'use strict';

// Runtime regression: the VeriPro feed and job detail must load when a job has an escrow.
// escrowSummaryForJob used to call rolloverPrompt.evaluate (not exported), so every such
// request ended as 503 veripro_unavailable.

const { randomUUID, createHash } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { signInBlob } = require('./helpers/xamanFake');

if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);

const sha256 = (v) => createHash('sha256').update(v, 'utf8').digest('hex');
const REVIEWER_TOKEN = 'veripro-escrow-feed-reviewer-token-0123456789';

function makeFakeXaman() {
  const payloads = new Map();
  return {
    payloads,
    async createSignIn({ message }) {
      const uuid = randomUUID();
      payloads.set(uuid, { message, signedBy: null });
      return { uuid, signUrl: 'https://xumm.app/sign/' + uuid, qrUrl: 'https://xumm.app/sign/' + uuid + '_q.png', websocketUrl: 'wss://xumm.app/sign/' + uuid };
    },
    async getPayload(uuid) {
      const entry = payloads.get(uuid);
      if (!entry) throw new Error('unknown payload');
      if (!entry.signedBy) return { meta: { exists: true, uuid, resolved: false, signed: false, expired: false }, payload: {}, response: {} };
      return {
        meta: { exists: true, uuid, resolved: true, signed: true, expired: false, app_opened: true },
        payload: { tx_type: 'SignIn' },
        response: { account: entry.signedBy.classicAddress, hex: signInBlob(entry.signedBy, entry.message) },
      };
    },
  };
}

async function startServer() {
  const xamanClient = makeFakeXaman();
  const stores = {
    veriproStore: createMemoryVeriProStore(),
    portalStore: createMemoryCharityPortalStore(),
    deliveryStore: createMemoryDeliveryStore(),
    donorStore: createMemoryDonorStore(),
    vendorStore: createMemoryVendorStore(),
  };
  const server = createApiServer({
    tokenRecords: [{ tenantId: 'reviewer-1', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] }],
    veriproEnv: { VERIPRO_TESTNET: 'enabled' },
    screeningGate: { async check() { return { ok: true }; } },
    veriproStore: stores.veriproStore,
    charityPortalStore: stores.portalStore,
    deliveryStore: stores.deliveryStore,
    donorStore: stores.donorStore,
    vendorStore: stores.vendorStore,
    emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
    verifyVeriProChallenge: async () => true,
    xamanClient,
    rateLimiter: null,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    base: 'http://127.0.0.1:' + server.address().port,
    xamanClient,
    stores,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

const emails = [];

async function req(base, method, urlPath, { body, token, sessionToken } = {}) {
  const headers = {};
  if (token || sessionToken) headers.authorization = 'Bearer ' + (token || sessionToken);
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(base + urlPath, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: res.status, body: json, text };
}

async function registerAndVerify(srv, { memberRole, organizationName, contactEmail }) {
  const wallet = xrpl.Wallet.generate();
  const reg = await req(srv.base, 'POST', '/v1/veripro/members', {
    body: {
      memberRole, organizationName, tradeCategory: 'electrical', jurisdiction: 'Illinois',
      xrplAddress: wallet.classicAddress,
      publicRecord: { source: 'state_contractor_license', recordId: 'IL-EC-' + wallet.classicAddress.slice(1, 8), sourceUrl: 'https://idfpr.illinois.gov/check' },
      contactEmail,
    },
  });
  assert.equal(reg.status, 201, JSON.stringify(reg.body));
  const id = reg.body.member.id;
  const sent = [...emails].reverse().find((m) => m.to === contactEmail);
  assert.ok(sent, 'verification email sent');
  const verified = await req(srv.base, 'POST', '/v1/veripro/members/' + id + '/verify-email', { body: { token: sent.text.split(': ').pop().trim() } });
  assert.equal(verified.status, 200, JSON.stringify(verified.body));
  const approved = await req(srv.base, 'POST', '/v1/veripro/members/' + id + '/verify', {
    token: REVIEWER_TOKEN, body: { decision: 'approve', publicRecord: { matchResult: 'matched' } },
  });
  assert.equal(approved.status, 200, JSON.stringify(approved.body));
  const start = await req(srv.base, 'POST', '/v1/veripro/auth/xaman/start');
  assert.equal(start.status, 201, JSON.stringify(start.body));
  const entry = srv.xamanClient.payloads.get(start.body.signUrl.split('/').pop());
  entry.signedBy = wallet;
  const poll = await req(srv.base, 'POST', '/v1/veripro/auth/xaman/' + start.body.requestId, { body: { requestSecret: start.body.requestSecret } });
  assert.equal(poll.status, 201, JSON.stringify(poll.body));
  return { member: approved.body.member, wallet, token: poll.body.session.token };
}

describe('VeriPro feed with an escrowed job', () => {
  it('lists and opens a job that has an escrow instead of returning 503', async () => {
    const srv = await startServer();
    try {
      const client = await registerAndVerify(srv, { memberRole: 'client', organizationName: 'Prairie Shelter Facilities', contactEmail: 'ops@prairieshelter.example' });
      const pro = await registerAndVerify(srv, { memberRole: 'tradesperson', organizationName: 'Heartland Electrical Services', contactEmail: 'jobs@heartlandelectric.example' });
      const post = await req(srv.base, 'POST', '/v1/veripro/jobs', {
        sessionToken: client.token,
        body: {
          posterMemberId: client.member.id,
          tradeCategory: 'electrical',
          sourceWing: 'verichar',
          jobTitle: 'Main breaker panel replacement',
          jurisdiction: 'Cook County, IL',
          scopeSummary: 'Replace 200A main panel and certify circuits for shelter kitchen.',
          amountUsd: 1850.5,
          unitPriceXrp: 925.25,
          quantity: 1,
          listingExpiresAt: new Date(Date.now() + 14 * 86_400_000).toISOString(),
          cancelAfterDays: 14,
        },
      });
      assert.equal(post.status, 201, JSON.stringify(post.body));
      const needId = post.body.job.needId;
      const accept = await req(srv.base, 'POST', '/v1/veripro/jobs/' + needId + '/accept', { sessionToken: pro.token, body: {} });
      assert.equal(accept.status, 200, JSON.stringify(accept.body));

      const before = await req(srv.base, 'GET', '/v1/veripro/jobs');
      assert.equal(before.status, 200, 'feed works before the escrow exists');

      const escrow = await srv.stores.deliveryStore.linkEscrow({
        id: randomUUID(), needId, owner: xrpl.Wallet.generate().classicAddress, sequence: 7,
        destination: pro.wallet.classicAddress, destinationTag: 7, amountDrops: '10000000',
        condition: 'A0258020' + '55'.repeat(32) + '810120', cancelAfter: 900_000_000, createTxHash: 'E'.repeat(64),
      }, Date.now());
      assert.equal(escrow.status, 'funded');

      for (const path of ['/v1/veripro/jobs', '/v1/veripro/jobs?sourceWing=verichar', '/v1/veripro/jobs/' + needId]) {
        const res = await req(srv.base, 'GET', path, { sessionToken: pro.token });
        assert.equal(res.status, 200, path + ' -> ' + res.status + ' ' + res.text.slice(0, 200));
      }
      const detail = await req(srv.base, 'GET', '/v1/veripro/jobs/' + needId, { sessionToken: pro.token });
      const job = detail.body.job || detail.body;
      assert.equal(job.escrow && job.escrow.id, escrow.id, 'detail shows the linked escrow: ' + detail.text.slice(0, 400));
      assert.ok(job.rollover && typeof job.rollover === 'object', 'rollover evaluation is returned');
      assert.equal(job.rollover.needsRolloverPrompt, false);

      const list = await req(srv.base, 'GET', '/v1/veripro/jobs', { sessionToken: pro.token });
      const listed = (list.body.jobs || []).find((j) => j.needId === needId);
      assert.ok(listed, 'escrowed job is in the feed');
      assert.equal(listed.escrow && listed.escrow.id, escrow.id);
    } finally {
      await srv.close();
    }
  });
});
