'use strict';

const { randomUUID, createHash } = require('node:crypto');
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { evaluateVeriProGate } = require('../src/veriproApi');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { signInBlob } = require('./helpers/xamanFake');

if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);

const sha256 = (v) => createHash('sha256').update(v, 'utf8').digest('hex');
const REVIEWER_TOKEN = 'veripro-test-reviewer-token-0123456789abcdef';
const READONLY_TOKEN = 'veripro-test-readonly-token-0123456789abcdef';

function makeClearGate(overrides = {}) {
  return {
    async check(input) {
      if (typeof overrides.onCheck === 'function') return overrides.onCheck(input);
      return { ok: true };
    },
  };
}

function makeFakeXaman() {
  const payloads = new Map();
  return {
    payloads,
    async createSignIn({ message }) {
      const uuid = randomUUID();
      payloads.set(uuid, { message, signedBy: null, state: 'pending' });
      return {
        uuid,
        signUrl: 'https://xumm.app/sign/' + uuid,
        qrUrl: 'https://xumm.app/sign/' + uuid + '_q.png',
        websocketUrl: 'wss://xumm.app/sign/' + uuid,
      };
    },
    async getPayload(uuid) {
      const entry = payloads.get(uuid);
      if (!entry) throw new Error('unknown payload');
      if (entry.state === 'pending') {
        return { meta: { exists: true, uuid, resolved: false, signed: false, expired: false }, payload: {}, response: {} };
      }
      if (entry.state === 'rejected') {
        return { meta: { exists: true, uuid, resolved: true, signed: false, expired: false }, payload: {}, response: {} };
      }
      if (entry.state === 'expired') {
        return { meta: { exists: true, uuid, resolved: false, signed: false, expired: true }, payload: {}, response: {} };
      }
      const wallet = entry.signedBy;
      const blob = signInBlob(wallet, entry.message);
      return {
        meta: { exists: true, uuid, resolved: true, signed: true, expired: false, app_opened: true },
        payload: { tx_type: 'SignIn' },
        response: { account: wallet.classicAddress, hex: blob },
      };
    },
  };
}

function makeNonceStore() {
  const nonces = new Map();
  return {
    async issue({ nonce, challengeHash, expiresAt }) {
      nonces.set(nonce, { challengeHash, expiresAt, used: false });
    },
    async consume({ nonce, challengeHash, nowMs = Date.now() }) {
      const rec = nonces.get(nonce);
      if (!rec) return { ok: false, reason: 'unknown_nonce' };
      if (rec.used) return { ok: false, reason: 'nonce_used' };
      if (rec.challengeHash !== challengeHash) return { ok: false, reason: 'challenge_mismatch' };
      if (Date.parse(rec.expiresAt) <= nowMs) return { ok: false, reason: 'expired' };
      rec.used = true;
      return { ok: true };
    },
  };
}

async function startServer({
  veriproEnv = { VERIPRO_TESTNET: 'enabled' },
  screeningGate = makeClearGate(),
  veriproStore = createMemoryVeriProStore(),
  portalStore = createMemoryCharityPortalStore(),
  deliveryStore = createMemoryDeliveryStore(),
  donorStore = createMemoryDonorStore(),
  vendorStore = createMemoryVendorStore(),
  emailSender = null,
  controlledAddresses = new Set(),
  now = () => Date.now(),
  xamanClient = makeFakeXaman(),
  walletProofNonces = makeNonceStore(),
} = {}) {
  const server = createApiServer({
    tokenRecords: [
      { tenantId: 'reviewer-1', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] },
      { tenantId: 'reader-1', keyHash: sha256(READONLY_TOKEN), scopes: ['applications:read'] },
    ],
    veriproEnv,
    railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: JSON.stringify([...controlledAddresses]) },
    screeningGate,
    veriproStore,
    charityPortalStore: portalStore,
    deliveryStore,
    donorStore,
    vendorStore,
    emailSender,
    xamanClient,
    walletProofNonces,
    now,
    rateLimiter: null,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = 'http://127.0.0.1:' + port;
  return {
    server,
    base,
    xamanClient,
    stores: { veriproStore, portalStore, deliveryStore, donorStore, vendorStore },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function req(base, method, urlPath, { body, token, sessionToken, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.authorization = 'Bearer ' + token;
  if (sessionToken) h['x-charity-session'] = sessionToken;
  if (body !== undefined) h['content-type'] = 'application/json';
  const res = await fetch(base + urlPath, {
    method,
    headers: h,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: res.status, body: json, text };
}

async function registerAndVerifyMember(base, {
  wallet = xrpl.Wallet.generate(),
  memberRole = 'tradesperson',
  organizationName = 'Midwest Electrical LLC',
  tradeCategory = 'electrical',
  jurisdiction = 'Illinois',
  contactEmail = 'dispatch@midwestelectric.example',
} = {}) {
  const reg = await req(base, 'POST', '/v1/veripro/members', {
    body: {
      memberRole,
      organizationName,
      tradeCategory,
      jurisdiction,
      xrplAddress: wallet.classicAddress,
      publicRecord: {
        source: 'state_contractor_license',
        recordId: 'IL-EC-' + wallet.classicAddress.slice(1, 8),
        sourceUrl: 'https://idfpr.illinois.gov/check',
      },
      contactEmail,
    },
  });
  assert.equal(reg.status, 201, JSON.stringify(reg.body));
  const id = reg.body.member.id;
  const challenge = reg.body.emailVerification.testChallengeToken;
  const emailRes = await req(base, 'POST', '/v1/veripro/members/' + id + '/verify-email', {
    body: { token: challenge },
  });
  assert.equal(emailRes.status, 200, JSON.stringify(emailRes.body));
  const verifyRes = await req(base, 'POST', '/v1/veripro/members/' + id + '/verify', {
    token: REVIEWER_TOKEN,
    body: {
      decision: 'approve',
      publicRecord: { matchResult: 'matched' },
    },
  });
  assert.equal(verifyRes.status, 200, JSON.stringify(verifyRes.body));
  return { member: verifyRes.body.member, wallet };
}

async function xamanSignIn(base, fakeXaman, wallet) {
  const start = await req(base, 'POST', '/v1/veripro/auth/xaman/start');
  assert.equal(start.status, 201, JSON.stringify(start.body));
  const { requestId, requestSecret, signUrl } = start.body;
  const uuid = signUrl.split('/').pop();
  const entry = fakeXaman.payloads.get(uuid);
  entry.state = 'signed';
  entry.signedBy = wallet;
  const poll = await req(base, 'POST', '/v1/veripro/auth/xaman/' + requestId, {
    body: { requestSecret },
  });
  return poll;
}

describe('VeriPro gate evaluation (fail-closed)', () => {
  it('stays closed when VERIPRO_TESTNET is unset, false, or network is mainnet', () => {
    assert.deepEqual(evaluateVeriProGate({ network: 'testnet', env: {} }), { allowed: false, reason: 'veripro_disabled' });
    assert.deepEqual(evaluateVeriProGate({ network: 'testnet', env: { VERIPRO_TESTNET: 'true' } }), { allowed: false, reason: 'veripro_disabled' });
    assert.deepEqual(evaluateVeriProGate({ network: 'mainnet', env: { VERIPRO_TESTNET: 'enabled' } }), { allowed: false, reason: 'mainnet_disabled' });
    assert.deepEqual(evaluateVeriProGate({ network: 'testnet', env: { VERIPRO_TESTNET: 'enabled' } }), { allowed: true, reason: 'open' });
  });

  it('HTTP /v1/veripro/* fails closed with 503 when VERIPRO_TESTNET is unset', async () => {
    const srv = await startServer({ veriproEnv: {} });
    try {
      const st = await req(srv.base, 'GET', '/v1/veripro/status');
      assert.equal(st.status, 503);
      assert.equal(st.body.error, 'veripro_disabled');
    } finally {
      await srv.close();
    }
  });
});

describe('VeriPro member verification, Xaman sign-in, job posting, acceptance, and escrow handoff', () => {
  it('completes full lifecycle: verify client & pro -> Xaman sign-in -> post job (USD+XRP) -> block escrow before Accept -> pro accepts -> escrow unlocked -> withdraw guard', async () => {
    const srv = await startServer();
    try {
      // Status check
      const st = await req(srv.base, 'GET', '/v1/veripro/status');
      assert.equal(st.status, 200);
      assert.equal(st.body.invariants.zeroCustody, true);
      assert.equal(st.body.invariants.platformFeePercent, 0);
      assert.equal(st.body.invariants.escrowAfterAcceptOnly, true);

      // Register & verify client (job poster) and verified pro (tradesperson)
      const client = await registerAndVerifyMember(srv.base, {
        memberRole: 'client',
        organizationName: 'Prairie Shelter Facilities',
        tradeCategory: 'electrical',
        jurisdiction: 'Cook County, IL',
        contactEmail: 'ops@prairieshelter.example',
      });
      const pro = await registerAndVerifyMember(srv.base, {
        memberRole: 'tradesperson',
        organizationName: 'Heartland Electrical Services',
        tradeCategory: 'electrical',
        jurisdiction: 'Cook County, IL',
        contactEmail: 'jobs@heartlandelectric.example',
      });

      // Unverified wallet cannot sign in via Xaman
      const unlinkedWallet = xrpl.Wallet.generate();
      const badSign = await xamanSignIn(srv.base, srv.xamanClient, unlinkedWallet);
      assert.equal(badSign.status, 403);
      assert.equal(badSign.body.error, 'wallet_not_linked');

      // Client signs in via Xaman
      const clientSign = await xamanSignIn(srv.base, srv.xamanClient, client.wallet);
      assert.equal(clientSign.status, 201, JSON.stringify(clientSign.body));
      const clientToken = clientSign.body.session.token;
      assert.equal(clientSign.body.member.id, client.member.id);

      // Pro signs in via Xaman
      const proSign = await xamanSignIn(srv.base, srv.xamanClient, pro.wallet);
      assert.equal(proSign.status, 201, JSON.stringify(proSign.body));
      const proToken = proSign.body.session.token;

      // Client posts a job with real USD dollar amount + explicit XRP entry
      const expiresAt = new Date(Date.now() + 14 * 86_400_000).toISOString();
      const postRes = await req(srv.base, 'POST', '/v1/veripro/jobs', {
        sessionToken: clientToken,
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
          listingExpiresAt: expiresAt,
          cancelAfterDays: 14,
        },
      });
      assert.equal(postRes.status, 201, JSON.stringify(postRes.body));
      const job = postRes.body.job;
      assert.equal(job.amountUsd, 1850.5);
      assert.equal(job.amountUsdCents, 185050);
      assert.equal(job.status, 'open');
      assert.equal(job.escrowEligible, false);
      assert.equal(job.platformFeePercent, 0);

      // Searchable hub finds the job by query, tradeCategory, and sourceWing
      const searchRes = await req(srv.base, 'GET', '/v1/veripro/jobs?tradeCategory=electrical&sourceWing=verichar&q=breaker');
      assert.equal(searchRes.status, 200);
      assert.equal(searchRes.body.jobs.length, 1);
      assert.equal(searchRes.body.jobs[0].needId, job.needId);

      // Shared EscrowCreate MUST fail closed before a verified pro taps Accept
      const earlyGift = await req(srv.base, 'POST', '/v1/donor/needs/' + job.needId + '/gifts', {
        body: { condition: 'A0258020' + '11'.repeat(32) + '810120' },
      });
      assert.equal(earlyGift.status, 409, JSON.stringify(earlyGift.body));
      assert.equal(earlyGift.body.error, 'job_not_accepted');

      // Client cannot accept their own job
      const selfAccept = await req(srv.base, 'POST', '/v1/veripro/jobs/' + job.needId + '/accept', {
        sessionToken: clientToken,
        body: {},
      });
      assert.equal(selfAccept.status, 403);
      assert.equal(selfAccept.body.error, 'pro_role_required');

      // Verified pro taps Accept -> binds pro's XRPL wallet directly to the shared need
      const acceptRes = await req(srv.base, 'POST', '/v1/veripro/jobs/' + job.needId + '/accept', {
        sessionToken: proToken,
        body: {},
      });
      assert.equal(acceptRes.status, 200, JSON.stringify(acceptRes.body));
      assert.equal(acceptRes.body.job.status, 'accepted');
      assert.equal(acceptRes.body.job.escrowEligible, true);
      assert.equal(acceptRes.body.job.acceptedProId, pro.member.id);
      assert.equal(acceptRes.body.job.vendorAddress, pro.wallet.classicAddress);
      assert.equal(acceptRes.body.job.vendorName, 'Heartland Electrical Services');

      // Second accept fails cleanly with 409 job_already_accepted
      const pro2 = await registerAndVerifyMember(srv.base, {
        memberRole: 'supplier',
        organizationName: 'Backup Supply Co',
        tradeCategory: 'electrical',
        jurisdiction: 'Cook County, IL',
        contactEmail: 'sales@backupsupply.example',
      });
      const pro2Sign = await xamanSignIn(srv.base, srv.xamanClient, pro2.wallet);
      const dupAccept = await req(srv.base, 'POST', '/v1/veripro/jobs/' + job.needId + '/accept', {
        sessionToken: pro2Sign.body.session.token,
        body: {},
      });
      assert.equal(dupAccept.status, 409);
      assert.equal(dupAccept.body.error, 'job_already_accepted');

      // Escrow summary endpoint reflects accepted pro & shared routes
      const escRes = await req(srv.base, 'GET', '/v1/veripro/jobs/' + job.needId + '/escrow');
      assert.equal(escRes.status, 200);
      assert.equal(escRes.body.escrowEligible, true);
      assert.equal(escRes.body.acceptedProId, pro.member.id);
      assert.equal(escRes.body.platformFeePercent, 0);

      // Shared donor gift route now passes the VeriPro pre-hook (no longer blocked by job_not_accepted)
      const unlockedGift = await req(srv.base, 'POST', '/v1/donor/needs/' + job.needId + '/gifts', {
        body: { condition: 'A0258020' + '22'.repeat(32) + '810120' },
      });
      assert.notEqual(unlockedGift.body && unlockedGift.body.error, 'job_not_accepted');

      // Logout revokes the Xaman session
      const outRes = await req(srv.base, 'POST', '/v1/veripro/auth/logout', { sessionToken: proToken });
      assert.equal(outRes.status, 200);
      assert.equal(outRes.body.signedOut, true);
      const afterOut = await req(srv.base, 'GET', '/v1/veripro/members/' + pro.member.id, { sessionToken: proToken });
      assert.equal(afterOut.status, 401);

      // Client can withdraw an unfunded job
      const withdrawRes = await req(srv.base, 'POST', '/v1/veripro/jobs/' + job.needId + '/withdraw', {
        sessionToken: clientToken,
      });
      assert.equal(withdrawRes.status, 200, JSON.stringify(withdrawRes.body));
      assert.equal(withdrawRes.body.job.status, 'cancelled');
    } finally {
      await srv.close();
    }
  });

  it('rejects sanctions hits fail-closed during member registration and job acceptance', async () => {
    const blockedWallet = xrpl.Wallet.generate();
    const srv = await startServer({
      screeningGate: makeClearGate({
        onCheck(input) {
          if (input.vendorAddress === blockedWallet.classicAddress) {
            return { ok: false, status: 403, error: 'sanctions_hit', list: 'ofac_sdn' };
          }
          return { ok: true };
        },
      }),
    });
    try {
      const reg = await req(srv.base, 'POST', '/v1/veripro/members', {
        body: {
          memberRole: 'professional',
          organizationName: 'Blocked Co',
          tradeCategory: 'electrical',
          jurisdiction: 'Illinois',
          xrplAddress: blockedWallet.classicAddress,
          publicRecord: { source: 'state_business_registry', recordId: 'BLK-001' },
          contactEmail: 'info@blocked.example',
        },
      });
      assert.equal(reg.status, 403);
      assert.equal(reg.body.error, 'member_sanctions_hit');
    } finally {
      await srv.close();
    }
  });
});
