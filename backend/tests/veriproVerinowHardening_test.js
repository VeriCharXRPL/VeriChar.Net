'use strict';

/**
 * Security hardening regression tests for:
 *  - B-1: VeriPro refuses member registration (503 email_unavailable) when emailSender is missing,
 *         and never returns testChallengeToken.
 *  - B-3: Turnstile required on /v1/account/contact/start, /v1/verinow/applicants, /v1/veripro/members;
 *         native mobile client:'mobile' uses tighter per-IP + per-contact caps;
 *         per-email-hash 3/15m send cap on VeriNow & VeriPro;
 *         Twilio SMS country allowlist (default US) and daily global cap.
 *  - B-6: VeriPro and VeriNow routes authenticate before checking resource existence.
 *  - B-7: VeriNow normalizes officialEmail.address via emailLogin.normalizeEmail -> 400 invalid_email.
 */

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createMemoryVeriNowStore } = require('../src/verinowStore');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createSmsSender } = require('../src/accountSecurity');

const DATA_KEY = Buffer.alloc(32, 5).toString('hex');
const REVIEWER_TOKEN = 'rev-hardening-token';
const sha256 = (v) => createHash('sha256').update(v).digest('hex');

async function req(base, method, urlPath, { body, token, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.authorization = 'Bearer ' + token;
  if (body !== undefined) h['content-type'] = 'application/json';
  const res = await fetch(base + urlPath, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch { json = null; }
  return { status: res.status, body: json };
}

function makeVpMemberBody(wallet, email = 'pro@example.org', extra = {}) {
  return {
    memberRole: 'tradesperson',
    organizationName: 'Acme Builders',
    tradeCategory: 'electrical',
    jurisdiction: 'Illinois, US',
    xrplAddress: wallet.classicAddress,
    publicRecord: { source: 'state_contractor_license', recordId: 'IL-12345', sourceUrl: 'https://idfpr.illinois.gov' },
    contactEmail: email,
    ...extra,
  };
}

function makeVnApplicantBody(wallet, email = 'ops@fema.gov', extra = {}) {
  return {
    applicantType: 'fema_agency',
    organizationName: 'FEMA Region 4',
    jurisdiction: 'Florida, US',
    xrplAddress: wallet.classicAddress,
    publicRecord: { source: 'fema_directory', recordId: 'FEMA-001', officialDomain: 'fema.gov', sourceUrl: 'https://www.fema.gov' },
    officialEmail: { address: email },
    ...extra,
  };
}

describe('VeriPro / VeriNow / Contact-Start hardening (B-1, B-3, B-6, B-7)', () => {
  const servers = [];
  after(async () => {
    for (const s of servers) await new Promise((r) => s.close(r));
  });

  async function boot(opts = {}) {
    const sentEmails = [];
    const server = createApiServer({
      tokenRecords: [{ tenantId: 'rev', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] }],
      corsOrigins: ['https://verichar.net'],
      rateLimiter: null,
      applicationDataKey: DATA_KEY,
      accountSecurityStore: createMemoryAccountSecurityStore(),
      charityPortalStore: createMemoryCharityPortalStore(),
      deliveryStore: createMemoryDeliveryStore(),
      donorStore: createMemoryDonorStore(),
      vendorStore: createMemoryVendorStore(),
      verinowStore: createMemoryVeriNowStore(),
      veriproStore: createMemoryVeriProStore(),
      verinowEnv: { VERINOW_TESTNET: 'enabled' },
      veriproEnv: { VERIPRO_TESTNET: 'enabled' },
      screeningGate: { async check() { return { ok: true }; } },
      emailSender: opts.emailSender === undefined ? { name: 'test', send: async (m) => { sentEmails.push(m); } } : opts.emailSender,
      verifyContactStartChallenge: opts.verifyContactStartChallenge || (async (t) => t === 'good-contact'),
      verifyVeriNowChallenge: opts.verifyVeriNowChallenge || (async (t) => t === 'good-verinow'),
      verifyVeriProChallenge: opts.verifyVeriProChallenge || (async (t) => t === 'good-veripro'),
      ...opts,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    return { base: 'http://127.0.0.1:' + server.address().port, sentEmails };
  }

  it('B-1: POST /v1/veripro/members fails closed (503 email_unavailable) without emailSender and never echoes testChallengeToken', async () => {
    const noMail = await boot({ emailSender: null });
    const w = xrpl.Wallet.generate();
    const r = await req(noMail.base, 'POST', '/v1/veripro/members', { body: makeVpMemberBody(w, 'a@example.org', { challengeToken: 'good-veripro' }) });
    assert.deepEqual([r.status, r.body.error], [503, 'email_unavailable']);

    const withMail = await boot();
    const r2 = await req(withMail.base, 'POST', '/v1/veripro/members', { body: makeVpMemberBody(w, 'a@example.org', { challengeToken: 'good-veripro' }) });
    assert.equal(r2.status, 201, JSON.stringify(r2.body));
    assert.equal(r2.body.emailVerification.testChallengeToken, undefined);
    assert.equal(withMail.sentEmails.length, 1);
  });

  it('B-3: Turnstile required on contact/start, verinow/applicants, veripro/members; mobile fallback enforces tight per-IP cap; email hash capped at 3/15m', async () => {
    const { base } = await boot();
    // 1. contact/start rejects missing/bad Turnstile for web
    const badC = await req(base, 'POST', '/v1/account/contact/start', { body: { role: 'donor', method: 'email', email: 'a@example.org' } });
    assert.deepEqual([badC.status, badC.body.error], [403, 'security_check_failed']);
    const okC = await req(base, 'POST', '/v1/account/contact/start', { body: { role: 'donor', method: 'email', email: 'a@example.org', challengeToken: 'good-contact' } });
    assert.equal(okC.status, 202);

    // Native mobile path (client:'mobile' without Origin) works without Turnstile, but hits 5/min per-IP cap
    for (let i = 0; i < 5; i++) {
      const m = await req(base, 'POST', '/v1/account/contact/start', {
        body: { role: 'donor', method: 'email', email: `mob${i}@example.org`, client: 'mobile' },
        headers: { 'cf-connecting-ip': '203.0.113.55' },
      });
      assert.equal(m.status, 202, 'mobile #' + i);
    }
    const m6 = await req(base, 'POST', '/v1/account/contact/start', {
      body: { role: 'donor', method: 'email', email: 'mob5@example.org', client: 'mobile' },
      headers: { 'cf-connecting-ip': '203.0.113.55' },
    });
    assert.deepEqual([m6.status, m6.body.error], [429, 'rate_limited']);

    // Client-controlled X-Forwarded-For must NOT bypass the mobile per-IP rate limit
    for (let i = 0; i < 5; i++) {
      const xff = await req(base, 'POST', '/v1/account/contact/start', {
        body: { role: 'donor', method: 'email', email: `spoof${i}@example.org`, client: 'mobile' },
        headers: { 'x-forwarded-for': `198.51.100.${i + 1}` },
      });
      assert.equal(xff.status, 202, 'spoof xff #' + i);
    }
    const xff6 = await req(base, 'POST', '/v1/account/contact/start', {
      body: { role: 'donor', method: 'email', email: 'spoof5@example.org', client: 'mobile' },
      headers: { 'x-forwarded-for': '198.51.100.99' },
    });
    assert.deepEqual([xff6.status, xff6.body.error], [429, 'rate_limited']);

    // 2. verinow/applicants requires Turnstile and caps email sends at 3/15m
    const badVn = await req(base, 'POST', '/v1/verinow/applicants', { body: makeVnApplicantBody(xrpl.Wallet.generate(), 'cap@fema.gov') });
    assert.deepEqual([badVn.status, badVn.body.error], [403, 'security_check_failed']);
    for (let i = 0; i < 3; i++) {
      const okVn = await req(base, 'POST', '/v1/verinow/applicants', {
        body: makeVnApplicantBody(xrpl.Wallet.generate(), 'cap@fema.gov', { challengeToken: 'good-verinow' }),
      });
      assert.equal(okVn.status, 201, JSON.stringify(okVn.body));
    }
    const capVn = await req(base, 'POST', '/v1/verinow/applicants', {
      body: makeVnApplicantBody(xrpl.Wallet.generate(), 'cap@fema.gov', { challengeToken: 'good-verinow' }),
    });
    assert.deepEqual([capVn.status, capVn.body.error], [429, 'too_many_codes']);

    // 3. veripro/members requires Turnstile and caps email sends at 3/15m
    const badVp = await req(base, 'POST', '/v1/veripro/members', { body: makeVpMemberBody(xrpl.Wallet.generate(), 'vpcap@example.org') });
    assert.deepEqual([badVp.status, badVp.body.error], [403, 'security_check_failed']);
    for (let i = 0; i < 3; i++) {
      const okVp = await req(base, 'POST', '/v1/veripro/members', {
        body: makeVpMemberBody(xrpl.Wallet.generate(), 'vpcap@example.org', { challengeToken: 'good-veripro' }),
      });
      assert.equal(okVp.status, 201, JSON.stringify(okVp.body));
    }
    const capVp = await req(base, 'POST', '/v1/veripro/members', {
      body: makeVpMemberBody(xrpl.Wallet.generate(), 'vpcap@example.org', { challengeToken: 'good-veripro' }),
    });
    assert.deepEqual([capVp.status, capVp.body.error], [429, 'too_many_codes']);
  });

  it('B-3: Twilio SMS sender enforces country allowlist (default US) and daily global cap', async () => {
    let sent = 0;
    const sender = createSmsSender({
      SMS_PROVIDER: 'twilio',
      TWILIO_ACCOUNT_SID: 'AC' + 'a'.repeat(32),
      TWILIO_AUTH_TOKEN: 'secret-token',
      TWILIO_FROM: '+13125550100',
      SMS_DAILY_CAP: '2',
    }, {
      fetchImpl: async () => { sent += 1; return { ok: true, status: 201 }; },
    });
    // Non-US number refused by default
    await assert.rejects(() => sender.send({ to: '+447911123456', text: 'code' }), /sms_country_not_allowed/);
    // US numbers allowed up to daily cap (2)
    await sender.send({ to: '+13125550101', text: 'code 1' });
    await sender.send({ to: '+13125550102', text: 'code 2' });
    assert.equal(sent, 2);
    await assert.rejects(() => sender.send({ to: '+13125550103', text: 'code 3' }), /sms_daily_cap_reached/);
  });

  it('B-6: VeriPro and VeriNow routes return 401 before revealing whether a member/job/need exists', async () => {
    const { base } = await boot();
    const missingId = randomUUID();
    const r1 = await req(base, 'GET', '/v1/veripro/members/' + missingId);
    assert.deepEqual([r1.status, r1.body.error], [401, 'unauthorized']);
    const r2 = await req(base, 'POST', '/v1/veripro/jobs', {
      body: { posterMemberId: missingId, tradeCategory: 'electrical', jobTitle: 'Wire', jurisdiction: 'IL', scopeSummary: 'x', amountUsd: 100, unitPriceXrp: '10', quantity: 1, listingExpiresAt: '2027-01-01T00:00:00Z', cancelAfterDays: 7 },
    });
    assert.deepEqual([r2.status, r2.body.error], [401, 'unauthorized']);
    const r3 = await req(base, 'POST', '/v1/veripro/jobs/' + missingId + '/accept', { body: {} });
    assert.deepEqual([r3.status, r3.body.error], [401, 'unauthorized']);
    const r4 = await req(base, 'POST', '/v1/veripro/jobs/' + missingId + '/withdraw', { body: {} });
    assert.deepEqual([r4.status, r4.body.error], [401, 'unauthorized']);
    const r5 = await req(base, 'POST', '/v1/verinow/needs/' + missingId + '/withdraw', { body: {} });
    assert.deepEqual([r5.status, r5.body.error], [401, 'unauthorized']);
  });

  it('B-7: VeriNow applicant registration normalizes email and rejects invalid emails with 400 invalid_email', async () => {
    const { base } = await boot();
    const bad = await req(base, 'POST', '/v1/verinow/applicants', {
      body: makeVnApplicantBody(xrpl.Wallet.generate(), 'not-an-email', { challengeToken: 'good-verinow' }),
    });
    assert.deepEqual([bad.status, bad.body.error], [400, 'invalid_email']);
  });
});
