'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryVeriNowStore } = require('../src/verinowStore');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createSessionToken } = require('../src/charityPortal');

const sha256 = (v) => createHash('sha256').update(v).digest('hex');
const wallets = Array.from({ length: 5 }, () => xrpl.Wallet.generate());

async function req(base, method, urlPath, { body, headers = {} } = {}) {
  const h = { ...headers };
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

describe('Rate limiting, client IP and registration hardening', () => {
  const servers = [];
  after(async () => {
    for (const s of servers) await new Promise((r) => s.close(r));
  });

  async function boot(opts = {}) {
    const veriproStore = createMemoryVeriProStore();
    const verinowStore = createMemoryVeriNowStore();
    const charityPortalStore = createMemoryCharityPortalStore();
    const sentEmails = [];
    const server = createApiServer({
      tokenRecords: [{ tenantId: 'rev', keyHash: sha256('rev-hardening-token-0123456789abcdef'), scopes: ['applications:review'] }],
      corsOrigins: ['https://verichar.net'],
      rateLimiter: null,
      applicationDataKey: Buffer.alloc(32, 5).toString('hex'),
      accountSecurityStore: createMemoryAccountSecurityStore(),
      charityPortalStore,
      verinowStore,
      veriproStore,
      verinowEnv: { VERINOW_TESTNET: 'enabled' },
      veriproEnv: { VERIPRO_TESTNET: 'enabled' },
      screeningGate: { async check() { return { ok: true }; } },
      emailSender: opts.emailSender === undefined ? { name: 'test', send: async (m) => { sentEmails.push(m); } } : opts.emailSender,
      ...(opts.defaultTurnstile ? {} : { verifyContactStartChallenge: async (t) => t === 'good-contact' }),
      verifyVeriNowChallenge: opts.verifyVeriNowChallenge || (async (t) => t === 'good-verinow'),
      verifyVeriProChallenge: opts.verifyVeriProChallenge || (async (t) => t === 'good-veripro'),
      ...opts,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    server.unref();
    servers.push(server);
    return { base: 'http://127.0.0.1:' + server.address().port, sentEmails, veriproStore, verinowStore, charityPortalStore };
  }

  const registerPro = (f, i, email, extra = {}) => req(f.base, 'POST', '/v1/veripro/members', {
    body: makeVpMemberBody(wallets[i], email, { challengeToken: 'good-veripro', ...extra }),
  });
  const registerNow = (f, i, email) => req(f.base, 'POST', '/v1/verinow/applicants', {
    body: makeVnApplicantBody(wallets[i], email, { challengeToken: 'good-verinow' }),
  });

  it('Mainnet refuses to start for every value that disables rate limiting', async () => {
    const { start, assertMainnetStartAllowed } = require('../src/server');
    const { createRateLimiter } = require('../src/securityHeaders');
    const env = {
      NETWORK: 'mainnet',
      MAINNET_ENABLED: 'true',
      APPLICATION_DATA_KEY: '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6',
      VAULT_VERIFIER_PEPPER: '7b2e9c4a1d6f8035b2e4d6f8103a5c7e9b1d3f507284a6c8e0f123456789abcd',
      DATABASE_URL: 'postgres://verichar:pw@db.example.com:5432/verichar',
      TURNSTILE_SECRET_KEY: 'turnstile-secret',
      CARRIER_WEBHOOK_SECRET: 'carrier-webhook-secret',
      XRPL_MAINNET_DEDICATED_WSS_URL: 'wss://mainnet-rpc.example-provider.com/v1/placeholder',
    };
    const evaluate = () => ({ ready_for_mainnet: true, blockers: [] });
    for (const value of ['true', '1', 'yes', 'TRUE', ' YES ', ' True ']) {
      const disabled = { ...env, RATE_LIMIT_DISABLED: value };
      assert.equal(createRateLimiter({ env: disabled }), null, value);
      let started = false;
      await assert.rejects(start({
        env: disabled,
        evaluateReadiness: evaluate,
        migrate: async () => { started = true; throw new Error('unexpected migration'); },
        createServer: () => { started = true; throw new Error('unexpected server'); },
        log() {},
      }), /requires rate limiting/, value);
      assert.equal(started, false);
    }
    for (const value of [undefined, '', 'false', '0', 'no']) {
      const enabled = { ...env, RATE_LIMIT_DISABLED: value };
      assert.notEqual(createRateLimiter({ env: enabled }), null);
      assert.equal(assertMainnetStartAllowed({ env: enabled, evaluate }).enforced, true);
    }
  });

  it('rotating X-Forwarded-For without CF-Connecting-IP does not create new mobile contact buckets', async () => {
    const f = await boot();
    let i = 0;
    const send = (headers) => req(f.base, 'POST', '/v1/account/contact/start', {
      body: { role: 'donor', method: 'email', email: 'mobile' + (i++) + '@example.org', client: 'mobile' },
      headers,
    });
    for (let n = 1; n <= 5; n++) {
      const r = await send({ 'x-forwarded-for': '203.0.113.' + n });
      assert.equal(r.status, 202, JSON.stringify(r.body));
    }
    const blocked = await send({ 'x-forwarded-for': '203.0.113.99, 198.51.100.1' });
    assert.deepEqual([blocked.status, blocked.body.error], [429, 'rate_limited']);
    assert.equal(f.sentEmails.length, 5);

    for (let n = 1; n <= 5; n++) {
      const r = await send({ 'cf-connecting-ip': '198.51.100.20', 'x-forwarded-for': '203.0.113.' + n });
      assert.equal(r.status, 202, JSON.stringify(r.body));
    }
    const cfBlocked = await send({ 'cf-connecting-ip': '198.51.100.20' });
    assert.deepEqual([cfBlocked.status, cfBlocked.body.error], [429, 'rate_limited']);
  });

  it('VeriPro and VeriNow wrong-wallet responses do not reveal the expected wallet', async () => {
    const f = await boot();
    const owner = await registerPro(f, 0, 'owner@example.org');
    const other = await registerPro(f, 1, 'other@example.org');
    assert.equal(owner.status, 201, JSON.stringify(owner.body));
    assert.equal(other.status, 201, JSON.stringify(other.body));
    const ownerId = owner.body.member.id;
    const otherId = other.body.member.id;
    await f.veriproStore.updateMember(ownerId, { status: 'verified' });
    await f.veriproStore.updateMember(otherId, { status: 'verified' });

    const session = async (wallet) => {
      const token = createSessionToken();
      await f.charityPortalStore.createSession({
        tokenHash: sha256(token), applicationId: randomUUID(), address: wallet.classicAddress,
        expiresAt: new Date(Date.now() + 600_000).toISOString(), authMethod: 'wallet',
      });
      return token;
    };
    const ownerToken = await session(wallets[0]);
    const otherToken = await session(wallets[1]);
    const proHeaders = { authorization: 'Bearer ' + otherToken };

    const jobId = randomUUID();
    f.charityPortalStore.getNeed = async () => ({ id: jobId, status: 'open' });
    f.veriproStore.getJob = async () => ({ needId: jobId, posterMemberId: ownerId });

    const own = await req(f.base, 'GET', '/v1/veripro/members/' + ownerId, { headers: { authorization: 'Bearer ' + ownerToken } });
    assert.equal(own.status, 200, JSON.stringify(own.body));

    const job = {
      posterMemberId: ownerId, tradeCategory: 'electrical', jobTitle: 'Wire', jurisdiction: 'IL',
      scopeSummary: 'Repair wiring', amountUsd: 100, unitPriceXrp: '10', quantity: 1,
      listingExpiresAt: new Date(Date.now() + 86400_000).toISOString(), cancelAfterDays: 7,
    };
    const responses = [];
    responses.push(await req(f.base, 'GET', '/v1/veripro/members/' + ownerId, { headers: proHeaders }));
    responses.push(await req(f.base, 'POST', '/v1/veripro/jobs', { headers: proHeaders, body: job }));
    responses.push(await req(f.base, 'POST', '/v1/veripro/jobs/' + jobId + '/withdraw', { headers: proHeaders }));
    responses.push(await req(f.base, 'POST', '/v1/veripro/jobs/' + jobId + '/accept', { headers: proHeaders, body: { proMemberId: ownerId } }));
    responses.push(await req(f.base, 'POST', '/v1/veripro/jobs/accept-batch', { headers: proHeaders, body: { needIds: [jobId], proMemberId: ownerId } }));

    const applicant = await registerNow(f, 2, 'relief@fema.gov');
    assert.equal(applicant.status, 201, JSON.stringify(applicant.body));
    const applicantId = applicant.body.applicant.id;
    const nowHeaders = { 'x-charity-session': '1', authorization: 'Bearer ' + otherToken };
    responses.push(await req(f.base, 'POST', '/v1/verinow/needs', {
      headers: nowHeaders,
      body: {
        applicantId, reliefCategory: 'linemen_power_restoration', incidentName: 'Storm', jurisdiction: 'Florida, US',
        item: 'Crew', quantity: 1, unitPriceXrp: '100', vendorName: 'Crew', vendorAddress: wallets[3].classicAddress,
        description: 'Restore power', listingExpiresAt: new Date(Date.now() + 86400_000).toISOString(), cancelAfterDays: 7,
      },
    }));
    f.verinowStore.getReliefNeed = async () => ({ needId: jobId, applicantId });
    responses.push(await req(f.base, 'POST', '/v1/verinow/needs/' + jobId + '/withdraw', { headers: nowHeaders }));

    for (const r of responses) {
      assert.equal(r.status, 403, JSON.stringify(r));
      assert.equal(r.body.error, 'wrong_wallet');
    }
    for (const r of responses) assert.deepEqual(r.body, { error: 'wrong_wallet' });
  });

  it('email limits are enforced before creating VeriPro members or VeriNow applicants', async () => {
    let clock = Date.now();
    const f = await boot({ now: () => clock });
    for (let n = 0; n < 3; n++) {
      const p = await registerPro(f, n, 'same@example.org');
      const v = await registerNow(f, n, 'same@fema.gov');
      assert.equal(p.status, 201, JSON.stringify(p.body));
      assert.equal(v.status, 201, JSON.stringify(v.body));
    }
    const p = await registerPro(f, 3, 'same@example.org');
    const v = await registerNow(f, 3, 'same@fema.gov');
    assert.deepEqual([p.status, p.body.error], [429, 'too_many_codes']);
    assert.deepEqual([v.status, v.body.error], [429, 'too_many_codes']);
    assert.equal((await f.veriproStore.listMembers()).length, 3);
    assert.equal((await f.verinowStore.listApplicants()).length, 3);
    assert.equal(f.sentEmails.length, 6);

    clock += 15 * 60 * 1000;
    assert.equal((await registerPro(f, 3, 'same@example.org')).status, 201);
    assert.equal((await registerNow(f, 3, 'same@fema.gov')).status, 201);
  });

  it('VeriPro and VeriNow email limiters keep at most 10,000 addresses', async () => {
    const { createVeriProRoutes } = require('../src/veriproApi');
    const { createVeriNowRoutes } = require('../src/verinowApi');
    for (const kind of ['pro', 'now']) {
      let body;
      let result;
      const common = {
        sendJson(res, status, data) { result = { status, body: data }; },
        readBody: async () => body,
        screeningGate: { async check() { return { ok: true }; } },
        emailSender: { async send() {} },
        network: 'testnet',
        env: { VERIPRO_TESTNET: 'enabled', VERINOW_TESTNET: 'enabled' },
        now: () => 1_800_000_000_000,
        portalStore: {}, deliveryStore: {}, donorStore: {},
      };
      const handle = kind === 'pro'
        ? createVeriProRoutes({ ...common, veriproStore: { ...createMemoryVeriProStore(), async createMember(r) { return { ...r, createdAt: new Date().toISOString() }; } } })
        : createVeriNowRoutes({ ...common, verinowStore: { ...createMemoryVeriNowStore(), async createApplicant(r) { return r; }, async listApplicants() { return []; } } });
      const url = new URL(kind === 'pro' ? 'http://localhost/v1/veripro/members' : 'http://localhost/v1/verinow/applicants');
      const send = async (email) => {
        body = kind === 'pro' ? makeVpMemberBody(wallets[0], email) : makeVnApplicantBody(wallets[0], email);
        result = null;
        await handle({ method: 'POST', headers: { 'content-type': 'application/json' }, url: url.pathname }, { setHeader() {} }, url);
        return result && result.status;
      };
      const domain = '@fema.gov';
      for (let n = 0; n < 3; n++) assert.equal(await send('first' + domain), 201, JSON.stringify(result));
      assert.equal(await send('first' + domain), 429);
      for (let n = 0; n < 9_999; n++) {
        const status = await send('user' + n + domain);
        if (status !== 201) assert.fail(JSON.stringify(result));
      }
      assert.equal(await send('first' + domain), 429, '10,000 addresses are retained');
      assert.equal(await send('overflow' + domain), 201);
      // The repeated check above did not move the first address; the overflow evicts it.
      assert.equal(await send('first' + domain), 201, kind + ' evicts the oldest address');
    }
  });

  it('VeriPro accepts only public https source URLs without credentials', async () => {
    const f = await boot();
    const bad = [
      'https://user:pass@idfpr.illinois.gov/record',
      'https://user@idfpr.illinois.gov/record',
      'https://localhost/record',
      'https://service.localhost/record',
      'https://127.0.0.1/record',
      'https://2130706433/record',
      'https://10.0.0.1/record',
      'https://192.168.1.1/record',
      'https://169.254.169.254/record',
      'https://[::1]/record',
      'https://records.internal/record',
      'http://idfpr.illinois.gov/record',
    ];
    const body = (sourceUrl) => ({ publicRecord: { source: 'state_contractor_license', recordId: 'IL-12345', sourceUrl } });
    for (const sourceUrl of bad) {
      const r = await registerPro(f, 0, 'url@example.org', body(sourceUrl));
      assert.deepEqual([r.status, r.body.error, r.body.field], [400, 'invalid_field', 'publicRecord.sourceUrl'], sourceUrl);
    }
    assert.equal((await f.veriproStore.listMembers()).length, 0);
    const good = await registerPro(f, 0, 'url@example.org', body('https://idfpr.illinois.gov/record'));
    assert.equal(good.status, 201, JSON.stringify(good.body));

    const review = await req(f.base, 'POST', '/v1/veripro/members/' + good.body.member.id + '/verify', {
      headers: { authorization: 'Bearer rev-hardening-token-0123456789abcdef' },
      body: { decision: 'approve', publicRecord: { matchResult: 'matched', sourceUrl: 'https://localhost/record' } },
    });
    assert.deepEqual([review.status, review.body.error, review.body.field], [400, 'invalid_field', 'publicRecord.sourceUrl']);
  });

  it('Turnstile accepts localhost only outside production', async () => {
    const saved = {};
    for (const k of ['NODE_ENV', 'RENDER', 'TURNSTILE_SECRET_KEY']) saved[k] = process.env[k];
    const originalFetch = globalThis.fetch;
    let hostname;
    globalThis.fetch = async (input, init) => {
      if (String(input) === 'https://challenges.cloudflare.com/turnstile/v0/siteverify') {
        return { ok: true, async json() { return { success: true, action: 'account_contact_start', hostname }; } };
      }
      return originalFetch(input, init);
    };
    process.env.TURNSTILE_SECRET_KEY = 'turnstile-test-secret';
    try {
      const f = await boot({ defaultTurnstile: true });
      let i = 0;
      const send = async (host) => {
        hostname = host;
        i++;
        const r = await req(f.base, 'POST', '/v1/account/contact/start', {
          body: { role: 'donor', method: 'email', email: 'turnstile' + i + '@example.org', challengeToken: 'token' },
          headers: { 'cf-connecting-ip': '198.51.100.' + i },
        });
        return r.status;
      };
      const set = (values) => {
        for (const k of ['NODE_ENV', 'RENDER']) {
          if (values[k] === undefined) delete process.env[k]; else process.env[k] = values[k];
        }
      };
      set({ NODE_ENV: 'development' });
      for (const host of ['localhost', '127.0.0.1', 'verichar.net', 'www.verichar.net']) assert.equal(await send(host), 202, host);
      assert.equal(await send('evil.example'), 403);

      for (const env of [{ NODE_ENV: 'production' }, { NODE_ENV: 'test', RENDER: 'true' }]) {
        set(env);
        for (const host of ['localhost', '127.0.0.1']) assert.equal(await send(host), 403, JSON.stringify({ env, host }));
        for (const host of ['verichar.net', 'www.verichar.net']) assert.equal(await send(host), 202, host);
      }
    } finally {
      globalThis.fetch = originalFetch;
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
  });
});
