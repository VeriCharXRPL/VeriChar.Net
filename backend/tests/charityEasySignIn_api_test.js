'use strict';

/**
 * Charity Portal ease-of-use sign-in (in-memory stores, fake Xaman and email providers):
 * one-tap Xaman SignIn, email codes, and the draft -> publish permission split.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient, memoFrom } = require('./helpers/xamanFake');

const DATA_KEY = Buffer.alloc(32, 5).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const EMAIL = 'office@example.org';
const tick = () => new Promise((resolve) => setImmediate(resolve));

function makeServer(overrides = {}) {
  const apps = overrides.applicationStore || createFakeApplicationStore();
  const portalStore = overrides.charityPortalStore || createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) });
  const server = createApiServer({
    tokenRecords: [],
    corsOrigins: ['https://verichar.net'],
    applicationStore: apps,
    applicationDataKey: DATA_KEY,
    verifyApplication: async () => true,
    walletProofNonces: createMemoryNonceStore(),
    charityPortalStore: portalStore,
    rateLimiter: null,
    railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
    resolveCharity: (id) => apps.getForReview(id),
    xamanClient: null,
    emailSender: null,
    verifyEmailChallenge: async (token) => token === 'human',
    portalUrl: 'https://verichar.net/charity',
    ...overrides,
  });
  return { server, apps, portalStore };
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (method, path, { body, token } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };
  return call;
}

async function applyCharity(call, wallet, overrides = {}) {
  const r = await call('POST', '/v1/applications', {
    body: {
      kind: 'charity',
      organizationName: 'Lakeside Community Health',
      contactName: 'Pantry Coordinator',
      contactEmail: EMAIL,
      taxId: '12-3456789',
      xrplAccount: wallet.classicAddress,
      publicListing: true,
      publicSummary: 'Mobile clinic serving the lake region.',
      privacyConsent: true,
      challengeToken: 'ok',
      ...overrides,
    },
  });
  assert.equal(r.status, 201);
  return r.body.application.id;
}

const needBody = (vendor, o = {}) => ({
  item: 'Insulin cooler bags',
  quantity: 10,
  unitPriceXrp: '4.2',
  vendorName: 'Lakeside Medical Supply',
  vendorAddress: vendor.classicAddress,
  description: 'Cooler bags for the mobile clinic.',
  listingExpiresAt: new Date(Date.now() + 20 * DAY).toISOString(),
  cancelAfterDays: 21,
  ...o,
});

describe('sign-in options when nothing extra is configured', () => {
  let server;
  let call;
  before(async () => {
    ({ server } = makeServer());
    call = await listen(server);
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  it('offers the manual wallet flow only and says no XRP is needed', async () => {
    const r = await call('GET', '/v1/charity/signin-options');
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.xaman, r.body.email, r.body.manual, r.body.walletNeedsXrp], [false, false, true, false]);
    assert.match(r.body.labels.wallet, /never receives donations/);
  });

  it('answers 503 for Xaman and email routes instead of pretending', async () => {
    assert.deepEqual((await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } })).body, { error: 'xaman_unavailable' });
    assert.deepEqual((await call('POST', '/v1/charity/email/start', { body: { email: EMAIL } })).body, { error: 'email_signin_unavailable' });
    assert.equal((await call('GET', '/v1/charity/xaman/start')).status, 405);
  });
});

describe('one-tap Xaman sign-in', () => {
  let server;
  let call;
  let apps;
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const charity = xrpl.Wallet.generate();
  const stranger = xrpl.Wallet.generate();
  let applicationId;

  before(async () => {
    ({ server, apps } = makeServer({ xamanClient: xaman, now: () => clock }));
    call = await listen(server);
    applicationId = await applyCharity(call, charity);
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  const start = () => call('POST', '/v1/charity/xaman/start', { body: { ein: '12-3456789' } });
  const finalize = (s, secret = s.body.requestSecret) => call('POST', '/v1/charity/xaman/finalize', {
    body: { requestId: s.body.requestId, requestSecret: secret },
  });

  it('starts a SignIn that sends Xaman no EIN, name, or email', async () => {
    assert.equal((await call('POST', '/v1/charity/xaman/start', { body: { ein: '12-34' } })).status, 400);
    const s = await start();
    assert.equal(s.status, 201);
    assert.match(s.body.requestSecret, /^[0-9a-f]{64}$/);
    assert.match(s.body.signUrl, /^https:\/\/xumm\.app\/sign\//);
    assert.match(s.body.websocketUrl, /^wss:\/\/xumm\.app\/sign\//);
    const sent = JSON.stringify(xaman.last().body);
    for (const secret of [EIN, '3456789', EMAIL, 'Lakeside', 'Pantry Coordinator']) assert.ok(!sent.includes(secret), secret);
    assert.match(memoFrom(xaman.last().body), /^VeriChar Charity Portal sign-in v1\ndomain: verichar\.net\n/);
    assert.equal(xaman.last().body.options.return_url.app, `https://verichar.net/charity?xaman=${s.body.requestId}`);
  });

  it('waits while pending, refuses a wrong secret, then signs in once with a wallet session', async () => {
    const s = await start();
    const { expiresAt: pendingExpiresAt, ...pendingBody } = (await finalize(s)).body;
    assert.ok(Date.parse(pendingExpiresAt) > 0);
    assert.deepEqual(pendingBody, { status: 'pending', payloadResolved: false });
    assert.equal((await finalize(s, 'f'.repeat(64))).status, 404);
    xaman.sign(xaman.last().uuid, charity);
    const ok = await finalize(s);
    assert.equal(ok.status, 201);
    assert.equal(ok.body.session.authMethod, 'wallet');
    assert.equal(ok.body.session.address, charity.classicAddress);
    assert.equal(ok.body.charity.id, applicationId);
    assert.equal(ok.body.charity.authMethod, 'wallet');
    const replay = await finalize(s);
    assert.deepEqual([replay.status, replay.body.error], [409, 'xaman_request_used']);
    const me = await call('GET', '/v1/charity/session', { token: ok.body.session.token });
    assert.equal(me.body.session.authMethod, 'wallet');
  });

  it('fails closed for an unlinked wallet, a wrong memo, a rejection, and expiry', async () => {
    let s = await start();
    xaman.sign(xaman.last().uuid, stranger);
    assert.deepEqual([(await finalize(s)).status, (await finalize(s)).body.error], [403, 'wallet_not_linked']);

    s = await start();
    xaman.sign(xaman.last().uuid, charity, { memoText: 'VeriChar Charity Portal sign-in v1\ndomain: evil.example' });
    const wrongMemo = await finalize(s);
    assert.deepEqual([wrongMemo.status, wrongMemo.body.reason], [401, 'challenge_mismatch']);

    s = await start();
    xaman.reject(xaman.last().uuid);
    assert.deepEqual((await finalize(s)).body, { error: 'xaman_rejected' });
    assert.deepEqual((await finalize(s)).body, { error: 'xaman_rejected' }, 'idempotent reject: mobile retry loop never gets xaman_request_used');

    s = await start();
    xaman.expire(xaman.last().uuid);
    assert.deepEqual([(await finalize(s)).status], [410]);

    s = await start();
    xaman.sign(xaman.last().uuid, charity);
    clock += 11 * 60 * 1000; // past the 10-minute sign-in window
    assert.deepEqual((await finalize(s)).body, { error: 'xaman_expired' });
    clock = Date.now();
  });

  it('refuses a regular-key signer for the charity account', async () => {
    const regular = xrpl.Wallet.generate();
    const s = await start();
    xaman.sign(xaman.last().uuid, regular, { account: charity.classicAddress });
    const r = await finalize(s);
    assert.deepEqual([r.status, r.body.reason], [401, 'not_master_key']);
    assert.ok(apps.rows.size >= 1);
  });

  it('caps Xaman payload creation process-wide (stays under Xaman rate limits)', async () => {
    const { server: s2 } = makeServer({ xamanClient: createFakeXamanClient() });
    const c2 = await listen(s2);
    const statuses = [];
    for (let i = 0; i < 21; i += 1) statuses.push((await c2('POST', '/v1/charity/xaman/start', { body: { ein: EIN } })).status);
    await new Promise((resolve) => s2.close(resolve));
    assert.equal(statuses.filter((x) => x === 201).length, 20);
    assert.equal(statuses[20], 429);
  });
});

describe('email sign-in codes and the wallet-only publish rule', () => {
  let server;
  let call;
  let apps;
  let clock = Date.now();
  const sent = [];
  const sender = { name: 'test', send: async (m) => { sent.push(m); } };
  const xaman = createFakeXamanClient();
  const charity = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();
  let applicationId;

  before(async () => {
    ({ server, apps } = makeServer({ emailSender: sender, xamanClient: xaman, now: () => clock }));
    call = await listen(server);
    applicationId = await applyCharity(call, charity);
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  const startEmail = async (email = EMAIL, challengeToken = 'human') => {
    const r = await call('POST', '/v1/charity/email/start', { body: { email, challengeToken } });
    await tick();
    return r;
  };
  const lastCode = () => /(\d{6})/.exec(sent[sent.length - 1].subject)[1];
  const verify = (code, email = EMAIL) => call('POST', '/v1/charity/email/verify', { body: { email, code } });

  async function walletSession() {
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const r = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(r.status, 201);
    return r.body.session.token;
  }

  it('stores only an HMAC of the contact email on new charity applications', () => {
    const row = apps.rows.get(applicationId);
    assert.match(row.contact_email_hash, /^[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(row).includes(EMAIL));
  });

  it('needs the security check and answers the same for unknown emails', async () => {
    assert.equal((await startEmail(EMAIL, 'bot')).status, 403);
    assert.equal((await startEmail('not-an-email')).status, 400);
    const unknown = await startEmail('nobody@example.org');
    assert.equal(unknown.status, 202);
    assert.equal(sent.length, 0, 'no email for an unknown address');
    const known = await startEmail();
    assert.deepEqual(unknown.body, known.body, 'same answer either way');
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, EMAIL);
  });

  it('opens an email session with a valid code, once', async () => {
    const code = lastCode();
    assert.equal((await verify('000000' === code ? '111111' : '000000')).status, 401);
    const ok = await verify(code);
    assert.equal(ok.status, 201);
    assert.equal(ok.body.session.authMethod, 'email');
    assert.equal(ok.body.charity.authMethod, 'email');
    assert.equal(ok.body.charity.canPublish, false);
    assert.equal((await verify(code)).status, 401, 'single use');
  });

  it('locks a code after 5 wrong tries and expires codes after 10 minutes', async () => {
    clock += 16 * 60 * 1000; // new rate window
    await startEmail();
    const code = lastCode();
    const wrong = code === '999999' ? '999998' : '999999';
    for (let i = 0; i < 5; i += 1) assert.equal((await verify(wrong)).status, 401);
    assert.equal((await verify(code)).status, 401, 'locked after 5 wrong tries');

    await startEmail();
    const later = lastCode();
    clock += 11 * 60 * 1000;
    assert.equal((await verify(later)).status, 401, 'expired');
  });

  it('limits codes per email (3 per 15 minutes) without changing the answer', async () => {
    clock += 16 * 60 * 1000;
    const before = sent.length;
    const answers = [];
    for (let i = 0; i < 4; i += 1) answers.push(await startEmail());
    assert.equal(sent.length - before, 3);
    assert.ok(answers.every((a) => a.status === 202));
  });

  it('a new code replaces the previous one', async () => {
    clock += 16 * 60 * 1000;
    await startEmail();
    const first = lastCode();
    await startEmail();
    const second = lastCode();
    if (first !== second) assert.equal((await verify(first)).status, 401);
    assert.equal((await verify(second)).status, 201);
  });

  it('email sessions draft and withdraw; only wallet sessions publish or change public needs', async () => {
    apps.rows.get(applicationId).status = 'verified';
    clock += 16 * 60 * 1000;
    await startEmail();
    const emailToken = (await verify(lastCode())).body.session.token;

    assert.equal((await call('GET', '/v1/charity/needs', { token: emailToken })).status, 200);
    const direct = await call('POST', '/v1/charity/needs', { token: emailToken, body: needBody(vendor) });
    assert.deepEqual([direct.status, direct.body.error], [403, 'wallet_signature_required']);
    assert.equal((await call('POST', '/v1/charity/needs', { token: emailToken, body: { ...needBody(vendor), draft: 'yes' } })).status, 400);

    const draft = await call('POST', '/v1/charity/needs', { token: emailToken, body: { ...needBody(vendor), draft: true } });
    assert.equal(draft.status, 201);
    assert.equal(draft.body.need.status, 'draft');
    assert.equal(draft.body.need.escrowTerms, undefined, 'drafts have no escrow terms');
    const id = draft.body.need.id;
    const edited = await call('POST', `/v1/charity/needs/${id}`, { token: emailToken, body: needBody(vendor, { quantity: 12 }) });
    assert.deepEqual([edited.status, edited.body.need.quantity, edited.body.need.status], [200, 12, 'draft']);

    apps.rows.get(applicationId).public_listing = true;
    const publicBefore = await call('GET', '/v1/public/needs');
    assert.equal(publicBefore.body.needs.length, 0, 'drafts are never public');

    const blocked = await call('POST', `/v1/charity/needs/${id}/publish`, { token: emailToken });
    assert.deepEqual([blocked.status, blocked.body.error], [403, 'wallet_signature_required']);

    const walletToken = await walletSession();
    const published = await call('POST', `/v1/charity/needs/${id}/publish`, { token: walletToken });
    assert.deepEqual([published.status, published.body.need.status], [200, 'open']);
    assert.ok(published.body.need.publishedAt);
    assert.ok(published.body.need.escrowTerms);
    assert.equal((await call('POST', `/v1/charity/needs/${id}/publish`, { token: walletToken })).body.error, 'need_not_draft');
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 1);

    const emailEdit = await call('POST', `/v1/charity/needs/${id}`, { token: emailToken, body: needBody(vendor, { quantity: 1 }) });
    assert.deepEqual([emailEdit.status, emailEdit.body.error], [403, 'wallet_signature_required']);
    const walletEdit = await call('POST', `/v1/charity/needs/${id}`, { token: walletToken, body: needBody(vendor, { quantity: 11 }) });
    assert.equal(walletEdit.status, 200);

    const withdrawn = await call('POST', `/v1/charity/needs/${id}/withdraw`, { token: emailToken });
    assert.deepEqual([withdrawn.status, withdrawn.body.need.status], [200, 'withdrawn']);

    const discard = await call('POST', '/v1/charity/needs', { token: emailToken, body: { ...needBody(vendor), draft: true } });
    const discarded = await call('POST', `/v1/charity/needs/${discard.body.need.id}/withdraw`, { token: emailToken });
    assert.equal(discarded.body.need.status, 'withdrawn', 'a draft can be discarded');
  });

  it('refuses to publish a draft whose listing date has passed', async () => {
    const walletToken = await walletSession();
    const draft = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: { ...needBody(vendor, { listingExpiresAt: new Date(clock + 2 * DAY).toISOString() }), draft: true },
    });
    assert.equal(draft.status, 201);
    clock += 3 * DAY;
    const freshToken = await walletSession();
    const r = await call('POST', `/v1/charity/needs/${draft.body.need.id}/publish`, { token: freshToken });
    assert.deepEqual([r.status, r.body.status], [409, 'expired']);
  });

  it('backfills the email hash for applications created before it existed', async () => {
    const other = xrpl.Wallet.generate();
    const id = await applyCharity(call, other, { contactEmail: 'legacy@example.org', taxId: '98-7654321' });
    apps.rows.get(id).contact_email_hash = null;
    clock += 16 * 60 * 1000;
    const before = sent.length;
    await startEmail('legacy@example.org');
    assert.equal(sent.length, before + 1);
    assert.match(apps.rows.get(id).contact_email_hash, /^[0-9a-f]{64}$/);
    const r = await verify(lastCode(), 'legacy@example.org');
    assert.deepEqual([r.status, r.body.charity.id, r.body.session.address], [201, id, other.classicAddress]);
  });
});
