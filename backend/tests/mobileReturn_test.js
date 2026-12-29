'use strict';

// Mobile Companion Xaman return link (backend/src/mobileReturn.js): pinned scheme, fixed kinds,
// server UUIDs only, opt-in `client: 'mobile'` on the five Xaman start routes, and web return
// URLs unchanged byte-for-byte when the flag is absent or anything else.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const xrpl = require('xrpl');
const m = require('../src/mobileReturn');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');

const UUID = '3F1C2A9E-8B7D-4C6A-9E51-2D4F6A8B0C1D';
const LINK = /^verichar:\/\/xaman\/return\?k=(portal|account|proof|decision|key|link)&r=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

describe('mobileReturn helper', () => {
  it('builds exactly verichar://xaman/return?k=<kind>&r=<uuid> for the 7 kinds only', () => {
    assert.equal(m.APP_SCHEME, 'verichar');
    assert.deepEqual([...m.KINDS], ['portal', 'account', 'proof', 'decision', 'key', 'link', 'gift']);
    for (const k of m.KINDS) assert.equal(m.mobileReturnUrl(k, UUID), 'verichar://xaman/return?k=' + k + '&r=' + UUID.toLowerCase());
    assert.ok(Object.isFrozen(m.KINDS));
  });
  it('refuses unknown kinds and non-UUID ids (no injection into the link)', () => {
    for (const k of ['evil', '', 'PORTAL', 'portal&x=1', undefined]) assert.throws(() => m.mobileReturnUrl(k, UUID), /invalid_return/);
    for (const r of ['x', '', UUID + '&k=key', 'https://evil.example/' , UUID + '\n', null, 42]) assert.throws(() => m.mobileReturnUrl('proof', r), /invalid_return/);
  });
  it('wantsMobile is true only for exactly the string "mobile"', () => {
    assert.equal(m.wantsMobile({ client: 'mobile' }), true);
    for (const b of [null, undefined, {}, { client: 'Mobile' }, { client: 'web' }, { client: ['mobile'] }, { client: true }, 'mobile'])
      assert.equal(m.wantsMobile(b), false);
  });
  it('keeps the web URL unchanged unless asked, and never reflects a client URL', () => {
    const web = 'https://verichar.net/charity?xaman=' + UUID;
    assert.equal(m.xamanReturnUrl({}, 'portal', UUID, web), web);
    assert.equal(m.xamanReturnUrl(undefined, 'portal', UUID, web), web);
    assert.equal(m.xamanReturnUrl({ client: 'ios' }, 'portal', UUID, web), web);
    const hostile = { client: 'mobile', returnUrl: 'https://evil.example', return_url: 'evil://x' };
    const out = m.xamanReturnUrl(hostile, 'portal', UUID, web);
    assert.match(out, LINK);
    assert.ok(!out.includes('evil'));
    assert.equal(m.xamanReturnUrl({ returnUrl: 'https://evil.example' }, 'portal', UUID, web), web);
  });
  it('validClientField allows only absent or "mobile"', () => {
    assert.equal(m.validClientField({}), true);
    assert.equal(m.validClientField({ client: 'mobile' }), true);
    assert.equal(m.validClientField({ client: 'web' }), false);
  });
});

describe('the 6 Xaman start sites are wired, with the original web URL as the fallback', () => {
  const src = (f) => fs.readFileSync(path.join(__dirname, '..', 'src', f), 'utf8');
  const D = '$';
  const sites = [
    ['charityPortalApi.js', "xamanReturnUrl(body, 'portal', requestId, `" + D + "{portalUrl}?xaman=" + D + "{requestId}`)"],
    ['accountSecurityApi.js', "xamanReturnUrl(body, 'account', id, 'https://' + domain + '/account?xaman=' + purpose + '&challenge=' + id)"],
    ['accountSecurityApi.js', "xamanReturnUrl(body, 'link', id, 'https://' + domain + (body.returnPortal === 'enterprise' ? '/enterprise' : body.returnPortal === 'donate' ? '/donate' : '/account') + '?xaman=link&challenge=' + id)"],
    ['deliveryApi.js', "xamanReturnUrl(body, 'proof', requestId, `" + D + "{vendorPortalUrl}?need=" + D + "{escrow.needId}&sign=" + D + "{requestId}`)"],
    ['deliveryApi.js', "xamanReturnUrl(body, 'decision', requestId, `" + D + "{charityPortalUrl}?decision=" + D + "{requestId}`)"],
    ['donorApi.js', "xamanReturnUrl(body, 'key', id, back.toString())"],
  ];
  for (const [f, call] of sites) it(f + ' -> ' + call.split(',')[1].trim(), () => assert.equal(src(f).split(call).length - 1, 1));
  it('every returnUrl passed to Xaman in these four files goes through xamanReturnUrl, except donor routes', () => {
    for (const f of ['charityPortalApi.js', 'accountSecurityApi.js', 'deliveryApi.js']) {
      const lines = src(f).split('\n').filter((l) => /returnUrl:/.test(l) && !/returnUrl \}/.test(l));
      for (const l of lines) assert.match(l, /xamanReturnUrl\(body, '(portal|account|proof|decision|link)'/, f + ': ' + l.trim());
    }
    assert.match(src('donorApi.js'), /XAMAN_KEY_FIELDS = \[[^\]]*'client'\]/);
  });
});

describe('route level: charity portal start and account sign-in challenge', () => {
  const DATA_KEY = Buffer.alloc(32, 5).toString('hex');
  const xaman = createFakeXamanClient();
  const last = () => xaman.created[xaman.created.length - 1].body.options.return_url;
  let server; let base;
  const call = async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  before(async () => {
    const apps = createFakeApplicationStore();
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: apps, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }),
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman, emailSender: null, verifyEmailChallenge: async () => false, portalUrl: 'https://verichar.net/charity',
      accountSecurityStore: createMemoryAccountSecurityStore(), smsSender: null, screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  it('portal: web URL unchanged without the flag; pinned link with client:"mobile"', async () => {
    let s = await call('POST', '/v1/charity/xaman/start', { ein: '12-3456789' });
    assert.equal(s.status, 201);
    assert.deepEqual(last(), { app: 'https://verichar.net/charity?xaman=' + s.body.requestId, web: 'https://verichar.net/charity?xaman=' + s.body.requestId });
    s = await call('POST', '/v1/charity/xaman/start', { ein: '12-3456789', client: 'web' });
    assert.equal(last().app, 'https://verichar.net/charity?xaman=' + s.body.requestId);
    s = await call('POST', '/v1/charity/xaman/start', { ein: '12-3456789', client: 'mobile', returnUrl: 'https://evil.example' });
    assert.equal(s.status, 201);
    assert.equal(last().app, 'verichar://xaman/return?k=portal&r=' + s.body.requestId);
    assert.equal(last().web, undefined, 'mobile return_url must be app-only so Xaman skips the origin browser hop');
    assert.ok(!JSON.stringify(xaman.created[xaman.created.length - 1].body).includes('evil'));
  });

  it('account: web URL unchanged without the flag; pinned link with client:"mobile"; bad flag refused', async () => {
    const wallet = xrpl.Wallet.generate();
    let r = await call('POST', '/v1/account/signin/challenge', { role: 'charity', address: wallet.classicAddress, via: 'xaman' });
    assert.equal(r.status, 201);
    assert.equal(last().app, 'https://verichar.net/account?xaman=signin&challenge=' + r.body.challengeId);
    r = await call('POST', '/v1/account/signin/challenge', { role: 'vendor', address: wallet.classicAddress, via: 'xaman', client: 'mobile' });
    assert.equal(r.status, 201);
    assert.equal(last().app, 'verichar://xaman/return?k=account&r=' + r.body.challengeId);
    assert.match(last().app, LINK);
    assert.ok(!last().app.includes(r.body.requestSecret));
    r = await call('POST', '/v1/account/signin/challenge', { role: 'charity', address: wallet.classicAddress, via: 'xaman', client: 'evil' });
    assert.deepEqual([r.status, r.body.error], [400, 'invalid_client']);
    r = await call('POST', '/v1/account/signin/challenge', { role: 'charity', address: wallet.classicAddress, via: 'xaman', returnUrl: 'https://evil.example' });
    assert.equal(r.body.error, 'unknown_field');
  });
});

describe('standalone VeriPro app return link', () => {
  it('client:"veripro-mobile" builds veripro://xaman/return and client:"mobile" still builds verichar://xaman/return', () => {
    const web = 'https://verichar.net/vendor?sign=' + UUID;
    for (const k of m.KINDS) {
      assert.equal(m.xamanReturnUrl({ client: 'veripro-mobile' }, k, UUID, web), 'veripro://xaman/return?k=' + k + '&r=' + UUID.toLowerCase());
      assert.equal(m.xamanReturnUrl({ client: 'mobile' }, k, UUID, web), 'verichar://xaman/return?k=' + k + '&r=' + UUID.toLowerCase());
    }
    assert.equal(m.VERIPRO_SCHEME, 'veripro');
    assert.equal(m.xamanReturnUrl({ client: 'veripro' }, 'proof', UUID, web), web);
    assert.equal(m.xamanReturnUrl({ client: 'Veripro-mobile' }, 'proof', UUID, web), web);
    assert.equal(m.wantsMobile({ client: 'veripro-mobile' }), false);
    const hostile = m.xamanReturnUrl({ client: 'veripro-mobile', returnUrl: 'https://evil.example' }, 'proof', UUID, web);
    assert.ok(!hostile.includes('evil'));
    assert.equal(m.validClientField({ client: 'veripro-mobile' }), true);
    assert.equal(m.validClientField({ client: 'mobile' }), true);
    assert.equal(m.validClientField({ client: 'web' }), false);
    assert.throws(() => m.mobileReturnUrl('proof', UUID, 'evil'), /invalid_return/);
  });
});
