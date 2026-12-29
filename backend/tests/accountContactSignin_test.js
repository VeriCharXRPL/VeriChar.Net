'use strict';

// Mobile Companion M2: email / phone-first sign-up and sign-in (no wallet first), passcode ->
// 2-step -> full session, anti-enumeration, rate limits, hashed contacts, deferred wallet linking
// (web and client: 'mobile'), recovery for unlinked accounts, and the funds gate refusing an
// account with no linked address. In-memory store over HTTP, like accountSecurityApi_test.js.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');

const DATA_KEY = Buffer.alloc(32, 7).toString('hex');
const PASS = 'plain words 2026';

describe('Email / phone-first accounts and deferred wallet linking', () => {
  let server; let base; let clock = Date.parse('2026-12-12T18:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const xaman = createFakeXamanClient();
  const emails = []; const texts = [];
  const lastCode = (box) => /(\d{6})/.exec(box[box.length - 1].text)[1];

  const rotated = new Map();
  const resolveToken = (t) => { let cur = t; while (cur && rotated.has(cur)) cur = rotated.get(cur); return cur; };
  const call = async (method, path, { body, token, headers = {} } = {}) => {
    const h = { ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    const eff = resolveToken(token);
    if (eff) h.authorization = 'Bearer ' + eff;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    if (eff && json && typeof json.sessionToken === 'string') rotated.set(eff, json.sessionToken);
    return { status: res.status, body: json };
  };
  async function contactSignIn(role, method, value) {
    const box = method === 'email' ? emails : texts;
    const start = await call('POST', '/v1/account/contact/start', { body: { role, method, [method === 'email' ? 'email' : 'phone']: value } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: lastCode(box) } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    return fin.body;
  }
  async function makeFull(token) {
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    if (ps.body.sessionToken) token = ps.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    assert.equal(en.status, 201);
    const conf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    assert.equal(conf.status, 200);
    if (conf.body.sessionToken) token = conf.body.sessionToken;
    return { token, authVerifier, totpSecret: en.body.secret, recoveryCodes: conf.body.recoveryCodes };
  }

  before(async () => {
    server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: store, now: () => clock, xamanClient: xaman,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      smsSender: { name: 'test', send: async (m) => { texts.push(m); } },
      screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  it('email sign-up needs no wallet; the contact is stored only hashed and sealed', async () => {
    const out = await contactSignIn('vendor', 'email', ' Shop.Owner@Example.com ');
    assert.match(out.token, /^vcas_[0-9a-f]{64}$/);
    assert.equal(out.account.address, null);
    assert.equal(out.account.walletLinked, false);
    assert.deepEqual(out.account.signInContact, { method: 'email', sentTo: 's…@example.com' });
    assert.equal(out.passcode.set, false);
    assert.equal(out.secondFactor.required, true);
    assert.equal(emails[emails.length - 1].to, 'shop.owner@example.com');
    const stored = await store.getAccountById(out.account.id);
    assert.doesNotMatch(JSON.stringify(stored), /shop\.owner|example\.com/i, 'no raw email at rest');
    assert.match(stored.contactHash, /^[0-9a-f]{64}$/);
    // A first-level session is not a full session.
    assert.equal((await call('GET', '/v1/account/vault', { token: out.token })).body.error, 'passcode_verification_required');
  });

  it('the same email signs back in to the same account; sign-up and sign-in answer the same way', async () => {
    const fresh = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'new.one@example.org' } });
    const known = await call('POST', '/v1/account/contact/start', { body: { role: 'vendor', method: 'email', email: 'shop.owner@example.com' } });
    assert.equal(fresh.status, 202); assert.equal(known.status, 202);
    assert.deepEqual(Object.keys(fresh.body).sort(), Object.keys(known.body).sort());
    assert.equal(fresh.body.note, known.body.note);
    const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: known.body.challengeId, code: lastCode(emails) } });
    assert.equal(fin.status, 201);
    const first = await store.getAccountByContact('vendor', 'email', (await store.getAccountById(fin.body.account.id)).contactHash);
    assert.equal(first.id, fin.body.account.id);
    // The other role is a different account (one account per role and contact).
    const other = await call('POST', '/v1/account/contact/finish', { body: { challengeId: fresh.body.challengeId, code: lastCode(emails.slice(0, -1)) } });
    assert.equal(other.status, 201);
    assert.notEqual(other.body.account.id, fin.body.account.id);
  });

  it('phone sign-up works the same way with a texted code', async () => {
    const out = await contactSignIn('enterprise', 'sms', '+1 (312) 555-0142');
    assert.equal(texts[texts.length - 1].to, '+13125550142');
    assert.deepEqual(out.account.signInContact, { method: 'sms', sentTo: '+1…42' });
    assert.equal(out.account.role, 'enterprise');
  });

  it('codes: 5 tries, single use, wrong code refused, unknown or expired challenge is generic', async () => {
    const start = await call('POST', '/v1/account/contact/start', { body: { role: 'donor', method: 'email', email: 'tries@example.net' } });
    const code = lastCode(emails);
    const wrong = code === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i += 1) assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: wrong } })).body.error, 'invalid_code');
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code } })).status, 429);
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code } })).status, 410);
    const s2 = await call('POST', '/v1/account/contact/start', { body: { role: 'donor', method: 'email', email: 'tries@example.net' } });
    const c2 = lastCode(emails);
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: s2.body.challengeId, code: c2 } })).status, 201);
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: s2.body.challengeId, code: c2 } })).status, 410);
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: crypto.randomUUID(), code: c2 } })).body.error, 'code_expired');
    const s3 = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'sms', phone: '+13125550199' } });
    clock += 11 * 60_000;
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: s3.body.challengeId, code: lastCode(texts) } })).status, 410);
  });

  it('rate limits codes per contact (3 per 10 minutes), whichever role asks', async () => {
    clock += 11 * 60_000;
    const body = (role) => ({ body: { role, method: 'email', email: 'busy@example.com' } });
    for (const role of ['vendor', 'charity', 'donor']) assert.equal((await call('POST', '/v1/account/contact/start', body(role))).status, 202);
    const limited = await call('POST', '/v1/account/contact/start', body('enterprise'));
    assert.deepEqual([limited.status, limited.body.error], [429, 'too_many_codes']);
    clock += 11 * 60_000;
    assert.equal((await call('POST', '/v1/account/contact/start', body('vendor'))).status, 202);
  });

  it('validates input strictly: role, method, fields, secrets; clinicians stay wallet-first', async () => {
    const start = (b) => call('POST', '/v1/account/contact/start', { body: b });
    assert.equal((await start({ role: 'clinician', method: 'email', email: 'dr@example.com' })).body.error, 'invalid_role');
    assert.equal((await start({ role: 'vendor', method: 'fax', email: 'a@example.com' })).body.error, 'invalid_method');
    assert.equal((await start({ role: 'vendor', method: 'email', email: 'not-an-email' })).body.error, 'invalid_email');
    assert.equal((await start({ role: 'vendor', method: 'sms', phone: '3125550142' })).body.error, 'invalid_phone');
    assert.equal((await start({ role: 'vendor', method: 'email', email: 'a@example.com', phone: '+13125550142' })).body.error, 'unknown_field');
    assert.equal((await start({ role: 'vendor', method: 'email', email: 'a@example.com', address: 'rX' })).body.error, 'unknown_field');
    for (const b of [{ role: 'vendor', method: 'email', email: 'a@example.com', passcode: '1234' }, { role: 'vendor', method: 'sms', phone: '+13125550142', seed: 'sXXX' }]) {
      const r = await start(b);
      assert.deepEqual([r.status, r.body.error], [400, 'forbidden_field']);
    }
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: crypto.randomUUID(), code: '123456', privateKey: 'x' } })).body.error, 'forbidden_field');
  });

  it('answers 503 (fail closed, no fake send) when the channel is not configured', async () => {
    const s2 = createApiServer({
      verifyContactStartChallenge: async () => true, tokenRecords: [], corsOrigins: [], rateLimiter: null, applicationDataKey: DATA_KEY, accountSecurityStore: createMemoryAccountSecurityStore(), emailSender: null, smsSender: null, screeningGate: null });
    await new Promise((resolve) => s2.listen(0, '127.0.0.1', resolve));
    try {
      const res = await fetch('http://127.0.0.1:' + s2.address().port + '/v1/account/contact/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ role: 'vendor', method: 'sms', phone: '+13125550142' }) });
      assert.equal(res.status, 503);
      assert.equal((await res.json()).error, 'sms_unavailable');
    } finally { s2.close(); }
  });

  it('passcode -> 2-step -> full; 2-step must differ from the sign-in contact', async () => {
    clock += 11 * 60_000;
    const out = await contactSignIn('charity', 'email', 'giving@example.org');
    let token = out.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    assert.equal((await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} })).body.error, 'passcode_verification_required');
    const p2 = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(p2.status, 200);
    if (p2.body.sessionToken) token = p2.body.sessionToken;
    const same = await call('POST', '/v1/account/2fa/email/enroll', { token, body: { email: 'GIVING@example.org' } });
    assert.deepEqual([same.status, same.body.error], [409, 'second_factor_must_differ']);
    assert.equal((await call('GET', '/v1/account/vault', { token })).body.error, 'second_factor_required');
    const en = await call('POST', '/v1/account/2fa/sms/enroll', { token, body: { phone: '+13125550177' } });
    assert.equal(en.status, 201);
    const conf = await call('POST', '/v1/account/2fa/confirm', { token, body: { challengeId: en.body.challengeId, code: lastCode(texts) } });
    assert.equal(conf.status, 200);
    if (conf.body.sessionToken) token = conf.body.sessionToken;
    assert.equal(conf.body.recoveryCodes.length, 10);
    const status = await call('GET', '/v1/account/security', { token });
    assert.equal(status.body.session.secondFactorOk, true);
    assert.equal(status.body.account.walletLinked, false);
    const bad = await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: 'not-an-address' } });
    assert.equal(bad.body.error, 'invalid_address');
  });

  it('deferred linking (web): full + fresh session, bound to this account, once only, no hijacking', async () => {
    clock += 11 * 60_000;
    const out = await contactSignIn('vendor', 'sms', '+13125550101');
    let token = out.token;
    const wallet = xrpl.Wallet.generate();
    assert.equal((await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress } })).body.error, 'passcode_verification_required');
    const { authVerifier } = await makeFull(token);
    clock += 6 * 60_000; // step-up goes stale
    assert.equal((await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress } })).body.error, 'step_up_required');
    const pv = await call('POST', '/v1/account/passcode/verify', { token, body: { authVerifier } });
    assert.equal(pv.status, 200);
    if (pv.body.sessionToken) token = pv.body.sessionToken;
    const ch = await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: wallet.classicAddress } });
    assert.equal(ch.status, 201);
    assert.equal(ch.body.statement.kind, 'verichar/account-link');
    assert.equal(ch.body.statement.account, out.account.id);
    assert.equal(ch.body.statement.network, 'testnet');
    // A different wallet cannot sign for this address; a sign-in challenge cannot be used to link.
    const other = xrpl.Wallet.generate();
    const bad = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement({ ...ch.body.statement, address: other.classicAddress }, other) } });
    assert.equal(bad.body.reason, 'address_mismatch');
    const signin = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: wallet.classicAddress } });
    assert.equal((await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: signin.body.challengeId, ...partyKeys.signStatement(signin.body.statement, wallet) } })).status, 410);
    const fin = await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    assert.equal(fin.status, 200, JSON.stringify(fin.body));
    assert.equal(fin.body.account.address, wallet.classicAddress);
    assert.equal(fin.body.account.walletLinked, true);
    assert.equal((await call('POST', '/v1/account/wallet/link/challenge', { token, body: { address: other.classicAddress } })).body.error, 'already_linked');
    // Wallet sign-in now opens the same account (existing route unchanged).
    const sfin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: signin.body.challengeId, ...partyKeys.signStatement(signin.body.statement, wallet) } });
    assert.equal(sfin.status, 201);
    assert.equal(sfin.body.account.id, out.account.id);
    // Another email account of the same role cannot take that address.
    const thief = await contactSignIn('vendor', 'email', 'thief@example.com');
    await makeFull(thief.token);
    const steal = await call('POST', '/v1/account/wallet/link/challenge', { token: thief.token, body: { address: wallet.classicAddress } });
    assert.deepEqual([steal.status, steal.body.error], [409, 'address_unavailable']);
    // And a challenge issued to one account cannot be finished by another.
    const w2 = xrpl.Wallet.generate();
    const ch2 = await call('POST', '/v1/account/wallet/link/challenge', { token: thief.token, body: { address: w2.classicAddress } });
    assert.equal(ch2.status, 201);
    assert.equal((await call('POST', '/v1/account/wallet/link/finish', { token, body: { challengeId: ch2.body.challengeId, ...partyKeys.signStatement(ch2.body.statement, w2) } })).status, 410);
  });

  it('a wallet-first address cannot be linked by an email account (no conflicting owners)', async () => {
    const wallet = xrpl.Wallet.generate();
    const s = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
    assert.equal((await call('POST', '/v1/account/signin/finish', { body: { challengeId: s.body.challengeId, ...partyKeys.signStatement(s.body.statement, wallet) } })).status, 201);
    clock += 11 * 60_000;
    const out = await contactSignIn('charity', 'sms', '+13125550188');
    await makeFull(out.token);
    const r = await call('POST', '/v1/account/wallet/link/challenge', { token: out.token, body: { address: wallet.classicAddress } });
    assert.deepEqual([r.status, r.body.error], [409, 'address_unavailable']);
    // Store-level race guard too.
    assert.deepEqual(await store.linkAddress(out.account.id, wallet.classicAddress, clock), { conflict: 'address_unavailable' });
  });

  it('deferred linking (client: "mobile"): pinned verichar:// return link, never a client URL', async () => {
    clock += 11 * 60_000;
    const out = await contactSignIn('donor', 'email', 'phone.user@example.com');
    await makeFull(out.token);
    const wallet = xrpl.Wallet.generate();
    const last = () => xaman.created[xaman.created.length - 1].body.options.return_url;
    let r = await call('POST', '/v1/account/wallet/link/challenge', { token: out.token, body: { address: wallet.classicAddress, via: 'xaman', client: 'mobile' } });
    assert.equal(r.status, 201);
    assert.equal(last().app, 'verichar://xaman/return?k=link&r=' + r.body.challengeId);
    assert.match(r.body.requestSecret, /^[0-9a-f]{64}$/);
    assert.ok(!last().app.includes(r.body.requestSecret));
    r = await call('POST', '/v1/account/wallet/link/challenge', { token: out.token, body: { address: wallet.classicAddress, via: 'xaman' } });
    assert.equal(last().app, 'https://verichar.net/account?xaman=link&challenge=' + r.body.challengeId);
    r = await call('POST', '/v1/account/wallet/link/challenge', { token: out.token, body: { address: wallet.classicAddress, via: 'xaman', client: 'ios' } });
    assert.equal(r.body.error, 'invalid_client');
    r = await call('POST', '/v1/account/wallet/link/challenge', { token: out.token, body: { address: wallet.classicAddress, via: 'xaman', returnUrl: 'https://evil.example' } });
    assert.equal(r.body.error, 'unknown_field');
  });

  it('recovery without a linked address: recovery code + ERASE; linked accounts use the wallet', async () => {
    clock += 11 * 60_000;
    const out = await contactSignIn('vendor', 'email', 'lost.passcode@example.com');
    const { recoveryCodes } = await makeFull(out.token);
    // Lost passcode: sign in again with a code (first level only).
    const again = await contactSignIn('vendor', 'email', 'lost.passcode@example.com');
    let token = again.token;
    assert.equal((await call('POST', '/v1/account/reset/contact', { token, body: { confirm: 'yes' } })).body.error, 'confirmation_required');
    assert.equal((await call('POST', '/v1/account/reset/contact', { token, body: { confirm: 'ERASE' } })).body.error, 'recovery_code_required');
    assert.equal((await call('POST', '/v1/account/reset/contact', { token, body: { confirm: 'ERASE', recoveryCode: 'aaaa-bbbb-cccc-dddd' } })).body.error, 'invalid_code');
    const ok = await call('POST', '/v1/account/reset/contact', { token, body: { confirm: 'ERASE', recoveryCode: recoveryCodes[0] } });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.passcode.set, false);
    assert.equal(ok.body.secondFactor.enabled, false);
    assert.equal(ok.body.account.id, out.account.id);
    assert.deepEqual(ok.body.account.signInContact, { method: 'email', sentTo: 'l…@example.com' }, 'identity kept');
    assert.equal((await call('GET', '/v1/account/security', { token })).status, 401, 'old sessions signed out');
    // A wallet-first account cannot use the contact reset.
    const wallet = xrpl.Wallet.generate();
    const s = await call('POST', '/v1/account/signin/challenge', { body: { role: 'donor', address: wallet.classicAddress } });
    const w = await call('POST', '/v1/account/signin/finish', { body: { challengeId: s.body.challengeId, ...partyKeys.signStatement(s.body.statement, wallet) } });
    assert.equal((await call('POST', '/v1/account/reset/contact', { token: w.body.token, body: { confirm: 'ERASE' } })).body.error, 'use_wallet_reset');
  });

  it('every new route refuses forbidden fields (zero knowledge)', async () => {
    const out = await contactSignIn('enterprise', 'email', 'zk@example.com');
    await makeFull(out.token); // session checks run first, as on every existing route; then the body
    for (const [p, b] of [
      ['/v1/account/wallet/link/challenge', { address: 'rX', seed: 'x' }],
      ['/v1/account/wallet/link/finish', { challengeId: 'x', privateKey: 'x' }],
      ['/v1/account/reset/contact', { confirm: 'ERASE', passcode: '1234' }],
    ]) {
      const r = await call('POST', p, { token: out.token, body: b });
      assert.deepEqual([r.status, r.body.error], [400, 'forbidden_field'], p);
    }
  });
});

describe('the funds gate refuses an account with no linked address', () => {
  it('requireFullSession / requireRoleSession answer 403 wallet_link_required', async () => {
    const { createAccountSecurityRoutes } = require('../src/accountSecurityApi');
    const store = createMemoryAccountSecurityStore();
    const account = await store.createContactAccount({ id: crypto.randomUUID(), role: 'vendor', contactMethod: 'email', contactHash: 'a'.repeat(64), contactEnc: { v: 1 } }, Date.now());
    let token = 'vcas_' + 'b'.repeat(64);
    const { createHash } = require('node:crypto');
    await store.createSession({ tokenHash: createHash('sha256').update(token).digest('hex'), accountId: account.id, passcodeOk: true, secondFactorOk: true, expiresAt: Date.now() + 60_000 });
    const sent = [];
    const routes = createAccountSecurityRoutes({ sendJson: (res, status, body) => sent.push([status, body.error]), readBody: async () => ({}), store, applicationDataKey: Buffer.from(DATA_KEY, 'hex') });
    const req = { headers: { 'x-verichar-account-session': token } };
    assert.equal(await routes.requireRoleSession(req, {}, { role: 'vendor' }), null);
    assert.equal(await routes.requireFullSession(req, {}, { role: 'vendor', address: null }), null);
    assert.deepEqual(sent, [[403, 'wallet_link_required'], [403, 'wallet_link_required']]);
  });
});
