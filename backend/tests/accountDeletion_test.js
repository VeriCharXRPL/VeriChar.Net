'use strict';

// Mobile Companion M4: one-time contact codes kept in the store (survive a restart / second instance), adding an
// email / phone sign-in to an existing wallet-first account, and self-service account deletion (sessions, push
// devices, contacts, vault and pending codes all gone; sign-in blocked). In-memory stores over HTTP.

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const S = require('../src/mobilePushStore');
const { jsonCall, walletSession, fullSession } = require('./helpers/accountSession');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');

const DATA_KEY = Buffer.alloc(32, 5).toString('hex');
const sha256 = (v) => createHash('sha256').update(v).digest('hex');

describe('M4: stored contact codes, attach sign-in, account deletion', () => {
  let clock = Date.parse('2026-12-13T09:00:00Z');
  const store = createMemoryAccountSecurityStore({ now: () => clock });
  const pushStore = S.createMemoryMobilePushStore({ getSession: (h) => store.getSession(h), now: () => clock });
  const emails = []; const texts = [];
  const lastCode = (box) => /(\d{6})/.exec(box[box.length - 1].text)[1];
  const servers = [];
  let base;
  const makeServer = async () => {
    const server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: store, mobilePushStore: pushStore, mobilePushEnv: {}, now: () => clock, screeningGate: null,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      smsSender: { name: 'test', send: async (m) => { texts.push(m); } },
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    return 'http://127.0.0.1:' + server.address().port;
  };
  const call = (method, path, opts) => jsonCall(base, method, path, opts);
  const device = async (account, token, n) => (await pushStore.upsertDevice({
    accountId: account.id, role: account.role, deviceInstallId: randomUUID(), platform: 'ios', provider: 'apns',
    blindIndexes: [n.toString(16).padStart(64, '0')], tokenHint: 'ab' + String(n).padStart(2, '0'), appVersion: '0.1.0',
    sessionTokenHash: sha256(token), maxDevices: 5, ttlMs: 86_400_000, newDeviceId: randomUUID(),
    seal: (id) => S.sealPushToken(S.deriveMobilePushKeys(DATA_KEY, ''), { deviceId: id, provider: 'apns', platform: 'ios' }, n.toString(16).padStart(2, '0').repeat(32)),
  }, clock)).device.deviceId;

  before(async () => { base = await makeServer(); });
  after(() => Promise.all(servers.map((s) => new Promise((r) => s.close(r)))));
  beforeEach(() => { clock += 11 * 60_000; });

  it('a sign-in code issued by one instance is accepted by another (stored, not in process memory)', async () => {
    const start = await call('POST', '/v1/account/contact/start', { body: { role: 'vendor', method: 'email', email: 'restart@example.org' } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const other = await makeServer();
    const fin = await jsonCall(other, 'POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: lastCode(emails) } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    const rec = await store.getContactCode(start.body.challengeId);
    assert.ok(rec.consumedAt);
    assert.doesNotMatch(JSON.stringify(rec), /restart@example\.org|example\.org/, 'only hashes and the sealed contact');
    assert.match(rec.codeHash, /^[0-9a-f]{64}$/);
    // the send cap is shared across instances: 2 more codes, then the 4th within 10 minutes is refused
    for (let i = 0; i < 2; i += 1) assert.equal((await jsonCall(i ? other : base, 'POST', '/v1/account/contact/start', { body: { role: 'vendor', method: 'email', email: 'restart@example.org' } })).status, 202);
    assert.equal((await jsonCall(other, 'POST', '/v1/account/contact/start', { body: { role: 'donor', method: 'email', email: 'restart@example.org' } })).body.error, 'too_many_codes');
  });

  it('attaches an email sign-in to a wallet-first account without creating a second account', async () => {
    const w = xrpl.Wallet.generate();
    const s = await fullSession(base, 'charity', w, () => clock);
    assert.equal(s.account.signInContact, null);
    // needs a full session
    const wallet = await walletSession(base, 'charity', xrpl.Wallet.generate());
    assert.equal((await call('POST', '/v1/account/contact/attach/start', { token: wallet.token, body: { method: 'email', email: 'x@example.org' } })).body.error, 'passcode_verification_required');
    assert.equal((await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'email', email: 'x@example.org', role: 'donor' } })).body.error, 'unknown_field');
    const start = await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'email', email: ' Shelter.Lead@Example.org ' } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    assert.equal(start.body.sentTo, 's…@example.org');
    // a code bound to this account cannot be used to sign in, nor by another account
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: lastCode(emails) } })).status, 410);
    const intruder = await fullSession(base, 'charity', xrpl.Wallet.generate(), () => clock);
    assert.equal((await call('POST', '/v1/account/contact/attach/finish', { token: intruder.token, body: { challengeId: start.body.challengeId, code: lastCode(emails) } })).status, 410);
    const fin = await call('POST', '/v1/account/contact/attach/finish', { token: s.token, body: { challengeId: start.body.challengeId, code: lastCode(emails) } });
    assert.equal(fin.status, 200, JSON.stringify(fin.body));
    assert.equal(fin.body.attached, true);
    assert.equal(fin.body.account.id, s.account.id);
    assert.equal(fin.body.account.address, w.classicAddress);
    assert.deepEqual(fin.body.account.signInContact, { method: 'email', sentTo: 's…@example.org' });
    assert.equal((await call('POST', '/v1/account/contact/attach/finish', { token: s.token, body: { challengeId: start.body.challengeId, code: lastCode(emails) } })).body.error, 'contact_already_attached');
    assert.equal((await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'sms', phone: '+13125550111' } })).body.error, 'contact_already_attached');
    // signing in with that email now opens the SAME account
    clock += 11 * 60_000;
    const cs = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'shelter.lead@example.org' } });
    const cf = await call('POST', '/v1/account/contact/finish', { body: { challengeId: cs.body.challengeId, code: lastCode(emails) } });
    assert.equal(cf.status, 201);
    assert.equal(cf.body.account.id, s.account.id);
  });

  it('a contact owned by another account: same start answer (no enumeration), refused only after the code', async () => {
    clock += 11 * 60_000;
    const owner = await call('POST', '/v1/account/contact/start', { body: { role: 'vendor', method: 'sms', phone: '+13125550123' } });
    assert.equal((await call('POST', '/v1/account/contact/finish', { body: { challengeId: owner.body.challengeId, code: lastCode(texts) } })).status, 201);
    const s = await fullSession(base, 'vendor', xrpl.Wallet.generate(), () => clock);
    const free = await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'sms', phone: '+13125550999' } });
    const taken = await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'sms', phone: '+13125550123' } });
    assert.equal(taken.status, 202);
    assert.deepEqual(Object.keys(taken.body).sort(), Object.keys(free.body).sort());
    const fin = await call('POST', '/v1/account/contact/attach/finish', { token: s.token, body: { challengeId: taken.body.challengeId, code: lastCode(texts) } });
    assert.deepEqual([fin.status, fin.body.error], [409, 'contact_unavailable']);
    assert.equal((await store.getAccountById(s.account.id)).contactHash, null);
  });

  it('the 2-step email cannot become the sign-in email (second_factor_must_differ); a stale step-up is refused', async () => {
    const w = xrpl.Wallet.generate();
    const s = await walletSession(base, 'donor', w);
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('long enough pass 9', kdf);
    const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    if (ps.body.sessionToken) s.token = ps.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/email/enroll', { token: s.token, body: { email: 'two.step@example.org' } });
    assert.equal(en.status, 201, JSON.stringify(en.body));
    const cf = await call('POST', '/v1/account/2fa/confirm', { token: s.token, body: { challengeId: en.body.challengeId, code: lastCode(emails) } });
    assert.equal(cf.status, 200);
    if (cf.body.sessionToken) s.token = cf.body.sessionToken;
    const same = await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'email', email: 'Two.Step@example.org' } });
    assert.deepEqual([same.status, same.body.error], [409, 'second_factor_must_differ']);
    clock += 6 * 60_000;
    assert.equal((await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'email', email: 'other@example.org' } })).body.error, 'step_up_required');
  });

  it('attach codes: 5 tries then burned, expiry is generic', async () => {
    const s = await fullSession(base, 'enterprise', xrpl.Wallet.generate(), () => clock);
    const start = await call('POST', '/v1/account/contact/attach/start', { token: s.token, body: { method: 'email', email: 'ops@example.com' } });
    const good = lastCode(emails); const wrong = good === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i += 1) assert.equal((await call('POST', '/v1/account/contact/attach/finish', { token: s.token, body: { challengeId: start.body.challengeId, code: wrong } })).body.error, 'invalid_code');
    assert.equal((await call('POST', '/v1/account/contact/attach/finish', { token: s.token, body: { challengeId: start.body.challengeId, code: good } })).status, 429);
    assert.equal((await call('POST', '/v1/account/contact/attach/finish', { token: s.token, body: { challengeId: start.body.challengeId, code: good } })).status, 410);
  });

  it('deletion needs a full session, confirm "DELETE" and the current passcode (fail closed)', async () => {
    const w = await walletSession(base, 'vendor', xrpl.Wallet.generate());
    assert.equal((await call('POST', '/v1/account/delete', { body: { confirm: 'DELETE' } })).status, 401);
    assert.equal((await call('POST', '/v1/account/delete', { token: w.token, body: { confirm: 'DELETE' } })).body.error, 'passcode_verification_required');
    const s = await fullSession(base, 'vendor', xrpl.Wallet.generate(), () => clock);
    assert.equal((await call('POST', '/v1/account/delete', { token: s.token, body: { confirm: 'delete', authVerifier: s.authVerifier } })).body.error, 'confirmation_required');
    assert.equal((await call('POST', '/v1/account/delete', { token: s.token, body: { confirm: 'DELETE' } })).body.error, 'passcode_confirmation_required');
    assert.equal((await call('POST', '/v1/account/delete', { token: s.token, body: { confirm: 'DELETE', passcode: 'x' } })).body.error, 'forbidden_field');
    const wrong = await call('POST', '/v1/account/delete', { token: s.token, body: { confirm: 'DELETE', authVerifier: randomBytes(32).toString('base64url') } });
    assert.deepEqual([wrong.status, wrong.body.error], [403, 'passcode_incorrect']);
    assert.equal((await call('GET', '/v1/account/security', { token: s.token })).status, 200, 'nothing deleted');
  });

  it('deletes: sessions and push devices revoked, contacts / 2-step / vault / codes erased, sign-in blocked', async () => {
    clock += 11 * 60_000;
    // a contact-first account with a linked-later wallet-free identity, 2-step by SMS, and two signed-in phones
    const cs = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'leaving@example.org' } });
    const first = await call('POST', '/v1/account/contact/finish', { body: { challengeId: cs.body.challengeId, code: lastCode(emails) } });
    let token = first.body.token; const id = first.body.account.id;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('leaving passcode 1', kdf);
    const ps2 = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(ps2.status, 200);
    if (ps2.body.sessionToken) token = ps2.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/sms/enroll', { token, body: { phone: '+13125550777' } });
    const cf2 = await call('POST', '/v1/account/2fa/confirm', { token, body: { challengeId: en.body.challengeId, code: lastCode(texts) } });
    assert.equal(cf2.status, 200);
    if (cf2.body.sessionToken) token = cf2.body.sessionToken;
    const pending = await call('POST', '/v1/account/2fa/send', { token, body: { method: 'sms' } });
    assert.equal(pending.status, 201);
    clock += 11 * 60_000;
    const cs2 = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'leaving@example.org' } });
    const second = await call('POST', '/v1/account/contact/finish', { body: { challengeId: cs2.body.challengeId, code: lastCode(emails) } });
    const pendingSignin = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'leaving@example.org' } });
    const d1 = await device({ id, role: 'charity' }, token, 41);
    const d2 = await device({ id, role: 'charity' }, second.body.token, 42);
    assert.ok((await store.getAccountById(id)).contactHash);

    // Settings (including deletion) need a fresh passcode plus 2-step check; the last one is over 5 minutes old.
    const pv = await call('POST', '/v1/account/passcode/verify', { token, body: { authVerifier } });
    assert.equal(pv.status, 200, JSON.stringify(pv.body));
    if (pv.body.sessionToken) token = pv.body.sessionToken;
    const sv = await call('POST', '/v1/account/2fa/send', { token, body: { method: 'sms' } });
    assert.equal(sv.status, 201, JSON.stringify(sv.body));
    const fv = await call('POST', '/v1/account/2fa/verify', { token, body: { method: 'sms', challengeId: sv.body.challengeId, code: lastCode(texts) } });
    assert.equal(fv.status, 200, JSON.stringify(fv.body));
    if (fv.body.sessionToken) token = fv.body.sessionToken;
    const del = await call('POST', '/v1/account/delete', { token, body: { confirm: 'DELETE', authVerifier } });
    assert.equal(del.status, 200, JSON.stringify(del.body));
    assert.deepEqual(del.body, { ok: true, deleted: true });

    for (const t of [token, second.body.token]) {
      assert.equal((await call('GET', '/v1/account/security', { token: t })).status, 401);
      assert.ok((await store.getSession(sha256(t))).revokedAt);
    }
    for (const d of [d1, d2]) assert.deepEqual([(await pushStore._rawDevice(d)).tokenStatus, (await pushStore._rawDevice(d)).statusReason], ['revoked', 'account_deleted']);
    const tomb = await store.getAccountById(id);
    assert.ok(tomb.deletedAt);
    assert.equal(tomb.deletionReason, 'user_request');
    for (const f of ['address', 'contactMethod', 'contactHash', 'contactEnc', 'emailHash', 'emailEnc', 'phoneHash', 'phoneEnc', 'phoneVerifiedAt', 'passcodeVerifier', 'passcodeKdf', 'totpSecretEnc']) assert.equal(tomb[f], null, f);
    assert.deepEqual(tomb.recoveryCodeHashes, []);
    assert.equal(await store.getVault(id), null);
    assert.equal(await store.getOtp(pending.body.challengeId), null, 'pending 2-step code deleted');
    assert.equal(await store.getContactCode(pendingSignin.body.challengeId), null, 'pending sign-in code deleted');
    assert.equal((await call('POST', '/v1/account/delete', { token, body: { confirm: 'DELETE', authVerifier } })).status, 401);
    // signing in with the same email later opens a brand-new, empty account; the deleted one never comes back
    clock += 11 * 60_000;
    const again = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'leaving@example.org' } });
    const fresh = await call('POST', '/v1/account/contact/finish', { body: { challengeId: again.body.challengeId, code: lastCode(emails) } });
    assert.equal(fresh.status, 201);
    assert.notEqual(fresh.body.account.id, id);
    assert.equal(fresh.body.passcode.set, false);
  });

  it('a deleted wallet-first account: the address is released and its old sign-in never returns', async () => {
    const w = xrpl.Wallet.generate();
    const s = await fullSession(base, 'vendor', w, () => clock);
    assert.equal((await call('POST', '/v1/account/delete', { token: s.token, body: { confirm: 'DELETE', authVerifier: s.authVerifier } })).status, 200);
    assert.equal(await store.getAccount('vendor', w.classicAddress), null);
    const back = await walletSession(base, 'vendor', w);
    assert.notEqual(back.account.id, s.account.id);
    assert.equal(back.passcode.set, false);
    assert.equal((await store.getAccountById(s.account.id)).deletedAt !== null, true);
  });
});
