'use strict';

// Stolen-session setup gap: an account with no passcode / no 2-step yet must not let an old or
// refreshed session set the first passcode or enroll the first 2-step factor. Only a session
// fresh from the original sign-in (within 10 minutes, no refresh rotation) may, otherwise the
// sign-in contact is re-verified with the existing email / phone code flow first.
// Runs on the memory store, and on Postgres when CHARITY_PORTAL_TEST_DATABASE_URL is set.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore, createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');

const DATA_KEY = Buffer.alloc(32, 7).toString('hex');
const PASS = 'plain words 2026';
const PG_URL = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

function deviceKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  return { privateKey, jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } };
}
let proofCounter = 0;
function deviceProof(key, method, url, token, nowMs) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const header = { typ: 'verichar-dpop+jwt', alg: 'ES256', jwk: key.jwk };
  const payload = {
    htm: method, htu: url, iat: Math.floor(nowMs / 1000),
    jti: crypto.randomBytes(16).toString('hex') + (proofCounter++),
    ...(token ? { ath: crypto.createHash('sha256').update(token).digest('base64url') } : {}),
  };
  const input = b64(header) + '.' + b64(payload);
  const sig = crypto.sign('sha256', Buffer.from(input), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  return input + '.' + sig.toString('base64url');
}

function suite(name, makeStore) {
  describe(name, () => {
    let server; let base; let clock = Date.parse('2026-12-20T18:00:00Z');
    let store; let pgPool = null; let cleanup = async () => {};
    const emails = []; const texts = [];
    const lastCode = (box) => /(\d{6})/.exec(box[box.length - 1].text)[1];
    const rotated = new Map();
    const resolveToken = (t) => { let cur = t; while (cur && rotated.has(cur)) cur = rotated.get(cur); return cur; };
    const call = async (method, path, { body, token, device = null } = {}) => {
      const h = {};
      if (body !== undefined) h['content-type'] = 'application/json';
      const eff = resolveToken(token);
      if (eff) h.authorization = 'Bearer ' + eff;
      if (device) h['x-verichar-device-proof'] = deviceProof(device, method, 'https://api.verichar.net' + path, eff || undefined, clock);
      const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
      let json = null; try { json = await res.json(); } catch { json = null; }
      if (eff && json && typeof json.sessionToken === 'string') rotated.set(eff, json.sessionToken);
      return { status: res.status, body: json };
    };
    async function contactSignIn(role, method, value, device = null) {
      const box = method === 'email' ? emails : texts;
      const start = await call('POST', '/v1/account/contact/start', { body: { role, method, [method === 'email' ? 'email' : 'phone']: value } });
      assert.equal(start.status, 202, JSON.stringify(start.body));
      const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code: lastCode(box) }, device });
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      return fin.body;
    }
    async function passcodeBody() {
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
      return { authVerifier, kdf };
    }
    const refused = (r) => r.status === 403 && r.body && r.body.error === 'step_up_required' && r.body.reverifySignIn === true;
    async function reverify(token, device = null) {
      const rv = await call('POST', '/v1/account/contact/reverify', { token, body: {}, device });
      assert.equal(rv.status, 202, JSON.stringify(rv.body));
      const box = rv.body.method === 'email' ? emails : texts;
      const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: rv.body.challengeId, code: lastCode(box) }, device });
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      return fin.body.token;
    }
    const MIN = 60_000;

    before(async () => {
      const made = await makeStore();
      store = made.store; pgPool = made.pool || null; cleanup = made.cleanup || cleanup;
      server = createApiServer({
        verifyContactStartChallenge: async () => true,
        tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
        accountSecurityStore: store, now: () => clock,
        emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
        smsSender: { name: 'test', send: async (m) => { texts.push(m); } },
        screeningGate: null,
      });
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      base = 'http://127.0.0.1:' + server.address().port;
    });
    after(async () => { server.close(); await cleanup(); });

    it('a brand-new account sets its first passcode and first 2-step right after sign-in', async () => {
      const s = await contactSignIn('charity', 'email', 'fresh.setup@example.org');
      clock += 2 * MIN;
      const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() });
      assert.equal(ps.status, 200, JSON.stringify(ps.body));
      clock += 3 * MIN;
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {} });
      assert.equal(en.status, 201, JSON.stringify(en.body));
      const conf = await call('POST', '/v1/account/2fa/totp/confirm', { token: s.token, body: { code: sec.totpCode(en.body.secret, clock) } });
      assert.equal(conf.status, 200, JSON.stringify(conf.body));
    });

    it('a stolen session older than 10 minutes cannot set the first passcode', async () => {
      const s = await contactSignIn('vendor', 'email', 'stale.passcode@example.org');
      clock += 11 * MIN;
      const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() });
      assert.ok(refused(ps), JSON.stringify(ps));
      const acct = await store.getAccountById(s.account.id);
      assert.equal(acct.passcodeVerifier || null, null, 'no passcode was written');
    });

    it('a stolen session that was refreshed cannot set the first passcode, even within 10 minutes', async () => {
      const s = await contactSignIn('vendor', 'email', 'refreshed.passcode@example.org');
      clock += MIN;
      const rf = await call('POST', '/v1/account/session/refresh', { token: s.token, body: {} });
      assert.equal(rf.status, 200, JSON.stringify(rf.body));
      assert.equal(rf.body.setupNeedsReverify, true);
      const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() });
      assert.ok(refused(ps), JSON.stringify(ps));
    });

    it('a stolen session cannot enroll the first 2-step factor (TOTP or SMS) once the sign-in is stale', async () => {
      const s = await contactSignIn('charity', 'email', 'stale.enroll@example.org');
      const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() });
      assert.equal(ps.status, 200, JSON.stringify(ps.body));
      clock += 11 * MIN;
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {} });
      assert.ok(refused(en), JSON.stringify(en));
      assert.equal(en.body.secret, undefined);
      const sms = await call('POST', '/v1/account/2fa/sms/enroll', { token: s.token, body: { phone: '+13125550199' } });
      assert.ok(refused(sms), JSON.stringify(sms));
      const info = await call('GET', '/v1/account/session', { token: s.token });
      assert.equal(info.body.setupNeedsReverify, true);
    });

    it('a first TOTP enrollment started fresh cannot be confirmed by a session that went stale', async () => {
      const s = await contactSignIn('charity', 'sms', '+13125550177');
      const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() });
      assert.equal(ps.status, 200);
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {} });
      assert.equal(en.status, 201);
      clock += 11 * MIN;
      const conf = await call('POST', '/v1/account/2fa/totp/confirm', { token: s.token, body: { code: sec.totpCode(en.body.secret, clock) } });
      assert.ok(refused(conf), JSON.stringify(conf));
    });

    it('re-verifying the sign-in contact lets the stale session finish first-time setup', async () => {
      const s = await contactSignIn('vendor', 'email', 'reverify.ok@example.org');
      clock += 20 * MIN;
      const stale = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() });
      assert.ok(refused(stale), JSON.stringify(stale));
      const before = emails.length;
      const fresh = await reverify(s.token);
      assert.equal(emails.length, before + 1);
      assert.equal(emails[emails.length - 1].to, 'reverify.ok@example.org');
      const info = await call('GET', '/v1/account/session', { token: fresh });
      assert.equal(info.body.account.id, s.account.id, 'same account');
      assert.equal(info.body.setupNeedsReverify, false);
      const body = await passcodeBody();
      const ps = await call('POST', '/v1/account/passcode', { token: fresh, body });
      assert.equal(ps.status, 200, JSON.stringify(ps.body));
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: fresh, body: {} });
      assert.equal(en.status, 201, JSON.stringify(en.body));
      const conf = await call('POST', '/v1/account/2fa/totp/confirm', { token: fresh, body: { code: sec.totpCode(en.body.secret, clock) } });
      assert.equal(conf.status, 200, JSON.stringify(conf.body));
    });

    it('re-verifying preserves the passcode already checked, revokes the old session, and enrolls the first 2-step', async () => {
      const device = deviceKey();
      const s = await contactSignIn('donor', 'email', 'donor.continue@example.org', device);
      const body = await passcodeBody();
      assert.equal((await call('POST', '/v1/account/passcode', { token: s.token, body, device })).status, 200);
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: s.token, body: {}, device })).status, 200);
      const old = resolveToken(s.token);
      assert.ok(refused(await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {}, device })));

      const rv = await call('POST', '/v1/account/contact/reverify', { token: s.token, body: {}, device });
      assert.equal(rv.status, 202, JSON.stringify(rv.body));
      const code = lastCode(emails);
      const wrong = code === '000000' ? '111111' : '000000';
      const bad = await call('POST', '/v1/account/contact/reverify/finish', { token: s.token, body: { challengeId: rv.body.challengeId, code: wrong }, device });
      assert.equal(bad.status, 403);
      assert.ok(refused(await call('POST', '/v1/account/2fa/totp/enroll', { token: s.token, body: {}, device })));

      const fin = await call('POST', '/v1/account/contact/reverify/finish', { token: s.token, body: { challengeId: rv.body.challengeId, code }, device });
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      const fresh = fin.body.token;
      const info = await call('GET', '/v1/account/session', { token: fresh, device });
      assert.equal(info.status, 200, JSON.stringify(info.body));
      assert.equal(info.body.session.passcodeOk, true);
      assert.equal(info.body.session.remembered, true);
      assert.equal(info.body.setupNeedsReverify, false);
      const oldStored = await store.getSession(crypto.createHash('sha256').update(old).digest('hex'));
      assert.ok(oldStored.revokedAt, 'the previous session is revoked');

      const replay = await call('POST', '/v1/account/contact/reverify/finish', { token: fresh, body: { challengeId: rv.body.challengeId, code }, device });
      assert.equal(replay.status, 410);
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: fresh, body: {}, device });
      assert.equal(en.status, 201, JSON.stringify(en.body));
      const conf = await call('POST', '/v1/account/2fa/totp/confirm', { token: fresh, body: { code: sec.totpCode(en.body.secret, clock) }, device });
      assert.equal(conf.status, 200, JSON.stringify(conf.body));
    });

    it('a code for another account cannot renew this session, and later refreshes end the renewed window', async () => {
      const a = await contactSignIn('vendor', 'email', 'reverify.a@example.org');
      const b = await contactSignIn('vendor', 'email', 'reverify.b@example.org');
      clock += 11 * MIN;
      const other = await call('POST', '/v1/account/contact/reverify', { token: b.token, body: {} });
      assert.equal(other.status, 202);
      const cross = await call('POST', '/v1/account/contact/reverify/finish', { token: a.token, body: { challengeId: other.body.challengeId, code: lastCode(emails) } });
      assert.equal(cross.status, 403);
      assert.ok(refused(await call('POST', '/v1/account/passcode', { token: a.token, body: await passcodeBody() })));

      const rv = await call('POST', '/v1/account/contact/reverify', { token: a.token, body: {} });
      const fin = await call('POST', '/v1/account/contact/reverify/finish', { token: a.token, body: { challengeId: rv.body.challengeId, code: lastCode(emails) } });
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: fin.body.token, body: {} })).status, 200);
      assert.ok(refused(await call('POST', '/v1/account/passcode', { token: fin.body.token, body: await passcodeBody() })));
    });

    it('the migration backfills existing sessions without signing anyone out, and rerunning it keeps setup in progress', async (t) => {
      if (!pgPool) {
        // The memory store records the same freshness fields without a migration.
        const s = await contactSignIn('charity', 'email', 'memory.migration@example.org');
        assert.equal((await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody() })).status, 200);
        const stored = await store.getSession(crypto.createHash('sha256').update(resolveToken(s.token)).digest('hex'));
        assert.equal(stored.refreshRotated, false);
        assert.equal(Date.parse(stored.signedInAt), clock);
        return;
      }
      const fs = require('node:fs/promises');
      const path = require('node:path');
      const sql = await fs.readFile(path.join(__dirname, '..', 'migrations', '039_account_session_sign_in_freshness.sql'), 'utf8');
      const hash = (token) => crypto.createHash('sha256').update(resolveToken(token)).digest('hex');

      const midway = await contactSignIn('charity', 'email', 'migration.midway@example.org');
      assert.equal((await call('POST', '/v1/account/passcode', { token: midway.token, body: await passcodeBody() })).status, 200);
      const legacyFresh = await contactSignIn('vendor', 'email', 'migration.fresh@example.org');
      const legacyRefreshed = await contactSignIn('vendor', 'email', 'migration.refreshed@example.org');
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: legacyRefreshed.token, body: {} })).status, 200);

      for (const s of [legacyFresh, legacyRefreshed]) {
        await pgPool.query('UPDATE account_sessions SET signed_in_at = NULL, refresh_rotated = false WHERE account_id = $1', [s.account.id]);
      }
      await pgPool.query(sql);
      await pgPool.query(sql);

      assert.equal((await store.getSession(hash(legacyFresh.token))).refreshRotated, false);
      assert.equal((await store.getSession(hash(legacyRefreshed.token))).refreshRotated, true);
      assert.equal((await call('GET', '/v1/account/session', { token: legacyRefreshed.token })).status, 200);
      assert.equal((await call('POST', '/v1/account/passcode', { token: legacyFresh.token, body: await passcodeBody() })).status, 200);
      assert.ok(refused(await call('POST', '/v1/account/passcode', { token: legacyRefreshed.token, body: await passcodeBody() })));
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: midway.token, body: {} });
      assert.equal(en.status, 201, JSON.stringify(en.body));

      // An older server during a rolling deploy inserts a refreshed session without the new columns.
      const rolling = crypto.randomBytes(32).toString('hex');
      const prev = await store.getSession(hash(legacyFresh.token));
      await pgPool.query('INSERT INTO account_sessions (token_hash, family_id, account_id, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)',
        [rolling, prev.familyId, prev.accountId, new Date(clock).toISOString(), prev.expiresAt]);
      const rolled = await store.getSession(rolling);
      assert.equal(rolled.refreshRotated, true);
      assert.equal(rolled.signedInAt, prev.signedInAt);
    });

    it('a wallet-only account on a device needs a fresh wallet sign-in for first-time setup', async () => {
      const xrpl = require('xrpl');
      const partyKeys = require('../src/partyKeys');
      const device = deviceKey();
      const wallet = xrpl.Wallet.generate();
      const signIn = async () => {
        const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
        const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) }, device });
        assert.equal(fin.status, 201, JSON.stringify(fin.body));
        return fin.body;
      };
      const first = await signIn();
      assert.equal(first.account.signInContact, null);
      const body = await passcodeBody();
      clock += 11 * MIN;
      const stale = await call('POST', '/v1/account/passcode', { token: first.token, body, device });
      assert.ok(refused(stale), JSON.stringify(stale));
      const rv = await call('POST', '/v1/account/contact/reverify', { token: first.token, body: { client: 'mobile' }, device });
      assert.equal(rv.status, 409);
      assert.deepEqual(rv.body, { error: 'contact_unavailable', wallet: { id: first.account.id, role: 'charity', address: wallet.classicAddress } });
      const current = await call('GET', '/v1/account/session', { token: first.token, device });
      assert.equal(current.status, 200, JSON.stringify(current.body));
      assert.deepEqual(
        { id: current.body.account.id, role: current.body.account.role, address: current.body.account.address },
        { id: first.account.id, role: 'charity', address: wallet.classicAddress });

      const refreshed = await signIn();
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: refreshed.token, body: {}, device })).status, 200);
      assert.ok(refused(await call('POST', '/v1/account/passcode', { token: refreshed.token, body, device })));
      assert.equal((await store.getAccountById(first.account.id)).passcodeVerifier || null, null);

      const second = await signIn();
      assert.equal(second.account.id, first.account.id);
      assert.equal((await call('POST', '/v1/account/passcode', { token: second.token, body, device })).status, 200);
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: second.token, body: {}, device })).status, 200);
      const info = await call('GET', '/v1/account/session', { token: second.token, device });
      assert.equal(info.body.session.deviceBound, true);
      assert.equal(info.body.setupNeedsReverify, true);
      assert.ok(refused(await call('POST', '/v1/account/2fa/totp/enroll', { token: second.token, body: {}, device })));

      const third = await signIn();
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: third.token, body: {}, device });
      // The new wallet sign-in first confirms the existing passcode.
      assert.equal(en.status, 403, JSON.stringify(en));
      const unlock = await call('POST', '/v1/account/passcode/verify', { token: third.token, body: { authVerifier: body.authVerifier }, device });
      assert.equal(unlock.status, 200, JSON.stringify(unlock.body));
      const started = await call('POST', '/v1/account/2fa/totp/enroll', { token: third.token, body: {}, device });
      assert.equal(started.status, 201, JSON.stringify(started.body));

      assert.equal((await call('POST', '/v1/account/session/refresh', { token: third.token, body: {}, device })).status, 200);
      const confirmation = { code: sec.totpCode(started.body.secret, clock) };
      assert.ok(refused(await call('POST', '/v1/account/2fa/totp/confirm', { token: third.token, body: confirmation, device })));
      const fourth = await signIn();
      assert.equal((await call('POST', '/v1/account/passcode/verify', { token: fourth.token, body: { authVerifier: body.authVerifier }, device })).status, 200);
      const confirmed = await call('POST', '/v1/account/2fa/totp/confirm', { token: fourth.token, body: confirmation, device });
      assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
    });

    const walletFixture = () => {
      const xrpl = require('xrpl');
      const partyKeys = require('../src/partyKeys');
      const signature = (ch, wallet) => ({ challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) });
      const otherSignature = (ch, wallet) => ({
        challengeId: ch.body.challengeId,
        ...partyKeys.signStatement({ ...ch.body.statement, address: wallet.classicAddress }, wallet),
      });
      const signIn = async (wallet, device = null) => {
        const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
        assert.equal(ch.status, 201, JSON.stringify(ch.body));
        const fin = await call('POST', '/v1/account/signin/finish', { body: signature(ch, wallet), device });
        assert.equal(fin.status, 201, JSON.stringify(fin.body));
        return fin.body;
      };
      const challenge = (token, device = null) => call('POST', '/v1/account/signin/challenge', { body: { reverify: true, client: 'mobile' }, token, device });
      return { xrpl, partyKeys, signature, otherSignature, signIn, challenge };
    };

    it('a different-account wallet signature against a session-bound wallet challenge is refused by the server', async () => {
      const w = walletFixture();
      const device = deviceKey();
      const mine = w.xrpl.Wallet.generate();
      const other = w.xrpl.Wallet.generate();
      const first = await w.signIn(mine, device);
      const stranger = await w.signIn(other);
      clock += 11 * MIN;

      const supplied = await call('POST', '/v1/account/signin/challenge', {
        token: first.token, device, body: { reverify: true, role: 'charity', address: other.classicAddress },
      });
      assert.equal(supplied.status, 400, JSON.stringify(supplied.body));
      assert.equal(supplied.body.challengeId, undefined);
      assert.equal((await call('POST', '/v1/account/signin/challenge', { body: { reverify: true } })).status, 401);

      const ch = await w.challenge(first.token, device);
      assert.equal(ch.status, 201, JSON.stringify(ch.body));
      assert.equal(ch.body.statement.address, mine.classicAddress);
      assert.equal(ch.body.statement.role, 'charity');

      const wrongWallet = await call('POST', '/v1/account/signin/finish', { token: first.token, device, body: w.otherSignature(ch, other) });
      assert.ok(wrongWallet.status >= 400 && wrongWallet.status < 500, JSON.stringify(wrongWallet));
      assert.equal(wrongWallet.body.token, undefined);

      const wrongSession = await call('POST', '/v1/account/signin/finish', { token: stranger.token, body: w.signature(ch, mine) });
      assert.equal(wrongSession.status, 403, JSON.stringify(wrongSession.body));
      assert.equal(wrongSession.body.error, 'account_mismatch');
      assert.equal(wrongSession.body.token, undefined);

      const noSession = await call('POST', '/v1/account/signin/finish', { body: w.signature(ch, mine) });
      assert.equal(noSession.status, 401, JSON.stringify(noSession.body));

      assert.equal((await call('GET', '/v1/account/session', { token: first.token, device })).status, 200);
      assert.equal((await call('GET', '/v1/account/session', { token: stranger.token })).status, 200);

      const linked = await store.getAccountById(first.account.id);
      const hash = (t) => crypto.createHash('sha256').update(resolveToken(t)).digest('hex');
      const saved = await store.getWalletChallenge(ch.body.challengeId);
      assert.deepEqual(saved.reverify, { accountId: linked.id, sessionHash: hash(first.token) });

      const ok = await call('POST', '/v1/account/signin/finish', { token: first.token, device, body: w.signature(ch, mine) });
      assert.equal(ok.status, 201, JSON.stringify(ok.body));
      assert.equal(ok.body.account.id, first.account.id);
      assert.equal((await call('POST', '/v1/account/passcode', { token: ok.body.token, device, body: await passcodeBody() })).status, 200);
    });

    it('a successful wallet re-verification revokes only the previous session of this device', async () => {
      const w = walletFixture();
      const device = deviceKey();
      const wallet = w.xrpl.Wallet.generate();
      const first = await w.signIn(wallet, device);
      const otherPhone = await w.signIn(wallet, deviceKey());
      const sameAccountHere = await w.signIn(wallet, device);
      clock += 11 * MIN;
      assert.ok(refused(await call('POST', '/v1/account/passcode', { token: first.token, device, body: await passcodeBody() })));

      const ch = await w.challenge(first.token, device);
      assert.equal(ch.status, 201, JSON.stringify(ch.body));
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');

      // Another device's session for the same account cannot finish this challenge.
      const cross = await call('POST', '/v1/account/signin/finish', { token: sameAccountHere.token, device, body: w.signature(ch, wallet) });
      assert.equal(cross.status, 403, JSON.stringify(cross.body));

      // Unlocking the phone refreshes the session while the person is away; the refreshed session can finish.
      const refreshed = await call('POST', '/v1/account/session/refresh', { token: first.token, device, body: {} });
      assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
      const previousToken = resolveToken(first.token);
      const previous = await store.getSession(hash(previousToken));

      const fin = await call('POST', '/v1/account/signin/finish', { token: first.token, device, body: w.signature(ch, wallet) });
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      assert.equal(fin.body.setupNeedsReverify, false);
      const pendingHandoff = await store.getSession(hash(previousToken));
      assert.equal(pendingHandoff.revokedAt || null, null, 'the previous session remains until the new session is used');
      assert.equal(pendingHandoff.replacedByHash, hash(fin.body.token));
      assert.equal((await call('GET', '/v1/account/session', { token: fin.body.token, device })).status, 200);
      const ended = await store.getSession(hash(previousToken));
      assert.ok(ended.revokedAt);
      assert.equal(ended.replacedByHash, hash(fin.body.token));

      const next = await store.getSession(hash(fin.body.token));
      assert.equal(Date.parse(next.expiresAt), Date.parse(previous.expiresAt));
      assert.ok(next.deviceJkt);
      assert.equal((await call('GET', '/v1/account/session', { token: fin.body.token, device })).status, 200);
      assert.equal((await call('POST', '/v1/account/signin/finish', { token: fin.body.token, device, body: w.signature(ch, wallet) })).status, 410);

      for (const t of [otherPhone.token, sameAccountHere.token]) {
        assert.equal((await store.getSession(hash(resolveToken(t)))).revokedAt || null, null);
      }
    });

    it('wallet re-verification on the web revokes the browser session, and a session that expires during signing recovers', async () => {
      const w = walletFixture();
      const wallet = w.xrpl.Wallet.generate();
      const first = await w.signIn(wallet);
      const other = await w.signIn(wallet);
      clock += 11 * MIN;

      const web = async (path, body, cookie) => {
        const res = await fetch(base + path, {
          method: 'POST',
          headers: {
            'content-type': 'application/json', origin: 'https://verichar.net', 'x-verichar-csrf': '1',
            ...(cookie ? { cookie: 'vc_account_session=' + cookie } : {}),
          },
          body: JSON.stringify(body),
        });
        let json = null; try { json = await res.json(); } catch { /* empty */ }
        return { status: res.status, body: json };
      };
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      const ch = await web('/v1/account/signin/challenge', { reverify: true }, first.token);
      assert.equal(ch.status, 201, JSON.stringify(ch.body));
      const fin = await web('/v1/account/signin/finish', w.signature(ch, wallet), first.token);
      assert.equal(fin.status, 201, JSON.stringify(fin.body));
      assert.equal((await store.getSession(hash(first.token))).revokedAt || null, null);
      assert.equal((await call('GET', '/v1/account/session', { token: fin.body.token })).status, 200);
      assert.ok((await store.getSession(hash(first.token))).revokedAt);
      assert.equal((await store.getSession(hash(other.token))).revokedAt || null, null);

      clock += 17 * MIN;
      const later = await w.challenge(other.token);
      assert.equal(later.status, 201, JSON.stringify(later.body));
      clock += 3 * MIN;
      const recovered = await call('POST', '/v1/account/signin/finish', { body: w.signature(later, wallet) });
      assert.equal(recovered.status, 201, JSON.stringify(recovered.body));
      assert.equal(recovered.body.account.id, first.account.id);
      assert.equal((await store.getSession(hash(other.token))).replacedByHash, hash(recovered.body.token));

      const signedOut = await w.challenge(recovered.body.token);
      assert.equal(signedOut.status, 201, JSON.stringify(signedOut.body));
      assert.equal((await call('POST', '/v1/account/session/logout', { token: recovered.body.token, body: {} })).status, 200);
      const denied = await call('POST', '/v1/account/signin/finish', { body: w.signature(signedOut, wallet) });
      assert.equal(denied.status, 401, JSON.stringify(denied.body));
      assert.equal(denied.body.token, undefined);
    });

    it('wallet and contact re-verification near expiry leave a full setup window, capped by the absolute limit', async () => {
      const w = walletFixture();
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      for (const method of ['wallet', 'contact']) {
        const wallet = w.xrpl.Wallet.generate();
        const first = method === 'wallet'
          ? await w.signIn(wallet)
          : await contactSignIn('vendor', 'email', 'near.expiry.' + clock + '@example.org');
        clock += 28 * MIN;

        let begin;
        if (method === 'wallet') {
          const ch = await w.challenge(first.token);
          assert.equal(ch.status, 201, JSON.stringify(ch.body));
          begin = () => call('POST', '/v1/account/signin/finish', { token: first.token, body: w.signature(ch, wallet) });
        } else {
          const rv = await call('POST', '/v1/account/contact/reverify', { token: first.token, body: {} });
          assert.equal(rv.status, 202, JSON.stringify(rv.body));
          const code = lastCode(emails);
          begin = () => call('POST', '/v1/account/contact/reverify/finish', { token: first.token, body: { challengeId: rv.body.challengeId, code } });
        }
        const fin = await begin();
        assert.equal(fin.status, 201, JSON.stringify(fin.body));
        assert.equal(Date.parse(fin.body.expiresAt), clock + 10 * MIN, method);
        assert.equal(Date.parse((await store.getSession(hash(fin.body.token))).expiresAt), clock + 10 * MIN);
        clock += 9 * MIN + 30_000;
        const setup = await call('POST', '/v1/account/passcode', { token: fin.body.token, body: await passcodeBody() });
        assert.equal(setup.status, 200, method + ': ' + JSON.stringify(setup.body));

        const device = deviceKey();
        const cappedWallet = w.xrpl.Wallet.generate();
        const capped = method === 'wallet'
          ? await w.signIn(cappedWallet)
          : await contactSignIn('vendor', 'email', 'capped.' + clock + '@example.org', device);
        const cap = clock + 4 * MIN;
        await store.updateSession(hash(capped.token), { expiresAt: clock + 2 * MIN, absoluteExpiresAt: cap });
        let cappedFinish;
        if (method === 'wallet') {
          const ch = await w.challenge(capped.token);
          assert.equal(ch.status, 201, JSON.stringify(ch.body));
          cappedFinish = await call('POST', '/v1/account/signin/finish', { token: capped.token, body: w.signature(ch, cappedWallet) });
        } else {
          const rv = await call('POST', '/v1/account/contact/reverify', { token: capped.token, body: {}, device });
          assert.equal(rv.status, 202, JSON.stringify(rv.body));
          cappedFinish = await call('POST', '/v1/account/contact/reverify/finish', {
            token: capped.token, device, body: { challengeId: rv.body.challengeId, code: lastCode(emails) },
          });
        }
        assert.equal(cappedFinish.status, 201, JSON.stringify(cappedFinish.body));
        assert.equal(Date.parse(cappedFinish.body.expiresAt), cap, method + ' respects the absolute limit');
        clock = cap;
        assert.equal((await call('GET', '/v1/account/session', { token: cappedFinish.body.token, device: method === 'contact' ? device : null })).status, 401);
      }
    });

    it('a lost wallet or contact re-verification response recovers with a different token until the replacement is used', async () => {
      const w = walletFixture();
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      for (const method of ['wallet', 'contact']) {
        const wallet = w.xrpl.Wallet.generate();
        const device = deviceKey();
        const first = method === 'wallet'
          ? await w.signIn(wallet, device)
          : await contactSignIn('vendor', 'email', 'lost.' + clock + '@example.org', device);
        const strangerWallet = w.xrpl.Wallet.generate();
        const stranger = await w.signIn(strangerWallet);
        clock += 11 * MIN;

        let path; let body;
        if (method === 'wallet') {
          const ch = await w.challenge(first.token, device);
          assert.equal(ch.status, 201, JSON.stringify(ch.body));
          path = '/v1/account/signin/finish';
          body = w.signature(ch, wallet);
        } else {
          const rv = await call('POST', '/v1/account/contact/reverify', { token: first.token, body: {}, device });
          assert.equal(rv.status, 202, JSON.stringify(rv.body));
          path = '/v1/account/contact/reverify/finish';
          body = { challengeId: rv.body.challengeId, code: lastCode(emails) };
        }

        // The server completes, but this response never reaches the client.
        const lost = await call('POST', path, { token: first.token, device, body });
        assert.equal(lost.status, 201, JSON.stringify(lost.body));
        assert.equal((await store.getSession(hash(first.token))).revokedAt || null, null, method);

        const foreign = await call('POST', path, { token: stranger.token, body });
        assert.ok(foreign.status >= 400, JSON.stringify(foreign.body));
        assert.equal(foreign.body?.token, undefined);
        const missingDevice = await call('POST', path, { token: first.token, body });
        assert.ok(missingDevice.status >= 400, JSON.stringify(missingDevice.body));
        assert.equal(missingDevice.body?.token, undefined);
        const wrongBody = method === 'wallet'
          ? w.otherSignature({ body: { challengeId: body.challengeId, statement: { address: wallet.classicAddress } } }, strangerWallet)
          : { ...body, code: body.code === '000000' ? '111111' : '000000' };
        const wrong = await call('POST', path, { token: first.token, device, body: wrongBody });
        assert.ok(wrong.status >= 400, JSON.stringify(wrong.body));
        assert.equal(wrong.body?.token, undefined);

        const recovered = await call('POST', path, { token: first.token, device, body });
        assert.equal(recovered.status, 201, method + ': ' + JSON.stringify(recovered.body));
        assert.ok(recovered.body.token);
        assert.notEqual(recovered.body.token, lost.body.token);
        assert.notEqual(recovered.body.token, first.token);
        assert.equal(recovered.body.account.id, first.account.id);
        assert.equal(recovered.body.setupNeedsReverify, false);
        assert.ok((await store.getSession(hash(lost.body.token))).revokedAt, 'the lost token is revoked');

        assert.equal((await call('GET', '/v1/account/session', { token: recovered.body.token, device })).status, 200);
        assert.ok((await store.getSession(hash(first.token))).revokedAt, 'first use revokes the previous session');
        const replay = await call('POST', path, { token: first.token, device, body });
        assert.ok(replay.status >= 400, JSON.stringify(replay.body));
        assert.equal(replay.body?.token, undefined);
        assert.equal((await call('GET', '/v1/account/session', { token: stranger.token })).status, 200);
        assert.equal((await call('GET', '/v1/account/session', { token: recovered.body.token, device })).status, 200);
      }
    });

    it('an unused re-verification ends the previous session after two minutes, and signing out ends both sessions', async () => {
      const w = walletFixture();
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      const wallet = w.xrpl.Wallet.generate();
      const first = await w.signIn(wallet);
      clock += 11 * MIN;
      const ch = await w.challenge(first.token);
      const body = w.signature(ch, wallet);
      const lost = await call('POST', '/v1/account/signin/finish', { token: first.token, body });
      assert.equal(lost.status, 201, JSON.stringify(lost.body));
      clock += 2 * MIN - 1;
      assert.equal((await call('GET', '/v1/account/session', { token: first.token })).status, 200);
      clock += 1;
      const late = await call('POST', '/v1/account/signin/finish', { token: first.token, body });
      assert.equal(late.status, 410, JSON.stringify(late.body));
      assert.equal(late.body.token, undefined);
      assert.ok((await store.getSession(hash(first.token))).revokedAt);

      // A refused refresh leaves the lost response recoverable with the previous session.
      const second = await w.signIn(wallet);
      const ch2 = await w.challenge(second.token);
      const lost2 = await call('POST', '/v1/account/signin/finish', { token: second.token, body: w.signature(ch2, wallet) });
      assert.equal(lost2.status, 201, JSON.stringify(lost2.body));
      const refreshed = await call('POST', '/v1/account/session/refresh', { token: second.token, body: {} });
      assert.equal(refreshed.status, 401, JSON.stringify(refreshed.body));
      assert.equal(refreshed.body.sessionToken, undefined);
      const recovered = await call('POST', '/v1/account/signin/finish', { token: second.token, body: w.signature(ch2, wallet) });
      assert.equal(recovered.status, 201, JSON.stringify(recovered.body));
      assert.notEqual(recovered.body.token, lost2.body.token);
      assert.equal((await call('POST', '/v1/account/session/logout', { token: second.token, body: {} })).status, 200);
      for (const t of [second.token, recovered.body.token]) {
        assert.equal((await call('GET', '/v1/account/session', { token: t })).status, 401);
      }
    });

    it('repeated re-verification cannot extend the two minutes from the first handoff', async () => {
      const w = walletFixture();
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      for (const method of ['wallet', 'contact']) {
        const wallet = w.xrpl.Wallet.generate();
        const first = method === 'wallet'
          ? await w.signIn(wallet)
          : await contactSignIn('vendor', 'email', 'fixed.grace.' + clock + '@example.org');
        clock += 11 * MIN;
        const prepare = async (token) => {
          if (method === 'wallet') {
            const ch = await w.challenge(token);
            assert.equal(ch.status, 201, JSON.stringify(ch.body));
            const body = w.signature(ch, wallet);
            return () => call('POST', '/v1/account/signin/finish', { token, body });
          }
          const rv = await call('POST', '/v1/account/contact/reverify', { token, body: {} });
          assert.equal(rv.status, 202, JSON.stringify(rv.body));
          const body = { challengeId: rv.body.challengeId, code: lastCode(emails) };
          return () => call('POST', '/v1/account/contact/reverify/finish', { token, body });
        };
        let old = first.token;
        let replacement = null;
        const started = clock;
        let finish = await prepare(old);
        let result = await finish();
        assert.equal(result.status, 201, method + ': ' + JSON.stringify(result.body));
        replacement = result.body.token;

        clock = started + 50_000;
        finish = await prepare(old);
        result = await finish();
        assert.equal(result.status, 201, method + ': ' + JSON.stringify(result.body));
        assert.ok((await store.getSession(hash(replacement))).revokedAt);
        replacement = result.body.token;
        assert.equal(Date.parse((await store.getSession(hash(old))).handoff.expiresAt), started + 2 * MIN, method);

        if (method === 'wallet') {
          const refreshed = await call('POST', '/v1/account/session/refresh', { token: old, body: {} });
          assert.equal(refreshed.status, 401, JSON.stringify(refreshed.body));
        }
        clock = started + 100_000;
        finish = await prepare(old);
        result = await finish();
        assert.equal(result.status, 201, method + ': ' + JSON.stringify(result.body));
        replacement = result.body.token;
        assert.equal(Date.parse((await store.getSession(hash(old))).handoff.expiresAt), started + 2 * MIN, method);

        clock = started + 2 * MIN - 1;
        result = await finish();
        assert.equal(result.status, 201, method + ': lost response still recovers before the deadline: ' + JSON.stringify(result.body));
        assert.notEqual(result.body.token, replacement);
        replacement = result.body.token;

        clock = started + 2 * MIN;
        assert.equal((await call('GET', '/v1/account/session', { token: old })).status, 401, method);
        const late = await finish();
        assert.ok([401, 410].includes(late.status), JSON.stringify(late.body));
        assert.equal(late.body?.token, undefined);
        assert.ok((await store.getSession(hash(old))).revokedAt);
        assert.ok((await store.getSession(hash(first.token))).revokedAt);

        // Using the newest replacement starts from a live session; a later verification gets its own window.
        assert.equal((await call('GET', '/v1/account/session', { token: replacement })).status, 200, method);
      }
    });

    it('the previous session cannot refresh during a handoff, and the replacement can refresh', async () => {
      const w = walletFixture();
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      for (const method of ['wallet', 'contact']) {
        const wallet = w.xrpl.Wallet.generate();
        const device = method === 'contact' ? deviceKey() : null;
        const first = method === 'wallet' ? await w.signIn(wallet)
          : await contactSignIn('vendor', 'email', 'no.refresh.' + clock + '@example.org', device);
        clock += 11 * MIN;
        let path; let body;
        if (method === 'wallet') {
          const ch = await w.challenge(first.token);
          assert.equal(ch.status, 201, JSON.stringify(ch.body));
          path = '/v1/account/signin/finish';
          body = w.signature(ch, wallet);
        } else {
          const rv = await call('POST', '/v1/account/contact/reverify', { token: first.token, body: {}, device });
          assert.equal(rv.status, 202, JSON.stringify(rv.body));
          path = '/v1/account/contact/reverify/finish';
          body = { challengeId: rv.body.challengeId, code: lastCode(emails) };
        }
        const lost = await call('POST', path, { token: first.token, device, body });
        assert.equal(lost.status, 201, JSON.stringify(lost.body));
        const before = await store.getSession(hash(first.token));

        const refusedRefresh = await call('POST', '/v1/account/session/refresh', { token: first.token, device, body: {} });
        assert.equal(refusedRefresh.status, 401, method + ': ' + JSON.stringify(refusedRefresh.body));
        assert.equal(refusedRefresh.body.error, 'account_session_required');
        assert.equal(refusedRefresh.body.sessionToken, undefined);
        const after = await store.getSession(hash(first.token));
        assert.equal(after.revokedAt || null, null);
        assert.equal(after.replacedByHash, before.replacedByHash);
        assert.equal(after.handoff.expiresAt, before.handoff.expiresAt);

        const recovered = await call('POST', path, { token: first.token, device, body });
        assert.equal(recovered.status, 201, method + ': ' + JSON.stringify(recovered.body));
        const refreshed = await call('POST', '/v1/account/session/refresh', { token: recovered.body.token, device, body: {} });
        assert.equal(refreshed.status, 200, method + ': ' + JSON.stringify(refreshed.body));
        const current = refreshed.body.sessionToken;
        assert.ok(current);
        assert.equal((await call('GET', '/v1/account/session', { token: current, device })).status, 200);
        assert.ok((await store.getSession(hash(first.token))).revokedAt);
      }

      // A refresh that loaded the old session before verification completed must not split the handoff.
      const wallet = w.xrpl.Wallet.generate();
      const first = await w.signIn(wallet);
      clock += 11 * MIN;
      const ch = await w.challenge(first.token);
      const original = store.createSession;
      let verified = null;
      let intercepted = false;
      store.createSession = async function (rec, ...rest) {
        const created = await original.call(this, rec, ...rest);
        if (!intercepted) {
          intercepted = true;
          verified = await call('POST', '/v1/account/signin/finish', { token: first.token, body: w.signature(ch, wallet) });
        }
        return created;
      };
      let raced;
      try {
        raced = await call('POST', '/v1/account/session/refresh', { token: first.token, body: {} });
      } finally {
        store.createSession = original;
      }
      assert.ok(verified);
      assert.equal(verified.status, 201, JSON.stringify(verified.body));
      assert.equal(raced.status, 401, JSON.stringify(raced.body));
      const retry = await call('POST', '/v1/account/signin/finish', { token: first.token, body: w.signature(ch, wallet) });
      assert.equal(retry.status, 201, JSON.stringify(retry.body));
      assert.equal((await call('GET', '/v1/account/session', { token: retry.body.token })).status, 200);
    });

    for (const ending of ['revoked', 'expired', 'absolute expiry']) {
      it('a session that ends while re-verifying (' + ending + ') leaves the code usable for sign-in', async () => {
        const name = ending.replace(' ', '-');
        const s = await contactSignIn('vendor', 'email', 'ended.' + name + '@example.org');
        const token = resolveToken(s.token);
        const hash = crypto.createHash('sha256').update(token).digest('hex');
        const rv = await call('POST', '/v1/account/contact/reverify', { token, body: {} });
        assert.equal(rv.status, 202, JSON.stringify(rv.body));
        const code = lastCode(emails);
        const original = store.getSession;
        let armed = true;
        store.getSession = async function (tokenHash, ...rest) {
          const found = await original.call(this, tokenHash, ...rest);
          if (armed && tokenHash === hash) {
            armed = false;
            // The request was authenticated, then the session ended before the code was checked.
            if (ending === 'revoked') await store.revokeSession(hash, clock);
            else if (ending === 'expired') await store.updateSession(hash, { expiresAt: clock });
            else await store.updateSession(hash, { absoluteExpiresAt: clock });
          }
          return found;
        };
        let fin;
        try {
          fin = await call('POST', '/v1/account/contact/reverify/finish', { token, body: { challengeId: rv.body.challengeId, code } });
        } finally { store.getSession = original; }
        assert.equal(fin.status, 401, JSON.stringify(fin));
        const kept = await store.getContactCode(rv.body.challengeId);
        assert.ok(!kept.consumedAt, 'the refused request did not consume the code');
        assert.equal(Number(kept.attempts || 0), 0, 'the refused request did not use an attempt');
        const fallback = await call('POST', '/v1/account/contact/finish', { body: { challengeId: rv.body.challengeId, code } });
        assert.equal(fallback.status, 201, JSON.stringify(fallback.body));
        assert.equal(fallback.body.account.id, s.account.id);
        assert.equal((await call('POST', '/v1/account/passcode', { token: fallback.body.token, body: await passcodeBody() })).status, 200);
      });
    }

    it('re-verifying keeps the original lifetime of unremembered and remembered sessions and renews freshness', async () => {
      const hash = (token) => crypto.createHash('sha256').update(token).digest('hex');
      const finishReverify = async (token, device = null) => {
        const rv = await call('POST', '/v1/account/contact/reverify', { token, body: {}, device });
        assert.equal(rv.status, 202, JSON.stringify(rv.body));
        const fin = await call('POST', '/v1/account/contact/reverify/finish', { token, body: { challengeId: rv.body.challengeId, code: lastCode(emails) }, device });
        assert.equal(fin.status, 201, JSON.stringify(fin.body));
        return fin.body;
      };

      const web = await contactSignIn('vendor', 'email', 'lifetime.web@example.org');
      clock += 20 * MIN;
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: web.token, body: {} })).status, 200);
      const renewed = await finishReverify(web.token);
      assert.equal(Date.parse(renewed.expiresAt), Date.parse(web.expiresAt));
      assert.equal(renewed.setupNeedsReverify, false, 'the response describes the renewed session');
      const stored = await store.getSession(hash(renewed.token));
      assert.equal(Date.parse(stored.expiresAt), Date.parse(web.expiresAt));
      assert.equal(stored.absoluteExpiresAt || null, null);
      assert.equal(Date.parse(stored.signedInAt), clock);
      assert.equal(stored.refreshRotated, false);

      const device = deviceKey();
      const phone = await contactSignIn('donor', 'email', 'lifetime.phone@example.org', device);
      assert.equal((await call('POST', '/v1/account/passcode', { token: phone.token, body: await passcodeBody(), device })).status, 200);
      const before = await store.getSession(hash(resolveToken(phone.token)));
      assert.equal(before.remembered, true);
      const cap = Date.parse(before.absoluteExpiresAt);
      assert.equal(cap, clock + 90 * 24 * 60 * MIN);
      // Move close to the original 90-day cap, using the session often enough to avoid the idle timeout.
      for (let day = 0; day < 4; day++) {
        clock += 20 * 24 * 60 * MIN;
        assert.equal((await call('GET', '/v1/account/session', { token: phone.token, device })).status, 200);
      }
      clock = cap - 20 * MIN;
      assert.equal((await call('POST', '/v1/account/session/refresh', { token: phone.token, body: {}, device })).status, 200);
      const phoneRenewed = await finishReverify(phone.token, device);
      assert.equal(phoneRenewed.setupNeedsReverify, false);
      const after = await store.getSession(hash(phoneRenewed.token));
      assert.equal(after.remembered, true);
      assert.equal(Date.parse(after.absoluteExpiresAt), cap);
      assert.ok(Date.parse(after.expiresAt) <= cap);
      assert.equal(Date.parse(after.signedInAt), clock);
      assert.equal(after.refreshRotated, false);

      clock = cap;
      assert.equal((await call('GET', '/v1/account/session', { token: phoneRenewed.token, device })).status, 401);
    });

    it('installed mobile apps can continue wallet-only reverification without exposing wallets to other callers', async () => {
      const xrpl = require('xrpl');
      const partyKeys = require('../src/partyKeys');
      const wallet = xrpl.Wallet.generate();
      const signIn = async (w, device = null) => {
        const ch = await call('POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: w.classicAddress } });
        const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, w) }, device });
        assert.equal(fin.status, 201, JSON.stringify(fin.body));
        return fin.body;
      };
      // The request sent by installed Companion and VeriPro apps.
      const legacyReverify = async (headers = {}, body = { client: 'mobile' }) => {
        const res = await fetch(base + '/v1/account/contact/reverify', {
          method: 'POST',
          headers: { accept: 'application/json', 'content-type': 'application/json', 'x-verichar-client': 'companion/0.1', ...headers },
          body: JSON.stringify(body),
        });
        return { status: res.status, body: await res.json() };
      };
      const checkHidden = (r, status, body) => {
        assert.deepEqual(r, { status, body });
        assert.equal(JSON.stringify(r.body).includes(wallet.classicAddress), false);
      };

      const mobile = await signIn(wallet);
      const bearer = { authorization: 'Bearer ' + mobile.token };
      checkHidden(await legacyReverify(), 401, { error: 'account_session_required' });
      checkHidden(await legacyReverify({ authorization: 'Bearer vcas_' + '0'.repeat(64) }), 401, { error: 'account_session_required' });

      const legacy = await legacyReverify(bearer);
      assert.equal(legacy.status, 409, JSON.stringify(legacy.body));
      assert.deepEqual(legacy.body, {
        error: 'contact_unavailable',
        wallet: { id: mobile.account.id, role: 'vendor', address: wallet.classicAddress },
      });

      checkHidden(await legacyReverify(bearer, {}), 409, { error: 'contact_unavailable' });
      checkHidden(await legacyReverify({ cookie: 'vc_account_session=' + mobile.token, 'x-verichar-csrf': '1', origin: 'https://verichar.net' }), 409, { error: 'contact_unavailable' });
      checkHidden(await legacyReverify({ ...bearer, origin: 'https://verichar.net' }), 409, { error: 'contact_unavailable' });

      const otherWallet = xrpl.Wallet.generate();
      const device = deviceKey();
      const bound = await signIn(otherWallet, device);
      const boundHeaders = { authorization: 'Bearer ' + bound.token };
      const missing = await legacyReverify(boundHeaders);
      assert.equal(missing.status, 401);
      assert.equal(missing.body.wallet, undefined);
      const wrong = await legacyReverify({ ...boundHeaders, 'x-verichar-device-proof': deviceProof(deviceKey(), 'POST', 'https://api.verichar.net/v1/account/contact/reverify', bound.token, clock) });
      assert.equal(wrong.status, 401);
      assert.equal(wrong.body.wallet, undefined);
      const proven = await legacyReverify({ ...boundHeaders, 'x-verichar-device-proof': deviceProof(device, 'POST', 'https://api.verichar.net/v1/account/contact/reverify', bound.token, clock) });
      assert.deepEqual(proven, { status: 409, body: {
        error: 'contact_unavailable',
        wallet: { id: bound.account.id, role: 'vendor', address: otherWallet.classicAddress },
      } });

      const logout = await call('POST', '/v1/account/session/logout', { token: mobile.token, body: {} });
      assert.equal(logout.status, 200, JSON.stringify(logout.body));
      checkHidden(await legacyReverify(bearer), 401, { error: 'account_session_required' });
    });

    it('the re-verify code goes only to the stored contact and needs a session', async () => {
      const none = await call('POST', '/v1/account/contact/reverify', { body: {} });
      assert.equal(none.status, 401);
      const s = await contactSignIn('donor', 'email', 'reverify.fields@example.org');
      const bad = await call('POST', '/v1/account/contact/reverify', { token: s.token, body: { email: 'attacker@example.org' } });
      assert.equal(bad.status, 400);
    });

    it('a passcode change on the previous session cannot strand a re-verification that lands mid-rotation', async () => {
      const hash = (t) => crypto.createHash('sha256').update(resolveToken(t)).digest('hex');
      for (const change of ['passcode check', 'passcode change']) {
        const device = deviceKey();
        const s = await contactSignIn('donor', 'email', 'mid.rotation.' + change.replace(' ', '.') + '.' + clock + '@example.org', device);
        const body = await passcodeBody();
        assert.equal((await call('POST', '/v1/account/passcode', { token: s.token, body, device })).status, 200);
        assert.equal((await call('POST', '/v1/account/session/refresh', { token: s.token, body: {}, device })).status, 200);
        const old = resolveToken(s.token);
        const oldHash = hash(old);
        clock += 11 * MIN;
        const rv = await call('POST', '/v1/account/contact/reverify', { token: old, body: {}, device });
        assert.equal(rv.status, 202, JSON.stringify(rv.body));
        const finishBody = { challengeId: rv.body.challengeId, code: lastCode(emails) };

        const originalRevoke = store.revokeSession;
        const originalRotate = store.rotateSessionWithoutHandoff;
        let verified = null;
        let injecting = false;
        const inject = async () => {
          if (verified || injecting) return;
          injecting = true;
          try { verified = await call('POST', '/v1/account/contact/reverify/finish', { token: old, body: finishBody, device }); }
          finally { injecting = false; }
        };
        // Old code revokes the previous session outright after reading it; the verification lands just before that revoke.
        store.revokeSession = async function (tokenHash, ...rest) {
          if (!injecting && tokenHash === oldHash) await inject();
          return originalRevoke.call(this, tokenHash, ...rest);
        };
        // New code replaces the previous session in one locked step; the verification lands just before it.
        if (originalRotate) {
          store.rotateSessionWithoutHandoff = async function (args, ...rest) {
            if (!injecting && args && args.previousHash === oldHash) await inject();
            return originalRotate.call(this, args, ...rest);
          };
        }
        let changed;
        try {
          changed = change === 'passcode check'
            ? await call('POST', '/v1/account/passcode/verify', { token: old, body: { authVerifier: body.authVerifier }, device })
            : await call('POST', '/v1/account/passcode', { token: old, body: { ...(await passcodeBody()), currentAuthVerifier: body.authVerifier }, device });
        } finally {
          store.revokeSession = originalRevoke;
          if (originalRotate) store.rotateSessionWithoutHandoff = originalRotate;
        }
        assert.ok(verified, change + ': the re-verification ran during the rotation');
        assert.equal(verified.status, 201, change + ': ' + JSON.stringify(verified.body));
        const replacement = verified.body.token;
        // The verification landed first, so the change must not replace the session being re-verified.
        assert.equal(changed.status, 401, change + ': ' + JSON.stringify(changed.body));
        const previous = await store.getSession(oldHash);
        assert.equal(previous.revokedAt || null, null, change + ': previous session stays usable for recovery');
        const first = await call('GET', '/v1/account/session', { token: replacement, device });
        assert.equal(first.status, 200, change + ': replacement works on first use: ' + JSON.stringify(first.body));
      }
    });

    for (const scenario of ['first passcode', 'change passcode', 'enroll totp', 'enroll sms', 'verify totp', 'verify sms', 'verify recovery', 'register passkey', 'passkey step-up']) {
      it('credential change loses cleanly to a re-verification: ' + scenario, async () => {
        const { createSoftAuthenticator } = require('./helpers/softAuthenticator');
        const ok = (r, status = 200) => { assert.equal(r.status, status, scenario + ': ' + JSON.stringify(r.body)); return r.body; };
        let cached;
        const password = async (label) => {
          cached ||= {};
          if (!cached[label]) {
            const kdf = Vault.newKdf();
            const { authVerifier } = await Vault.deriveSecrets('password for ' + label + ' 2026', kdf);
            cached[label] = { authVerifier, kdf };
          }
          return cached[label];
        };
        for (const race of [true, false]) {
          clock += 30_000;
          const email = 'credential.' + scenario.replace(/ /g, '.') + '.' + race + '.' + clock + '@example.org';
          const s = await contactSignIn('donor', 'email', email);
          const t = s.token;
          const first = await password('first');
          const id = s.account.id;
          let path; let body; let success = 200; let revokesOthers = false;
          const setPasscode = async () => ok(await call('POST', '/v1/account/passcode', { token: t, body: first }));
          const enrollTotp = async () => {
            const en = ok(await call('POST', '/v1/account/2fa/totp/enroll', { token: t, body: {} }), 201);
            return en.secret;
          };
          const enrollSms = async () => {
            const en = ok(await call('POST', '/v1/account/2fa/sms/enroll', { token: t, body: { phone: '+1312' + String(2000000 + Math.floor(Math.random() * 7000000)) } }), 201);
            return { challengeId: en.challengeId, code: lastCode(texts) };
          };
          const authenticator = createSoftAuthenticator();
          const registerBody = async () => {
            const o = ok(await call('POST', '/v1/account/security/webauthn/register/options', { token: t, body: {} }));
            return { challengeId: o.challengeId, credential: authenticator.register({ challenge: o.publicKey.challenge, publicKey: authenticator.publicKeySpki, publicKeyAlgorithm: authenticator.alg }) };
          };

          if (scenario === 'first passcode') {
            path = '/v1/account/passcode'; body = first;
          } else {
            await setPasscode();
            if (scenario === 'change passcode') {
              path = '/v1/account/passcode';
              body = { ...(await password('second')), currentAuthVerifier: first.authVerifier };
              revokesOthers = true;
            } else if (scenario === 'enroll totp') {
              const secret = await enrollTotp();
              path = '/v1/account/2fa/totp/confirm'; body = { code: sec.totpCode(secret, clock) };
            } else if (scenario === 'enroll sms') {
              path = '/v1/account/2fa/confirm'; body = await enrollSms();
            } else if (scenario === 'verify totp' || scenario === 'verify recovery') {
              const secret = await enrollTotp();
              const confirmed = ok(await call('POST', '/v1/account/2fa/totp/confirm', { token: t, body: { code: sec.totpCode(secret, clock) } }));
              clock += 30_000;
              path = '/v1/account/2fa/verify';
              body = scenario === 'verify totp'
                ? { method: 'totp', code: sec.totpCode(secret, clock) }
                : { method: 'recovery', code: confirmed.recoveryCodes[0] };
              revokesOthers = scenario === 'verify recovery';
            } else if (scenario === 'verify sms') {
              ok(await call('POST', '/v1/account/2fa/confirm', { token: t, body: await enrollSms() }));
              const sent = ok(await call('POST', '/v1/account/2fa/send', { token: t, body: { method: 'sms' } }), 201);
              path = '/v1/account/2fa/verify';
              body = { method: 'sms', challengeId: sent.challengeId, code: lastCode(texts) };
            } else if (scenario === 'register passkey') {
              path = '/v1/account/security/webauthn/register/verify'; body = await registerBody(); success = 201;
            } else if (scenario === 'passkey step-up') {
              ok(await call('POST', '/v1/account/security/webauthn/register/verify', { token: t, body: await registerBody() }), 201);
              const o = ok(await call('POST', '/v1/account/security/webauthn/step-up/options', { token: t, body: {} }));
              path = '/v1/account/security/webauthn/step-up/verify';
              body = { challengeId: o.challengeId, credential: authenticator.assert({ challenge: o.publicKey.challenge }) };
            }
          }

          const other = await contactSignIn('donor', 'email', email);
          const snapshot = async () => {
            const a = await store.getAccountById(id);
            return {
              passcodeVerifier: a.passcodeVerifier || null,
              totpSecretEnc: a.totpSecretEnc || null,
              totpPendingEnc: a.totpPendingEnc || null,
              totpLastStep: a.totpLastStep ?? null,
              phoneHash: a.phoneHash || null,
              recoveryCodeHashes: a.recoveryCodeHashes || [],
              passkeys: (await store.listWebauthnCredentials(id)).map((c) => ({ id: c.credentialId, signCount: c.signCount })),
              otpConsumed: scenario === 'verify sms' || scenario === 'enroll sms'
                ? Boolean((await store.getOtp(body.challengeId))?.consumedAt) : null,
            };
          };
          const before = await snapshot();
          const hash = (token) => crypto.createHash('sha256').update(token).digest('hex');
          const active = async (token) => {
            const session = await store.getSession(hash(resolveToken(token)));
            return Boolean(session && !session.revokedAt);
          };

          if (!race) {
            const result = ok(await call('POST', path, { token: t, body }), success);
            assert.equal(typeof result.sessionToken, 'string');
            const current = await store.getSession(hash(result.sessionToken));
            assert.equal(current.revokedAt || null, null);
            if (scenario === 'first passcode' || scenario === 'change passcode') assert.equal(current.passcodeOk, true);
            else assert.equal(current.secondFactorOk, true);
            if (scenario !== 'passkey step-up') assert.notDeepEqual(await snapshot(), before);
            assert.equal(await active(other.token), !revokesOthers);
            continue;
          }

          const rv = ok(await call('POST', '/v1/account/contact/reverify', { token: t, body: {} }), 202);
          const finishBody = { challengeId: rv.challengeId, code: lastCode(emails) };
          const oldHash = hash(resolveToken(t));
          const originalRotate = store.rotateSessionWithoutHandoff;
          let verified = null;
          let injected = false;
          store.rotateSessionWithoutHandoff = async function (args, ...rest) {
            if (!injected && args && args.previousHash === oldHash) {
              injected = true;
              verified = await call('POST', '/v1/account/contact/reverify/finish', { token: t, body: finishBody });
            }
            return originalRotate.call(this, args, ...rest);
          };
          let changed;
          try { changed = await call('POST', path, { token: t, body }); }
          finally { store.rotateSessionWithoutHandoff = originalRotate; }
          assert.ok(verified, scenario + ': re-verification ran');
          ok(verified, 201);
          assert.equal(changed.status, 401, scenario + ': ' + JSON.stringify(changed.body));
          assert.deepEqual(await snapshot(), before, scenario + ': a refused request writes no credential');
          ok(await call('GET', '/v1/account/session', { token: verified.body.token }));
          assert.equal(await active(other.token), true);
        }
      });
    }

    it('a failed first-passcode write keeps the short session, and a successful one extends it', async () => {
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      const device = deviceKey();
      const s = await contactSignIn('donor', 'email', 'deferred.lifetime.' + clock + '@example.org', device);
      const body = await passcodeBody();
      clock += 5 * MIN;
      const original = await store.getSession(hash(s.token));
      assert.equal(original.remembered, false);
      assert.equal(original.absoluteExpiresAt, null);

      const familySession = async () => {
        const previous = await store.getSession(hash(resolveToken(s.token)));
        return previous && previous.replacedByHash ? store.getSession(previous.replacedByHash) : null;
      };
      const originalUpdate = store.updateAccount;
      let duringWrite = null;
      let fail = true;
      store.updateAccount = async function (id, patch, ...rest) {
        if (id === s.account.id && patch && patch.passcodeVerifier) {
          duringWrite = await familySession();
          if (fail) throw new Error('injected passcode write failure');
        }
        return originalUpdate.call(this, id, patch, ...rest);
      };
      let failed; let succeeded;
      try {
        failed = await call('POST', '/v1/account/passcode', { token: s.token, body, device });
        assert.ok(failed.status >= 500, JSON.stringify(failed));
        assert.ok(duringWrite, 'the replacement existed before the credential write');
        assert.equal(duringWrite.remembered, false);
        assert.equal(duringWrite.expiresAt, original.expiresAt);
        assert.equal(typeof failed.body.sessionToken, 'string', JSON.stringify(failed.body));
        const afterFailure = await store.getSession(hash(failed.body.sessionToken));
        assert.equal(afterFailure.revokedAt || null, null);
        assert.equal(afterFailure.passcodeOk, false);
        assert.equal(afterFailure.remembered, false);
        assert.equal(afterFailure.expiresAt, original.expiresAt);
        assert.equal(afterFailure.absoluteExpiresAt, null);
        assert.equal(failed.body.sessionExpiresAt, original.expiresAt);
        assert.equal(Boolean((await store.getAccountById(s.account.id)).passcodeVerifier), false);

        fail = false;
        duringWrite = null;
        succeeded = await call('POST', '/v1/account/passcode', { token: s.token, body, device });
      } finally {
        store.updateAccount = originalUpdate;
      }
      assert.equal(succeeded.status, 200, JSON.stringify(succeeded.body));
      assert.ok(duringWrite);
      assert.equal(duringWrite.remembered, false, 'the lifetime is not extended before the write succeeds');
      assert.equal(duringWrite.expiresAt, original.expiresAt);
      assert.equal(duringWrite.passcodeOk, false);
      const saved = await store.getSession(hash(succeeded.body.sessionToken));
      assert.equal(saved.passcodeOk, true);
      assert.equal(saved.remembered, true);
      assert.equal(Date.parse(saved.expiresAt), clock + 30 * 24 * 60 * MIN);
      assert.ok(saved.absoluteExpiresAt);
      assert.equal(succeeded.body.sessionExpiresAt, saved.expiresAt);
    });

    it('a failed first-passcode write leaves a session that expires after its original short lifetime', async () => {
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      const device = deviceKey();
      const s = await contactSignIn('donor', 'email', 'deferred.expiry.' + clock + '@example.org', device);
      const original = await store.getSession(hash(s.token));
      const originalUpdate = store.updateAccount;
      store.updateAccount = async function (id, patch, ...rest) {
        if (id === s.account.id && patch && patch.passcodeVerifier) throw new Error('injected passcode write failure');
        return originalUpdate.call(this, id, patch, ...rest);
      };
      let failed;
      try {
        failed = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody(), device });
      } finally {
        store.updateAccount = originalUpdate;
      }
      assert.ok(failed.status >= 500, JSON.stringify(failed));
      assert.ok(failed.body.sessionToken, JSON.stringify(failed.body));
      clock = Date.parse(original.expiresAt);
      const checked = await call('GET', '/v1/account/session', { token: failed.body.sessionToken, device });
      assert.equal(checked.status, 401, JSON.stringify(checked.body));
    });

    it('a remembered session keeps its lifetime when a passcode change fails and renews it on success', async () => {
      const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
      const device = deviceKey();
      const s = await contactSignIn('donor', 'email', 'deferred.remembered.' + clock + '@example.org', device);
      const first = await passcodeBody();
      const set = await call('POST', '/v1/account/passcode', { token: s.token, body: first, device });
      assert.equal(set.status, 200, JSON.stringify(set.body));
      const original = await store.getSession(hash(set.body.sessionToken));
      assert.equal(original.remembered, true);
      clock += 2 * MIN;
      const change = { ...(await passcodeBody()), currentAuthVerifier: first.authVerifier };
      const originalUpdate = store.updateAccount;
      store.updateAccount = async function (id, patch, ...rest) {
        if (id === s.account.id && patch && patch.passcodeVerifier) throw new Error('injected passcode write failure');
        return originalUpdate.call(this, id, patch, ...rest);
      };
      let failed;
      try {
        failed = await call('POST', '/v1/account/passcode', { token: s.token, body: change, device });
      } finally {
        store.updateAccount = originalUpdate;
      }
      assert.ok(failed.status >= 500, JSON.stringify(failed));
      assert.ok(failed.body.sessionToken, JSON.stringify(failed.body));
      const afterFailure = await store.getSession(hash(failed.body.sessionToken));
      // Authenticated use renews the idle lifetime of an already remembered session.
      const previous = await store.getSession(hash(set.body.sessionToken));
      assert.equal(afterFailure.remembered, true);
      assert.equal(afterFailure.expiresAt, previous.expiresAt);
      assert.equal(afterFailure.absoluteExpiresAt, original.absoluteExpiresAt);
      assert.equal(failed.body.sessionExpiresAt, previous.expiresAt);

      const succeeded = await call('POST', '/v1/account/passcode', { token: s.token, body: change, device });
      assert.equal(succeeded.status, 200, JSON.stringify(succeeded.body));
      const saved = await store.getSession(hash(succeeded.body.sessionToken));
      assert.equal(saved.remembered, true);
      assert.equal(Date.parse(saved.expiresAt), clock + 30 * 24 * 60 * MIN);
      assert.equal(saved.absoluteExpiresAt, original.absoluteExpiresAt);
      assert.equal(succeeded.body.sessionExpiresAt, saved.expiresAt);
    });

    it('a remembered device session refreshed by the biometric unlock re-verifies, then sets up', async () => {
      const device = deviceKey();
      const s = await contactSignIn('charity', 'email', 'remembered.phone@example.org', device);
      const rf = await call('POST', '/v1/account/session/refresh', { token: s.token, body: {}, device });
      assert.equal(rf.status, 200, JSON.stringify(rf.body));
      const ps = await call('POST', '/v1/account/passcode', { token: s.token, body: await passcodeBody(), device });
      assert.ok(refused(ps), JSON.stringify(ps));
      const fresh = await reverify(s.token, device);
      const ok = await call('POST', '/v1/account/passcode', { token: fresh, body: await passcodeBody(), device });
      assert.equal(ok.status, 200, JSON.stringify(ok.body));
    });
  });
}

suite('stolen-session first-time setup (memory store)', async () => ({ store: createMemoryAccountSecurityStore() }));

if (PG_URL) suite('stolen-session first-time setup (Postgres store)', async () => {
  const { Pool } = require('pg');
  const { runMigrations } = require('../src/migrate');
  const schema = 'vc_stolen_' + crypto.randomBytes(6).toString('hex');
  const admin = new Pool({ connectionString: PG_URL, max: 1 });
  await admin.query('CREATE SCHEMA ' + schema);
  const pool = new Pool({ connectionString: PG_URL, max: 2, options: '-c search_path=' + schema });
  await runMigrations({ pool, log: () => {} });
  return {
    store: createPgAccountSecurityStore({ pool }),
    pool,
    cleanup: async () => { await pool.end(); await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); },
  };
});
