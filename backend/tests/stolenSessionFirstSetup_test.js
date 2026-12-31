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

    it('the re-verify code goes only to the stored contact and needs a session', async () => {
      const none = await call('POST', '/v1/account/contact/reverify', { body: {} });
      assert.equal(none.status, 401);
      const s = await contactSignIn('donor', 'email', 'reverify.fields@example.org');
      const bad = await call('POST', '/v1/account/contact/reverify', { token: s.token, body: { email: 'attacker@example.org' } });
      assert.equal(bad.status, 400);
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
