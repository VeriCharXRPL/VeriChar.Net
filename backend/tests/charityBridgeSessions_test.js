'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore, createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryCharityPortalStore, createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createSessionToken } = require('../src/charityPortal');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { encryptPrivateData } = require('../src/applicationData');

const DATA_KEY = randomBytes(32).toString('hex');
const hash = (v) => createHash('sha256').update(v).digest('hex');

for (const kind of ['memory', 'PG']) {
  describe(kind + ': bridged charity sessions follow their account session', {
    skip: kind === 'PG' && !process.env.CHARITY_PORTAL_TEST_DATABASE_URL && 'set CHARITY_PORTAL_TEST_DATABASE_URL',
  }, () => {
    let pool, srv, sec, portal, clockMs, base;
    const accountId = randomUUID();
    const appId = randomUUID();
    const wallet = xrpl.Wallet.generate();

    before(async () => {
      clockMs = Date.now();
      const apps = createFakeApplicationStore();
      await apps.create({
        id: appId, kind: 'charity', publicName: 'Bridge Charity', publicSummary: 'test',
        xrplAccount: wallet.classicAddress, publicListing: true,
      }, encryptPrivateData({
        organizationName: 'Bridge Charity', taxId: '123456789',
        contactEmail: 'bridge@example.org', xrplAccount: wallet.classicAddress,
      }, Buffer.from(DATA_KEY, 'hex'), { id: appId, kind: 'charity' }));
      apps.rows.get(appId).status = 'verified';

      if (kind === 'PG') {
        const { Pool } = require('pg');
        pool = new Pool({ connectionString: process.env.CHARITY_PORTAL_TEST_DATABASE_URL });
        await require('../src/migrate').runMigrations({ pool, log: () => {} });
        sec = createPgAccountSecurityStore({ pool });
        portal = createPgCharityPortalStore({ pool });
        await pool.query(
          "INSERT INTO applications (id, kind, status, public_name, public_summary, xrpl_account, public_listing, private_data, private_nonce, private_auth_tag) VALUES ($1, 'charity', 'verified', 'Bridge Charity', 'test', $2, true, $3, $4, $5)",
          [appId, wallet.classicAddress, randomBytes(16), randomBytes(12), randomBytes(16)]);
      } else {
        sec = createMemoryAccountSecurityStore({ now: () => clockMs });
        portal = createMemoryCharityPortalStore({ now: () => clockMs });
      }
      await sec.createAccount({ id: accountId, role: 'charity', address: wallet.classicAddress }, clockMs);
      if (pool) await pool.query('UPDATE account_security SET email_verified_at = now() WHERE account_id = $1', [accountId]);
      else await sec.updateAccount(accountId, { emailVerifiedAt: new Date(clockMs).toISOString() }, clockMs);

      srv = createApiServer({
        applicationStore: apps, charityPortalStore: portal, accountSecurityStore: sec,
        applicationDataKey: DATA_KEY, now: () => clockMs, rateLimiter: null,
        webauthnConfig: { rpId: 'verichar.net', origins: ['https://verichar.net'] },
      });
      await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
      base = 'http://127.0.0.1:' + srv.address().port;
    });

    after(async () => {
      if (srv) await new Promise((resolve) => srv.close(resolve));
      if (pool) {
        try {
          await pool.query('DELETE FROM charity_sessions WHERE application_id = $1', [appId]);
          await pool.query('DELETE FROM applications WHERE id = $1', [appId]);
          await pool.query('DELETE FROM account_sessions WHERE account_id = $1', [accountId]);
          await pool.query('DELETE FROM account_security WHERE account_id = $1', [accountId]);
        } finally { await pool.end(); }
      }
    });

    async function call(method, path, token) {
      const res = await fetch(base + path, {
        method,
        headers: {
          accept: 'application/json',
          ...(token ? { authorization: 'Bearer ' + token } : {}),
          ...(method === 'POST' ? { 'content-type': 'application/json' } : {}),
        },
        ...(method === 'POST' ? { body: '{}' } : {}),
      });
      const text = await res.text();
      let body = null;
      try { body = JSON.parse(text); } catch { /* ignore */ }
      return { status: res.status, body, cookies: res.headers.getSetCookie() };
    }

    async function signIn(extra = {}) {
      const token = 'vcas_' + randomBytes(32).toString('hex');
      const familyId = randomUUID();
      await sec.createSession({
        tokenHash: hash(token), familyId, accountId,
        passcodeOk: true, secondFactorOk: true,
        createdAt: clockMs, signedInAt: clockMs, lastSeenAt: clockMs,
        expiresAt: clockMs + 30 * 60_000, ...extra,
      });
      return { token, familyId, ...await bridge(token) };
    }

    async function bridge(token) {
      const res = await call('POST', '/v1/charity/account/session', token);
      assert.equal(res.status, 201, JSON.stringify(res.body));
      return {
        portalToken: res.body.session.token,
        expiresAt: res.body.session.expiresAt,
        cookies: res.cookies,
      };
    }

    it(kind + ': caps a bridged portal session and its cookie at the account session expiry', async () => {
      const s = await signIn();
      const account = await sec.getSession(hash(s.token));
      assert.equal(Date.parse(s.expiresAt), Date.parse(account.expiresAt));
      assert.equal(Date.parse((await portal.getSession(hash(s.portalToken), clockMs)).expiresAt), Date.parse(account.expiresAt));
      const cookie = s.cookies.find((c) => c.includes('charity'));
      assert.ok(cookie, JSON.stringify(s.cookies));
      assert.match(cookie, /Max-Age=1800(?:;|$)/);

      const absolute = await signIn({ expiresAt: clockMs + 60 * 60_000, absoluteExpiresAt: clockMs + 10 * 60_000 });
      assert.equal(Date.parse(absolute.expiresAt), clockMs + 10 * 60_000);
      const long = await signIn({ expiresAt: clockMs + 24 * 60 * 60_000 });
      assert.equal(Date.parse(long.expiresAt), clockMs + 2 * 60 * 60_000);
    });

    it(kind + ': an expired account session ends its bridged portal session', async () => {
      const s = await signIn();
      const absolute = await signIn({ absoluteExpiresAt: clockMs + 20 * 60_000 });
      const other = await signIn({ expiresAt: clockMs + 90 * 60_000 });
      assert.equal((await call('GET', '/v1/charity/session', s.portalToken)).status, 200);

      clockMs += 20 * 60_000;
      assert.equal((await call('GET', '/v1/account/session', absolute.token)).status, 401);
      assert.equal((await call('GET', '/v1/charity/session', absolute.portalToken)).status, 401);

      clockMs += 11 * 60_000;
      assert.equal((await call('GET', '/v1/account/session', s.token)).status, 401);
      assert.equal((await call('GET', '/v1/charity/session', s.portalToken)).status, 401);
      assert.equal((await call('GET', '/v1/charity/session', other.portalToken)).status, 200);

      // A portal session minted before expiry capping must also stop working.
      const legacyToken = createSessionToken();
      await portal.createSession({
        tokenHash: hash(legacyToken), applicationId: appId, address: wallet.classicAddress,
        expiresAt: clockMs + 60 * 60_000, authMethod: 'account',
        accountId, accountSessionFamily: s.familyId,
      });
      assert.equal((await call('GET', '/v1/charity/session', legacyToken)).status, 401);
    });

    it(kind + ': direct logout with an expired portal session still ends its remembered account session', async () => {
      const s = await signIn({ expiresAt: clockMs + 24 * 60 * 60_000 });
      clockMs += 2 * 60 * 60_000 + 1000;
      assert.equal((await call('GET', '/v1/charity/session', s.portalToken)).status, 401);
      assert.equal((await call('GET', '/v1/account/session', s.token)).status, 200);
      const out = await call('POST', '/v1/charity/session/logout', s.portalToken);
      assert.equal(out.status, 200, JSON.stringify(out.body));
      assert.equal((await call('GET', '/v1/account/session', s.token)).status, 401);
      assert.equal((await call('POST', '/v1/charity/account/session', s.token)).status, 401);
    });

    it(kind + ': direct portal logout ends the bridged account session family and prevents re-bridging', async () => {
      const s = await signIn({ expiresAt: clockMs + 24 * 60 * 60_000 });
      const sibling = await bridge(s.token);
      const other = await signIn({ expiresAt: clockMs + 24 * 60 * 60_000 });

      // A pending token rotation belongs to the same family and must end too.
      const rotated = 'vcas_' + randomBytes(32).toString('hex');
      const expiresAt = clockMs + 24 * 60 * 60_000;
      await sec.createSession({
        tokenHash: hash(rotated), familyId: s.familyId, accountId,
        passcodeOk: true, secondFactorOk: true,
        createdAt: clockMs, signedInAt: clockMs, lastSeenAt: clockMs, expiresAt,
      });
      assert.ok(await sec.beginSessionHandoff({
        previousHash: hash(s.token), nextHash: hash(rotated),
        expiresAt: clockMs + 60_000, proof: {},
      }, clockMs));

      const out = await call('POST', '/v1/charity/session/logout', s.portalToken);
      assert.equal(out.status, 200, JSON.stringify(out.body));
      for (const token of [s.token, rotated]) {
        assert.equal((await call('GET', '/v1/account/session', token)).status, 401);
        assert.equal((await call('POST', '/v1/charity/account/session', token)).status, 401);
      }
      for (const token of [s.portalToken, sibling.portalToken]) {
        assert.equal((await call('GET', '/v1/charity/session', token)).status, 401);
        assert.equal(await portal.getSession(hash(token), clockMs), null);
      }
      assert.equal((await call('GET', '/v1/account/session', other.token)).status, 200);
      assert.equal((await call('GET', '/v1/charity/session', other.portalToken)).status, 200);

      const walletToken = createSessionToken();
      await portal.createSession({
        tokenHash: hash(walletToken), applicationId: appId, address: wallet.classicAddress,
        expiresAt: clockMs + 60 * 60_000, authMethod: 'wallet',
      });
      assert.equal((await call('POST', '/v1/charity/session/logout', walletToken)).status, 200);
      assert.equal(await portal.getSession(hash(walletToken), clockMs), null);
      assert.equal((await call('GET', '/v1/account/session', other.token)).status, 200);
    });
  });
}
