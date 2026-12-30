'use strict';

// A passkey challenge issued before an unlock refresh rotated the session token can be finished by the token
// that replaced it, or by a later replacement of that one. It must not be finished by some other token of the
// same sign-in that the replacement chain does not reach. Runs the real store path in memory and on Postgres.

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createMemoryAccountSecurityStore, createPgAccountSecurityStore } = require('../src/accountSecurityStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

for (const kind of ['memory', 'pg']) {
  describe(kind + ': a rotated passkey challenge is finished only by a replacement of its issuing token', {
    skip: kind === 'pg' && !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL',
  }, () => {
    let store, admin, pool, schema, account;
    before(async () => {
      if (kind === 'memory') store = createMemoryAccountSecurityStore();
      else {
        schema = 'vc_chain_' + randomBytes(6).toString('hex');
        admin = new Pool({ connectionString: URL_ENV, max: 1 });
        await admin.query('CREATE SCHEMA ' + schema);
        pool = new Pool({ connectionString: URL_ENV, max: 12, options: '-c search_path=' + schema });
        await runMigrations({ pool, log: () => {} });
        store = createPgAccountSecurityStore({ pool });
      }
      account = await store.createAccount({ id: randomUUID(), role: 'vendor', address: 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee' }, Date.now());
    });
    after(async () => {
      if (pool) await pool.end();
      if (admin) {
        await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
        await admin.end();
      }
    });

    const hash = () => randomBytes(32).toString('hex');

    // tokens[0] issues the challenge; each later token replaces the one before it (rotation).
    async function chain(length, { purpose = 'register' } = {}) {
      const now = Date.now();
      const familyId = randomUUID();
      const tokens = Array.from({ length }, hash);
      for (const tokenHash of tokens) await store.createSession({ tokenHash, accountId: account.id, familyId, expiresAt: now + 600_000 });
      for (let i = 0; i + 1 < length; i += 1) await store.revokeSession(tokens[i], now, { replacedByHash: tokens[i + 1] });
      const ch = { id: randomUUID(), accountId: account.id, tokenHash: tokens[0], purpose, challengeHash: 'e'.repeat(64), createdAt: now, expiresAt: now + 120_000 };
      await store.createWebauthnChallenge(ch);
      return {
        now, familyId, tokens, ch,
        consume: (tokenHash, at = now) => store.consumeWebauthnChallenge(ch.id, { accountId: account.id, tokenHash, purpose }, at),
        sibling: async () => {
          const s = hash();
          await store.createSession({ tokenHash: s, accountId: account.id, familyId, expiresAt: now + 600_000 });
          return s;
        },
      };
    }

    it('a direct successor consumes the challenge', async () => {
      const f = await chain(2);
      assert.ok(await f.consume(f.tokens[1]));
    });

    it('a successor two hops later, and three hops later, consumes the challenge', async () => {
      const two = await chain(3);
      assert.ok(await two.consume(two.tokens[2]), 'two hops');
      const three = await chain(4, { purpose: 'step_up' });
      assert.ok(await three.consume(three.tokens[3]), 'three hops');
    });

    it('a sibling token in the same sign-in that is not on the replacement chain is refused', async () => {
      const f = await chain(2);
      const sibling = await f.sibling();
      assert.equal(await f.consume(sibling), null);
    });

    it('a sibling is refused even when the issuing token was rotated twice', async () => {
      const f = await chain(3);
      const sibling = await f.sibling();
      assert.equal(await f.consume(sibling), null);
      assert.equal(await f.consume(f.tokens[1]), null, 'a rotated-away middle token is refused');
    });

    it('a sibling that was itself rotated away and replaced does not let its replacement in', async () => {
      const f = await chain(2);
      const sibling = await f.sibling();
      const siblingNext = hash();
      await store.createSession({ tokenHash: siblingNext, accountId: account.id, familyId: f.familyId, expiresAt: f.now + 600_000 });
      await store.revokeSession(sibling, f.now, { replacedByHash: siblingNext });
      assert.equal(await f.consume(siblingNext), null);
      const g = await chain(2);
      assert.ok(await g.consume(g.tokens[1]), 'a real successor on its own challenge still works');
    });

    it('a broken chain (a link to a token that does not exist) is refused', async () => {
      const missing = hash();
      const g = await chain(1);
      const live = hash();
      await store.createSession({ tokenHash: live, accountId: account.id, familyId: g.familyId, expiresAt: g.now + 600_000 });
      if (kind === 'memory') await store.revokeSession(g.tokens[0], g.now, { replacedByHash: missing });
      else await pool.query('UPDATE account_sessions SET revoked_at = $2, replaced_by_hash = $3 WHERE token_hash = $1', [g.tokens[0], new Date(g.now).toISOString(), missing]);
      assert.equal(await g.consume(live), null);
    });

    it('a cycle in the replacement chain is refused', async () => {
      const f = await chain(3);
      const sibling = await f.sibling();
      // tokens[2] points back to tokens[1]: tokens[0] -> tokens[1] -> tokens[2] -> tokens[1] ...
      if (kind === 'memory') await store.revokeSession(f.tokens[2], f.now, { replacedByHash: f.tokens[1] });
      else await pool.query('UPDATE account_sessions SET revoked_at = $2, replaced_by_hash = $3 WHERE token_hash = $1', [f.tokens[2], new Date(f.now).toISOString(), f.tokens[1]]);
      assert.equal(await f.consume(sibling), null);
    });

    it('a chain longer than the walk bound is refused', async () => {
      const f = await chain(70);
      assert.equal(await f.consume(f.tokens[69]), null);
      const g = await chain(20);
      assert.ok(await g.consume(g.tokens[19]), 'a long but bounded chain still works');
    });

    it('existing cases keep their behavior', async () => {
      const rotated = await chain(2);
      assert.ok(await rotated.consume(rotated.tokens[1]), 'rotation consumed');

      const loggedOut = await chain(1);
      const other = await loggedOut.sibling();
      await store.revokeSession(loggedOut.tokens[0], loggedOut.now);
      assert.equal(await loggedOut.consume(other), null, 'revoked without replacement refused');

      const family = await chain(2);
      await store.revokeSessionFamily(family.familyId, family.now);
      assert.equal(await family.consume(family.tokens[1]), null, 'family revoke refused');

      const logoutAll = await chain(3);
      await store.revokeAccountSessions(account.id, {}, logoutAll.now);
      assert.equal(await logoutAll.consume(logoutAll.tokens[2]), null, 'logout-all refused');

      const expiredCurrent = await chain(2);
      await store.updateSession(expiredCurrent.tokens[1], { expiresAt: expiredCurrent.now });
      assert.equal(await expiredCurrent.consume(expiredCurrent.tokens[1]), null, 'expired current refused');

      const expiredIssuer = await chain(2);
      await store.updateSession(expiredIssuer.tokens[0], { expiresAt: expiredIssuer.now });
      assert.equal(await expiredIssuer.consume(expiredIssuer.tokens[1]), null, 'expired issuer refused');

      const once = await chain(3);
      const got = await Promise.all(Array.from({ length: 8 }, () => once.consume(once.tokens[2])));
      assert.equal(got.filter(Boolean).length, 1, '8 concurrent consumes give exactly 1 winner');
    });

    it('after reset the rotated challenge is refused', async () => {
      const resetAccount = await store.createAccount({ id: randomUUID(), role: 'charity', address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe' }, Date.now());
      const now = Date.now();
      const familyId = randomUUID();
      const a = hash(); const b = hash();
      await store.createSession({ tokenHash: a, accountId: resetAccount.id, familyId, expiresAt: now + 600_000 });
      await store.createSession({ tokenHash: b, accountId: resetAccount.id, familyId, expiresAt: now + 600_000 });
      await store.revokeSession(a, now, { replacedByHash: b });
      const id = randomUUID();
      await store.createWebauthnChallenge({ id, accountId: resetAccount.id, tokenHash: a, purpose: 'register', challengeHash: 'd'.repeat(64), createdAt: now, expiresAt: now + 120_000 });
      await store.resetAccount(resetAccount.id, now);
      assert.equal(await store.consumeWebauthnChallenge(id, { accountId: resetAccount.id, tokenHash: b, purpose: 'register' }, now), null);
    });
  });
}

describe('pg: reset locks sessions before passkey challenges, like challenge consumption', {
  skip: !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL',
}, () => {
  let store, admin, pool, schema;
  before(async () => {
    schema = 'vc_reset_order_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 12, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    store = createPgAccountSecurityStore({ pool });
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) {
      await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
      await admin.end();
    }
  });

  const hash = () => randomBytes(32).toString('hex');
  async function setup() {
    const account = await store.createAccount({ id: randomUUID(), role: 'vendor', address: 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee' }, Date.now());
    const now = Date.now();
    const familyId = randomUUID();
    const a = hash(); const b = hash();
    await store.createSession({ tokenHash: a, accountId: account.id, familyId, expiresAt: now + 600_000 });
    await store.createSession({ tokenHash: b, accountId: account.id, familyId, expiresAt: now + 600_000 });
    await store.revokeSession(a, now, { replacedByHash: b });
    const id = randomUUID();
    await store.createWebauthnChallenge({ id, accountId: account.id, tokenHash: a, purpose: 'register', challengeHash: 'c'.repeat(64), createdAt: now, expiresAt: now + 120_000 });
    return { account, now, a, b, id };
  }

  it('while reset waits on a locked challenge, the account sessions are already revoked', async () => {
    const f = await setup();
    const holder = await pool.connect();
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT id FROM account_webauthn_challenges WHERE id = $1 FOR UPDATE', [f.id]);
      let done = false;
      const resetting = store.resetAccount(f.account.id, f.now).then((r) => { done = true; return r; });
      // Wait until reset is blocked on a lock.
      let blocked = false;
      for (let i = 0; i < 100 && !blocked; i += 1) {
        await sleep(50);
        const w = await admin.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query ILIKE '%account_%' AND datname = current_database()");
        blocked = w.rows[0].n > 0;
      }
      assert.ok(blocked, 'reset is waiting on the held challenge lock');
      assert.equal(done, false);
      // reset has not committed, so look at its locks: writing account_sessions takes RowExclusiveLock on the
      // table and holds it until commit. Only the blocked reset writes that table here.
      const locks = await admin.query(
        "SELECT l.mode, l.granted FROM pg_locks l JOIN pg_class c ON c.oid = l.relation JOIN pg_namespace n ON n.oid = c.relnamespace "
        + "JOIN pg_stat_activity a ON a.pid = l.pid "
        + "WHERE n.nspname = $1 AND c.relname = 'account_sessions' AND l.locktype = 'relation' AND a.wait_event_type = 'Lock'", [schema]);
      const revokedWhileWaiting = locks.rows.some((l) => l.granted && l.mode === 'RowExclusiveLock');
      await holder.query('ROLLBACK');
      await resetting;
      assert.equal(revokedWhileWaiting, true, 'sessions are revoked before reset touches the challenges');
      assert.equal(await store.consumeWebauthnChallenge(f.id, { accountId: f.account.id, tokenHash: f.b, purpose: 'register' }, f.now), null);
    } finally {
      holder.release();
    }
  });

  it('concurrent reset and consume never deadlock', async () => {
    let deadlocks = 0;
    for (let i = 0; i < 60; i += 1) {
      const f = await setup();
      const results = await Promise.allSettled([
        store.consumeWebauthnChallenge(f.id, { accountId: f.account.id, tokenHash: f.b, purpose: 'register' }, f.now),
        store.resetAccount(f.account.id, f.now),
        store.consumeWebauthnChallenge(f.id, { accountId: f.account.id, tokenHash: f.b, purpose: 'register' }, f.now),
      ]);
      for (const r of results) if (r.status === 'rejected' && ['40P01', '40001'].includes(r.reason && r.reason.code)) deadlocks += 1;
      for (const r of results) if (r.status === 'rejected') throw r.reason;
    }
    assert.equal(deadlocks, 0);
  });
});
