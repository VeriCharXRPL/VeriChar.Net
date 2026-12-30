'use strict';

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createMemoryAccountSecurityStore, createPgAccountSecurityStore } = require('../src/accountSecurityStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

for (const kind of ['memory', 'pg']) {
  describe(kind + ': consuming a passkey challenge requires an active sign-in', {
    skip: kind === 'pg' && !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL',
  }, () => {
    let store, admin, pool, schema, account;
    before(async () => {
      if (kind === 'memory') store = createMemoryAccountSecurityStore();
      else {
        schema = 'vc_challenge_' + randomBytes(6).toString('hex');
        admin = new Pool({ connectionString: URL_ENV, max: 1 });
        await admin.query('CREATE SCHEMA ' + schema);
        pool = new Pool({ connectionString: URL_ENV, max: 8, options: '-c search_path=' + schema });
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

    async function fixture({ rotated = false, purpose = 'register' } = {}) {
      const now = Date.now();
      const familyId = randomUUID();
      const first = randomBytes(32).toString('hex');
      const second = randomBytes(32).toString('hex');
      await store.createSession({ tokenHash: first, accountId: account.id, familyId, expiresAt: now + 600_000 });
      const ch = { id: randomUUID(), accountId: account.id, tokenHash: first, purpose, challengeHash: 'f'.repeat(64), createdAt: now, expiresAt: now + 120_000 };
      await store.createWebauthnChallenge(ch);
      if (rotated) {
        await store.createSession({ tokenHash: second, accountId: account.id, familyId, expiresAt: now + 600_000 });
        await store.revokeSession(first, now, { replacedByHash: second });
      }
      const current = rotated ? second : first;
      return {
        now, familyId, first, current, ch,
        consume: (at = now, tokenHash = current) => store.consumeWebauthnChallenge(ch.id, { accountId: account.id, tokenHash, purpose }, at),
      };
    }

    for (const rotated of [false, true]) {
      for (const purpose of ['register', 'step_up']) {
        const label = (rotated ? 'rotated' : 'original') + ' token, ' + purpose;
        it(label + ': an active sign-in consumes once', async () => {
          const f = await fixture({ rotated, purpose });
          const got = await Promise.all([f.consume(), f.consume(), f.consume()]);
          assert.equal(got.filter(Boolean).length, 1);
          assert.equal(await f.consume(), null);
        });
        it(label + ': revokeSessionFamily refuses consumption', async () => {
          const f = await fixture({ rotated, purpose });
          await store.revokeSessionFamily(f.familyId, f.now);
          assert.equal(await f.consume(), null);
        });
      }
      it((rotated ? 'rotated' : 'original') + ' token: expired current session refuses consumption', async () => {
        const f = await fixture({ rotated });
        await store.updateSession(f.current, { expiresAt: f.now });
        assert.equal(await f.consume(), null);
      });
      it((rotated ? 'rotated' : 'original') + ' token: absolute expiry refuses consumption', async () => {
        const f = await fixture({ rotated });
        await store.updateSession(f.current, { absoluteExpiresAt: f.now });
        assert.equal(await f.consume(), null);
      });
    }

    it('an issuing session that logged out refuses consumption by another token in its family', async () => {
      const f = await fixture({ rotated: true });
      const third = randomBytes(32).toString('hex');
      await store.revokeSession(f.current, f.now, { replacedByHash: third });
      await store.createSession({ tokenHash: third, accountId: account.id, familyId: f.familyId, expiresAt: f.now + 600_000 });
      assert.ok(await f.consume(f.now, third), 'multiple rotations of the same sign-in still work');

      const g = await fixture();
      const other = randomBytes(32).toString('hex');
      await store.createSession({ tokenHash: other, accountId: account.id, familyId: g.familyId, expiresAt: g.now + 600_000 });
      await store.revokeSession(g.first, g.now);
      assert.equal(await g.consume(g.now, other), null);
    });

    it('an expired issuing session and a rotated-away current token are refused', async () => {
      const f = await fixture({ rotated: true });
      await store.updateSession(f.first, { expiresAt: f.now });
      assert.equal(await f.consume(), null);

      const g = await fixture({ rotated: true });
      assert.equal(await g.consume(g.now, g.first), null);
    });

    it('another session family is refused and does not consume the challenge', async () => {
      const f = await fixture({ rotated: true });
      const other = randomBytes(32).toString('hex');
      await store.createSession({ tokenHash: other, accountId: account.id, expiresAt: f.now + 600_000 });
      assert.equal(await f.consume(f.now, other), null);
      assert.ok(await f.consume());
    });
  });
}
