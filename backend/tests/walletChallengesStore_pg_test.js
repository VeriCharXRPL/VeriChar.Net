'use strict';

/**
 * Migration 022 + the Postgres store for wallet-signed account challenges (Mobile Companion M5): stored rows,
 * single-use DELETE ... RETURNING under concurrency, expiry, pruning, the link binding and its account-deletion
 * cleanup, and the table constraints. Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, in a fresh schema.
 */

const { randomBytes, randomUUID, createHash } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const ADDRESS = 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee';

describe('wallet challenges on Postgres (migration 022)', { skip }, () => {
  let admin; let pool; let schema; let store;
  const statement = { address: ADDRESS, kind: 'verichar/account-signin', nonce: 'ab'.repeat(16), role: 'vendor', v: 1 };
  const message = JSON.stringify(statement);
  const challenge = (o = {}) => ({ id: randomUUID(), purpose: 'signin', statement, message, createdAt: Date.now(), expiresAt: Date.now() + 5 * 60_000, ...o });
  before(async () => {
    schema = 'vc_wallet_ch_test_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 4, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} }); // idempotent
    store = createPgAccountSecurityStore({ pool });
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });

  it('stores the statement, its exact text and only the hash of the request secret', async () => {
    const secretHash = createHash('sha256').update('the-request-secret').digest('hex');
    const c = challenge({ payloadUuid: randomUUID(), secretHash });
    await store.createWalletChallenge(c);
    const got = await store.getWalletChallenge(c.id);
    assert.deepEqual(got.statement, statement);
    assert.equal(got.message, message, 'canonical text kept byte for byte');
    assert.equal(got.secretHash, secretHash);
    assert.equal(got.accountId, null);
    const raw = JSON.stringify((await pool.query('SELECT * FROM account_wallet_challenges WHERE id = $1', [c.id])).rows[0]);
    assert.ok(!raw.includes('the-request-secret'));
  });

  it('consume is single use across parallel callers and refuses a wrong purpose or an expired row', async () => {
    const c = challenge();
    await store.createWalletChallenge(c);
    assert.equal(await store.consumeWalletChallenge(c.id, { purpose: 'reset' }, Date.now()), null);
    const wins = await Promise.all(Array.from({ length: 6 }, () => store.consumeWalletChallenge(c.id, { purpose: 'signin' }, Date.now())));
    assert.equal(wins.filter(Boolean).length, 1);
    assert.equal(await store.getWalletChallenge(c.id), null);
    const old = challenge({ createdAt: Date.now() - 10 * 60_000, expiresAt: Date.now() - 60_000 });
    await store.createWalletChallenge(old);
    assert.equal(await store.consumeWalletChallenge(old.id, { purpose: 'signin' }, Date.now()), null);
    assert.ok((await store.pruneWalletChallenges(Date.now())) >= 1);
    assert.equal(await store.getWalletChallenge(old.id), null);
  });

  it('a link challenge is bound to its account and dropped when the account is deleted', async () => {
    const a = await store.createAccount({ id: randomUUID(), role: 'vendor', address: ADDRESS }, Date.now());
    const c = challenge({ purpose: 'link', accountId: a.id });
    await store.createWalletChallenge(c);
    assert.equal(await store.consumeWalletChallenge(c.id, { purpose: 'link', accountId: randomUUID() }, Date.now()), null);
    assert.equal(await store.consumeWalletChallenge(c.id, { purpose: 'link' }, Date.now()), null);
    assert.ok(await store.getWalletChallenge(c.id));
    await store.deleteAccount(a.id, { reason: 'user_request' }, Date.now());
    assert.equal(await store.getWalletChallenge(c.id), null);
  });

  it('constraints: purpose, link binding, secret hash shape and a 15-minute ceiling', async () => {
    const ins = (o) => pool.query('INSERT INTO account_wallet_challenges (id, purpose, account_id, statement, message, secret_hash, expires_at, created_at) VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8)',
      [randomUUID(), o.purpose || 'signin', o.accountId || null, JSON.stringify(statement), message, o.secretHash || null, new Date(Date.now() + (o.ttlMs || 60_000)).toISOString(), new Date().toISOString()]);
    await assert.rejects(ins({ purpose: 'other' }), /check constraint/);
    await assert.rejects(ins({ purpose: 'link' }), /check constraint/);
    await assert.rejects(ins({ secretHash: 'raw-secret' }), /check constraint/);
    await assert.rejects(ins({ ttlMs: 60 * 60_000 }), /check constraint/);
    await ins({});
  });
});
