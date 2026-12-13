'use strict';

/**
 * Migration 019 + the Postgres store for email / phone-first accounts (Mobile Companion M2): contact accounts with
 * no address, one per role + contact hash, atomic one-time linking (UNIQUE (role, address) backs the race), the
 * root-of-trust check, and resetAccount keeping the identity. Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is
 * set, in a fresh schema dropped after.
 */

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const ADDRESS = 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee';
const SEALED = { v: 1, iv: '00'.repeat(12), ct: 'ab', tag: '00'.repeat(16) };

describe('contact-first accounts on Postgres (migration 019)', { skip }, () => {
  let admin; let pool; let schema; let store;
  before(async () => {
    schema = 'vc_contact_test_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 2, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} }); // idempotent
    store = createPgAccountSecurityStore({ pool });
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });

  it('one account per role and contact hash, with no address and only the hash + sealed contact stored', async () => {
    const now = Date.now();
    const a = await store.createContactAccount({ id: randomUUID(), role: 'vendor', contactMethod: 'email', contactHash: 'a'.repeat(64), contactEnc: SEALED }, now);
    const again = await store.createContactAccount({ id: randomUUID(), role: 'vendor', contactMethod: 'email', contactHash: 'a'.repeat(64), contactEnc: SEALED }, now);
    assert.equal(again.id, a.id);
    assert.equal(a.address, null);
    assert.equal(a.contactMethod, 'email');
    assert.ok(a.contactVerifiedAt);
    const other = await store.createContactAccount({ id: randomUUID(), role: 'charity', contactMethod: 'email', contactHash: 'a'.repeat(64), contactEnc: SEALED }, now);
    assert.notEqual(other.id, a.id);
    assert.equal((await store.getAccountByContact('vendor', 'email', 'a'.repeat(64))).id, a.id);
    assert.equal(await store.getAccountByContact('vendor', 'sms', 'a'.repeat(64)), null);
  });

  it('the database refuses rootless accounts, bad contact hashes and contact clinicians', async () => {
    await assert.rejects(pool.query("INSERT INTO account_security (account_id, role) VALUES ($1, 'vendor')", [randomUUID()]), /check constraint/);
    await assert.rejects(pool.query("INSERT INTO account_security (account_id, role, contact_method, contact_hash, contact_enc, contact_verified_at) VALUES ($1, 'vendor', 'email', 'not-hex', '{}'::jsonb, now())", [randomUUID()]), /check constraint/);
    await assert.rejects(pool.query("INSERT INTO account_security (account_id, role, contact_method, contact_hash, contact_enc, contact_verified_at) VALUES ($1, 'clinician', 'email', $2, '{}'::jsonb, now())", [randomUUID(), 'c'.repeat(64)]), /check constraint/);
  });

  it('links once, never to an address another account of the role holds; reset keeps the identity', async () => {
    const now = Date.now();
    const a = await store.createContactAccount({ id: randomUUID(), role: 'donor', contactMethod: 'sms', contactHash: 'b'.repeat(64), contactEnc: SEALED }, now);
    const b = await store.createContactAccount({ id: randomUUID(), role: 'donor', contactMethod: 'sms', contactHash: 'd'.repeat(64), contactEnc: SEALED }, now);
    const [x, y] = await Promise.all([store.linkAddress(a.id, ADDRESS, now), store.linkAddress(b.id, ADDRESS, now)]);
    const wins = [x, y].filter((r) => r.account);
    assert.equal(wins.length, 1, 'exactly one account gets the address');
    assert.deepEqual([x, y].filter((r) => r.conflict).map((r) => r.conflict), ['address_unavailable']);
    const winner = wins[0].account;
    assert.equal(winner.address, ADDRESS);
    assert.ok(winner.addressLinkedAt);
    assert.deepEqual(await store.linkAddress(winner.id, 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY', now), { conflict: 'already_linked' });
    assert.equal((await store.getAccount('donor', ADDRESS)).id, winner.id, 'wallet sign-in finds the linked account');
    const reset = await store.resetAccount(winner.id, now);
    assert.equal(reset.address, ADDRESS);
    assert.equal(reset.contactHash, winner.contactHash);
    assert.deepEqual(await store.linkAddress(randomUUID(), ADDRESS, now), { conflict: 'account_not_found' });
    // A wallet-first account of another role can hold the same address (per-role accounts, as before).
    const w = await store.createAccount({ id: randomUUID(), role: 'vendor', address: ADDRESS }, now);
    assert.equal(w.address, ADDRESS);
  });
});
