'use strict';

/**
 * Migration 021 + the Postgres store for Mobile Companion M4: stored one-time contact codes (atomic try counter,
 * single use, shared send cap, prune), attaching a sign-in contact to a wallet-first account (UNIQUE contact backs
 * the race), and account deletion in ONE transaction (sessions + push devices revoked with 'account_deleted',
 * vault / codes deleted, every personal column erased, tombstone constraints, deleted accounts never found again).
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, in a fresh schema dropped after.
 */

const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { Pool } = require('pg');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createPgAccountSecurityStore } = require('../src/accountSecurityStore');
const S = require('../src/mobilePushStore');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';
const DATA_KEY = Buffer.alloc(32, 12).toString('hex');
const SEALED = { v: 1, iv: '00'.repeat(12), ct: 'ab', tag: '00'.repeat(16) };
const hex = (c) => c.repeat(64);

describe('account deletion and stored contact codes on Postgres (migration 021)', { skip }, () => {
  let admin; let pool; let schema; let store; let push; let keys;
  const t0 = Date.parse('2026-12-13T07:00:00Z');
  before(async () => {
    schema = 'vc_m4_test_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 3, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
    await runMigrations({ pool, log: () => {} }); // idempotent
    store = createPgAccountSecurityStore({ pool });
    push = S.createPgMobilePushStore({ pool });
    keys = S.deriveMobilePushKeys(DATA_KEY, '');
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });
  const code = (over = {}) => ({ id: randomUUID(), purpose: 'signin', role: 'vendor', method: 'email', newAccountId: randomUUID(), contactHashes: [hex('c')],
    contactEnc: SEALED, codeHash: hex('d'), createdAt: t0, expiresAt: t0 + 600_000, ...over });

  it('stored codes: atomic tries under concurrency, single use, purpose / account bound, shared send cap, prune', async () => {
    const c = code();
    await store.createContactCode(c);
    const got = await store.getContactCode(c.id);
    assert.deepEqual([got.purpose, got.contactHash, got.accountId, got.attempts], ['signin', hex('c'), null, 0]);
    const tries = await Promise.all(Array.from({ length: 12 }, () => store.reserveContactCodeAttempt(c.id, { purpose: 'signin', maxAttempts: 5 }, t0 + 1000)));
    assert.equal(tries.filter(Boolean).length, 5);
    assert.equal((await store.getContactCode(c.id)).attempts, 5);
    const c2 = code();
    await store.createContactCode(c2);
    assert.equal(await store.reserveContactCodeAttempt(c2.id, { purpose: 'attach', accountId: randomUUID(), maxAttempts: 5 }, t0 + 1000), null);
    assert.equal(await store.reserveContactCodeAttempt(c2.id, { purpose: 'signin', maxAttempts: 5 }, t0 + 700_000), null, 'expired');
    const wins = await Promise.all([store.consumeContactCode(c2.id, t0 + 2000), store.consumeContactCode(c2.id, t0 + 2000)]);
    assert.equal(wins.filter(Boolean).length, 1);
    assert.equal(await store.reserveContactCodeAttempt(c2.id, { purpose: 'signin', maxAttempts: 5 }, t0 + 3000), null, 'consumed');
    assert.equal(await store.countContactCodesSince(hex('c'), t0 - 1), 2);
    await store.createContactCode(code({ contactHashes: [hex('e'), hex('c')] }));
    assert.equal(await store.countContactCodesSince(hex('c'), t0 - 1), 3, 'previous-key hash counts too');
    await assert.rejects(pool.query("INSERT INTO account_contact_codes (id, purpose, role, method, account_id, new_account_id, contact_hashes, contact_hash, contact_enc, code_hash, expires_at, created_at) VALUES ($1, 'attach', 'vendor', 'email', NULL, NULL, '[\"" + hex('c') + "\"]', $2, '{}', $3, now() + interval '1 minute', now())", [randomUUID(), hex('c'), hex('d')]), /account_contact_codes_target/);
    assert.equal(await store.pruneContactCodes(t0 + 700_000), 3);
    assert.equal(await store.getContactCode(c.id), null);
  });

  it('attachContact: once per account, never a contact held by another account of the role', async () => {
    const a = await store.createAccount({ id: randomUUID(), role: 'charity', address: xrpl.Wallet.generate().classicAddress }, t0);
    const owner = await store.createContactAccount({ id: randomUUID(), role: 'charity', contactMethod: 'sms', contactHash: hex('1'), contactEnc: SEALED }, t0);
    assert.deepEqual(await store.attachContact(a.id, { contactMethod: 'sms', contactHash: hex('1'), contactEnc: SEALED }, t0), { conflict: 'contact_unavailable' });
    const ok = await store.attachContact(a.id, { contactMethod: 'email', contactHash: hex('2'), contactEnc: SEALED }, t0);
    assert.equal(ok.account.contactMethod, 'email');
    assert.equal(ok.account.address, a.address);
    assert.deepEqual(await store.attachContact(a.id, { contactMethod: 'sms', contactHash: hex('3'), contactEnc: SEALED }, t0), { conflict: 'contact_already_attached' });
    assert.equal((await store.getAccountByContact('charity', 'email', hex('2'))).id, a.id);
    assert.deepEqual(await store.attachContact(randomUUID(), { contactMethod: 'sms', contactHash: hex('4'), contactEnc: SEALED }, t0), { conflict: 'account_not_found' });
    assert.ok(owner.id);
  });

  it('deleteAccount: one transaction revokes sessions + push devices, deletes vault / codes, erases every personal value', async () => {
    const address = xrpl.Wallet.generate().classicAddress;
    const a = await store.createAccount({ id: randomUUID(), role: 'vendor', address }, t0);
    await store.attachContact(a.id, { contactMethod: 'email', contactHash: hex('5'), contactEnc: SEALED }, t0);
    await store.updateAccount(a.id, { passcodeVerifier: 'scrypt$16384$8$1$' + '0'.repeat(32) + '$' + '1'.repeat(64), passcodeKdf: { alg: 'PBKDF2', iterations: 600000, salt: 'x' },
      phoneEnc: SEALED, phoneHash: hex('6'), phoneVerifiedAt: t0, totpSecretEnc: SEALED, totpEnabledAt: t0, recoveryCodeHashes: [hex('7')] }, t0);
    await pool.query("INSERT INTO account_key_vaults (account_id, vault_version, key_version, record) VALUES ($1, 1, 1, '{\"alg\":\"AES-256-GCM\",\"publicKeys\":{}}'::jsonb)", [a.id]);
    const sessions = [randomBytes(32).toString('hex'), randomBytes(32).toString('hex')];
    for (const tokenHash of sessions) await store.createSession({ tokenHash, accountId: a.id, expiresAt: t0 + 30 * 60_000 });
    await store.createOtp({ id: randomUUID(), accountId: a.id, method: 'sms', purpose: 'signin', codeHash: hex('8'), createdAt: t0, expiresAt: t0 + 600_000, destinationHash: hex('6') });
    const attachCode = code({ purpose: 'attach', accountId: a.id, newAccountId: null, contactHashes: [hex('9')] });
    const signinCode = code({ contactHashes: [hex('5')] });
    const otherCode = code({ contactHashes: [hex('a')] });
    for (const c of [attachCode, signinCode, otherCode]) await store.createContactCode(c);
    const devices = [];
    for (const [i, s] of sessions.entries()) {
      const token = (i + 1).toString(16).padStart(2, '0').repeat(32);
      devices.push((await push.upsertDevice({ accountId: a.id, role: 'vendor', deviceInstallId: randomUUID(), platform: 'ios', provider: 'apns',
        blindIndexes: S.pushTokenBlindIndexes(keys, 'apns', token), tokenHint: token.slice(-4), appVersion: '0.1.0', sessionTokenHash: s,
        maxDevices: 5, ttlMs: 86_400_000, newDeviceId: randomUUID(), seal: (id) => S.sealPushToken(keys, { deviceId: id, provider: 'apns', platform: 'ios' }, token) }, t0)).device.deviceId);
    }

    const out = await store.deleteAccount(a.id, { reason: 'user_request' }, t0 + 5000);
    assert.deepEqual([out.revokedSessions, out.revokedDevices], [2, 2]);
    const tomb = await store.getAccountById(a.id);
    assert.equal(tomb.deletedAt, new Date(t0 + 5000).toISOString());
    assert.equal(tomb.deletionReason, 'user_request');
    for (const f of ['address', 'contactMethod', 'contactHash', 'contactEnc', 'contactVerifiedAt', 'phoneEnc', 'phoneHash', 'passcodeVerifier', 'passcodeKdf', 'totpSecretEnc', 'totpEnabledAt']) assert.equal(tomb[f], null, f);
    assert.deepEqual(tomb.recoveryCodeHashes, []);
    for (const s of sessions) assert.ok((await store.getSession(s)).revokedAt);
    for (const d of devices) {
      const { rows } = await pool.query('SELECT token_status, status_reason FROM mobile_push_devices WHERE device_id = $1', [d]);
      assert.deepEqual([rows[0].token_status, rows[0].status_reason], ['revoked', 'account_deleted']);
    }
    assert.equal(await store.getVault(a.id), null);
    assert.equal((await pool.query('SELECT count(*)::int AS n FROM account_otp_challenges WHERE account_id = $1', [a.id])).rows[0].n, 0);
    assert.equal(await store.getContactCode(attachCode.id), null);
    assert.equal(await store.getContactCode(signinCode.id), null);
    assert.ok(await store.getContactCode(otherCode.id), 'unrelated codes stay');
    assert.equal(await store.getAccount('vendor', address), null);
    assert.equal(await store.getAccountByContact('vendor', 'email', hex('5')), null);
    assert.equal(await store.deleteAccount(a.id, {}, t0 + 6000), null, 'once');
    assert.deepEqual(await store.attachContact(a.id, { contactMethod: 'email', contactHash: hex('b'), contactEnc: SEALED }, t0), { conflict: 'account_not_found' });
    assert.deepEqual(await store.linkAddress(a.id, xrpl.Wallet.generate().classicAddress, t0), { conflict: 'already_linked' });
    assert.equal((await store.getAccountById(a.id)).address, null, 'a tombstone cannot be re-linked');
    // the address is free again: a new sign-in creates a brand-new account
    const again = await store.createAccount({ id: randomUUID(), role: 'vendor', address }, t0 + 7000);
    assert.notEqual(again.id, a.id);
    // tombstone constraints: nothing personal can be written back onto a deleted row
    await assert.rejects(pool.query('UPDATE account_security SET email_hash = $2 WHERE account_id = $1', [a.id, hex('c')]), /account_security_tombstone_check/);
    await assert.rejects(pool.query("UPDATE account_security SET deletion_reason = 'other' WHERE account_id = $1", [a.id]), /account_security_deletion_check/);
    await assert.rejects(pool.query("UPDATE mobile_push_devices SET status_reason = 'nope' WHERE device_id = $1", [devices[0]]), /status_reason_check/);
  });

  it('a live account still needs a root of trust (019 rule kept)', async () => {
    const a = await store.createAccount({ id: randomUUID(), role: 'donor', address: xrpl.Wallet.generate().classicAddress }, t0);
    await assert.rejects(pool.query('UPDATE account_security SET address = NULL WHERE account_id = $1', [a.id]), /account_security_root_check/);
  });
});
