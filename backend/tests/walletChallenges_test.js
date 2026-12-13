'use strict';

// Mobile Companion M5: wallet-signed account challenges (sign-in, recovery reset, address link) live in the
// account-security store (migration 022), not in process memory. A challenge issued by one instance finishes on
// another (a Render restart or a second replica), exactly once, and never after it expires.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const partyKeys = require('../src/partyKeys');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { jsonCall, fullSession } = require('./helpers/accountSession');

const DATA_KEY = Buffer.alloc(32, 7).toString('hex');

describe('wallet challenges survive a restart and are single use (memory store over HTTP)', () => {
  const clock = { t: Date.parse('2026-12-13T07:00:00Z') };
  let store; let first; let second; let baseA; let baseB;
  const start = async () => {
    const server = createApiServer({ tokenRecords: [], rateLimiter: null, applicationDataKey: DATA_KEY, accountSecurityStore: store, now: () => clock.t });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return server;
  };
  before(async () => {
    store = createMemoryAccountSecurityStore({ now: () => clock.t });
    first = await start(); second = await start();
    baseA = 'http://127.0.0.1:' + first.address().port;
    baseB = 'http://127.0.0.1:' + second.address().port;
  });
  after(async () => { for (const s of [first, second]) if (s) await new Promise((r) => s.close(r)); });

  it('sign-in: issued on one instance, finished on another, then refused (single use)', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await jsonCall(baseA, 'POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: wallet.classicAddress } });
    assert.equal(ch.status, 201);
    const stored = await store.getWalletChallenge(ch.body.challengeId);
    assert.equal(stored.purpose, 'signin');
    assert.equal(stored.accountId, null);
    assert.equal(stored.message, ch.body.message);
    const signed = partyKeys.signStatement(ch.body.statement, wallet);
    const fin = await jsonCall(baseB, 'POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...signed } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    assert.match(fin.body.token, /^vcas_[0-9a-f]{64}$/);
    assert.equal(await store.getWalletChallenge(ch.body.challengeId), null, 'deleted once used');
    const again = await jsonCall(baseA, 'POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...signed } });
    assert.equal(again.status, 410);
    assert.equal(again.body.error, 'challenge_expired');
  });

  it('parallel finishes of one challenge: exactly one session', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await jsonCall(baseA, 'POST', '/v1/account/signin/challenge', { body: { role: 'charity', address: wallet.classicAddress } });
    const body = { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) };
    const results = await Promise.all([baseA, baseB, baseA, baseB].map((b) => jsonCall(b, 'POST', '/v1/account/signin/finish', { body })));
    assert.deepEqual(results.map((r) => r.status).sort(), [201, 410, 410, 410]);
  });

  it('expired, wrong-purpose, malformed and unknown challenges answer 410; expired rows are pruned', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await jsonCall(baseA, 'POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: wallet.classicAddress } });
    const signed = partyKeys.signStatement(ch.body.statement, wallet);
    const reset = await jsonCall(baseB, 'POST', '/v1/account/reset/finish', { body: { challengeId: ch.body.challengeId, confirm: 'ERASE', ...signed } });
    assert.equal(reset.status, 410, 'a sign-in statement is not a reset statement');
    for (const challengeId of ['nope', '00000000-0000-4000-8000-000000000000', 42]) {
      assert.equal((await jsonCall(baseB, 'POST', '/v1/account/signin/finish', { body: { challengeId, ...signed } })).status, 410);
    }
    clock.t += 5 * 60_000 + 1;
    const late = await jsonCall(baseB, 'POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...signed } });
    assert.equal(late.status, 410);
    assert.ok(await store.getWalletChallenge(ch.body.challengeId), 'still there until the next prune');
    await jsonCall(baseA, 'POST', '/v1/account/signin/challenge', { body: { role: 'vendor', address: xrpl.Wallet.generate().classicAddress } });
    assert.equal(await store.getWalletChallenge(ch.body.challengeId), null, 'pruned on the next challenge');
  });

  it('recovery reset finishes on another instance once', async () => {
    const wallet = xrpl.Wallet.generate();
    const ch = await jsonCall(baseA, 'POST', '/v1/account/reset/challenge', { body: { role: 'vendor', address: wallet.classicAddress } });
    assert.equal(ch.status, 201);
    const body = { challengeId: ch.body.challengeId, confirm: 'ERASE', ...partyKeys.signStatement(ch.body.statement, wallet) };
    assert.equal((await jsonCall(baseB, 'POST', '/v1/account/reset/finish', { body })).status, 200);
    assert.equal((await jsonCall(baseA, 'POST', '/v1/account/reset/finish', { body })).status, 410);
  });

  it('a link challenge is bound to the signed-in account that asked for it', async () => {
    const owner = await fullSession(baseA, 'vendor', xrpl.Wallet.generate(), () => clock.t);
    const other = await fullSession(baseA, 'vendor', xrpl.Wallet.generate(), () => clock.t);
    // Seeded straight into the shared store: what matters is the binding, not the statement (a wallet-first
    // account already has an address, so the API would answer already_linked before reading the challenge).
    const ownerAccount = await store.getSession(createHash('sha256').update(owner.token).digest('hex'));
    const rec = { id: randomUUID(), purpose: 'link', accountId: ownerAccount.accountId, statement: { v: 1 }, message: '{"v":1}', createdAt: clock.t, expiresAt: clock.t + 60_000 };
    await store.createWalletChallenge(rec);
    const foreign = await jsonCall(baseB, 'POST', '/v1/account/wallet/link/finish', { token: other.token, body: { challengeId: rec.id, publicKey: 'ED' + '00'.repeat(32), signature: '00' } });
    assert.equal(foreign.status, 410, 'another account cannot finish it');
    assert.ok(await store.getWalletChallenge(rec.id), 'a refused finish does not consume it');
    assert.equal(await store.consumeWalletChallenge(rec.id, { purpose: 'link', accountId: randomUUID() }, clock.t), null);
    assert.ok(await store.consumeWalletChallenge(rec.id, { purpose: 'link', accountId: ownerAccount.accountId }, clock.t));
    assert.equal(await store.consumeWalletChallenge(rec.id, { purpose: 'link', accountId: ownerAccount.accountId }, clock.t), null, 'single use');
  });

  it('the store refuses malformed challenges and account deletion drops pending link challenges', async () => {
    const id = () => randomUUID();
    const base = { statement: { v: 1 }, message: '{"v":1}', createdAt: clock.t, expiresAt: clock.t + 60_000 };
    await assert.rejects(store.createWalletChallenge({ id: id(), purpose: 'other', ...base }), /purpose/);
    await assert.rejects(store.createWalletChallenge({ id: id(), purpose: 'signin', accountId: id(), ...base }), /target/);
    await assert.rejects(store.createWalletChallenge({ id: id(), purpose: 'link', ...base }), /target/);
    await assert.rejects(store.createWalletChallenge({ id: id(), purpose: 'signin', ...base, secretHash: 'raw-secret' }), /secret hash/);
    const a = await store.createAccount({ id: id(), role: 'vendor', address: xrpl.Wallet.generate().classicAddress }, clock.t);
    const linkId = id();
    await store.createWalletChallenge({ id: linkId, purpose: 'link', accountId: a.id, ...base });
    await store.deleteAccount(a.id, { reason: 'user_request' }, clock.t);
    assert.equal(await store.getWalletChallenge(linkId), null);
  });
});
