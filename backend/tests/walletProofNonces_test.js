'use strict';

// Offline tests: single-use wallet-proof nonces (walletProofNonces.js) and the
// /v1/wallet-proof routes failing closed when the nonce store is unavailable.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  createMemoryNonceStore,
  createPgNonceStore,
  createDefaultNonceStore,
} = require('../src/walletProofNonces');
const { createApiServer } = require('../src/api');
const { createOwnershipChallenge, challengeHash, signOwnershipChallenge } = require('../src/walletProof');

const NOW = Date.parse('2026-12-03T18:00:00.000Z');
const NONCE = 'ab'.repeat(32);
const HASH = 'c'.repeat(64);
const expiresAt = new Date(NOW + 300_000).toISOString();

describe('memory nonce store', () => {
  it('consumes an issued nonce exactly once', async () => {
    const store = createMemoryNonceStore({ now: () => NOW });
    await store.issue({ nonce: NONCE, challengeHash: HASH, expiresAt });
    assert.deepEqual(await store.consume({ nonce: NONCE, challengeHash: HASH, nowMs: NOW }), { ok: true, reason: null });
    assert.deepEqual(await store.consume({ nonce: NONCE, challengeHash: HASH, nowMs: NOW }), { ok: false, reason: 'nonce_already_used' });
  });

  it('rejects unknown nonces, a different challenge, and expired nonces', async () => {
    const store = createMemoryNonceStore({ now: () => NOW });
    assert.equal((await store.consume({ nonce: NONCE, challengeHash: HASH, nowMs: NOW })).reason, 'unknown_nonce');
    await store.issue({ nonce: NONCE, challengeHash: HASH, expiresAt });
    assert.equal((await store.consume({ nonce: NONCE, challengeHash: 'd'.repeat(64), nowMs: NOW })).reason, 'challenge_mismatch');
    assert.equal((await store.consume({ nonce: NONCE, challengeHash: HASH, nowMs: NOW + 300_001 })).reason, 'nonce_expired');
  });

  it('prunes records once their challenge window has passed (TTL = proof validity)', async () => {
    let clock = NOW;
    const store = createMemoryNonceStore({ now: () => clock });
    await store.issue({ nonce: NONCE, challengeHash: HASH, expiresAt });
    assert.equal(store.size, 1);
    clock = NOW + 300_001;
    await store.issue({ nonce: 'cd'.repeat(32), challengeHash: HASH, expiresAt: new Date(clock + 60_000).toISOString() });
    assert.equal(store.size, 1);
  });

  it('refuses malformed input, duplicate nonces, and a full store', async () => {
    const store = createMemoryNonceStore({ now: () => NOW, maxEntries: 1 });
    await assert.rejects(store.issue({ nonce: 'XYZ', challengeHash: HASH, expiresAt }), /nonce/);
    await assert.rejects(store.issue({ nonce: NONCE, challengeHash: 'nope', expiresAt }), /challengeHash/);
    await store.issue({ nonce: NONCE, challengeHash: HASH, expiresAt });
    await assert.rejects(store.issue({ nonce: NONCE, challengeHash: HASH, expiresAt }), /already issued/);
    await assert.rejects(store.issue({ nonce: 'cd'.repeat(32), challengeHash: HASH, expiresAt }), /full/);
  });

  it('selects Postgres only when DATABASE_URL is set', () => {
    assert.equal(createDefaultNonceStore({}).kind, 'memory');
    assert.equal(createDefaultNonceStore({ DATABASE_URL: '  ' }).kind, 'memory');
    assert.equal(createDefaultNonceStore({ DATABASE_URL: 'postgres://example.invalid/db' }).kind, 'postgres');
  });
});

describe('Postgres nonce store (mock pool)', () => {
  function mockPool() {
    const rows = new Map();
    const queries = [];
    return {
      queries,
      async query(sql, params = []) {
        queries.push(sql);
        if (sql.startsWith('DELETE')) return { rows: [] };
        if (sql.startsWith('INSERT')) {
          if (rows.has(params[0])) throw new Error('duplicate key');
          rows.set(params[0], { challenge_hash: params[1], expires_at: params[2], consumed_at: null });
          return { rows: [] };
        }
        if (sql.startsWith('UPDATE')) {
          const row = rows.get(params[0]);
          if (row && row.challenge_hash === params[1] && row.consumed_at === null && row.expires_at >= params[2]) {
            row.consumed_at = params[2];
            return { rows: [{ nonce: params[0] }] };
          }
          return { rows: [] };
        }
        if (sql.startsWith('SELECT')) {
          const row = rows.get(params[0]);
          return { rows: row ? [row] : [] };
        }
        throw new Error(`unexpected SQL ${sql}`);
      },
    };
  }

  it('uses one conditional UPDATE to consume, and reports replay / mismatch / expiry', async () => {
    const pool = mockPool();
    const store = createPgNonceStore({ pool });
    await store.issue({ nonce: NONCE, challengeHash: HASH, expiresAt });
    assert.equal((await store.consume({ nonce: NONCE, challengeHash: 'd'.repeat(64), nowMs: NOW })).reason, 'challenge_mismatch');
    assert.deepEqual(await store.consume({ nonce: NONCE, challengeHash: HASH, nowMs: NOW }), { ok: true, reason: null });
    assert.equal((await store.consume({ nonce: NONCE, challengeHash: HASH, nowMs: NOW })).reason, 'nonce_already_used');
    assert.equal((await store.consume({ nonce: 'ef'.repeat(32), challengeHash: HASH, nowMs: NOW })).reason, 'unknown_nonce');
    await store.issue({ nonce: 'cd'.repeat(32), challengeHash: HASH, expiresAt });
    assert.equal((await store.consume({ nonce: 'cd'.repeat(32), challengeHash: HASH, nowMs: NOW + 600_000 })).reason, 'nonce_expired');
    assert.ok(pool.queries.some((q) => /consumed_at IS NULL/.test(q)));
    for (const q of pool.queries) assert.doesNotMatch(q, /\$\{/);
  });

  it('the migration creates the table idempotently', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '003_wallet_proof_nonces.sql'), 'utf8');
    assert.match(sql, /CREATE TABLE IF NOT EXISTS wallet_proof_nonces/);
    assert.match(sql, /consumed_at TIMESTAMPTZ/);
  });
});

describe('wallet-proof routes fail closed when the nonce store is down', () => {
  it('returns 503 on /challenge and on /verify instead of accepting an unchecked proof', async () => {
    const broken = {
      async issue() { throw new Error('db down'); },
      async consume() { throw new Error('db down'); },
    };
    const server = createApiServer({ tokenRecords: [], rateLimiter: null, walletProofNonces: broken });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    try {
      const wallet = xrpl.Wallet.generate();
      const issued = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, {
        method: 'POST', body: JSON.stringify({ address: wallet.classicAddress, ein: '123456789' }),
      });
      assert.equal(issued.status, 503);
      assert.deepEqual(await issued.json(), { error: 'wallet_proof_unavailable' });

      const challenge = createOwnershipChallenge({ address: wallet.classicAddress, ein: '123456789' });
      assert.match(challengeHash(challenge), /^[0-9a-f]{64}$/);
      const verify = await fetch(`${baseUrl}/v1/wallet-proof/verify`, {
        method: 'POST', body: JSON.stringify({ challenge, ...signOwnershipChallenge(challenge, wallet) }),
      });
      assert.equal(verify.status, 503);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe('wallet-proof routes enforce single use (memory store)', () => {
  let server;
  let port;
  const baseUrl = () => `http://127.0.0.1:${port}`;
  const { before, after } = require('node:test');

  before(async () => {
    server = createApiServer({ tokenRecords: [], rateLimiter: null });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = server.address().port;
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  it('accepts each wallet-proof nonce once: a replayed proof is rejected', async () => {
    const wallet = xrpl.Wallet.generate();
    const issued = await fetch(`${baseUrl()}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: wallet.classicAddress, ein: '123456789' }),
    });
    const { challenge } = await issued.json();
    const proofBody = JSON.stringify({ challenge, ...signOwnershipChallenge(challenge, wallet) });
    const verify = () => fetch(`${baseUrl()}/v1/wallet-proof/verify`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: proofBody,
    }).then((r) => r.json());

    const first = await verify();
    assert.equal(first.valid, true, first.reason);
    const replay = await verify();
    assert.equal(replay.valid, false);
    assert.equal(replay.reason, 'nonce_already_used');
    const again = await verify();
    assert.equal(again.reason, 'nonce_already_used');
  });

  it('rejects a self-built challenge whose nonce the server never issued', async () => {
    const { createOwnershipChallenge } = require('../src/walletProof');
    const wallet = xrpl.Wallet.generate();
    const forged = createOwnershipChallenge({ address: wallet.classicAddress, ein: '123456789' });
    const response = await fetch(`${baseUrl()}/v1/wallet-proof/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challenge: forged, ...signOwnershipChallenge(forged, wallet) }),
    });
    const body = await response.json();
    assert.equal(body.valid, false);
    assert.equal(body.reason, 'unknown_nonce');
  });

  it('a bad signature does not burn the nonce for the real wallet holder', async () => {
    const wallet = xrpl.Wallet.generate();
    const issued = await fetch(`${baseUrl()}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: wallet.classicAddress, ein: '123456789' }),
    });
    const { challenge } = await issued.json();
    const signed = signOwnershipChallenge(challenge, wallet);
    const post = (signature) => fetch(`${baseUrl()}/v1/wallet-proof/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challenge, publicKey: signed.publicKey, signature }),
    }).then((r) => r.json());
    assert.equal((await post('00'.repeat(16))).reason, 'bad_signature');
    assert.equal((await post(signed.signature)).valid, true);
  });
});
