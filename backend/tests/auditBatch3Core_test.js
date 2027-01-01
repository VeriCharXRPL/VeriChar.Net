'use strict';

// Runtime checks for the core-engine audit fixes: sealed private data, auth tag length,
// donor gift secrets, ledger result checks, and serialized migrations.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID, createCipheriv, createHmac, hkdfSync } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const appData = require('../src/applicationData');
const sealedKey = require('../src/sealedRecordKey');
const sec = require('../src/accountSecurity');
const monitor = require('../src/monitor');
const autoCancel = require('../src/escrowAutoCancel');

const KEY_A = randomBytes(32);
const KEY_B = randomBytes(32);
const INFO = 'verichar application private data v1';
const sub = (k) => Buffer.from(hkdfSync('sha256', k, Buffer.alloc(0), INFO, 32));
const row = (enc, id, kind) => ({ id, kind, private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag });

// The format written before this change: raw key, version 1 key id header as the only AAD.
function legacyV1Seal(key, value) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const header = sealedKey.withKeyHeader(key, Buffer.alloc(0));
  cipher.setAAD(header);
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return { data: Buffer.concat([header, data]), nonce, authTag: cipher.getAuthTag() };
}

describe('sealed application private data', () => {
  const id1 = randomUUID();
  const id2 = randomUUID();
  const value = { organizationName: 'Harbor Shelter', xrplAccount: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh' };

  it('new seals use the HKDF subkey and a version 2 header', () => {
    const enc = appData.encryptPrivateData(value, KEY_A, { id: id1, kind: 'charity' });
    assert.equal(enc.data.subarray(0, 3).toString('ascii'), 'VCK');
    assert.equal(enc.data[3], 2);
    assert.equal(enc.data.subarray(4, 12).toString('hex'), sealedKey.sealedKeyId(sub(KEY_A)).toString('hex'));
    assert.deepEqual(appData.decryptPrivateData(row(enc, id1, 'charity'), KEY_A, null), value);
  });

  it('copying sealed fields onto another row or kind fails to decrypt', () => {
    const enc = appData.encryptPrivateData(value, KEY_A, { id: id1, kind: 'charity' });
    assert.throws(() => appData.decryptPrivateData(row(enc, id2, 'charity'), KEY_A, null));
    assert.throws(() => appData.decryptPrivateData(row(enc, id1, 'vendor'), KEY_A, null));
    // Dropping the row identity does not open a bound seal either.
    assert.throws(() => appData.decryptPrivateData(row(enc), KEY_A, null));
  });

  it('a non-row value copied onto an application row fails to decrypt, under current and previous keys', () => {
    const enc = appData.encryptPrivateData(value, KEY_A);
    const plain = { private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag };
    assert.deepEqual(appData.decryptPrivateData(plain, KEY_A, null), value);
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(plain, KEY_B, KEY_A), { value, usedPrevious: true });
    assert.throws(() => appData.decryptPrivateData(row(enc, id1, 'charity'), KEY_A, null));
    const unboundKey = Buffer.from(hkdfSync('sha256', KEY_A, Buffer.alloc(0), 'verichar application private data v1 unbound', 32));
    assert.equal(enc.data.subarray(4, 12).toString('hex'), sealedKey.sealedKeyId(unboundKey).toString('hex'));
    assert.throws(() => appData.decryptPrivateData(row(enc, id1, 'charity'), KEY_B, KEY_A));
  });

  it('a row value opened without its row, or with only part of it, fails to decrypt', () => {
    const enc = appData.encryptPrivateData(value, KEY_A, { id: id1, kind: 'charity' });
    const plain = { private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag };
    assert.deepEqual(appData.decryptPrivateData(row(enc, id1, 'charity'), KEY_A, null), value);
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(row(enc, id1, 'charity'), KEY_B, KEY_A), { value, usedPrevious: true });
    assert.throws(() => appData.decryptPrivateData(plain, KEY_A, null));
    assert.throws(() => appData.decryptPrivateData(plain, KEY_B, KEY_A));
    assert.throws(() => appData.decryptPrivateData({ ...plain, id: id1 }, KEY_A, null), /private_data_binding_invalid/);
    assert.throws(() => appData.decryptPrivateData({ ...plain, kind: 'charity' }, KEY_A, null), /private_data_binding_invalid/);
  });

  it('legacy rows still open under the raw key, including after rotation', (t) => {
    t.mock.method(Date, 'now', () => Date.parse('2027-03-30T00:00:00Z'));
    const legacy = legacyV1Seal(KEY_A, value);
    assert.deepEqual(appData.decryptPrivateData(row(legacy, id1, 'charity'), KEY_A, null), value);
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(row(legacy, id1, 'charity'), KEY_B, KEY_A), { value, usedPrevious: true });
    const preHeader = (() => {
      const nonce = randomBytes(12);
      const c = createCipheriv('aes-256-gcm', KEY_A, nonce);
      const data = Buffer.concat([c.update(JSON.stringify(value), 'utf8'), c.final()]);
      return { data, nonce, authTag: c.getAuthTag() };
    })();
    assert.deepEqual(appData.decryptPrivateData(row(preHeader, id1, 'charity'), KEY_A, null), value);
    for (const legacyEnc of [legacy, preHeader]) {
      const plain = { private_data: legacyEnc.data, private_nonce: legacyEnc.nonce, private_auth_tag: legacyEnc.authTag };
      assert.deepEqual(appData.decryptPrivateData(plain, KEY_A, null), value);
      assert.deepEqual(appData.decryptPrivateData(plain, KEY_B, KEY_A), value);
    }
  });

  it('rotation: version 2 rows sealed under the previous key still open', () => {
    const enc = appData.encryptPrivateData(value, KEY_A, { id: id1, kind: 'charity' });
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(row(enc, id1, 'charity'), KEY_B, KEY_A), { value, usedPrevious: true });
    assert.throws(() => appData.decryptPrivateData(row(enc, id1, 'charity'), KEY_B, null));
    assert.throws(() => appData.decryptPrivateData(row(enc, id2, 'charity'), KEY_B, KEY_A));
  });

  it('refuses auth tags that are not 16 bytes', () => {
    const enc = appData.encryptPrivateData(value, KEY_A, { id: id1, kind: 'charity' });
    assert.equal(enc.authTag.length, 16);
    assert.throws(() => appData.decryptPrivateData({ ...row(enc, id1, 'charity'), private_auth_tag: enc.authTag.subarray(0, 12) }, KEY_A, null), /auth_tag/);
    const legacy = legacyV1Seal(KEY_A, value);
    assert.throws(() => appData.decryptPrivateData({ ...row(legacy, id1, 'charity'), private_auth_tag: legacy.authTag.subarray(0, 8) }, KEY_A, null), /auth_tag/);
  });
});

describe('auth tag length on other sealed secrets', () => {
  it('openSecret refuses a truncated tag', () => {
    const key = randomBytes(32);
    const sealed = sec.sealSecret(key, 'secret', 'aad');
    assert.equal(sec.openSecret(key, sealed, 'aad'), 'secret');
    assert.throws(() => sec.openSecret(key, { ...sealed, tag: sealed.tag.slice(0, 24) }, 'aad'));
  });

  it('push tokens refuse a truncated tag', () => {
    const push = require('../src/mobilePushStore');
    assert.equal(typeof push.openPushToken, 'function');
    const keys = push.deriveMobilePushKeys(KEY_A.toString('hex'), null);
    const binding = { deviceId: randomUUID(), provider: 'fcm', platform: 'android' };
    const sealed = push.sealPushToken(keys, binding, 'token-value');
    assert.equal(push.openPushToken(keys, binding, sealed), 'token-value');
    assert.throws(() => push.openPushToken(keys, binding, { ...sealed, authTag: sealed.authTag.subarray(0, 10) }));
  });
});

describe('ledger result checks', () => {
  it('extractDeliveredAmount reports nothing unless validated, needs meta.TransactionResult, and treats unavailable as null', () => {
    const ok = { validated: true, meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1000000' } };
    assert.equal(monitor.extractDeliveredAmount(ok).delivered, '1000000');
    assert.equal(monitor.extractDeliveredAmount({ ...ok, validated: false }).delivered, null);
    const { validated, ...missing } = ok;
    assert.equal(monitor.extractDeliveredAmount(missing).delivered, null);
    assert.equal(monitor.extractDeliveredAmount({ validated: true, engine_result: 'tesSUCCESS', meta: { delivered_amount: '5' } }).delivered, null);
    assert.equal(monitor.extractDeliveredAmount({ validated: true, meta: { TransactionResult: 'tesSUCCESS', delivered_amount: 'unavailable' } }).delivered, null);
  });

  it('resolveOfferSequence requires a validated tesSUCCESS EscrowCreate', async () => {
    const xrpl = require('xrpl');
    const owner = xrpl.Wallet.generate().classicAddress;
    const entry = { PreviousTxnID: 'A'.repeat(64), index: xrpl.hashes.hashEscrow(owner, 5) };
    const base = { hash: entry.PreviousTxnID, tx_json: { TransactionType: 'EscrowCreate', Account: owner, Sequence: 5 } };
    const client = (result) => ({ url: 'wss://s.altnet.rippletest.net:51233', async request() { return { result }; } });
    const good = await autoCancel.resolveOfferSequence(client({ ...base, validated: true, meta: { TransactionResult: 'tesSUCCESS' } }), entry, owner);
    assert.equal(good.offerSequence, 5);
    await assert.rejects(autoCancel.resolveOfferSequence(client({ ...base, meta: { TransactionResult: 'tesSUCCESS' } }), entry, owner), /validated/);
    await assert.rejects(autoCancel.resolveOfferSequence(client({ ...base, validated: false, meta: { TransactionResult: 'tesSUCCESS' } }), entry, owner), /validated/);
    await assert.rejects(autoCancel.resolveOfferSequence(client({ ...base, validated: true, meta: { TransactionResult: 'tecNO_TARGET' } }), entry, owner), /successful/);
    await assert.rejects(autoCancel.resolveOfferSequence(client({ ...base, validated: true }), entry, owner), /successful/);
  });
});

describe('mobile dependency audit fixes', () => {
  it('node-forge and ws 7.x are past the vulnerable versions', () => {
    const lock = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'mobile', 'package-lock.json'), 'utf8'));
    const forge = lock.packages['node_modules/node-forge'].version.split('.').map(Number);
    assert.ok(forge[0] > 1 || (forge[0] === 1 && (forge[1] > 4 || (forge[1] === 4 && forge[2] > 6))), 'node-forge ' + forge.join('.'));
    const ws = lock.packages['node_modules/ws'].version.split('.').map(Number);
    assert.ok(ws[0] > 7 || (ws[0] === 7 && (ws[1] > 5 || (ws[1] === 5 && ws[2] > 15))), 'ws ' + ws.join('.'));
  });
});

describe('pinned GitHub Actions', () => {
  it('every action is pinned to a full commit SHA with a version comment', () => {
    for (const file of ['backend-tests.yml', 'codeql.yml']) {
      const text = fs.readFileSync(path.join(__dirname, '..', '..', '.github', 'workflows', file), 'utf8');
      const uses = [...text.matchAll(/^\s*-?\s*uses:\s*(\S+)(.*)$/gm)];
      assert.ok(uses.length > 0, file);
      for (const m of uses) {
        assert.match(m[1], /@[0-9a-f]{40}$/, file + ' ' + m[1]);
        assert.match(m[2], /#\s*v\d+\.\d+\.\d+/, file + ' ' + m[1]);
      }
    }
  });
});

describe('migration advisory lock', () => {
  const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
  it('two concurrent runMigrations calls serialize without error, and the lock is released', { skip: !url && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, async () => {
    const { Pool } = require('pg');
    const { runMigrations } = require('../src/migrate');
    const poolA = new Pool({ connectionString: url, ssl: false, max: 2 });
    const poolB = new Pool({ connectionString: url, ssl: false, max: 2 });
    const holder = new Pool({ connectionString: url, ssl: false, max: 1 });
    const lockKey = 7283419052;
    let c;
    try {
      c = await holder.connect();
      await c.query('SELECT pg_advisory_lock($1)', [lockKey]);
      let done = 0;
      const runs = Promise.all([
        runMigrations({ pool: poolA, log() {} }).then((r) => { done += 1; return r; }),
        runMigrations({ pool: poolB, log() {} }).then((r) => { done += 1; return r; }),
      ]);
      await new Promise((r) => setTimeout(r, 500));
      assert.equal(done, 0, 'migrations wait while the lock is held elsewhere');
      await c.query('SELECT pg_advisory_unlock($1)', [lockKey]);
      c.release();
      c = null;
      const [a, b] = await runs;
      assert.ok(a.length > 0 && a.length === b.length);
      const check = await holder.query('SELECT pg_try_advisory_lock($1) AS ok', [lockKey]);
      assert.equal(check.rows[0].ok, true, 'lock released after the runs');
      await holder.query('SELECT pg_advisory_unlock($1)', [lockKey]);
    } finally {
      // Always drop the holder session so a failed assertion cannot leave the lock held.
      if (c) c.release(true);
      await Promise.all([poolA.end(), poolB.end(), holder.end()]);
    }
  });
});
