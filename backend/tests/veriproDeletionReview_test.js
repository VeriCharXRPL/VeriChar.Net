'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { randomUUID, randomBytes, createHmac, hkdfSync } = require('node:crypto');
const xrpl = require('xrpl');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');
const { hashSessionToken } = require('../src/charityPortal');
const accounts = require('../src/accountSecurityStore');

const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);
const pgUrl = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

const ok = (r, status = 200) => { assert.equal(r.status, status, r.text); return r.body; };
async function agree(c, pro) {
  const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro)).current;
  ok(await c.call('POST', '/v1/veripro/confidentiality', pro, {
    agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
  }));
}
async function withFixture(url, fn) {
  const c = await matchedJobsFixture({ pgUrl: url });
  try { await fn(c); } finally { await c.close(); }
}
async function postJob(c, poster) {
  return ok(await c.call('POST', '/v1/veripro/jobs', poster, {
    posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Repair pipe',
    jurisdiction: 'Private Native County', scopeSummary: 'Native private scope details',
    amountUsd: 80, unitPriceXrp: 5, quantity: 1, postalCode: '73301',
    listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
  }), 201).job;
}
async function anchor(c, pro) {
  const id = c.pool
    ? (await c.pool.query('SELECT application_id FROM veripro_members WHERE id=$1', [pro.id])).rows[0]?.application_id
    : (await c.veriproStore.getMember(pro.id))?.applicationId;
  return id;
}
async function application(c, id) {
  if (c.pool) return (await c.pool.query('SELECT * FROM applications WHERE id=$1', [id])).rows[0];
  return c.veriproStore.getAnchorApplication(id);
}
async function assertErased(c, pro, anchorId) {
  assert.equal(await c.veriproStore.getMember(pro.id), null);
  assert.equal(await c.veriproStore.getConfidentialityAcceptance(pro.id), null);
  const a = await application(c, anchorId);
  assert.ok(a);
  assert.equal(a.public_name || a.organizationName, 'Deleted');
  assert.equal(a.xrpl_account ?? a.xrplAccount ?? null, null);
  for (const f of ['private_data', 'private_nonce', 'private_auth_tag']) assert.equal(a[f].length, 0, f);
  assert.equal(a.status, 'rejected');
  assert.equal(await c.portalStore.getSession(hashSessionToken(pro.token)), null);
}
async function addEscrow(c, needId, destination, status = 'funded') {
  const hex = (n) => randomBytes(n).toString('hex').toUpperCase();
  const id = randomUUID();
  await c.pool.query(
    'INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, amount_drops, cancel_after, create_tx_hash, status) '
    + "VALUES ($1,$2,$3,1,$4,$5,'1000000',900000000,$6,$7)",
    [id, needId, xrpl.Wallet.generate().classicAddress, 'A0258020' + hex(32) + '810120', destination, hex(32), status]);
  return id;
}

for (const [mode, url] of modes) {
  describe('VeriPro deletion and review fixes (' + mode + ')', () => {
    it('normalizes wallet addresses before scrubbing and looking up confidentiality records', async () => withFixture(url, async (c) => {
      const pro = await c.pro();
      const other = await c.pro();
      const x = xrpl.classicAddressToXAddress(pro.address, 42, true);
      const conf = require('../src/proConfidentiality');
      const current = conf.CURRENT_AGREEMENT;
      for (const [who, address] of [[pro, '  ' + x + '\n'], [other, ' ' + other.address + ' ']]) {
        const record = {
          memberId: who.id, account: address, version: current.version,
          textSha256: current.textSha256, text: current.text,
          acceptedAt: new Date().toISOString(), platform: 'web',
        };
        assert.ok(await c.veriproStore.recordConfidentialityAcceptance(record));
        if (c.pool) {
          assert.equal((await c.pool.query('SELECT account FROM pro_confidentiality_acceptances WHERE member_id=$1', [who.id])).rows[0].account, address);
        }
        await c.veriproStore.deleteMember(who.id);
      }
      const key = Buffer.from(hkdfSync('sha256', Buffer.from(process.env.APPLICATION_DATA_KEY, 'hex'),
        Buffer.alloc(0), 'verichar deleted pro confidentiality v1', 64));
      const expected = createHmac('sha512', key).update(pro.address).digest('hex');
      for (const input of [pro.address, ' ' + pro.address + '\t', x, ' ' + x + ' ']) {
        const found = await c.veriproStore.findDeletedConfidentialityAcceptances(input);
        assert.equal(found.length, 1);
        assert.equal(found[0].accountFingerprint, expected);
      }
      assert.equal((await c.veriproStore.findDeletedConfidentialityAcceptances(other.address)).length, 1);
      for (const bad of ['', 'not-an-address', pro.address.slice(0, -1), null]) {
        await assert.rejects(c.veriproStore.findDeletedConfidentialityAcceptances(bad));
      }
    }));

    it('stores the key id used for scrubbing and looks up the matching rotated key', async () => withFixture(url, async (c) => {
      const saved = process.env.APPLICATION_DATA_KEY;
      const savedPrevious = process.env.APPLICATION_DATA_KEY_PREVIOUS;
      const { sealedKeyId } = require('../src/sealedRecordKey');
      try {
        delete process.env.APPLICATION_DATA_KEY_PREVIOUS;
        const pro = await c.pro();
        await agree(c, pro);
        await c.veriproStore.deleteMember(pro.id);
        const keyId = sealedKeyId(Buffer.from(saved, 'hex')).toString('hex');
        let found = await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address);
        assert.equal(found.length, 1);
        assert.equal(found[0].accountFingerprintKeyId, keyId);

        process.env.APPLICATION_DATA_KEY_PREVIOUS = saved;
        process.env.APPLICATION_DATA_KEY = '6b'.repeat(32);
        const next = await c.pro();
        await agree(c, next);
        await c.veriproStore.deleteMember(next.id);
        found = await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address);
        assert.equal(found.length, 1);
        assert.equal(found[0].accountFingerprintKeyId, keyId);
        const rotated = await c.veriproStore.findDeletedConfidentialityAcceptances(next.address);
        assert.equal(rotated.length, 1);
        assert.equal(rotated[0].accountFingerprintKeyId, sealedKeyId(Buffer.from('6b'.repeat(32), 'hex')).toString('hex'));

        const conf = require('../src/proConfidentiality');
        const fp = conf.confidentialityFingerprint(pro.address, saved);
        assert.equal(conf.matchesConfidentialityFingerprint(
          { fingerprint: fp, keyId: '0000000000000000' }, conf.confidentialityFingerprintRecords(pro.address)), false);

        delete process.env.APPLICATION_DATA_KEY_PREVIOUS;
        assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address), []);
      } finally {
        process.env.APPLICATION_DATA_KEY = saved;
        if (savedPrevious === undefined) delete process.env.APPLICATION_DATA_KEY_PREVIOUS;
        else process.env.APPLICATION_DATA_KEY_PREVIOUS = savedPrevious;
      }
    }));

    it('operator deletion scrubs the member application and sessions and keeps transaction records', async () => withFixture(url, async (c) => {
      const charity = await c.charity();
      const pro = await c.pro();
      const other = await c.pro();
      await agree(c, pro);
      const need = await c.need(charity);
      ok(await c.accept(need, pro));
      const id = await anchor(c, pro);
      let before;
      if (c.pool) {
        await addEscrow(c, need.id, pro.address);
        before = {
          need: (await c.pool.query('SELECT vendor_name, vendor_address, vendor_destination_tag FROM charity_needs WHERE id=$1', [need.id])).rows,
          events: (await c.pool.query('SELECT * FROM charity_need_events WHERE need_id=$1 ORDER BY id', [need.id])).rows,
          escrows: (await c.pool.query('SELECT * FROM charity_need_escrows WHERE need_id=$1', [need.id])).rows,
        };
      }
      const stale = await c.veriproStore.getMember(pro.id);
      if (c.pool) {
        await assert.rejects(c.veriproStore.deleteMember(pro.id), { code: 'active_escrow_pending' });
        await c.pool.query("UPDATE charity_need_escrows SET status='refunded' WHERE need_id=$1", [need.id]);
        before.escrows = (await c.pool.query('SELECT * FROM charity_need_escrows WHERE need_id=$1', [need.id])).rows;
      }
      await c.veriproStore.deleteMember(pro.id);
      await assertErased(c, pro, id);
      await c.veriproStore.ensureAnchorApplication(stale).catch(() => {});
      await assert.rejects(c.veriproStore.ensureAnchorApplication({ ...stale, applicationId: null }));
      await assertErased(c, pro, id);
      assert.ok(await c.portalStore.getSession(hashSessionToken(other.token)));
      assert.ok(await c.portalStore.getSession(hashSessionToken(charity.token)));
      if (c.pool) {
        assert.deepEqual((await c.pool.query('SELECT vendor_name, vendor_address, vendor_destination_tag FROM charity_needs WHERE id=$1', [need.id])).rows, before.need.map((n) => ({ ...n, vendor_name: 'Deleted' })));
        assert.deepEqual((await c.pool.query('SELECT * FROM charity_need_events WHERE need_id=$1 ORDER BY id', [need.id])).rows, before.events);
        assert.deepEqual((await c.pool.query('SELECT * FROM charity_need_escrows WHERE need_id=$1', [need.id])).rows, before.escrows);
      }
    }));

    it('self-service account deletion atomically removes the linked VeriPro member', async () => withFixture(url, async (c) => {
      const store = c.pool ? accounts.createPgAccountSecurityStore({ pool: c.pool }) : accounts.createMemoryAccountSecurityStore();
      await c.start({ accountSecurityStore: store });
      const charity = await c.charity();
      const pro = await c.pro();
      const poster = await c.pro({ role: 'client' });
      const other = await c.pro();
      const need = await c.need(charity);
      await agree(c, pro);
      ok(await c.accept(need, pro));
      const job = await postJob(c, poster);
      ok(await c.accept({ id: job.needId }, other));

      const account = await store.createAccount({ id: randomUUID(), role: 'vendor', address: pro.address });
      const posterAccount = await store.createAccount({ id: randomUUID(), role: 'enterprise', address: poster.address });
      const otherAccount = await store.createAccount({ id: randomUUID(), role: 'donor', address: other.address });
      const proAnchor = await anchor(c, pro);
      const posterAnchor = await anchor(c, poster);

      const saved = process.env.APPLICATION_DATA_KEY;
      try {
        delete process.env.APPLICATION_DATA_KEY;
        await assert.rejects(store.deleteAccount(account.id), /APPLICATION_DATA_KEY/);
      } finally {
        process.env.APPLICATION_DATA_KEY = saved;
      }
      assert.equal((await store.getAccountById(account.id)).address, pro.address);
      assert.ok(await c.veriproStore.getMember(pro.id));
      assert.ok(await c.veriproStore.getConfidentialityAcceptance(pro.id));
      assert.ok(await c.portalStore.getSession(hashSessionToken(pro.token)));

      assert.ok(await store.deleteAccount(account.id));
      assert.ok((await store.getAccountById(account.id)).deletedAt);
      await assertErased(c, pro, proAnchor);
      assert.equal((await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address)).length, 1);
      assert.ok(await store.deleteAccount(posterAccount.id));
      await assertErased(c, poster, posterAnchor);

      const kept = await c.portalStore.getNeed(need.id);
      assert.equal(kept.vendorAddress, null);
      assert.equal(kept.vendorName, null);
      assert.equal(kept.claimedByMemberId, null);
      const keptJob = await c.veriproStore.getJob(job.needId);
      assert.equal(keptJob.posterMemberId, poster.id);
      assert.equal(keptJob.acceptedProId, other.id);
      assert.ok(await c.veriproStore.getMember(other.id));
      assert.equal((await store.getAccountById(otherAccount.id)).address, other.address);
      if (c.pool) {
        const tomb = (await c.pool.query('SELECT * FROM veripro_members WHERE id=$1', [poster.id])).rows[0];
        assert.ok(tomb.deleted_at);
        const text = JSON.stringify(tomb);
        assert.equal(text.includes(poster.address), false);
        assert.equal(text.includes('Matching Plumbing Pro'), false);
        assert.equal((await c.veriproStore.listMembers()).some((m) => m.id === poster.id), false);
        await assert.rejects(c.pool.query("UPDATE veripro_members SET organization_name='Restored' WHERE id=$1", [poster.id]));
      }
    }));

    it('shows pending and rejected members only masked views of their own accepted jobs', async () => withFixture(url, async (c) => {
      const hidden = await c.charity({ protectedCharity: true });
      const pro = await c.pro();
      const poster = await c.pro({ role: 'client' });
      await agree(c, pro);
      const need = await c.need(hidden);
      const native = await postJob(c, poster);
      ok(await c.accept(need, pro));
      ok(await c.accept({ id: native.needId }, pro));
      await c.need(hidden);
      for (const status of ['pending', 'rejected']) {
        await c.veriproStore.updateMember(pro.id, { status });
        const r = await c.call('GET', '/v1/veripro/jobs', pro);
        const body = ok(r);
        assert.equal(body.memberStatus, status);
        assert.deepEqual(body.jobs.map((j) => j.needId).sort(), [need.id, native.needId].sort());
        for (const j of body.jobs) assert.equal(j.preview, true);
        for (const secret of ['Deliver to the private rear entrance', 'Native private scope details', 'Private Native County', 'River Relief Charity']) {
          assert.equal(r.text.includes(secret), false, secret);
        }
        const first = ok(await c.call('GET', '/v1/veripro/jobs?limit=1', pro));
        assert.equal(first.jobs.length, 1);
        assert.ok(first.nextCursor);
        const second = ok(await c.call('GET', '/v1/veripro/jobs?limit=1&cursor=' + encodeURIComponent(first.nextCursor), pro));
        assert.equal(second.jobs.length, 1);
        assert.notEqual(first.jobs[0].needId, second.jobs[0].needId);
        await c.veriproStore.updateMember(pro.id, { publicRecord: { matchResult: 'revoked' } });
        assert.deepEqual(ok(await c.call('GET', '/v1/veripro/jobs', pro)).jobs, []);
        await c.veriproStore.updateMember(pro.id, { publicRecord: { matchResult: 'matched' } });
      }
      await c.veriproStore.updateMember(pro.id, { status: 'suspended' });
      assert.deepEqual(ok(await c.call('GET', '/v1/veripro/jobs', pro)).jobs, []);
    }));
  });
}

function cli(args, overrides = {}) {
  const env = { ...process.env, DATABASE_SSL: 'false', PGSSLMODE: 'disable' };
  delete env.NODE_ENV;
  delete env.RENDER;
  Object.assign(env, overrides);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(__dirname, '../scripts/veriproMembers.js'), ...args], { env });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), 15000);
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', reject);
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

it('real operator CLI previews, deletes and finds members without changing data on a dry run', { skip: !pgUrl && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, async () => withFixture(pgUrl, async (c) => {
  const schema = (await c.pool.query('SELECT current_schema() AS name')).rows[0].name;
  const env = { DATABASE_URL: pgUrl, PGOPTIONS: '-c search_path=' + schema + ',public' };
  const charity = await c.charity();
  const pro = await c.pro();
  await agree(c, pro);
  const need = await c.need(charity);
  ok(await c.accept(need, pro));
  await addEscrow(c, need.id, pro.address);

  const preview = await cli(['delete', pro.id], env);
  assert.equal(preview.code, 0, preview.stderr);
  assert.match(preview.stdout, /Dry run/);
  const summary = JSON.parse(preview.stdout.slice(preview.stdout.indexOf('{')));
  assert.equal(summary.memberId, pro.id);
  assert.equal(summary.member, 'M.');
  assert.equal(summary.wallet, pro.address.slice(0, 4) + '...' + pro.address.slice(-4));
  assert.equal(summary.activeClaims, 1);
  assert.equal(summary.fundedEscrows, 1);
  assert.ok(await c.veriproStore.getMember(pro.id));
  assert.ok(await c.veriproStore.getConfidentialityAcceptance(pro.id));

  const wrong = await cli(['delete', pro.id, '--confirm', 'NO'], env);
  assert.notEqual(wrong.code, 0);
  assert.ok(await c.veriproStore.getMember(pro.id));

  assert.equal(summary.deletionBlocker, 'active_escrow_pending');
  const refused = await cli(['delete', pro.id, '--confirm', 'DELETE'], env);
  assert.notEqual(refused.code, 0);
  assert.match(refused.stderr, /active_escrow_pending/);
  assert.ok(await c.veriproStore.getMember(pro.id));
  await c.pool.query("UPDATE charity_need_escrows SET status='refunded' WHERE need_id=$1", [need.id]);

  const deleted = await cli(['delete', pro.id, '--confirm', 'DELETE'], env);
  assert.equal(deleted.code, 0, deleted.stderr);
  assert.equal(await c.veriproStore.getMember(pro.id), null);

  const found = await cli(['find', ' ' + pro.address + ' '], env);
  assert.equal(found.code, 0, found.stderr);
  assert.equal(JSON.parse(found.stdout).length, 1);
  assert.equal(found.stdout.includes(pro.address), false);
}));

it('operator CLI validates input and production access before connecting', async () => {
  let connections = 0;
  const server = net.createServer((socket) => { connections += 1; socket.destroy(); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const local = 'postgres://box@127.0.0.1:' + port + '/verichar_test';
    for (const args of [[], ['find', 'invalid'], ['delete', '--bad'], ['delete', 'member', '--confirm', 'NO']]) {
      const r = await cli(args, { DATABASE_URL: local });
      assert.notEqual(r.code, 0);
      assert.doesNotMatch(r.stderr, /ECONN|connect|createMigrationPool/);
    }
    const prod = 'postgres://box@127.0.0.1:' + port + '/verichar_production';
    const refused = await cli(['delete', randomUUID(), '--confirm', 'DELETE'], { DATABASE_URL: prod });
    assert.notEqual(refused.code, 0);
    assert.match(refused.stderr, /--production/);
    const envRefused = await cli(['find', xrpl.Wallet.generate().classicAddress], { DATABASE_URL: local, NODE_ENV: 'production' });
    assert.match(envRefused.stderr, /--production/);
    assert.equal(connections, 0);

    const allowed = await cli(['delete', randomUUID(), '--production'], { DATABASE_URL: prod });
    assert.notEqual(allowed.code, 0);
    assert.equal(connections, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

it('operator CLI verifies TLS when connecting to a secured database', async () => {
  const requests = [];
  const server = net.createServer((socket) => {
    socket.once('data', (data) => {
      requests.push(data.length >= 8 ? data.readInt32BE(4) : 0);
      socket.write('N');
      socket.end();
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const url = 'postgres://box@127.0.0.1:' + server.address().port + '/verichar_test';
    const r = await cli(['find', xrpl.Wallet.generate().classicAddress], { DATABASE_URL: url, DATABASE_SSL: 'true', PGSSLMODE: 'require' });
    assert.notEqual(r.code, 0);
    assert.deepEqual(requests, [80877103]);
    assert.match(r.stderr, /does not support SSL/i);
    const { createMigrationPool } = require('../src/migrate');
    const saved = process.env.DATABASE_SSL;
    try {
      process.env.DATABASE_SSL = 'true';
      const pool = createMigrationPool(url);
      assert.deepEqual(pool.options.ssl, { rejectUnauthorized: true });
      await pool.end();
    } finally {
      if (saved === undefined) delete process.env.DATABASE_SSL; else process.env.DATABASE_SSL = saved;
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

it('migration 043 scrubs orphaned confidentiality records on an upgrade and leaves active members unchanged', { skip: !pgUrl && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, async () => withFixture(pgUrl, async (c) => {
  const orphan = await c.pro();
  const active = await c.pro();
  await agree(c, orphan);
  await agree(c, active);
  const activeBefore = await c.veriproStore.getConfidentialityAcceptance(active.id);
  const client = await c.pool.connect();
  try {
    await client.query('BEGIN');
    // Recreate the earlier schema, before deferred scrub checks existed.
    await client.query('ALTER TABLE veripro_members DISABLE TRIGGER veripro_members_scrub_confidentiality');
    await client.query('DELETE FROM veripro_members WHERE id=$1', [orphan.id]);
    await client.query('ALTER TABLE veripro_members ENABLE TRIGGER veripro_members_scrub_confidentiality');
    await client.query('ALTER TABLE pro_confidentiality_acceptances DROP CONSTRAINT IF EXISTS pro_confidentiality_acceptances_key_id_check');
    await client.query('ALTER TABLE pro_confidentiality_acceptances DROP COLUMN IF EXISTS account_fingerprint_key_id');
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally { client.release(); }

  const { runMigrations } = require('../src/migrate');
  const saved = process.env.APPLICATION_DATA_KEY;
  try {
    delete process.env.APPLICATION_DATA_KEY;
    await assert.rejects(runMigrations({ pool: c.pool, log() {} }), /APPLICATION_DATA_KEY/);
  } finally { process.env.APPLICATION_DATA_KEY = saved; }
  assert.equal((await c.pool.query('SELECT account FROM pro_confidentiality_acceptances WHERE member_id=$1', [orphan.id])).rows[0].account, orphan.address);

  await runMigrations({ pool: c.pool, log() {} });
  const found = await c.veriproStore.findDeletedConfidentialityAcceptances(orphan.address);
  assert.equal(found.length, 1);
  assert.equal(found[0].memberId, null);
  assert.equal(found[0].account, null);
  assert.equal(found[0].text, null);
  assert.equal(found[0].platform, null);
  assert.match(found[0].accountFingerprintKeyId, /^[0-9a-f]{16}$/);
  assert.deepEqual(await c.veriproStore.getConfidentialityAcceptance(active.id), activeBefore);
  const snapshot = async () => (await c.pool.query('SELECT *, xmin::text AS version_id FROM pro_confidentiality_acceptances ORDER BY accepted_at')).rows;
  const before = await snapshot();
  await runMigrations({ pool: c.pool, log() {} });
  assert.deepEqual(await snapshot(), before);
}));

it('blocks truncating VeriPro members directly or by cascade', { skip: !pgUrl && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, async () => withFixture(pgUrl, async (c) => {
  const pro = await c.pro();
  await agree(c, pro);
  await assert.rejects(c.pool.query('TRUNCATE veripro_members CASCADE'), /cannot be truncated/);
  await assert.rejects(c.pool.query('TRUNCATE veripro_members'));
  assert.ok(await c.veriproStore.getMember(pro.id));
  assert.ok(await c.veriproStore.getConfidentialityAcceptance(pro.id));
}));

it('migration 044 backfills expired listings only when their escrow is still funded', { skip: !pgUrl && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, async () => withFixture(pgUrl, async (c) => {
  const charity = await c.charity({ protectedCharity: true });
  const pro = await c.pro();
  const area = { kind: 'state', name: 'Texas', state: 'TX' };
  const ids = {};
  for (const status of ['funded', 'released', 'refunded', 'none']) {
    ids[status] = (await c.need(charity, { vendorName: 'Assigned vendor', vendorAddress: pro.address })).id;
    if (status !== 'none') await addEscrow(c, ids[status], pro.address, status);
    await c.pool.query("UPDATE charity_needs SET listing_expires_at=NOW()-INTERVAL '1 day', claimed_area=NULL WHERE id=$1", [ids[status]]);
  }
  await c.pool.query('UPDATE applications SET public_bio=$2::jsonb WHERE id=$1',
    [charity.appId, JSON.stringify({ areaOnly: true, coarseArea: area })]);
  await c.pool.query(fs.readFileSync(path.join(__dirname, '../migrations/044_charity_need_trade_and_postal_code.sql'), 'utf8'));
  for (const [status, id] of Object.entries(ids)) {
    const row = (await c.pool.query('SELECT claimed_area FROM charity_needs WHERE id=$1', [id])).rows[0];
    assert.deepEqual(row.claimed_area, status === 'funded' ? area : null, status);
  }
}));
