'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { randomUUID, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');
const accounts = require('../src/accountSecurityStore');
const { createMemoryDeliveryStore, createPgDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore, createPgDonorStore } = require('../src/donorStore');
const { hashSessionToken } = require('../src/charityPortal');
const cli = require('../scripts/veriproMembers');

const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);
const hex = (n) => randomBytes(n).toString('hex').toUpperCase();
const ok = (r, status = 200) => { assert.equal(r.status, status, r.text); return r.body; };

async function withFixture(url, fn) {
  const c = await matchedJobsFixture({ pgUrl: url });
  try {
    c.delivery = c.pool ? createPgDeliveryStore({ pool: c.pool }) : createMemoryDeliveryStore();
    c.donors = c.pool ? createPgDonorStore({ pool: c.pool }) : createMemoryDonorStore();
    c.accounts = c.pool ? accounts.createPgAccountSecurityStore({ pool: c.pool }) : accounts.createMemoryAccountSecurityStore();
    c.base = await c.start({ deliveryStore: c.delivery, donorStore: c.donors, accountSecurityStore: c.accounts });
    c.call = ((original) => (method, p, who, body) => original(method, p, who, body, c.base))(c.call);
    await fn(c);
  } finally { await c.close(); }
}

async function agree(c, who) {
  const current = ok(await c.call('GET', '/v1/veripro/confidentiality', who)).current;
  ok(await c.call('POST', '/v1/veripro/confidentiality', who, {
    agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
  }));
}

async function postJob(c, poster) {
  return ok(await c.call('POST', '/v1/veripro/jobs', poster, {
    posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Private repair title',
    jurisdiction: 'Private County', scopeSummary: 'Private repair details', amountUsd: 80,
    unitPriceXrp: 5, quantity: 1, postalCode: '73301',
    listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
  }), 201).job.needId;
}

async function claim(c, charity, pro) {
  const need = await c.need(charity);
  ok(await c.accept(need, pro, c.base));
  return need.id;
}

async function fund(c, needId, close = true) {
  const need = await c.portalStore.getNeed(needId);
  const record = {
    id: randomUUID(), needId, owner: xrpl.Wallet.generate().classicAddress, sequence: 1,
    condition: 'A0258020' + hex(32) + '810120', destination: need.vendorAddress,
    destinationTag: null, amountDrops: '1000000', cancelAfter: 900000000, finishAfter: null,
    createTxHash: hex(32), matchMethod: 'destination_tag',
  };
  const linked = await c.delivery.linkEscrow(record);
  assert.equal(linked.id, record.id, JSON.stringify(linked));
  if (close) {
    await c.delivery.closeEscrow(record.id, { status: 'released', closeTxHash: hex(32), closedAt: new Date().toISOString() });
  }
  return record.id;
}

async function gift(c, needId) {
  const need = await c.portalStore.getNeed(needId);
  const condition = 'A0258020' + hex(32) + '810120';
  const r = await c.donors.startRequest({
    id: randomUUID(), needId, condition, destination: need.vendorAddress,
    destinationTag: need.destinationTag || 1, amountDrops: '1000000', cancelAfter: 900000000,
    method: 'manual', sealedEnvelope: { condition },
    oracleShares: [{ role: 'vendor' }, { role: 'charity' }],
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  });
  assert.equal(r.status, 'started', JSON.stringify(r));
}

async function events(c, needId) {
  if (c.pool) {
    return (await c.pool.query('SELECT action, actor_account AS actor FROM charity_need_events WHERE need_id=$1 ORDER BY id', [needId])).rows;
  }
  return c.portalStore.events().filter((e) => e.needId === needId).map((e) => ({ action: e.action, actor: e.actor }));
}

async function remove(c, who, selfService) {
  if (selfService) {
    const account = await c.accounts.createAccount({ id: randomUUID(), role: 'vendor', address: who.address });
    assert.ok(await c.accounts.deleteAccount(account.id));
  } else {
    assert.equal(await c.veriproStore.deleteMember(who.id), true);
  }
}

async function addSession(c, applicationId, address) {
  const tokenHash = randomBytes(32).toString('hex');
  await c.portalStore.createSession({
    tokenHash, applicationId, address, expiresAt: new Date(Date.now() + 3600_000).toISOString(), authMethod: 'wallet',
  });
  return tokenHash;
}

for (const [mode, url] of modes) {
  describe('VeriPro deletion privacy (' + mode + ')', () => {
    for (const selfService of [false, true]) {
      const label = selfService ? 'self-service' : 'operator';

      it(label + ' deletion releases unfunded claims and anonymizes retained claims', async () => withFixture(url, async (c) => {
        const charity = await c.charity();
        const pro = await c.pro();
        const other = await c.pro();
        const poster = await c.pro({ role: 'client' });
        await agree(c, pro);
        await agree(c, other);
        const open = await claim(c, charity, pro);
        const funded = await claim(c, charity, pro);
        const gifted = await claim(c, charity, pro);
        const unrelated = await claim(c, charity, other);
        const native = await postJob(c, poster);
        ok(await c.accept({ id: native }, pro, c.base));
        const escrow = await fund(c, funded);
        await gift(c, gifted);
        const before = {};
        for (const id of [funded, gifted, unrelated]) before[id] = await c.portalStore.getNeed(id);
        const escrowBefore = await c.delivery.getEscrow(escrow);
        const fundedEvents = await events(c, funded);
        assert.ok((await events(c, open)).some((e) => e.actor === pro.address));
        assert.ok(fundedEvents.some((e) => e.actor === pro.address));

        await remove(c, pro, selfService);

        for (const id of [open, native]) {
          const n = await c.portalStore.getNeed(id);
          assert.equal(n.status, 'open');
          assert.equal(n.vendorAddress, null);
          assert.equal(n.vendorName, null);
          assert.equal(n.claimedByMemberId, null);
          assert.equal(n.claimedAt || null, null);
          assert.equal(n.claimedArea || null, null);
          assert.equal((await events(c, id)).some((e) => e.actor === pro.address), false);
        }
        const reopened = await c.veriproStore.getJob(native);
        assert.equal(reopened.jobStatus, 'open');
        assert.equal(reopened.acceptedProId, null);
        assert.equal((await events(c, gifted)).some((e) => e.actor === pro.address), false);

        for (const id of [funded, gifted]) {
          const n = await c.portalStore.getNeed(id);
          assert.equal(n.vendorName, 'Deleted');
          assert.equal(n.claimedByMemberId, null);
          assert.equal(n.vendorAddress, before[id].vendorAddress);
          assert.equal(n.vendorDestinationTag, before[id].vendorDestinationTag);
          assert.equal(n.destinationTag, before[id].destinationTag);
        }
        assert.deepEqual(await c.delivery.getEscrow(escrow), escrowBefore);
        assert.deepEqual(await events(c, funded), fundedEvents);
        assert.deepEqual(await c.portalStore.getNeed(unrelated), before[unrelated]);

        const mismatch = await c.donors.registerReleaseKey({
          needId: gifted, role: 'vendor', keyId: randomUUID(), signerAddress: other.address,
        });
        assert.equal(mismatch.conflict, 'vendor_wallet_mismatch', JSON.stringify(mismatch));

        ok(await c.accept({ id: open }, other, c.base));
        assert.equal((await c.portalStore.getNeed(open)).claimedByMemberId, other.id);
      }));

      it(label + ' deletion withdraws unaccepted posted jobs and keeps accepted jobs', async () => withFixture(url, async (c) => {
        const poster = await c.pro({ role: 'client' });
        const pro = await c.pro();
        await agree(c, pro);
        const open = await postJob(c, poster);
        const accepted = await postJob(c, poster);
        const funded = await postJob(c, poster);
        ok(await c.accept({ id: accepted }, pro, c.base));
        ok(await c.accept({ id: funded }, pro, c.base));
        await fund(c, funded);
        const kept = {};
        for (const id of [accepted, funded]) {
          kept[id] = { job: await c.veriproStore.getJob(id), need: await c.portalStore.getNeed(id) };
        }

        await remove(c, poster, selfService);

        const withdrawn = await c.veriproStore.getJob(open);
        assert.equal(withdrawn.jobStatus, 'cancelled');
        assert.equal(withdrawn.jobTitle, 'Deleted');
        assert.equal(withdrawn.scopeSummary, 'Deleted');
        assert.equal(withdrawn.jurisdiction, 'Deleted');
        const n = c.pool
          ? (await c.pool.query('SELECT status, item, description FROM charity_needs WHERE id=$1', [open])).rows[0]
          : c.portalStore.memoryNeed(open);
        assert.equal(n.status, 'withdrawn');
        assert.equal(n.item, 'Deleted');
        assert.equal(n.description, 'Deleted');
        assert.equal((await events(c, open)).some((e) => e.actor === poster.address), false);
        assert.notEqual((await c.accept({ id: open }, pro, c.base)).status, 200);

        for (const id of [accepted, funded]) {
          assert.deepEqual(await c.veriproStore.getJob(id), kept[id].job);
          const current = await c.portalStore.getNeed(id);
          assert.equal(current.vendorName, kept[id].need.vendorName);
          assert.equal(current.claimedByMemberId, kept[id].need.claimedByMemberId);
          assert.equal(current.status, 'open');
        }
      }));
    }

    it('deletes every session for the wallet and refuses sessions after deletion', async () => withFixture(url, async (c) => {
      for (const posted of [false, true]) {
        const pro = await c.pro();
        if (posted) await postJob(c, pro);
        const other = await c.pro();
        const charity = await c.charity();
        const member = await c.veriproStore.getMember(pro.id);
        const extra = await addSession(c, charity.appId, pro.address);

        assert.equal(await c.veriproStore.deleteMember(pro.id), true);
        assert.equal(await c.portalStore.getSession(hashSessionToken(pro.token)), null);
        assert.equal(await c.portalStore.getSession(extra), null);
        assert.ok(await c.portalStore.getSession(hashSessionToken(other.token)));
        assert.ok(await c.portalStore.getSession(hashSessionToken(charity.token)));
        await assert.rejects(addSession(c, member.applicationId, pro.address));
      }
    }));

    it('finds deleted members with any retired confidentiality key', async () => withFixture(url, async (c) => {
      const saved = {
        current: process.env.APPLICATION_DATA_KEY,
        previous: process.env.APPLICATION_DATA_KEY_PREVIOUS,
        retired: process.env.APPLICATION_DATA_KEY_RETIRED,
      };
      const restore = (name, value) => { if (value === undefined) delete process.env[name]; else process.env[name] = value; };
      try {
        const first = await c.pro();
        const second = await c.pro();
        const keys = ['11'.repeat(32), '22'.repeat(32)];
        delete process.env.APPLICATION_DATA_KEY_PREVIOUS;
        for (const [i, who] of [first, second].entries()) {
          process.env.APPLICATION_DATA_KEY = keys[i];
          await agree(c, who);
          assert.equal(await c.veriproStore.deleteMember(who.id), true);
        }
        process.env.APPLICATION_DATA_KEY = '33'.repeat(32);
        delete process.env.APPLICATION_DATA_KEY_RETIRED;
        assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(first.address), []);

        process.env.APPLICATION_DATA_KEY_RETIRED = keys.join(', ');
        for (const who of [first, second]) {
          const output = [];
          await cli.run(['find', who.address], c.veriproStore, (line) => output.push(line));
          assert.equal(JSON.parse(output[0]).length, 1);
        }
        assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(xrpl.Wallet.generate().classicAddress), []);

        if (c.pool) {
          const client = await c.pool.connect();
          try {
            await client.query('BEGIN');
            await client.query('ALTER TABLE pro_confidentiality_acceptances DISABLE TRIGGER pro_confidentiality_acceptances_write_once');
            await client.query("UPDATE pro_confidentiality_acceptances SET account_fingerprint_key_id = repeat('0', 16)");
            await client.query('SET CONSTRAINTS ALL IMMEDIATE');
            await client.query('ALTER TABLE pro_confidentiality_acceptances ENABLE TRIGGER pro_confidentiality_acceptances_write_once');
            await client.query('COMMIT');
          } finally { client.release(); }
          assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(first.address), []);
        }
        process.env.APPLICATION_DATA_KEY_RETIRED = 'not-a-key';
        await assert.rejects(c.veriproStore.findDeletedConfidentialityAcceptances(first.address), /APPLICATION_DATA_KEY_RETIRED/);
      } finally {
        restore('APPLICATION_DATA_KEY', saved.current);
        restore('APPLICATION_DATA_KEY_PREVIOUS', saved.previous);
        restore('APPLICATION_DATA_KEY_RETIRED', saved.retired);
      }
    }));

    if (url) {
      it('serializes a session insert with an in-progress deletion', async () => withFixture(url, async (c) => {
        const pro = await c.pro();
        const member = await c.veriproStore.getMember(pro.id);
        const client = await c.pool.connect();
        try {
          await client.query('BEGIN');
          assert.equal(await require('../src/veriproDeletion').deletePgMember(client, pro.id), true);
          const pending = addSession(c, member.applicationId, pro.address).then(() => 'created', () => 'refused');
          let waiting = false;
          for (let i = 0; i < 100 && !waiting; i += 1) {
            const pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
            const r = await c.pool.query(
              "SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))", [pid]);
            waiting = r.rowCount > 0;
            if (!waiting) await new Promise((resolve) => setTimeout(resolve, 10));
          }
          await client.query('COMMIT');
          assert.equal(await pending, 'refused');
          assert.equal(waiting, true);
          assert.equal((await c.pool.query('SELECT count(*)::int AS n FROM charity_sessions WHERE xrpl_account=$1', [pro.address])).rows[0].n, 0);
        } finally {
          await client.query('ROLLBACK');
          client.release();
        }
      }));

      it('purges deleted confidentiality fingerprints only after seven years', async () => withFixture(url, async (c) => {
        const expired = await c.pro();
        const recent = await c.pro();
        const active = await c.pro();
        for (const who of [expired, recent, active]) await agree(c, who);
        await c.veriproStore.deleteMember(expired.id);
        await c.veriproStore.deleteMember(recent.id);
        const { confidentialityFingerprint } = require('../src/proConfidentiality');
        const fp = confidentialityFingerprint(expired.address);
        const recentFp = confidentialityFingerprint(recent.address);
        const client = await c.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query('ALTER TABLE pro_confidentiality_acceptances DISABLE TRIGGER pro_confidentiality_acceptances_write_once');
          await client.query("UPDATE pro_confidentiality_acceptances SET scrubbed_at = NOW() - INTERVAL '7 years 1 day' WHERE account_fingerprint=$1", [fp]);
          await client.query("UPDATE pro_confidentiality_acceptances SET scrubbed_at = NOW() - INTERVAL '6 years 364 days' WHERE account_fingerprint=$1", [recentFp]);
          await client.query('SET CONSTRAINTS ALL IMMEDIATE');
          await client.query('ALTER TABLE pro_confidentiality_acceptances ENABLE TRIGGER pro_confidentiality_acceptances_write_once');
          await client.query('COMMIT');
        } finally { client.release(); }

        await assert.rejects(c.pool.query('DELETE FROM pro_confidentiality_acceptances WHERE account_fingerprint=$1', [recentFp]), /cannot be changed or removed/);
        await assert.rejects(c.pool.query('DELETE FROM pro_confidentiality_acceptances WHERE member_id=$1', [active.id]), /cannot be changed or removed/);
        await assert.rejects(c.pool.query("UPDATE pro_confidentiality_acceptances SET scrubbed_at = NOW() - INTERVAL '8 years' WHERE account_fingerprint=$1", [recentFp]), /cannot be changed or removed/);
        await require('../src/migrate').runMigrations({ pool: c.pool, log() {} });
        assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(expired.address), []);
        assert.equal((await c.veriproStore.findDeletedConfidentialityAcceptances(recent.address)).length, 1);
        assert.ok(await c.veriproStore.getConfidentialityAcceptance(active.id));
      }));
    } else {
      it('leaves memory data unchanged when revoking sessions fails', async () => withFixture(url, async (c) => {
        const charity = await c.charity();
        const pro = await c.pro();
        await agree(c, pro);
        const need = await claim(c, charity, pro);
        await postJob(c, pro);
        const member = await c.veriproStore.getMember(pro.id);
        const before = await c.portalStore.getNeed(need);
        const acceptance = await c.veriproStore.getConfidentialityAcceptance(pro.id);
        const original = c.portalStore.deleteSessionsForApplication;
        c.portalStore.deleteSessionsForApplication = () => { throw new Error('session cleanup failed'); };
        try {
          await assert.rejects(c.veriproStore.deleteMember(pro.id), /session cleanup failed/);
        } finally {
          c.portalStore.deleteSessionsForApplication = original;
        }
        assert.deepEqual(await c.veriproStore.getMember(pro.id), member);
        assert.deepEqual(await c.portalStore.getNeed(need), before);
        assert.deepEqual(await c.veriproStore.getConfidentialityAcceptance(pro.id), acceptance);
        assert.equal((await c.veriproStore.getAnchorApplication(member.applicationId)).status, 'verified');
        assert.equal(await c.veriproStore.deleteMember(pro.id), true);
      }));
    }
  });
}

describe('VeriPro operator CLI', () => {
  function cliProcess(args, overrides) {
    const env = { ...process.env, DATABASE_SSL: 'false', PGSSLMODE: 'disable' };
    for (const key of ['NODE_ENV', 'RENDER', 'PGHOST', 'PGHOSTADDR']) delete env[key];
    Object.assign(env, overrides);
    // Never connect to a remote host during this test; report attempts instead.
    const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'veripro-cli-'));
    const preload = path.join(dir, 'preload.js');
    fs.writeFileSync(preload, "const pg=require(" + JSON.stringify(require.resolve('pg')) + ");"
      + "pg.Pool.prototype.connect=function(){console.error('connection attempted');process.exit(42)};"
      + "pg.Client.prototype.connect=function(){console.error('connection attempted');process.exit(42)};");
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['-r', preload, path.join(__dirname, '../scripts/veriproMembers.js'), ...args], { env });
      let stdout = '', stderr = '';
      const timer = setTimeout(() => child.kill('SIGKILL'), 15000);
      const cleanup = () => { clearTimeout(timer); fs.rmSync(dir, { recursive: true, force: true }); };
      child.stdout.on('data', (d) => { stdout += d; });
      child.stderr.on('data', (d) => { stderr += d; });
      child.on('error', (e) => { cleanup(); reject(e); });
      child.on('close', (code) => { cleanup(); resolve({ code, stdout, stderr }); });
    });
  }

  it('requires --production for every non-local host and on Render', async () => {
    const address = xrpl.Wallet.generate().classicAddress;
    const remote = [
      'postgres://box@staging.example.invalid/verichar',
      'postgres://box@test.example.invalid/verichar_test',
      'postgres://box@dev.example.invalid/verichar',
      'postgres://box@localhost/verichar?host=staging.example.invalid',
    ];
    for (const DATABASE_URL of remote) {
      const r = await cliProcess(['find', address], { DATABASE_URL });
      assert.notEqual(r.code, 0);
      assert.match(r.stderr, /--production/, r.stderr);
      assert.doesNotMatch(r.stderr, /connection attempted/);
    }
    const local = 'postgres://box@127.0.0.1/verichar_test';
    const render = await cliProcess(['find', address], { DATABASE_URL: local, RENDER: 'true' });
    assert.match(render.stderr, /--production/, render.stderr);
    assert.doesNotMatch(render.stderr, /connection attempted/);

    const allowedRemote = await cliProcess(['find', address, '--production'], { DATABASE_URL: remote[0] });
    assert.equal(allowedRemote.code, 42, allowedRemote.stderr);
    const allowedLocal = await cliProcess(['find', address], { DATABASE_URL: local });
    assert.equal(allowedLocal.code, 42, allowedLocal.stderr);

    const help = await cliProcess(['--help'], { DATABASE_URL: '' });
    assert.equal(help.code, 0, help.stderr);
    assert.match(help.stdout, /DATABASE_SSL=false/);
  });

  it('masks the wallet and name in a dry run without changing the preview', async () => {
    const preview = { memberId: 'member-1', member: 'Alice Smith', wallet: xrpl.Wallet.generate().classicAddress, fundedEscrows: 0 };
    const lines = [];
    await cli.run(['delete', 'member-1'], { previewMemberDeletion: async () => preview }, (line) => lines.push(line));
    const output = JSON.parse(lines[1]);
    assert.equal(output.member, 'A.');
    assert.equal(output.wallet, preview.wallet.slice(0, 4) + '...' + preview.wallet.slice(-4));
    assert.equal(lines.join('\n').includes(preview.wallet), false);
    assert.equal(lines.join('\n').includes('Alice'), false);
    assert.equal(preview.member, 'Alice Smith');
  });
});
