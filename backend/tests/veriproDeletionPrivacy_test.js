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

async function retainedJob(c, poster) {
  const worker = await c.pro();
  await agree(c, worker);
  const id = await postJob(c, poster);
  ok(await c.accept({ id }, worker, c.base));
  await fund(c, id);
  return id;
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

      it(label + ' deletion scrubs unfunded posted jobs and keeps funded jobs', async () => withFixture(url, async (c) => {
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
        for (const id of [open, accepted]) {
          const job = await c.veriproStore.getJob(id);
          assert.equal(job.jobStatus, 'cancelled');
          assert.equal(job.posterMemberId, null);
          assert.equal(job.jobTitle, 'Deleted');
          assert.equal(job.scopeSummary, 'Deleted');
          assert.equal(job.jurisdiction, 'Deleted');
          const cleared = c.pool
            ? (await c.pool.query(
              'SELECT status, item, description, postal_code AS "postalCode", vendor_name AS "vendorName", '
              + 'vendor_address AS "vendorAddress", vendor_destination_tag AS "vendorDestinationTag", '
              + 'destination_tag AS "destinationTag" FROM charity_needs WHERE id=$1', [id])).rows[0]
            : c.portalStore.memoryNeed(id);
          assert.equal(cleared.status, 'withdrawn');
          assert.equal(cleared.item, 'Deleted');
          assert.equal(cleared.description, 'Deleted');
          assert.equal(cleared.postalCode || null, null);
          assert.equal(cleared.vendorName, null);
          assert.equal(cleared.vendorAddress, null);
          assert.equal(cleared.vendorDestinationTag, null);
          assert.equal(cleared.destinationTag, null);
        }
        assert.equal((await c.veriproStore.getJob(accepted)).acceptedProId, pro.id);
        assert.equal((await events(c, open)).some((e) => e.actor === poster.address), false);
        assert.notEqual((await c.accept({ id: open }, pro, c.base)).status, 200);

        for (const id of [funded]) {
          assert.deepEqual(await c.veriproStore.getJob(id), kept[id].job);
          const current = await c.portalStore.getNeed(id);
          assert.equal(current.vendorName, kept[id].need.vendorName);
          assert.equal(current.claimedByMemberId, kept[id].need.claimedByMemberId);
          assert.equal(current.status, 'open');
        }
      }));
    }

    it('deletes VeriPro sessions for the wallet, keeps other portals signed in, and refuses sessions after deletion', async () => withFixture(url, async (c) => {
      for (const posted of [false, true]) {
        const pro = await c.pro();
        if (posted) await postJob(c, pro);
        const other = await c.pro();
        if (posted) {
          await agree(c, other);
          const retained = await postJob(c, pro);
          ok(await c.accept({ id: retained }, other, c.base));
          await fund(c, retained);
        }
        const charity = await c.charity();
        const member = await c.veriproStore.getMember(pro.id);
        const previous = await c.pro();
        const previousMember = await c.veriproStore.getMember(previous.id);
        const extra = await addSession(c, previousMember.applicationId, pro.address);
        const charitySession = await addSession(c, charity.appId, pro.address);
        let vendorSession = null;
        if (c.pool) {
          const vendorId = randomUUID();
          await c.pool.query(
            "INSERT INTO applications (id, kind, status, public_listing, public_name, xrpl_account, private_data, private_nonce, private_auth_tag) "
            + "VALUES ($1,'vendor','verified',FALSE,'Vendor',$2,'d','n','t')", [vendorId, pro.address]);
          vendorSession = await addSession(c, vendorId, pro.address);
        }

        assert.equal(await c.veriproStore.deleteMember(pro.id), true);
        assert.equal(await c.portalStore.getSession(hashSessionToken(pro.token)), null);
        assert.equal(await c.portalStore.getSession(extra), null);
        assert.ok(await c.portalStore.getSession(charitySession));
        if (vendorSession) assert.ok(await c.portalStore.getSession(vendorSession));
        assert.ok(await c.portalStore.getSession(hashSessionToken(previous.token)));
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

    it('leaves no name of a deleted poster or professional in retained gift and escrow records', async () => withFixture(url, async (c) => {
      const poster = await c.pro({ role: 'client', name: 'Private Poster Name' });
      const pro = await c.pro({ name: 'Private Professional Name' });
      await agree(c, pro);
      const funded = await postJob(c, poster);
      ok(await c.accept({ id: funded }, pro, c.base));
      const escrow = await fund(c, funded);
      const gifted = await postJob(c, poster);
      ok(await c.accept({ id: gifted }, pro, c.base));
      await gift(c, gifted);

      for (const who of [pro, poster]) {
        await remove(c, who, false);
      }

      for (const id of [funded, gifted]) {
        const n = c.pool
          ? (await c.pool.query('SELECT * FROM charity_needs WHERE id=$1', [id])).rows[0]
          : c.portalStore.memoryNeed(id);
        assert.equal(n.vendor_name ?? n.vendorName, 'Deleted');
        assert.equal(n.vendor_address ?? n.vendorAddress, pro.address);
        let retained = [n, await c.veriproStore.getJob(id), await events(c, id)];
        if (c.pool) {
          for (const table of ['charity_need_events', 'donor_gift_requests', 'charity_need_escrows', 'need_release_keys']) {
            retained.push((await c.pool.query('SELECT * FROM ' + table + ' WHERE need_id=$1', [id])).rows);
          }
          retained.push((await c.pool.query('SELECT * FROM veripro_members WHERE id=$1', [poster.id])).rows);
        } else {
          retained.push(await c.veriproStore.getDeletedMember(poster.id));
        }
        retained.push(await c.delivery.getEscrow(escrow));
        const text = JSON.stringify(retained);
        assert.equal(text.includes('Private Poster Name'), false);
        assert.equal(text.includes('Private Professional Name'), false);
      }
    }));

    if (!url) {
      it('rolls back every memory change when releasing the second claim throws', async () => withFixture(url, async (c) => {
        const charity = await c.charity();
        const pro = await c.pro();
        await agree(c, pro);
        const first = await claim(c, charity, pro);
        const second = await claim(c, charity, pro);
        await postJob(c, pro);
        for (const id of [first, second]) {
          const r = await c.donors.registerReleaseKey({
            needId: id, role: 'vendor', keyId: randomUUID(), signerAddress: pro.address,
          });
          assert.equal(r.conflict, undefined, JSON.stringify(r));
        }
        const snapshot = async () => ({
          member: await c.veriproStore.getMember(pro.id),
          needs: [await c.portalStore.getNeed(first), await c.portalStore.getNeed(second)],
          events: c.portalStore.events(),
          keys: [await c.donors.getReleaseKeys(first), await c.donors.getReleaseKeys(second)],
          acceptance: await c.veriproStore.getConfidentialityAcceptance(pro.id),
          session: await c.portalStore.getSession(hashSessionToken(pro.token)),
          jobs: (await c.veriproStore.listJobs({ posterMemberId: pro.id })),
        });
        const before = await snapshot();
        assert.ok(before.session);
        const original = c.donors.removeUnfundedVendorReleaseKey;
        let calls = 0;
        c.donors.removeUnfundedVendorReleaseKey = function (...args) {
          calls += 1;
          if (calls === 2) throw new Error('second claim release failed');
          return original.apply(this, args);
        };
        try {
          await assert.rejects(c.veriproStore.deleteMember(pro.id), /second claim release failed/);
        } finally {
          c.donors.removeUnfundedVendorReleaseKey = original;
        }
        assert.equal(calls, 2);
        assert.deepEqual(await snapshot(), before);
        assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address), []);
        assert.equal(await c.veriproStore.deleteMember(pro.id), true);
        assert.equal((await c.portalStore.getNeed(first)).vendorAddress, null);
        assert.equal((await c.portalStore.getNeed(second)).vendorAddress, null);
      }));
    }

    it('refuses claims and job posts by a deleted member', async () => withFixture(url, async (c) => {
      const charity = await c.charity();
      const pro = await c.pro();
      const poster = await c.pro();
      await agree(c, poster);
      await retainedJob(c, poster);
      const need = await c.need(charity);
      const native = await postJob(c, await c.pro({ role: 'client' }));
      const template = await c.portalStore.getNeed(native);
      const member = await c.veriproStore.getMember(poster.id);
      await c.veriproStore.deleteMember(pro.id);
      await c.veriproStore.deleteMember(poster.id);

      for (const who of [pro, poster]) {
        const claimed = await c.portalStore.claimNeed(need.id, {
          vendorName: 'Deleted professional', vendorAddress: who.address, claimedByMemberId: who.id,
        }, { account: who.address, method: 'wallet' });
        assert.equal(claimed.conflict, 'member_not_found', JSON.stringify(claimed));
        assert.equal((await c.portalStore.getNeed(need.id)).claimedByMemberId, null);
        assert.equal((await c.veriproStore.acceptJob(native, who.id)).conflict, 'member_not_found');
      }

      const stored = await c.portalStore.createNeed({
        ...template, id: randomUUID(), applicationId: member.applicationId,
      }, { account: 'Deleted', method: 'wallet' }, { veriproPosterId: poster.id });
      assert.equal(stored.conflict, 'member_not_found');
      const orphan = await c.portalStore.createNeed({
        ...template, id: randomUUID(), applicationId: member.applicationId,
      }, { account: 'Deleted', method: 'wallet' });
      const job = await c.veriproStore.createJob({
        needId: orphan.id, posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Late job',
        jurisdiction: 'Texas', scopeSummary: 'Late details', amountUsd: 80,
      });
      assert.equal(job.conflict, 'member_not_found');
      assert.equal(await c.veriproStore.getJob(orphan.id), null);
    }));

    if (url) {
      for (const action of ['claim', 'accept native job', 'post job']) {
        it('two Postgres sessions: deletion in progress refuses a concurrent ' + action, async () => withFixture(url, async (c) => {
          const charity = await c.charity();
          const subject = await c.pro();
          await agree(c, subject);
          // Keep an anonymized member row so a missing member check would allow the write.
          await retainedJob(c, subject);
          const need = await c.need(charity);
          const native = await postJob(c, await c.pro({ role: 'client' }));
          const member = await c.veriproStore.getMember(subject.id);
          const client = await c.pool.connect();
          try {
            await client.query('BEGIN');
            if (action === 'post job') {
              const ids = await require('../src/veriproDeletion').linkedPgMembers(client, subject.address);
              assert.deepEqual(ids, [subject.id]);
            }
            assert.equal(await require('../src/veriproDeletion').deletePgMember(client, subject.id), true);
            const pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
            let finished = false;
            const request = action === 'post job'
              ? c.call('POST', '/v1/veripro/jobs', subject, {
                posterMemberId: subject.id, tradeCategory: 'plumbing', jobTitle: 'Concurrent private title',
                jurisdiction: 'Texas', scopeSummary: 'Concurrent private details', amountUsd: 80,
                unitPriceXrp: 5, quantity: 1, postalCode: '73301',
                listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
              })
              : c.accept({ id: action === 'claim' ? need.id : native }, subject, c.base);
            const pending = Promise.resolve(request).finally(() => { finished = true; });
            let waiting = false;
            for (let i = 0; i < 200 && !waiting && !finished; i += 1) {
              const r = await c.pool.query('SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))', [pid]);
              waiting = r.rowCount > 0;
              if (!waiting) await new Promise((resolve) => setTimeout(resolve, 10));
            }
            await client.query('COMMIT');
            const response = await pending;
            assert.equal(waiting, true, 'the concurrent request must wait for deletion: ' + response.status + ' ' + response.text);
            assert.notEqual(response.status, 200);
            assert.notEqual(response.status, 201);
            assert.equal((await c.pool.query('SELECT claimed_by_member_id FROM charity_needs WHERE id=$1', [need.id])).rows[0].claimed_by_member_id, null);
            assert.equal((await c.veriproStore.getJob(native)).acceptedProId, null);
            assert.equal((await c.pool.query(
              "SELECT count(*)::int AS n FROM charity_needs WHERE application_id=$1 AND item='Concurrent private title'",
              [member.applicationId])).rows[0].n, 0);
          } finally {
            await client.query('ROLLBACK');
            client.release();
          }
        }));
      }

      it('two Postgres sessions: deletion waits for an in-progress claim and then releases it', async () => withFixture(url, async (c) => {
        const charity = await c.charity();
        const pro = await c.pro();
        const need = await c.need(charity);
        const client = await c.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + pro.id]);
          const pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
          const deletion = c.veriproStore.deleteMember(pro.id);
          let waiting = false;
          for (let i = 0; i < 200 && !waiting; i += 1) {
            const r = await c.pool.query('SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))', [pid]);
            waiting = r.rowCount > 0;
            if (!waiting) {
              // Finish below even if the deletion did not wait.
              await new Promise((resolve) => setTimeout(resolve, 5));
            }
          }
          if (waiting) {
            await client.query(
              "UPDATE charity_needs SET vendor_name='Matching Plumbing Pro', vendor_address=$2, claimed_by_member_id=$3, claimed_at=NOW() WHERE id=$1",
              [need.id, pro.address, pro.id]);
          }
          await client.query('COMMIT');
          assert.equal(await deletion, true);
          assert.equal(waiting, true);
          const after = await c.portalStore.getNeed(need.id);
          assert.equal(after.claimedByMemberId, null);
          assert.equal(after.vendorAddress, null);
        } finally {
          await client.query('ROLLBACK');
          client.release();
        }
      }));

      it('withdraws a job post that created its need before the poster was deleted', async () => withFixture(url, async (c) => {
        const poster = await c.pro({ role: 'client' });
        const member = await c.veriproStore.getMember(poster.id);
        const original = c.veriproStore.createJob;
        c.veriproStore.createJob = async (...args) => {
          c.veriproStore.createJob = original;
          assert.equal(await c.veriproStore.deleteMember(poster.id), true);
          return original(...args);
        };
        const r = await c.call('POST', '/v1/veripro/jobs', poster, {
          posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Between writes',
          jurisdiction: 'Texas', scopeSummary: 'Between writes details', amountUsd: 80,
          unitPriceXrp: 5, quantity: 1,
          listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
        });
        assert.equal(r.status, 404, r.text);
        const { rows } = await c.pool.query('SELECT status, item, description FROM charity_needs WHERE application_id=$1', [member.applicationId]);
        assert.deepEqual(rows, [{ status: 'withdrawn', item: 'Deleted', description: 'Deleted' }]);
      }));

      it('purges more than one thousand expired fingerprints in batches', async () => withFixture(url, async (c) => {
        const pro = await c.pro();
        await c.pool.query(
          "INSERT INTO pro_confidentiality_acceptances (member_id, account, version, text_sha256, accepted_text, accepted_at, platform) "
          + "SELECT $1, $2, 'batch-' || g, repeat('a',64), 'text', NOW(), 'web' FROM generate_series(1,1001) g",
          [pro.id, pro.address]);
        await c.veriproStore.deleteMember(pro.id);
        const client = await c.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query('ALTER TABLE pro_confidentiality_acceptances DISABLE TRIGGER pro_confidentiality_acceptances_write_once');
          await client.query("UPDATE pro_confidentiality_acceptances SET scrubbed_at=NOW() - INTERVAL '8 years'");
          await client.query('SET CONSTRAINTS ALL IMMEDIATE');
          await client.query('ALTER TABLE pro_confidentiality_acceptances ENABLE TRIGGER pro_confidentiality_acceptances_write_once');
          await client.query('COMMIT');
        } finally { client.release(); }
        const deleted = [];
        const purgeClient = await c.pool.connect();
        const tracking = {
          query: async (...args) => {
            const r = await purgeClient.query(...args);
            if (args[0].startsWith('DELETE FROM pro_confidentiality_acceptances')) deleted.push(r.rowCount);
            return r;
          },
        };
        try {
          assert.equal(await require('../src/veriproDeletion').purgeExpiredConfidentiality(tracking), 1001);
        } finally { purgeClient.release(); }
        assert.deepEqual(deleted, [1000, 1]);
        assert.equal((await c.pool.query('SELECT count(*)::int AS n FROM pro_confidentiality_acceptances')).rows[0].n, 0);
      }));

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
