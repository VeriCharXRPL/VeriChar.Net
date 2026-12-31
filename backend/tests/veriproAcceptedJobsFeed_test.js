'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const ok = (r, status = 200) => { assert.equal(r.status, status, r.text); return r.body; };
const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);

for (const [mode, pgUrl] of modes) {
  describe('VeriPro accepted jobs and member status (' + mode + ')', () => {
    let c;
    before(async () => { c = await matchedJobsFixture({ pgUrl }); });
    after(async () => { if (c) await c.close(); });

    const agree = async (pro) => {
      const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro)).current;
      ok(await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
      }));
    };

    it('lists the member accepted jobs across every feed filter and hides them after revocation', async () => {
      const charity = await c.charity();
      const hidden = await c.charity({ protectedCharity: true });
      const pro = await c.pro();
      const other = await c.pro();
      const poster = await c.pro({ role: 'client' });
      await agree(pro);

      const claimed = await c.need(charity);
      const expired = await c.need(hidden);
      const assigned = await c.need(charity, { vendorName: 'Assigned vendor', vendorAddress: pro.address });
      const others = await c.need(charity);
      const open = await c.need(charity);
      const native = ok(await c.call('POST', '/v1/veripro/jobs', poster, {
        posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Repair pipe',
        jurisdiction: 'Private Native County', scopeSummary: 'Native private scope details',
        amountUsd: 80, unitPriceXrp: 5, quantity: 1, postalCode: '73301',
        listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
      }), 201).job;

      for (const job of [claimed.id, expired.id, native.needId]) ok(await c.accept({ id: job }, pro));
      ok(await c.accept(others, other));
      const own = [claimed.id, expired.id, assigned.id, native.needId].sort();

      if (c.pool) {
        await c.pool.query("UPDATE charity_needs SET listing_expires_at = NOW() - INTERVAL '1 day' WHERE id = $1", [expired.id]);
      }
      const store = c.veriproStore;
      const getMember = store.getMember;
      const getByAddress = store.getMemberByAddress;
      if (c.pool) {
        await c.pool.query("UPDATE veripro_members SET trade_category = 'electrical' WHERE id = $1", [pro.id]);
      } else {
        const change = (m) => m && m.id === pro.id ? { ...m, tradeCategory: 'electrical' } : m;
        store.getMember = async function (...args) { return change(await getMember.apply(this, args)); };
        store.getMemberByAddress = async function (...args) { return change(await getByAddress.apply(this, args)); };
      }
      try {
        const filters = [
          'tradeCategory=hvac',
          '',
          'status=open',
          'sourceWing=verinow',
          'jurisdiction=NoSuchPlace',
          'q=NoSuchSearchTerm',
          'posterMemberId=' + poster.id,
          'acceptedProId=' + pro.id,
          'tradeCategory=electrical&status=completed&q=nothing',
        ];
        for (const filter of filters) {
          const seen = [];
          let cursor = null;
          do {
            const params = new URLSearchParams(filter);
            params.set('limit', '2');
            if (cursor) params.set('cursor', cursor);
            const page = ok(await c.call('GET', '/v1/veripro/jobs?' + params, pro));
            seen.push(...page.jobs);
            cursor = page.nextCursor;
          } while (cursor);
          const ids = seen.map((j) => j.needId);
          assert.deepEqual(ids.filter((id) => own.includes(id)).sort(), own, filter);
          assert.equal(new Set(ids).size, ids.length, 'no duplicate jobs: ' + filter);
          assert.equal(ids.includes(open.id), false, filter);
          assert.equal(ids.includes(others.id), false, filter);
          for (const job of seen.filter((j) => own.includes(j.needId))) {
            assert.equal(job.acceptedProId, pro.id, filter);
            assert.notEqual(job.preview, true, filter);
          }
        }

        const publicFeed = ok(await c.call('GET', '/v1/veripro/jobs?tradeCategory=hvac', null));
        assert.deepEqual(publicFeed.jobs, []);
        const otherFeed = ok(await c.call('GET', '/v1/veripro/jobs?tradeCategory=hvac', other));
        for (const id of own.filter((x) => x !== expired.id)) {
          const job = otherFeed.jobs.find((j) => j.needId === id);
          if (job) assert.equal(job.preview, true);
        }

        await store.updateMember(pro.id, { status: 'suspended' });
        const suspended = ok(await c.call('GET', '/v1/veripro/jobs?tradeCategory=hvac', pro));
        assert.deepEqual(suspended.jobs, []);
        assert.equal(suspended.message, 'Status: suspended');

        await store.updateMember(pro.id, { status: 'verified', publicRecord: { matchResult: 'revoked' } });
        const revoked = ok(await c.call('GET', '/v1/veripro/jobs', pro));
        assert.deepEqual(revoked.jobs, []);
        assert.equal(revoked.message, 'Status: revoked');
        assert.equal(JSON.stringify(revoked).includes('Deliver to the private rear entrance'), false);

        await store.updateMember(pro.id, { publicRecord: { matchResult: 'matched' } });
        const restored = ok(await c.call('GET', '/v1/veripro/jobs?tradeCategory=hvac', pro));
        assert.deepEqual(restored.jobs.map((j) => j.needId).sort(), own);
        assert.equal(restored.memberStatus, undefined);
      } finally {
        store.getMember = getMember;
        store.getMemberByAddress = getByAddress;
      }
    });
  });
}
