'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const ok = (r, status = 200) => { assert.equal(r.status, status, r.text); return r.body; };
const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);

for (const [mode, pgUrl] of modes) {
  describe('VeriPro final review (' + mode + ')', () => {
    let c;
    before(async () => { c = await matchedJobsFixture({ pgUrl }); });
    after(async () => { if (c) await c.close(); });

    const withoutTrade = async () => {
      // Current registration requires a trade; represent an older stored member with none.
      if (c.pool) await c.pool.query('ALTER TABLE veripro_members ALTER COLUMN trade_category DROP NOT NULL');
      const pro = await c.pro({ trade: null });
      assert.equal((await c.veriproStore.getMember(pro.id)).tradeCategory, null);
      return pro;
    };

    it('lets a verified professional with no trade choose one trade once', async () => {
      const charity = await c.charity();
      const job = await c.need(charity, { tradeCategory: 'plumbing' });
      const other = await c.need(charity, { tradeCategory: 'electrical' });
      const pro = await withoutTrade();

      assert.equal((await c.call('GET', '/v1/veripro/trade')).status, 401);
      assert.equal((await c.call('POST', '/v1/veripro/trade', null, { tradeCategory: 'plumbing' })).status, 401);
      const empty = ok(await c.call('GET', '/v1/veripro/jobs', pro));
      assert.deepEqual(empty.jobs, []);
      assert.equal(empty.tradeSetupRequired, true);
      assert.equal(ok(await c.call('GET', '/v1/veripro/trade', pro)).tradeCategory, null);

      assert.equal((await c.call('POST', '/v1/veripro/trade', pro, { tradeCategory: 'unknown' })).status, 400);
      assert.equal((await c.call('POST', '/v1/veripro/trade', pro, { tradeCategory: 'plumbing', memberId: pro.id })).status, 400);
      const revoked = await withoutTrade();
      await c.veriproStore.updateMember(revoked.id, { publicRecord: { matchResult: 'revoked' } });
      assert.equal((await c.call('POST', '/v1/veripro/trade', revoked, { tradeCategory: 'plumbing' })).status, 403);
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs', revoked)).tradeSetupRequired, undefined);
      assert.equal((await c.veriproStore.getMember(revoked.id)).tradeCategory, null);

      const results = await Promise.all([
        c.call('POST', '/v1/veripro/trade', pro, { tradeCategory: 'plumbing' }),
        c.call('POST', '/v1/veripro/trade', pro, { tradeCategory: 'plumbing' }),
      ]);
      assert.deepEqual(results.map((r) => r.status).sort(), [200, 409]);
      const change = await c.call('POST', '/v1/veripro/trade', pro, { tradeCategory: 'electrical' });
      assert.equal(change.status, 409, change.text);
      assert.equal(change.body.error, 'trade_already_set');
      assert.equal((await c.veriproStore.getMember(pro.id)).tradeCategory, 'plumbing');
      const feed = ok(await c.call('GET', '/v1/veripro/jobs', pro));
      assert.ok(feed.jobs.some((j) => j.needId === job.id));
      assert.equal(feed.jobs.some((j) => j.needId === other.id), false);

      const limited = await withoutTrade();
      let last;
      for (let i = 0; i < 31; i++) last = await c.call('POST', '/v1/veripro/trade', limited, { tradeCategory: 'unknown' });
      assert.equal(last.status, 429, last.text);
      assert.equal((await c.veriproStore.getMember(limited.id)).tradeCategory, null);
    });

    it('shows non-protected descriptions to every viewer on public, donor and delivery routes', async () => {
      const charity = await c.charity();
      const hidden = await c.charity({ protectedCharity: true });
      const pro = await c.pro();
      const visible = await c.need(charity, { description: 'Public description for everyone' });
      const secret = await c.need(hidden, { description: 'Private shelter description' });
      for (const who of [null, pro, charity]) {
        for (const route of ['/v1/public/needs', '/v1/donor/needs', '/v1/deliveries/needs/']) {
          const read = async (n) => route.endsWith('/')
            ? ok(await c.call('GET', route + n.id, who)).need
            : ok(await c.call('GET', route, who)).needs.find((row) => row.id === n.id);
          assert.equal((await read(visible)).description, 'Public description for everyone', route);
          const protectedView = await read(secret);
          assert.equal(Object.hasOwn(protectedView, 'description'), false, route);
          assert.equal(JSON.stringify(protectedView).includes('Private shelter description'), false, route);
        }
      }
      const feed = ok(await c.call('GET', '/v1/veripro/jobs', pro));
      assert.equal(feed.jobs.find((j) => j.needId === visible.id).scopeSummary, undefined);
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs/' + visible.id, pro)).job.scopeSummary, undefined);
    });
  });
}
