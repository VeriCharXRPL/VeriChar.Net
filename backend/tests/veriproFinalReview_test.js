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

    it('rejects members without a valid trade and has no later trade selection route', async () => {
      const existing = await c.pro({ trade: 'plumbing' });
      const member = await c.veriproStore.getMember(existing.id);
      const { randomUUID } = require('node:crypto');
      const xrpl = require('xrpl');
      for (const trade of [undefined, null, '', 'unknown']) {
        const id = randomUUID();
        await assert.rejects(c.veriproStore.createMember({
          ...member, id, xrplAddress: xrpl.Wallet.generate().classicAddress, tradeCategory: trade,
        }), (error) => error.code === '23502' || error.code === '23514');
        assert.equal(await c.veriproStore.getMember(id), null);
      }
      assert.equal(typeof c.veriproStore.setInitialTrade, 'undefined');
      assert.equal((await c.call('GET', '/v1/veripro/trade', existing)).status, 404);
      assert.equal((await c.call('POST', '/v1/veripro/trade', existing, { tradeCategory: 'electrical' })).status, 404);
      assert.equal((await c.veriproStore.getMember(existing.id)).tradeCategory, 'plumbing');
      const feed = ok(await c.call('GET', '/v1/veripro/jobs', existing));
      assert.equal(Object.hasOwn(feed, 'tradeSetupRequired'), false);
      if (c.pool) {
        const column = await c.pool.query(
          "SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'veripro_members' AND column_name = 'trade_category'"
        );
        assert.equal(column.rows[0].is_nullable, 'NO');
      }

      const base = await c.start({
        emailSender: { async send() {} },
        verifyVeriProChallenge: async () => true,
      });
      const body = {
        memberRole: 'professional', organizationName: 'Registration Plumbing',
        jurisdiction: 'TX', xrplAddress: xrpl.Wallet.generate().classicAddress,
        publicRecord: { source: 'state_business_registry', recordId: 'TX-registration' },
        contactEmail: randomUUID() + '@example.org',
      };
      for (const trade of [undefined, null, '', 'unknown']) {
        const input = trade === undefined ? body : { ...body, tradeCategory: trade };
        const rejected = await c.call('POST', '/v1/veripro/members', null, input, base);
        assert.equal(rejected.status, 400, rejected.text);
        assert.equal(await c.veriproStore.getMemberByAddress(body.xrplAddress), null);
      }
      const registered = ok(await c.call('POST', '/v1/veripro/members', null, { ...body, tradeCategory: 'plumbing' }, base), 201);
      assert.equal(registered.member.tradeCategory, 'plumbing');
      assert.equal(registered.member.status, 'pending');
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
          if (route.endsWith('/') && who !== charity) assert.equal(Object.hasOwn(await read(visible), 'description'), false, route);
          else assert.equal((await read(visible)).description, 'Public description for everyone', route);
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
