'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);

for (const [mode, pgUrl] of modes) {
  describe('VeriPro certified trade visibility (' + mode + ')', () => {
    let c;
    before(async () => { c = await matchedJobsFixture({ pgUrl }); });
    after(async () => { if (c) await c.close(); });

    it('hides another trade from a signed-in pro, including pending pros, on feed, detail, and accept', async () => {
      const charity = await c.charity({ name: 'Trade Gate Charity' });
      const dental = await c.need(charity, { tradeCategory: 'electrical', postalCode: '73301' });
      const roof = await c.need(charity, { tradeCategory: 'hvac', postalCode: '73301' });
      const electrician = await c.pro({ trade: 'electrical', name: 'Certified Electrician' });

      const feed = await c.call('GET', '/v1/veripro/jobs', electrician);
      assert.equal(feed.status, 200, feed.text);
      const ids = feed.body.jobs.map((j) => j.needId);
      assert.equal(ids.includes(dental.id), true);
      assert.equal(ids.includes(roof.id), false);

      const otherDetail = await c.call('GET', '/v1/veripro/jobs/' + roof.id, electrician);
      assert.equal(otherDetail.status, 404, otherDetail.text);
      const ownDetail = await c.call('GET', '/v1/veripro/jobs/' + dental.id, electrician);
      assert.equal(ownDetail.status, 200, ownDetail.text);

      const refused = await c.accept(roof, electrician);
      assert.equal(refused.status, 403, refused.text);
      assert.equal(refused.body.error, 'job_profile_mismatch');

      const pending = await c.pro({ trade: 'electrical', name: 'Pending Electrician' });
      await c.veriproStore.updateMember(pending.id, { status: 'pending' });
      const pendingFeed = await c.call('GET', '/v1/veripro/jobs', pending);
      assert.equal(pendingFeed.status, 200, pendingFeed.text);
      assert.equal(pendingFeed.body.jobs.some((j) => j.needId === roof.id || j.needId === dental.id), false);
      const pendingDetail = await c.call('GET', '/v1/veripro/jobs/' + dental.id, pending);
      assert.equal(pendingDetail.status, 404, pendingDetail.text);
      const pendingAccept = await c.accept(dental, pending);
      assert.equal(pendingAccept.status, 403, pendingAccept.text);
      assert.equal(pendingAccept.body.error, 'member_not_verified');

      const publicFeed = await c.call('GET', '/v1/veripro/jobs', null);
      assert.equal(publicFeed.status, 200, publicFeed.text);
      assert.equal(publicFeed.body.jobs.some((j) => j.needId === roof.id), true);
    });
  });
}
