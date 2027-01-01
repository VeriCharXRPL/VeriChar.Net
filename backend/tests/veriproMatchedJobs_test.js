'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { matchedJobsFixture, sha256 } = require('./helpers/matchedJobsFixture');

// Read on use so the same runtime test can be executed against an earlier checkout.
function agreement() {
  const file = path.join(__dirname, '../src/proConfidentiality.js');
  return fs.existsSync(file) ? require(file).CURRENT_AGREEMENT : { version: '1', text: '', textSha256: '' };
}
const ok = (r, status = 200) => { assert.equal(r.status, status, r.text); return r.body; };

const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);

for (const [mode, pgUrl] of modes) {
  describe('VeriPro matched jobs and confidentiality (' + mode + ')', () => {
    let c;
    before(async () => { c = await matchedJobsFixture({ pgUrl }); });
    after(async () => { if (c) await c.close(); });

    const acceptAgreement = async (pro, base = c.baseUrl, platform = 'web') => {
      const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro, undefined, base)).current;
      return c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: current.version, textSha256: current.textSha256, platform,
      }, base);
    };

    it('hides every nonessential job field from the feed and detail until the professional accepts', async () => {
      const charity = await c.charity({ name: 'Hidden Before Accept Charity' });
      const pro = await c.pro();
      const other = await c.pro({ name: 'Other Plumbing Pro' });
      const need = await c.need(charity);
      assert.equal(need.tradeCategory, 'plumbing');
      assert.equal(need.postalCode, '78701');
      const allowed = new Set([
        'needId', 'item', 'quantity', 'jobTitle', 'tradeCategory', 'postalCode',
        'amountUsd', 'amountUsdCents', 'totalXrp', 'totalDrops', 'currency', 'status', 'preview',
      ]);
      for (const who of [null, pro, other]) {
        const feed = ok(await c.call('GET', '/v1/veripro/jobs', who));
        const detail = ok(await c.call('GET', '/v1/veripro/jobs/' + need.id, who)).job;
        for (const job of [feed.jobs.find((j) => j.needId === need.id), detail]) {
          assert.ok(job);
          assert.deepEqual(Object.keys(job).filter((k) => !allowed.has(k)), []);
          assert.equal(job.item, 'Water filters');
          assert.equal(job.quantity, 3);
          assert.equal(job.tradeCategory, 'plumbing');
          assert.equal(job.postalCode, '78701');
          assert.equal(job.amountUsd, 100);
        }
        for (const term of ['Hidden Before Accept Charity', 'Austinville', 'private rear entrance']) {
          const search = ok(await c.call('GET', '/v1/veripro/jobs?q=' + encodeURIComponent(term), who));
          assert.equal(search.jobs.some((j) => j.needId === need.id), false);
        }
      }
      const accepted = ok(await c.accept(need, pro)).job;
      assert.equal(accepted.posterOrganization, 'Hidden Before Accept Charity');
      assert.equal(accepted.jurisdiction, 'Austinville, TX, 78701');
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs/' + need.id, pro)).job.scopeSummary, 'Deliver to the private rear entrance.');
      const otherView = ok(await c.call('GET', '/v1/veripro/jobs/' + need.id, other)).job;
      assert.equal(otherView.posterOrganization, undefined);
    });

    it('shows and accepts only jobs matching the verified trade on single and batch acceptance', async () => {
      const charity = await c.charity({ name: 'Matching Charity' });
      const match = await c.pro({ trade: 'electrical' });
      const mismatch = await c.pro({ trade: 'hvac' });
      const need = await c.need(charity, { tradeCategory: 'electrical', postalCode: '73301' });
      assert.equal(need.postalCode, '73301');

      const hidden = ok(await c.call('GET', '/v1/veripro/jobs?tradeCategory=electrical', mismatch));
      assert.equal(hidden.jobs.length, 0);
      const all = ok(await c.call('GET', '/v1/veripro/jobs', mismatch));
      assert.equal(all.jobs.some((j) => j.needId === need.id), false);
      const refused = await c.accept(need, mismatch);
      assert.equal(refused.status, 403, refused.text);
      assert.equal(refused.body.error, 'job_profile_mismatch');
      const batch = await c.call('POST', '/v1/veripro/jobs/accept-batch', mismatch, { needIds: [need.id] });
      assert.equal(batch.status, 409, batch.text);
      assert.equal(batch.body.failed[0].error, 'job_profile_mismatch');
      assert.equal((await c.portalStore.getNeed(need.id)).vendorAddress, null);

      const visible = ok(await c.call('GET', '/v1/veripro/jobs', match));
      assert.ok(visible.jobs.some((j) => j.needId === need.id));
      assert.equal(ok(await c.accept(need, match)).job.acceptedProId, match.id);

      const native = ok(await c.call('POST', '/v1/veripro/jobs', match, {
        posterMemberId: match.id, tradeCategory: 'electrical', jobTitle: 'Repair lights',
        jurisdiction: 'Austinville County', scopeSummary: 'Replace wiring at the side door',
        amountUsd: 80, unitPriceXrp: 5, quantity: 1, postalCode: '73301',
        listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
      }), 201).job;
      const second = await c.pro({ trade: 'electrical', name: 'Second Electrician' });
      const nativePreview = ok(await c.call('GET', '/v1/veripro/jobs/' + native.needId, second)).job;
      assert.equal(nativePreview.preview, true);
      assert.equal(nativePreview.jurisdiction, undefined);
      assert.equal(nativePreview.postalCode, '73301');
      assert.equal((await c.accept({ id: native.needId }, mismatch)).status, 403);
      assert.equal(ok(await c.accept({ id: native.needId }, second)).job.status, 'accepted');
    });

    it('refuses a protected claim without consent and unlocks details only after recorded agreement', async () => {
      const charity = await c.charity({ name: 'Secret Shelter Charity', protectedCharity: true });
      const pro = await c.pro();
      const other = await c.pro({ name: 'Uninvolved Pro' });
      const need = await c.need(charity, { postalCode: '78799' });
      const publicCharity = await c.charity({ name: 'Batch Public Charity' });
      const publicNeed = await c.need(publicCharity);

      const refused = await c.accept(need, pro);
      assert.equal(refused.status, 409, refused.text);
      assert.equal(refused.body.error, 'confidentiality_required');
      const batch = await c.call('POST', '/v1/veripro/jobs/accept-batch', pro, { needIds: [publicNeed.id, need.id] });
      assert.equal(batch.status, 409, batch.text);
      assert.equal(batch.body.error, 'confidentiality_required');
      assert.equal((await c.portalStore.getNeed(need.id)).vendorAddress, null);
      assert.equal((await c.portalStore.getNeed(publicNeed.id)).vendorAddress, null);

      const before = ok(await c.call('GET', '/v1/veripro/jobs/' + need.id, pro)).job;
      for (const secret of ['Secret Shelter Charity', 'Austinville', '78799']) assert.equal(JSON.stringify(before).includes(secret), false);
      const donor = await c.call('GET', '/v1/public/needs?charity=' + charity.appId);
      assert.equal(donor.text.includes('78799'), false);

      // A claim made before the agreement existed must also remain hidden.
      const legacy = await c.need(charity, { postalCode: '78798' });
      await c.portalStore.claimNeed(legacy.id,
        { vendorName: 'Uninvolved Pro', vendorAddress: other.address, claimedByMemberId: other.id },
        { account: other.address, method: 'wallet' }, Date.now());
      const legacyView = await c.call('GET', '/v1/veripro/jobs/' + legacy.id, other);
      assert.equal(legacyView.text.includes('Secret Shelter Charity'), false);
      assert.equal(legacyView.text.includes('Austinville'), false);
      assert.equal(legacyView.text.includes('78798'), false);

      const a = agreement();
      assert.equal(a.version, '1');
      assert.equal(a.textSha256, '03fb35d1e035ac593db9bbf212b19c05b1eacebd6fa9e5df245a57a99415f10a');
      assert.equal((await c.call('GET', '/v1/veripro/confidentiality')).status, 401);
      assert.equal((await c.call('POST', '/v1/veripro/confidentiality', null, {
        agreed: true, version: a.version, textSha256: a.textSha256, platform: 'web',
      })).status, 401);
      assert.equal((await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: false, version: a.version, textSha256: a.textSha256, platform: 'web',
      })).status, 400);
      assert.equal((await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: a.version, textSha256: a.textSha256, platform: 'web', memberId: other.id,
      })).status, 400);

      const saved = ok(await acceptAgreement(pro, c.baseUrl, 'android'));
      assert.equal(saved.accepted, true);
      const reread = ok(await c.call('GET', '/v1/veripro/confidentiality', pro));
      assert.equal(reread.acceptance.text, a.text);
      assert.equal(reread.acceptance.version, '1');
      assert.equal(reread.acceptance.textSha256, sha256(a.text));
      assert.equal(reread.acceptance.platform, 'android');
      assert.match(reread.acceptance.acceptedAt, /^\d{4}-\d{2}-\d{2}T.*Z$/);
      assert.equal(ok(await c.call('GET', '/v1/veripro/confidentiality', other)).accepted, false);

      // Agreeing alone does not reveal details before the professional accepts the job.
      assert.equal((await c.call('GET', '/v1/veripro/jobs/' + need.id, pro)).text.includes('Secret Shelter Charity'), false);
      const claimed = ok(await c.accept(need, pro)).job;
      assert.equal(claimed.posterOrganization, 'Secret Shelter Charity');
      assert.equal(claimed.postalCode, '78799');

      if (c.pool) {
        const rows = await c.pool.query('SELECT * FROM pro_confidentiality_acceptances WHERE member_id = $1', [pro.id]);
        assert.equal(rows.rows.length, 1);
        assert.equal(rows.rows[0].account, pro.address);
        assert.deepEqual(Object.keys(rows.rows[0]).sort(), ['accepted_at', 'accepted_text', 'account', 'account_fingerprint', 'account_fingerprint_key_id', 'member_id', 'platform', 'scrubbed_at', 'text_sha256', 'version']);
        assert.equal(rows.rows[0].account_fingerprint, null);
        assert.equal(rows.rows[0].scrubbed_at, null);
      }

      const v2 = { ...a, version: '2', text: a.text.replace('acknowledgment v1', 'acknowledgment v2') };
      const next = await c.start({ confidentialityAgreement: v2 });
      const another = await c.need(charity);
      const bump = await c.accept(another, pro, next);
      assert.equal(bump.status, 409, bump.text);
      assert.equal(bump.body.error, 'confidentiality_required');
      assert.equal((await c.call('GET', '/v1/veripro/jobs/' + need.id, pro, undefined, next)).text.includes('Secret Shelter Charity'), false);
      const oldRead = ok(await c.call('GET', '/v1/veripro/confidentiality', pro, undefined, next));
      assert.equal(oldRead.accepted, false);
      assert.equal(oldRead.acceptance.version, '1');
      assert.equal(oldRead.acceptance.text, a.text);
      const stale = await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: a.version, textSha256: a.textSha256, platform: 'web',
      }, next);
      assert.equal(stale.status, 409);
      ok(await acceptAgreement(pro, next));
      ok(await c.accept(another, pro, next));
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs/' + need.id, pro, undefined, next)).job.posterOrganization, 'Secret Shelter Charity');

      await c.veriproStore.updateMember(pro.id, { status: 'suspended' });
      assert.equal((await c.call('GET', '/v1/veripro/jobs/' + need.id, pro)).text.includes('Secret Shelter Charity'), false);
      assert.equal((await c.call('GET', '/v1/veripro/jobs', pro)).text.includes('Secret Shelter Charity'), false);
      assert.equal((await c.call('GET', '/v1/veripro/confidentiality', pro)).status, 403);
    });

    it('does not return a protected postal code to a reviewer assigning a job', async () => {
      const charity = await c.charity({ name: 'Reviewer Protected Charity', protectedCharity: true });
      const pro = await c.pro();
      ok(await acceptAgreement(pro));
      const token = 'matched-jobs-reviewer-token-0123456789';
      const base = await c.start({ tokenRecords: [{ tenantId: 'rev-match', keyHash: sha256(token), scopes: ['applications:review'] }] });
      const reviewer = { token };
      const one = await c.need(charity, { postalCode: '78797' });
      const single = ok(await c.call('POST', '/v1/veripro/jobs/' + one.id + '/accept', reviewer, { proMemberId: pro.id }, base));
      assert.equal(single.job.needId, one.id);
      assert.equal(JSON.stringify(single).includes('78797'), false);
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs/' + one.id, pro)).job.postalCode, '78797');

      const two = await c.need(charity, { postalCode: '78796' });
      const batch = ok(await c.call('POST', '/v1/veripro/jobs/accept-batch', reviewer, { proMemberId: pro.id, needIds: [two.id] }, base));
      assert.equal(batch.accepted.length, 1);
      assert.equal(JSON.stringify(batch).includes('78796'), false);
    });

    it('rate limits confidentiality acceptance requests', async () => {
      const pro = await c.pro();
      const a = agreement();
      const statuses = [];
      for (let i = 0; i < 11; i++) {
        const r = await c.call('POST', '/v1/veripro/confidentiality', pro, {
          agreed: true, version: a.version, textSha256: a.textSha256, platform: 'web',
        });
        statuses.push(r.status);
      }
      assert.deepEqual(statuses.slice(0, 10), Array(10).fill(200));
      assert.equal(statuses[10], 429);
    });
  });
}
