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
  describe('VeriPro preferences, claimed needs and privacy (' + mode + ')', () => {
    let c;
    before(async () => { c = await matchedJobsFixture({ pgUrl }); });
    after(async () => { if (c) await c.close(); });

    const agree = async (pro) => {
      const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro)).current;
      return ok(await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
      }));
    };
    const feedIds = async (pro, category = '') => ok(await c.call('GET', '/v1/veripro/jobs?limit=100' + (category ? '&tradeCategory=' + category : ''), pro)).jobs.map((j) => j.needId);
    const revoke = (pro) => c.veriproStore.updateMember(pro.id, { publicRecord: { matchResult: 'revoked' } });
    const range = (pro, payoutMinUsd, payoutMaxUsd) => c.call('POST', '/v1/veripro/payout-range', pro, { payoutMinUsd, payoutMaxUsd });
    const native = async (poster, extra = {}) => ok(await c.call('POST', '/v1/veripro/jobs', poster, {
      posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Repair pipe',
      jurisdiction: 'Private Native County', scopeSummary: 'Native private scope details',
      amountUsd: 80, unitPriceXrp: 5, quantity: 1, postalCode: '73301',
      listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14, ...extra,
    }), 201).job;

    it('filters the feed by an optional payout range without blocking acceptance outside it', async () => {
      const charity = await c.charity();
      const pro = await c.pro({ trade: 'civil_infrastructure' });
      const extra = { tradeCategory: 'civil_infrastructure' };
      const low = await c.need(charity, { ...extra, amountUsd: '50.00' });
      const mid = await c.need(charity, { ...extra, amountUsd: '150.00' });
      const high = await c.need(charity, { ...extra, amountUsd: '500.00' });
      const noUsd = await c.need(charity, { ...extra, amountUsd: '' });
      const mine = new Set([low.id, mid.id, high.id, noUsd.id]);
      const visible = async () => (await feedIds(pro)).filter((id) => mine.has(id)).sort();
      const ids = (...rows) => rows.map((r) => r.id).sort();

      const initial = ok(await range(pro, 100, 200));
      assert.equal(initial.payoutMinUsd, 100);
      assert.equal(initial.payoutMaxUsd, 200);
      assert.deepEqual(await visible(), ids(mid, noUsd));
      const saved = ok(await c.call('GET', '/v1/veripro/payout-range', pro));
      assert.equal(saved.payoutMinUsd, 100);
      assert.equal(saved.payoutMaxUsd, 200);

      ok(await range(pro, 500, null));
      assert.deepEqual(await visible(), ids(high, noUsd));
      ok(await range(pro, null, 50));
      assert.deepEqual(await visible(), ids(low, noUsd));

      ok(await c.accept(high, pro));
      assert.ok((await feedIds(pro)).includes(high.id), 'an accepted job remains visible');

      ok(await range(pro, 0, 1000000000));
      assert.deepEqual(await visible(), ids(low, mid, high, noUsd));
      ok(await range(pro, null, null));
      const cleared = ok(await c.call('GET', '/v1/veripro/payout-range', pro));
      assert.deepEqual([cleared.payoutMinUsd, cleared.payoutMaxUsd], [null, null]);
    });

    it('authenticates, validates and rate limits payout range changes', async () => {
      const pro = await c.pro();
      assert.equal((await c.call('GET', '/v1/veripro/payout-range', null)).status, 401);
      assert.equal((await range(null, 1, 2)).status, 401);
      const initial = ok(await c.call('GET', '/v1/veripro/payout-range', pro));
      assert.deepEqual([initial.payoutMinUsd, initial.payoutMaxUsd], [null, null]);
      for (const [min, max] of [[-1, 2], [0, -1], [20, 10], ['abc', 2], [true, 2], [{}, 2], [[1], 2]]) {
        const r = await range(pro, min, max);
        assert.equal(r.status, 400, JSON.stringify([min, max]) + ' ' + r.text);
      }
      assert.deepEqual(Object.values((( { payoutMinUsd, payoutMaxUsd }) => ({ payoutMinUsd, payoutMaxUsd }))(
        ok(await c.call('GET', '/v1/veripro/payout-range', pro)))), [null, null]);
      let last;
      for (let i = 0; i < 31; i++) last = await range(pro, 1, 2);
      assert.equal(last.status, 429, last.text);
    });

    it('keeps trade and postal code fixed after a need is claimed', async () => {
      const charity = await c.charity();
      const pro = await c.pro();
      const need = await c.need(charity, { tradeCategory: 'electrical', postalCode: '73301' });
      const editable = ok(await c.call('POST', '/v1/charity/needs/' + need.id, charity,
        { ...c.body({ tradeCategory: 'plumbing', postalCode: '73302' }), listingExpiresAt: need.listingExpiresAt }));
      assert.equal(editable.need.tradeCategory, 'plumbing');
      ok(await c.accept(need, pro));
      const edit = await c.call('POST', '/v1/charity/needs/' + need.id, charity,
        { ...c.body({ tradeCategory: 'hvac', postalCode: '10001', description: 'Updated description' }), listingExpiresAt: need.listingExpiresAt });
      assert.equal(edit.status, 409, edit.text);
      assert.equal(edit.body.error, 'need_claimed_fields_locked');
      for (const change of [{ tradeCategory: 'hvac' }, { postalCode: '10001' }, { postalCode: '' }]) {
        const single = await c.call('POST', '/v1/charity/needs/' + need.id, charity,
          { ...c.body({ tradeCategory: undefined, postalCode: undefined, description: 'Should not be saved', ...change }), listingExpiresAt: need.listingExpiresAt });
        assert.equal(single.status, 409, single.text);
        assert.equal(single.body.error, 'need_claimed_fields_locked');
      }
      const stored = await c.portalStore.getNeed(need.id);
      assert.equal(stored.tradeCategory, 'plumbing');
      assert.equal(stored.postalCode, '73302');
      assert.equal(stored.claimedByMemberId, pro.id);
      assert.equal(stored.description, need.description);
      const unchanged = ok(await c.call('POST', '/v1/charity/needs/' + need.id, charity,
        { ...c.body({ tradeCategory: 'plumbing', postalCode: '73302', description: 'Updated description' }), listingExpiresAt: need.listingExpiresAt }));
      assert.equal(unchanged.need.description, 'Updated description');
    });

    it('locks the original trade when a claim and an edit happen together', async () => {
      const charity = await c.charity();
      for (let i = 0; i < 3; i++) {
        const pro = await c.pro();
        const need = await c.need(charity, { postalCode: '73303' });
        const [claim] = await Promise.all([
          c.accept(need, pro),
          c.call('POST', '/v1/charity/needs/' + need.id, charity,
            { ...c.body({ tradeCategory: 'hvac', postalCode: '10002' }), listingExpiresAt: need.listingExpiresAt }),
        ]);
        const stored = await c.portalStore.getNeed(need.id);
        if (stored.claimedByMemberId) {
          assert.equal(stored.tradeCategory, 'plumbing', claim.text);
          const rejected = await c.portalStore.updateNeed(need.id, charity.appId,
            { ...stored, tradeCategory: 'electrical', postalCode: '10003' },
            { account: charity.address, method: 'wallet' }, Date.now(), { statuses: ['open'] });
          assert.equal(rejected.conflict, 'need_claimed_fields_locked');
          const again = await c.portalStore.getNeed(need.id);
          assert.equal(again.tradeCategory, 'plumbing');
          assert.equal(again.postalCode, stored.postalCode);
        }
      }
    });

    it('removes protected descriptions from public and donor listings and shows descriptions to pros only after acceptance', async () => {
      const hidden = await c.charity({ name: 'Hidden Description Charity', protectedCharity: true });
      const open = await c.charity({ name: 'Public Description Charity' });
      const pro = await c.pro();
      const secret = await c.need(hidden, { description: 'Protected description for residents at the safe house', postalCode: '78755' });
      const visible = await c.need(open, { description: 'Public description that donors can read' });

      const routes = ['/v1/public/needs', '/v1/donor/needs'];
      const check = async (who, id, expected) => {
        for (const route of routes) {
          const data = ok(await c.call('GET', route, who));
          const row = data.needs.find((n) => n.id === id);
          assert.ok(row, route + ' missing need');
          if (expected === null) assert.equal(Object.hasOwn(row, 'description'), false, route);
          else assert.equal(row.description, expected, route);
        }
        const detail = ok(await c.call('GET', '/v1/deliveries/needs/' + id, who)).need;
        // The delivery view gives the description only to the need's participants.
        assert.equal(Object.hasOwn(detail, 'description'), false);
      };
      for (const who of [null, pro]) await check(who, secret.id, null);
      await check(null, visible.id, 'Public description that donors can read');
      await check(pro, visible.id, 'Public description that donors can read');
      for (const n of [secret, visible]) {
        const detail = ok(await c.call('GET', '/v1/veripro/jobs/' + n.id, pro)).job;
        assert.equal(detail.scopeSummary, undefined);
      }
      const own = ok(await c.call('GET', '/v1/charity/needs', hidden));
      assert.equal(own.needs.find((n) => n.id === secret.id).description, 'Protected description for residents at the safe house');

      await agree(pro);
      assert.equal(ok(await c.accept(secret, pro)).job.scopeSummary, 'Protected description for residents at the safe house');
      ok(await c.accept(visible, pro));
      await check(pro, secret.id, null);
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs/' + visible.id, pro)).job.scopeSummary,
        'Public description that donors can read');
    });

    it('ends access to accepted and posted job details when the public record is revoked', async () => {
      const charity = await c.charity({ name: 'Revocation Protected Charity', protectedCharity: true });
      const publicCharity = await c.charity({ name: 'Revocation Public Charity' });
      const pro = await c.pro({ trade: 'emergency_equipment' });
      const poster = await c.pro({ trade: 'emergency_equipment' });
      await agree(pro);
      const secret = await c.need(charity, { tradeCategory: 'emergency_equipment', postalCode: '78766', description: 'Revocation secret description' });
      const normal = await c.need(publicCharity, { tradeCategory: 'emergency_equipment', description: 'Revocation public charity description' });
      const job = await native(poster, { tradeCategory: 'emergency_equipment' });
      const posted = await native(pro, { tradeCategory: 'emergency_equipment', scopeSummary: 'Posted revocation scope' });
      ok(await c.accept(secret, pro));
      ok(await c.accept(normal, pro));
      ok(await c.accept({ id: job.needId }, pro));
      const beforeRevoke = ok(await c.call('GET', '/v1/veripro/jobs/' + secret.id, pro)).job;
      assert.equal(beforeRevoke.posterOrganization, 'Revocation Protected Charity');
      assert.equal(beforeRevoke.postalCode, '78766');

      await revoke(pro);
      let detail = await c.call('GET', '/v1/veripro/jobs/' + secret.id, pro);
      assert.equal(detail.status, 200, detail.text);
      assert.equal(detail.body.job.preview, true);
      assert.equal(detail.body.job.posterOrganization, undefined);
      assert.equal(detail.body.job.postalCode, undefined);
      const responses = [detail.text];
      for (const id of [normal.id, job.needId, posted.needId]) {
        detail = await c.call('GET', '/v1/veripro/jobs/' + id, pro);
        responses.push(detail.text);
      }
      responses.push((await c.call('GET', '/v1/veripro/jobs', pro)).text);
      responses.push((await c.call('POST', '/v1/veripro/jobs/' + posted.needId + '/withdraw', pro, {})).text);
      for (const text of responses) {
        for (const term of ['Revocation Protected Charity', '78766', 'Revocation secret description',
          'Revocation Public Charity', 'Revocation public charity description', 'Native private scope details',
          'Private Native County', 'Posted revocation scope']) {
          assert.equal(text.includes(term), false, term + ' in ' + text);
        }
      }
      const another = await c.need(publicCharity, { tradeCategory: 'emergency_equipment' });
      assert.equal((await c.accept(another, pro)).status, 403);
    });

    it('shows suspended and revoked members their actual status and no jobs', async () => {
      const charity = await c.charity();
      await c.need(charity);
      const pro = await c.pro();
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs', pro)).memberStatus, undefined);

      await c.veriproStore.updateMember(pro.id, { status: 'suspended' });
      const suspended = ok(await c.call('GET', '/v1/veripro/jobs', pro));
      assert.deepEqual(suspended.jobs, []);
      assert.equal(suspended.memberStatus, 'suspended');
      assert.equal(suspended.message, 'Status: suspended');

      await c.veriproStore.updateMember(pro.id, { status: 'verified' });
      await revoke(pro);
      const revoked = ok(await c.call('GET', '/v1/veripro/jobs', pro));
      assert.deepEqual(revoked.jobs, []);
      assert.equal(revoked.memberStatus, 'revoked');
      assert.equal(revoked.message, 'Status: revoked');
      assert.equal(Object.hasOwn(revoked, 'verificationRequired'), false);

      await c.veriproStore.updateMember(pro.id, { publicRecord: { matchResult: 'matched' } });
      const restored = ok(await c.call('GET', '/v1/veripro/jobs', pro));
      assert.equal(restored.memberStatus, undefined);
      assert.ok(restored.jobs.length > 0);
      assert.equal(ok(await c.call('GET', '/v1/veripro/jobs', null)).memberStatus, undefined);
    });

    it('retains immutable proof of confidentiality acceptance after the member is deleted', async () => {
      const pro = await c.pro();
      await agree(pro);
      const saved = await c.veriproStore.getConfidentialityAcceptance(pro.id);
      assert.ok(saved);
      const returned = { ...saved };
      saved.text = 'changed';
      saved.acceptedText = 'changed';
      await agree(pro);
      assert.deepEqual(await c.veriproStore.getConfidentialityAcceptance(pro.id), returned);
      if (!c.pool) {
        assert.equal(await c.veriproStore.deleteMember(pro.id), true);
        const retained = await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address);
        assert.equal(retained.length, 1);
        assert.equal(retained[0].account, null);
        assert.equal(retained[0].text, null);
        return;
      }

      const rows = async () => (await c.pool.query('SELECT * FROM pro_confidentiality_acceptances WHERE member_id = $1', [pro.id])).rows;
      const initial = await rows();
      assert.equal(initial.length, 1);
      await assert.rejects(c.pool.query("UPDATE pro_confidentiality_acceptances SET account = 'changed' WHERE member_id = $1", [pro.id]));
      await assert.rejects(c.pool.query('DELETE FROM pro_confidentiality_acceptances WHERE member_id = $1', [pro.id]));
      await assert.rejects(c.pool.query('TRUNCATE pro_confidentiality_acceptances'));
      await assert.rejects(c.pool.query('DELETE FROM veripro_members WHERE id = $1', [pro.id]));
      assert.deepEqual(await rows(), initial);
      assert.equal(await c.veriproStore.deleteMember(pro.id), true);
      assert.deepEqual(await rows(), []);
      assert.equal((await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address)).length, 1);
      const snapshot = async () => (await c.pool.query('SELECT * FROM pro_confidentiality_acceptances ORDER BY accepted_at, account_fingerprint')).rows;
      const afterDelete = await snapshot();
      const sql = fs.readFileSync(path.join(__dirname, '../migrations/043_pro_confidentiality_acceptances.sql'), 'utf8');
      const triggers = async () => (await c.pool.query(
        `SELECT oid, tgname FROM pg_trigger WHERE tgrelid = 'pro_confidentiality_acceptances'::regclass AND NOT tgisinternal ORDER BY tgname`
      )).rows;
      const beforeRerun = await triggers();
      assert.equal(beforeRerun.length, 4);
      await c.pool.query(sql);
      await c.pool.query(sql);
      assert.deepEqual(await triggers(), beforeRerun);
      assert.deepEqual(await snapshot(), afterDelete);
      await c.pool.query('DROP TRIGGER pro_confidentiality_acceptances_no_truncate ON pro_confidentiality_acceptances');
      await c.pool.query(sql);
      const restored = await triggers();
      assert.equal(restored.length, 4);
      assert.deepEqual(restored.find((t) => t.tgname === 'pro_confidentiality_acceptances_write_once'),
        beforeRerun.find((t) => t.tgname === 'pro_confidentiality_acceptances_write_once'));
    });

    if (pgUrl) {
      it('upgrades an earlier cascading confidentiality table and preserves existing records', async () => {
        const pro = await c.pro();
        await agree(pro);
        const client = await c.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query('ALTER TABLE pro_confidentiality_acceptances ADD CONSTRAINT earlier_member_fk FOREIGN KEY (member_id) REFERENCES veripro_members(id) ON DELETE CASCADE NOT VALID');
          const sql = fs.readFileSync(path.join(__dirname, '../migrations/043_pro_confidentiality_acceptances.sql'), 'utf8');
          await client.query(sql);
          await client.query(sql);
          const fingerprint = require('../src/proConfidentiality').confidentialityFingerprint(pro.address);
          await client.query(
            "UPDATE pro_confidentiality_acceptances SET member_id = NULL, account = NULL, accepted_text = NULL, platform = NULL, account_fingerprint = $2, account_fingerprint_key_id = '0123456789abcdef' WHERE member_id = $1",
            [pro.id, fingerprint]);
          await client.query('DELETE FROM veripro_members WHERE id = $1', [pro.id]);
          const r = await client.query('SELECT member_id, account, accepted_text, platform FROM pro_confidentiality_acceptances WHERE account_fingerprint = $1', [fingerprint]);
          assert.deepEqual(r.rows, [{ member_id: null, account: null, accepted_text: null, platform: null }]);
          await client.query('COMMIT');
        } catch (e) {
          await client.query('ROLLBACK');
          throw e;
        } finally {
          client.release();
        }
      });
    }
  });
}
