'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const ok = (r, status = 200) => { assert.equal(r.status, status, r.text); return r.body; };
const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);

const AUSTIN = { kind: 'place', name: 'Austin', state: 'TX' };

for (const [mode, pgUrl] of modes) {
  describe('Protected charity areas (' + mode + ')', () => {
    let c;
    before(async () => { c = await matchedJobsFixture({ pgUrl }); });
    after(async () => { if (c) await c.close(); });

    const saveBio = async (charity, bio) => {
      const saved = ok(await c.call('POST', '/v1/charity/bio', charity, {
        bio: { city: 'Austin', region: 'TX', areaOnly: true, ...bio },
      }));
      // The fixture keeps application storage separate from the Postgres portal store.
      if (c.pool) await c.pool.query('UPDATE applications SET public_bio = $2::jsonb WHERE id = $1',
        [charity.appId, JSON.stringify(saved.bio)]);
      return saved;
    };

    const readAll = async (id, who = null) => {
      const out = [];
      for (const p of ['/v1/public/needs', '/v1/donor/needs']) {
        const r = await c.call('GET', p, who);
        const row = ok(r).needs.find((n) => n.id === id);
        assert.ok(row, p);
        out.push({ route: p, view: row });
      }
      const delivery = await c.call('GET', '/v1/deliveries/needs/' + id, who);
      out.push({ route: 'delivery', view: ok(delivery).need });
      const feed = await c.call('GET', '/v1/veripro/jobs?limit=100', who);
      const listed = ok(feed).jobs.find((j) => j.needId === id);
      if (listed) out.push({ route: 'VeriPro feed', view: listed });
      const detail = await c.call('GET', '/v1/veripro/jobs/' + id, who);
      out.push({ route: 'VeriPro detail', view: ok(detail).job });
      return out;
    };

    const assertPrivate = (rows, secrets) => {
      for (const { route, view } of rows) {
        const text = JSON.stringify(view);
        for (const key of ['description', 'scopeSummary', 'postalCode', 'latitude', 'longitude', 'lat', 'lng', 'coordinates']) {
          assert.equal(Object.hasOwn(view, key), false, route + ' returned ' + key + ': ' + text);
        }
        for (const secret of secrets) assert.equal(text.includes(secret), false, route + ' returned ' + secret + ': ' + text);
      }
    };

    it('hides description and exact location on every route and gives one charity a stable area', async () => {
      const charity = await c.charity({ name: 'Private Area Charity', protectedCharity: true });
      const saved = await saveBio(charity, { postalCode: '78701' });
      assert.equal(saved.bio.postalCode, '');
      const pro = await c.pro();
      const one = await c.need(charity, { postalCode: '78758', description: 'Private shelter description one' });
      const two = await c.need(charity, { postalCode: '75201', description: 'Private shelter description two' });

      for (const who of [null, pro, null]) {
        for (const n of [one, two]) {
          const rows = await readAll(n.id, who);
          assert.equal(rows.length, 5);
          assertPrivate(rows, ['78701', '78758', '75201', 'Private shelter description', 'Private Area Charity']);
          for (const { route, view } of rows) assert.deepEqual(view.area, AUSTIN, route);
        }
      }

      // Saving the charity page again without a ZIP keeps the same coarse area.
      await saveBio(charity, { about: 'Updated about text' });
      for (const { route, view } of await readAll(one.id, pro)) assert.deepEqual(view.area, AUSTIN, route);

      const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro)).current;
      ok(await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
      }));
      // Consent alone does not reveal a need the professional has not accepted.
      assertPrivate(await readAll(one.id, pro), ['Private shelter description one', '78758']);
      ok(await c.accept(one, pro));
      const revealed = ok(await c.call('GET', '/v1/veripro/jobs/' + one.id, pro)).job;
      assert.equal(revealed.posterOrganization, 'Private Area Charity');
      assert.equal(revealed.postalCode, '78758');
      assert.equal(revealed.scopeSummary, 'Private shelter description one');

      await c.veriproStore.updateMember(pro.id, { publicRecord: { matchResult: 'revoked' } });
      const revoked = ok(await c.call('GET', '/v1/veripro/jobs/' + one.id, pro)).job;
      assert.equal(revoked.preview, true);
      assert.equal(revoked.postalCode, undefined);
      assert.equal(revoked.scopeSummary, undefined);
      assert.deepEqual(revoked.area, AUSTIN);
    });

    it('uses a nearby larger place for a small town, then county or state when needed', async () => {
      const cases = [
        { postalCode: '00601', region: 'PR', city: 'Adjuntas', area: { kind: 'place', name: 'Yauco', state: 'PR' } },
        { postalCode: '59003', region: 'MT', city: 'Broadus', area: { kind: 'county', name: 'Powder River', state: 'MT' } },
        { postalCode: '00000', region: 'TX', city: 'Unknown place', area: { kind: 'state', name: 'Texas', state: 'TX' } },
      ];
      for (const item of cases) {
        const charity = await c.charity({ protectedCharity: true });
        await saveBio(charity, { postalCode: item.postalCode, city: item.city, region: item.region });
        const n = await c.need(charity, { postalCode: '78704' });
        for (const { route, view } of await readAll(n.id)) {
          assert.deepEqual(view.area, item.area, route + ' ' + item.postalCode);
          const details = [view.description, view.scopeSummary, view.postalCode, view.jurisdiction, view.area]
            .filter(Boolean).map((v) => JSON.stringify(v)).join(' ');
          assert.equal(details.includes(item.postalCode), false, route);
        }
      }
    });

    it('freezes a claimed need area until the claim is released', async () => {
      const charity = await c.charity({ protectedCharity: true });
      await saveBio(charity, { postalCode: '78701' });
      const pro = await c.pro();
      const claimed = await c.need(charity, { postalCode: '78758' });
      const open = await c.need(charity, { postalCode: '78758' });
      const legacy = await c.need(charity, { postalCode: '78758' });
      const legacyPro = await c.pro();
      const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro)).current;
      for (const p of [pro, legacyPro]) {
        ok(await c.call('POST', '/v1/veripro/confidentiality', p, {
          agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
        }));
      }
      ok(await c.accept(claimed, pro));
      ok(await c.accept(legacy, legacyPro));
      assert.deepEqual((await c.portalStore.getNeed(claimed.id)).claimedArea, AUSTIN);
      assert.equal((await c.portalStore.getNeed(open.id)).claimedArea || null, null);

      // A claim made before snapshots existed keeps the area it currently shows.
      if (c.pool) {
        await c.pool.query('UPDATE charity_needs SET claimed_area = NULL WHERE id = $1', [legacy.id]);
      }

      const HOUSTON = { kind: 'place', name: 'Houston', state: 'TX' };
      await saveBio(charity, { city: 'Houston', postalCode: '77002' });
      assert.deepEqual((await c.portalStore.getNeed(claimed.id)).claimedArea, AUSTIN);
      if (c.pool) {
        const row = (await c.pool.query('SELECT claimed_area FROM charity_needs WHERE id = $1', [claimed.id])).rows[0];
        assert.deepEqual(row.claimed_area, AUSTIN);
        assert.deepEqual((await c.portalStore.getNeed(legacy.id)).claimedArea, AUSTIN);
      }

      for (const who of [null, await c.pro()]) {
        for (const n of [claimed, ...(c.pool ? [legacy] : [])]) {
          const rows = await readAll(n.id, who);
          assert.ok(rows.some((r) => r.route === 'delivery'), 'delivery route');
          for (const { route, view } of rows) {
            assert.deepEqual(view.area, AUSTIN, route);
            assert.equal(Object.hasOwn(view, 'claimedArea'), false, route);
          }
        }
        for (const { route, view } of await readAll(open.id, who)) assert.deepEqual(view.area, HOUSTON, route);
      }

      ok(await c.call('POST', '/v1/veripro/jobs/' + claimed.id + '/release-claim', pro, {}));
      assert.equal((await c.portalStore.getNeed(claimed.id)).claimedArea || null, null);
      for (const { route, view } of await readAll(claimed.id)) assert.deepEqual(view.area, HOUSTON, route);

      ok(await c.accept(claimed, pro));
      assert.deepEqual((await c.portalStore.getNeed(claimed.id)).claimedArea, HOUSTON);
      for (const { route, view } of await readAll(claimed.id)) assert.deepEqual(view.area, HOUSTON, route);
    });

    it('recomputes a saved state-level area unless an active claim froze it', async () => {
      const TEXAS = { kind: 'state', name: 'Texas', state: 'TX' };
      const charity = await c.charity({ protectedCharity: true });
      const claimed = await c.need(charity, { postalCode: '78758' });
      const open = await c.need(charity, { postalCode: '78758' });
      const legacy = await c.need(charity, { postalCode: '78758' });
      const pro = await c.pro();
      const legacyPro = await c.pro();
      const old = { about: '', city: 'Austin', region: 'TX', country: 'US', areaOnly: true, postalCode: '', coarseArea: TEXAS };
      const put = async (bio) => {
        c.applicationStore.rows.get(charity.appId).public_bio = structuredClone(bio);
        if (c.pool) await c.pool.query('UPDATE applications SET public_bio = $2::jsonb WHERE id = $1',
          [charity.appId, JSON.stringify(bio)]);
      };

      // Record a claim frozen at state level, then remove the frozen marker from another claim
      // to represent a claim made before snapshots existed.
      await put({ ...old, city: 'Unknown place' });
      for (const [n, p] of [[claimed, pro], [legacy, legacyPro]]) {
        const current = ok(await c.call('GET', '/v1/veripro/confidentiality', p)).current;
        ok(await c.call('POST', '/v1/veripro/confidentiality', p, {
          agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
        }));
        ok(await c.accept(n, p));
        assert.deepEqual((await c.portalStore.getNeed(n.id)).claimedArea, TEXAS);
      }
      await put(old);

      for (const who of [null, await c.pro()]) {
        for (const { route, view } of await readAll(open.id, who)) assert.deepEqual(view.area, AUSTIN, route);
        for (const { route, view } of await readAll(claimed.id, who)) assert.deepEqual(view.area, TEXAS, route);
      }
      assert.deepEqual((await c.portalStore.getNeed(claimed.id)).claimedArea, TEXAS);

      if (c.pool) {
        await c.pool.query('UPDATE charity_needs SET claimed_area = NULL WHERE id = $1', [legacy.id]);
        const { runMigrations } = require('../src/migrate');
        await runMigrations({ pool: c.pool, log() {} });
        assert.deepEqual((await c.portalStore.getNeed(legacy.id)).claimedArea, TEXAS);
        for (const { route, view } of await readAll(legacy.id)) assert.deepEqual(view.area, TEXAS, route);
      }

      const saved = await saveBio(charity, { about: 'Updated page' });
      assert.deepEqual(saved.bio.coarseArea, AUSTIN);
      for (const { route, view } of await readAll(claimed.id)) assert.deepEqual(view.area, TEXAS, route);

      ok(await c.call('POST', '/v1/veripro/jobs/' + claimed.id + '/release-claim', pro, {}));
      assert.equal((await c.portalStore.getNeed(claimed.id)).claimedArea || null, null);
      for (const { route, view } of await readAll(claimed.id)) assert.deepEqual(view.area, AUSTIN, route);

      // An unknown city still falls back to the state.
      await put({ ...old, city: 'Unknown place' });
      for (const { route, view } of await readAll(open.id)) assert.deepEqual(view.area, TEXAS, route);
    });

    it('freezes the area immediately for preassigned vendors and native job bindings', async () => {
      const charity = await c.charity({ protectedCharity: true });
      await saveBio(charity, { postalCode: '78701' });
      const pro = await c.pro();
      const poster = await c.pro({ role: 'client', name: 'Native Poster' });
      const vendor = { vendorName: 'Assigned Plumbing', vendorAddress: pro.address };

      const preassigned = await c.need(charity, { ...vendor, postalCode: '78758' });
      assert.deepEqual((await c.portalStore.getNeed(preassigned.id)).claimedArea, AUSTIN);

      const edited = await c.need(charity, { postalCode: '78758' });
      assert.equal((await c.portalStore.getNeed(edited.id)).claimedArea || null, null);
      ok(await c.call('POST', '/v1/charity/needs/' + edited.id, charity, c.body({ ...vendor, postalCode: '78758' })));
      assert.deepEqual((await c.portalStore.getNeed(edited.id)).claimedArea, AUSTIN);

      const protectedBio = structuredClone(c.applicationStore.rows.get(charity.appId).public_bio);
      const put = async (bio) => {
        c.applicationStore.rows.get(charity.appId).public_bio = structuredClone(bio);
        if (c.pool) await c.pool.query('UPDATE applications SET public_bio = $2::jsonb WHERE id = $1',
          [charity.appId, JSON.stringify(bio)]);
      };
      // A native job posted before the charity became protected has no snapshot until acceptance.
      await put({ ...protectedBio, areaOnly: false });
      const native = await c.need(charity, { vendorName: 'Open', vendorAddress: poster.address, postalCode: '78758' });
      await c.veriproStore.createJob({
        needId: native.id, posterMemberId: poster.id, acceptedProId: null,
        sourceWing: 'veripro', tradeCategory: 'plumbing', jobTitle: 'Repair pipe',
        jurisdiction: 'TX', scopeSummary: 'Repair the pipe', amountUsd: 100, jobStatus: 'open',
      });
      await put(protectedBio);
      assert.equal((await c.portalStore.getNeed(native.id)).claimedArea || null, null);

      const current = ok(await c.call('GET', '/v1/veripro/confidentiality', pro)).current;
      ok(await c.call('POST', '/v1/veripro/confidentiality', pro, {
        agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
      }));
      ok(await c.accept(native, pro));
      const bound = await c.portalStore.getNeed(native.id);
      assert.equal(bound.vendorAddress, pro.address);
      assert.deepEqual(bound.claimedArea, AUSTIN);

      // Change the stored bio directly so only the snapshots taken at binding can preserve the area.
      await put({ ...protectedBio, city: 'Houston', coarseArea: { kind: 'place', name: 'Houston', state: 'TX' } });
      for (const n of [preassigned, edited, native]) {
        assert.deepEqual((await c.portalStore.getNeed(n.id)).claimedArea, AUSTIN);
        for (const route of ['/v1/public/needs', '/v1/donor/needs']) {
          const row = ok(await c.call('GET', route)).needs.find((item) => item.id === n.id);
          assert.ok(row, route);
          assert.deepEqual(row.area, AUSTIN, route);
        }
      }
    });

    it('derives the same coarse area for existing protected charities that saved only city and state', async () => {
      const charity = await c.charity({ protectedCharity: true });
      await saveBio(charity, { city: 'Austin', region: 'Texas' });
      const a = await c.need(charity, { postalCode: '78702' });
      const b = await c.need(charity, { postalCode: '77002' });
      for (const n of [a, b]) {
        for (const { route, view } of await readAll(n.id)) assert.deepEqual(view.area, AUSTIN, route);
      }
    });
    it('uses the ZIP prefix when the ZIP is missing from Census data', async () => {
      const cases = [
        { postalCode: '78755', city: 'Unknown place', region: 'TX', area: { kind: 'place', name: 'Austin', state: 'TX' } },
        { postalCode: '36499', city: 'Unknown place', region: 'AL', area: { kind: 'county', name: 'Monroe', state: 'AL' } },
        { postalCode: '00000', city: 'Unknown place', region: 'TX', area: { kind: 'state', name: 'Texas', state: 'TX' } },
      ];
      for (const item of cases) {
        const charity = await c.charity({ protectedCharity: true });
        await saveBio(charity, { postalCode: item.postalCode, city: item.city, region: item.region });
        const one = await c.need(charity, { postalCode: '75201' });
        const two = await c.need(charity, { postalCode: '77002' });
        await saveBio(charity, { city: item.city, region: item.region, about: 'Updated page' });
        for (const n of [one, two, one]) {
          for (const { route, view } of await readAll(n.id)) {
            assert.deepEqual(view.area, item.area, route + ' ' + item.postalCode);
            assert.equal(Object.hasOwn(view, 'postalCode'), false, route);
          }
        }
      }
    });

  });
}
