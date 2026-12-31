'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID, randomBytes } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgDonorStore } = require('../src/donorStore');
const { createPgVeriProStore } = require('../src/veriproStore');

const PG_URL = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
if (PG_URL) {
  describe('Postgres open charity needs review regressions', () => {
    const { Pool } = require('pg');
    let pool;
    let store;
    let donors;
    const appId = randomUUID();
    const charity = xrpl.Wallet.generate().classicAddress;
    const one = { name: 'First Pro', address: xrpl.Wallet.generate().classicAddress, id: 'pg-one-' + randomUUID() };
    const two = { name: 'Second Pro', address: xrpl.Wallet.generate().classicAddress, id: 'pg-two-' + randomUUID() };
    const actor = { account: charity, method: 'wallet' };
    const hex = (n) => randomBytes(n).toString('hex').toUpperCase();

    before(async () => {
      const { runMigrations } = require('../src/migrate');
      pool = new Pool({ connectionString: PG_URL });
      await runMigrations({ pool, log() {} });
      store = createPgCharityPortalStore({ pool });
      donors = createPgDonorStore({ pool });
      await pool.query(
        'INSERT INTO applications (id, kind, status, public_listing, public_name, xrpl_account, private_data, private_nonce, private_auth_tag, public_bio) ' +
        "VALUES ($1, 'charity', 'verified', TRUE, 'Private PG Charity', $2, 'd', 'n', 't', $3::jsonb)",
        [appId, charity, JSON.stringify({ areaOnly: true, city: 'Austin', region: 'TX', postalCode: '78701', internalNote: 'hidden' })]);
    });

    after(async () => {
      if (!pool) return;
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        // Remove only this test's records; replica mode bypasses write-once triggers during test cleanup.
        await client.query("SET LOCAL session_replication_role = replica");
        for (const table of ['donor_gift_requests', 'need_release_keys', 'charity_need_escrows', 'charity_need_events', 'veripro_jobs']) {
          await client.query('DELETE FROM ' + table + ' WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = $1)', [appId]);
        }
        await client.query('DELETE FROM charity_needs WHERE application_id = $1', [appId]);
        await client.query('DELETE FROM veripro_members WHERE id = ANY($1::text[])', [[one.id, two.id]]);
        await client.query('DELETE FROM applications WHERE id = $1', [appId]);
        await client.query('COMMIT');
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally {
        client.release();
        await pool.end();
      }
    });

    const create = () => store.createNeed({
      id: randomUUID(), applicationId: appId, item: 'PG coats', quantity: 1,
      unitPriceDrops: '1000000', totalDrops: '1000000', amountUsdCents: 10000, currency: 'XRP',
      vendorName: null, vendorAddress: null, description: 'PG test need',
      listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 30,
    }, actor, { nowMs: Date.now() });
    const claim = (id, p = one) => store.claimNeed(id,
      { vendorName: p.name, vendorAddress: p.address, claimedByMemberId: p.id },
      { account: p.address, method: 'wallet' }, Date.now());
    const gift = (n, destination) => {
      const condition = 'A0258020' + hex(32) + '810120';
      return {
      id: randomUUID(), needId: n.id, condition,
      destination, destinationTag: n.destinationTag, amountDrops: '1000000',
      cancelAfter: Math.floor(Date.now() / 1000) - 946684800 + 86400,
      method: 'manual', sealedEnvelope: { v: 1, condition }, oracleShares: [{ role: 'vendor' }, { role: 'charity' }],
      expiresAt: Date.now() + 600_000,
      };
    };
    const key = async (id, p) => {
      await pool.query(
        "INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, attestation, signer_public_key, signature) VALUES ($1, 'vendor', $2, $3::jsonb, $4, 'wallet_signature', '02' || repeat('AB',32), repeat('CD',32))",
        [id, randomBytes(32).toString('hex'), JSON.stringify({ kty: 'EC' }), p]);
    };

    it('rejects payee changes and preserves a claimed payee during concurrent edits', async () => {
      const n = await create();
      const edit = { ...n, description: 'Concurrent edit', vendorName: null, vendorAddress: null };
      const [edited, claimed] = await Promise.all([store.updateNeed(n.id, appId, edit, actor, Date.now()), claim(n.id)]);
      assert.equal(edited.conflict, undefined, JSON.stringify(edited));
      assert.equal(claimed.conflict, undefined, JSON.stringify(claimed));
      let current = await store.getNeed(n.id);
      assert.equal(current.vendorAddress, one.address);
      assert.equal(current.vendorName, one.name);
      assert.equal(current.description, 'Concurrent edit');

      const refused = await store.updateNeed(n.id, appId, { ...current, vendorName: two.name, vendorAddress: two.address }, actor, Date.now());
      assert.equal(refused.conflict, 'need_already_claimed');
      const renamed = await store.updateNeed(n.id, appId, { ...current, vendorName: 'Other name' }, actor, Date.now());
      assert.equal(renamed.conflict, 'need_already_claimed');
      current = await store.getNeed(n.id);
      assert.equal(current.vendorAddress, one.address);

      const funded = await create();
      await pool.query(
        'INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, amount_drops, cancel_after, create_tx_hash) ' +
        "VALUES ($1,$2,$3,1,$4,$5,'1000000',900000000,$6)",
        [randomUUID(), funded.id, xrpl.Wallet.generate().classicAddress, 'A0258020' + hex(32) + '810120', one.address, hex(32)]);
      const paid = await store.updateNeed(funded.id, appId, { ...funded, vendorName: two.name, vendorAddress: two.address }, actor, Date.now());
      assert.equal(paid.conflict, 'need_reserved');
      assert.equal((await store.getNeed(funded.id)).vendorAddress, null);
    });

    it('returns sanitized charity bio fields in public need listings', async () => {
      const n = await create();
      const rows = await store.listPublicNeeds({ nowMs: Date.now(), charityId: appId });
      const row = rows.find((r) => r.id === n.id);
      assert.deepEqual(row.charity.bio, { city: 'Austin', region: 'TX', postalCode: '', country: '', areaOnly: true, coarseArea: { kind: 'place', name: 'Austin', state: 'TX' } });
    });

    it('releases unfunded claims atomically, retires the old vendor key, and blocks release after funding', async () => {
      const n = await create();
      await claim(n.id);
      await pool.query(
        "INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, attestation) VALUES ($1, 'charity', $2, $3::jsonb, $4, 'charity_wallet_session')",
        [n.id, randomBytes(32).toString('hex'), JSON.stringify({ kty: 'EC' }), charity]);
      await key(n.id, one.address);
      await assert.rejects(pool.query("DELETE FROM need_release_keys WHERE need_id = $1 AND role = 'vendor'", [n.id]), /cannot be changed or removed/);

      const denied = await store.releaseClaim(n.id, { memberId: two.id }, actor, Date.now());
      assert.equal(denied.forbidden, true);
      const released = await store.releaseClaim(n.id, { memberId: one.id }, { account: one.address, method: 'wallet' }, Date.now());
      assert.equal(released.conflict, undefined, JSON.stringify(released));
      assert.equal(released.status, 'open');
      for (const field of ['vendorName', 'vendorAddress', 'claimedByMemberId', 'claimedAt']) assert.equal(released[field], null);
      const keys = await donors.getReleaseKeys(n.id);
      assert.equal(keys.vendor, null);
      assert.ok(keys.charity);

      const stale = await donors.startRequest(gift(n, one.address));
      assert.equal(stale.conflict, 'need_not_claimed');

      await claim(n.id, two);
      const second = await store.releaseClaim(n.id, { applicationId: appId }, actor, Date.now());
      assert.equal(second.vendorAddress, null);

      await claim(n.id, two);
      const mismatch = await donors.startRequest(gift(n, one.address));
      assert.equal(mismatch.conflict, 'vendor_wallet_mismatch');
      const started = await donors.startRequest(gift(n, two.address));
      assert.equal(started.conflict, undefined, JSON.stringify(started));
      const blocked = await store.releaseClaim(n.id, { applicationId: appId }, actor, Date.now());
      assert.equal(blocked.conflict, 'need_reserved');
      assert.equal((await store.getNeed(n.id)).vendorAddress, two.address);
      const events = await pool.query("SELECT count(*)::int AS n FROM charity_need_events WHERE need_id = $1 AND action = 'claim_released'", [n.id]);
      assert.equal(events.rows[0].n, 2);
    });

    it('serializes gift requests and releases so only one can succeed', async () => {
      for (let i = 0; i < 4; i++) {
        const n = await create();
        await claim(n.id, two);
        const [released, started] = await Promise.all([
          store.releaseClaim(n.id, { memberId: two.id }, actor, Date.now()),
          donors.startRequest(gift(n, two.address)),
        ]);
        const releaseWon = Boolean(released && !released.conflict);
        const giftWon = Boolean(started && !started.conflict);
        assert.notEqual(releaseWon, giftWon, JSON.stringify({ released, started }));
        const current = await store.getNeed(n.id);
        if (giftWon) assert.equal(current.vendorAddress, two.address);
        else assert.equal(current.vendorAddress, null);
      }
    });

    it('enforces 25 concurrent active claims per professional for charity and native jobs', async () => {
      const p = { ...two, id: 'pg-cap-' + randomUUID() };
      const ids = [];
      for (let i = 0; i < 28; i++) ids.push((await create()).id);
      const results = await Promise.all(ids.slice(0, 27).map((id) => claim(id, p)));
      assert.equal(results.filter((r) => !r.conflict).length, 25);
      assert.deepEqual(results.filter((r) => r.conflict).map((r) => r.conflict), ['claim_limit_reached', 'claim_limit_reached']);

      for (const member of [one, two]) {
        await pool.query(
          "INSERT INTO veripro_members (id, member_role, organization_name, trade_category, jurisdiction, xrpl_address, status, public_record_source, public_record_match, public_record_id, contact_email) " +
          "VALUES ($1,'professional','Native member','electrical','TX',$2,'verified','state_business_registry','matched',$1,'test@example.org')",
          [member.id, member.address]);
      }
      // Use the same second member for native acceptance after filling that member's active claims.
      const active = Number((await pool.query("SELECT count(*) FROM charity_needs WHERE claimed_by_member_id = $1 AND status = 'open' AND id NOT IN (SELECT need_id FROM charity_need_escrows)", [two.id])).rows[0].count);
      const fill = [];
      for (let i = active; i < 25; i++) {
        const n = await create();
        await claim(n.id, two);
        fill.push(n.id);
      }
      const nativeNeed = ids[27];
      await pool.query(
        "INSERT INTO veripro_jobs (need_id, poster_member_id, trade_category, job_title, jurisdiction, scope_summary, amount_usd, created_at, updated_at) " +
        "VALUES ($1,$2,'electrical','Panel','TX','Replace panel',100,NOW(),NOW())", [nativeNeed, one.id]);
      const vp = createPgVeriProStore({ pool });
      const refused = await vp.acceptJob(nativeNeed, two.id, Date.now());
      assert.equal(refused.conflict, 'claim_limit_reached');
      const released = await store.releaseClaim(fill[0], { memberId: two.id }, actor, Date.now());
      assert.equal(released.conflict, undefined);
      const accepted = await vp.acceptJob(nativeNeed, two.id, Date.now());
      assert.equal(accepted.acceptedProId, two.id, JSON.stringify(accepted));
    });

    it('reruns the vendor nullability migration without blocking readers and still applies it to legacy columns', async () => {
      const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '042_open_charity_needs.sql'), 'utf8');
      const initial = sql.slice(0, sql.indexOf('ALTER TABLE charity_needs ADD COLUMN'));
      const reader = await pool.connect();
      const runner = await pool.connect();
      try {
        await reader.query('BEGIN');
        await reader.query('LOCK TABLE charity_needs IN ACCESS SHARE MODE');
        await runner.query('BEGIN');
        await runner.query("SET LOCAL lock_timeout = '300ms'");
        await runner.query(initial);
        await runner.query('COMMIT');
        await reader.query('ROLLBACK');

        // A legacy table becomes nullable on its first migration.
        await runner.query('BEGIN');
        await runner.query('CREATE SCHEMA review_migration_test');
        await runner.query('CREATE TABLE review_migration_test.charity_needs (vendor_name TEXT NOT NULL, vendor_address TEXT NOT NULL)');
        await runner.query('SET LOCAL search_path = review_migration_test');
        await runner.query(initial);
        const { rows } = await runner.query(
          "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = 'review_migration_test.charity_needs'::regclass AND attname IN ('vendor_name','vendor_address') ORDER BY attname");
        assert.deepEqual(rows.map((r) => r.attnotnull), [false, false]);
        await runner.query('ROLLBACK');
      } finally {
        await reader.query('ROLLBACK').catch(() => {});
        await runner.query('ROLLBACK').catch(() => {});
        reader.release();
        runner.release();
      }
    });

    it('binds a native VeriPro job to its accepting professional without restoring stale edits', async () => {
      const n = await create();
      await pool.query('UPDATE charity_needs SET vendor_name = $2, vendor_address = $3 WHERE id = $1', [n.id, 'Poster', one.address]);
      await pool.query(
        "INSERT INTO veripro_jobs (need_id, poster_member_id, accepted_pro_id, job_status, trade_category, job_title, jurisdiction, scope_summary, amount_usd, created_at, updated_at) " +
        "VALUES ($1,$2,$3,'accepted','electrical','Panel','TX','Replace panel',100,NOW(),NOW())", [n.id, one.id, two.id]);
      // Native acceptance itself enforces the cap; binding verifies the accepted job.
      await pool.query("UPDATE charity_needs SET description = 'Newer edit' WHERE id = $1", [n.id]);
      const bound = await store.updateNeed(n.id, appId, { ...n, vendorName: two.name, vendorAddress: two.address }, actor, Date.now(),
        { statuses: ['open'], bindVeriProMember: two.id });
      assert.equal(bound.vendorAddress, two.address, JSON.stringify(bound));
      assert.equal(bound.description, 'Newer edit');
      const again = await store.updateNeed(n.id, appId, { vendorName: one.name, vendorAddress: one.address }, actor, Date.now(),
        { statuses: ['open'], bindVeriProMember: one.id });
      assert.equal(again.conflict, 'need_already_claimed');
    });
  });
}
