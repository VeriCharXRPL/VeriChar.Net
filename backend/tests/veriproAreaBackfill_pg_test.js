'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const pgUrl = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const hex = (n) => randomBytes(n).toString('hex').toUpperCase();
const address = () => xrpl.Wallet.generate().classicAddress;

it('migration 044 backfills only active claims and preserves care-voucher text', { skip: !pgUrl && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, async () => {
  const c = await matchedJobsFixture({ pgUrl });
  const q = (sql, args) => c.pool.query(sql, args);
  try {
    const charity = await c.charity({ protectedCharity: true });
    const pro = await c.pro();
    const TEXAS = { kind: 'state', name: 'Texas', state: 'TX' };
    const make = async () => (await c.need(charity, { vendorName: 'Assigned vendor', vendorAddress: pro.address })).id;

    const care = await make();
    const active = await make();
    const funded = await make();
    const withdrawn = await make();
    const expired = await make();
    const released = await make();
    const escrowReleased = await make();
    const escrowRefunded = await make();
    const alreadyFrozen = await make();

    const accountId = randomUUID();
    const clinicianId = randomUUID();
    await q('INSERT INTO account_security (account_id, role, address) VALUES ($1, $2, $3)', [accountId, 'vendor', address()]);
    const careLib = require('../src/careVouchers');
    let npi;
    for (let d = 0; d <= 9; d++) if (careLib.npiLuhnOk('128435679' + d)) npi = '128435679' + d;
    await q(
      "INSERT INTO clinician_profiles (id, account_id, payee_address, npi, npi_type, display_name, legal_name_enc, practice_state, taxonomy_codes, related_party_attested_at, no_double_billing_attested_at) "
      + "VALUES ($1,$2,$3,$4,'NPI-1','Harbor Kids Dental',$5,'TX',ARRAY['208000000X'],NOW(),NOW())",
      [clinicianId, accountId, address(), npi, JSON.stringify({ v: 1, iv: 'a', ct: 'b', tag: 'c' })]);
    await q(
      "INSERT INTO care_voucher_blocks (need_id, clinician_id, service_category, service_state, voucher_count, cap_usd_cents_per_voucher, created_week) "
      + "VALUES ($1,$2,'pediatric_dental_exam','TX',1,5000,'2026-12-07')",
      [care, clinicianId]);

    await q("UPDATE applications SET public_bio = $2::jsonb WHERE id = $1",
      [charity.appId, JSON.stringify({ areaOnly: true, city: 'Austin', region: 'TX', country: 'US', coarseArea: TEXAS })]);
    await q("UPDATE charity_needs SET status = 'withdrawn', withdrawn_at = NOW() WHERE id = $1", [withdrawn]);
    await q("UPDATE charity_needs SET listing_expires_at = NOW() - INTERVAL '1 day' WHERE id = $1", [expired]);
    await q("UPDATE charity_needs SET vendor_name = NULL, vendor_address = NULL, claimed_by_member_id = NULL, claimed_at = NULL WHERE id = $1", [released]);

    let seq = 0;
    const escrow = async (needId, status) => {
      const id = randomUUID();
      await q(
        'INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, amount_drops, cancel_after, create_tx_hash, status) '
        + "VALUES ($1,$2,$3,$4,$5,$6,'1000000',900000000,$7,$8)",
        [id, needId, address(), ++seq, 'A0258020' + hex(32) + '810120', pro.address, hex(32), status]);
      return id;
    };
    await escrow(funded, 'funded');
    await escrow(escrowReleased, 'released');
    await escrow(escrowRefunded, 'refunded');

    await q('UPDATE charity_needs SET claimed_area = NULL');
    const AUSTIN = { kind: 'place', name: 'Austin', state: 'TX' };
    await q('UPDATE charity_needs SET claimed_area = $2::jsonb WHERE id = $1', [alreadyFrozen, JSON.stringify(AUSTIN)]);

    const reset = await c.pool.connect();
    try {
      await reset.query('BEGIN');
      await reset.query('ALTER TABLE charity_needs DISABLE TRIGGER charity_needs_care_template');
      await reset.query("UPDATE charity_needs SET item = 'Legacy  care item', description = 'Legacy care description, unchanged.' WHERE id = $1", [care]);
      await reset.query('ALTER TABLE charity_needs ENABLE TRIGGER charity_needs_care_template');
      await reset.query('COMMIT');
    } finally { reset.release(); }

    const sql = fs.readFileSync(path.join(__dirname, '../migrations/044_charity_need_trade_and_postal_code.sql'), 'utf8');
    const snapshot = async () => (await q('SELECT id, item, description, claimed_area, xmin::text AS version FROM charity_needs ORDER BY id')).rows;
    await q(sql);
    const rows = new Map((await snapshot()).map((r) => [r.id, r]));
    assert.equal(rows.get(care).item, 'Legacy  care item');
    assert.equal(rows.get(care).description, 'Legacy care description, unchanged.');
    for (const id of [care, active, funded]) assert.deepEqual(rows.get(id).claimed_area, TEXAS);
    for (const id of [withdrawn, expired, released, escrowReleased, escrowRefunded]) {
      assert.equal(rows.get(id).claimed_area, null);
    }
    assert.deepEqual(rows.get(alreadyFrozen).claimed_area, AUSTIN);

    const beforeRerun = await snapshot();
    await q(sql);
    assert.deepEqual(await snapshot(), beforeRerun);

    const trigger = await q("SELECT tgenabled FROM pg_trigger WHERE tgrelid = 'charity_needs'::regclass AND tgname = 'charity_needs_care_template'");
    assert.equal(trigger.rows[0].tgenabled, 'O');
    await q("UPDATE charity_needs SET item = 'Changed care item' WHERE id = $1", [care]);
    assert.equal((await q('SELECT item FROM charity_needs WHERE id = $1', [care])).rows[0].item, 'Care voucher: pediatric dental exam');
    await assert.rejects(q('UPDATE charity_needs SET quantity = quantity + 1 WHERE id = $1', [care]), /care_block_immutable/);
  } finally {
    await c.close();
  }
});
