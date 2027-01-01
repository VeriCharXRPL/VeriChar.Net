'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');
const { createMemoryCareStore } = require('../src/careStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { purgeExpiredConfidentiality, scheduleConfidentialityPurge } = require('../src/veriproDeletion');

const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

it('memory deletion retains jobs and claims tied to care vouchers', async () => {
  const c = await matchedJobsFixture();
  try {
    const careStore = createMemoryCareStore();
    const base = await c.start({
      careStore, donorStore: createMemoryDonorStore(), deliveryStore: createMemoryDeliveryStore(),
    });
    const call = (method, path, who, body) => c.call(method, path, who, body, base);
    const poster = await c.pro({ role: 'client' });
    const pro = await c.pro();
    const current = await call('GET', '/v1/veripro/confidentiality', pro);
    assert.equal(current.status, 200, current.text);
    const agreement = await call('POST', '/v1/veripro/confidentiality', pro, {
      agreed: true, version: current.body.current.version,
      textSha256: current.body.current.textSha256, platform: 'web',
    });
    assert.equal(agreement.status, 200, agreement.text);

    const post = async () => {
      const r = await call('POST', '/v1/veripro/jobs', poster, {
        posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Care job',
        jurisdiction: 'Texas', scopeSummary: 'Care details', amountUsd: 80,
        unitPriceXrp: 5, quantity: 1, postalCode: '73301',
        listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
      });
      assert.equal(r.status, 201, r.text);
      return r.body.job.needId;
    };
    const retained = await post();
    const ordinary = await post();
    const accepted = await c.accept({ id: retained }, pro, base);
    assert.equal(accepted.status, 200, accepted.text);
    await careStore.createBlock({
      needId: retained, clinicianId: randomUUID(), serviceCategory: 'vision_screening_exam',
      serviceState: 'TX', voucherCount: 1, capUsdCentsPerVoucher: 1000,
    }, []);

    assert.equal(await c.veriproStore.deleteMember(pro.id), true);
    let need = await c.portalStore.getNeed(retained);
    assert.equal(need.vendorAddress, pro.address);
    assert.equal(need.vendorName, 'Deleted');

    assert.equal(await c.veriproStore.deleteMember(poster.id), true);
    need = await c.portalStore.getNeed(retained);
    assert.equal(need.status, 'open');
    assert.ok(need.destinationTag);
    assert.equal((await c.veriproStore.getJob(retained)).jobTitle, 'Care job');
    assert.equal((await c.veriproStore.getJob(retained)).posterMemberId, poster.id);
    assert.equal((await c.portalStore.getNeed(ordinary)).status, 'withdrawn');
  } finally {
    await c.close();
  }
});

it('Postgres purge skips when another session holds the purge lock', { skip: !url }, async () => {
  const c = await matchedJobsFixture({ pgUrl: url });
  let holder;
  try {
    const pro = await c.pro();
    await c.pool.query(
      "INSERT INTO pro_confidentiality_acceptances (member_id, account, version, text_sha256, accepted_text, accepted_at, platform) "
      + "VALUES ($1,$2,'1',repeat('a',64),'text',NOW(),'web')", [pro.id, pro.address]);
    await c.veriproStore.deleteMember(pro.id);
    holder = await c.pool.connect();
    await holder.query('BEGIN');
    await holder.query('ALTER TABLE pro_confidentiality_acceptances DISABLE TRIGGER pro_confidentiality_acceptances_write_once');
    await holder.query("UPDATE pro_confidentiality_acceptances SET scrubbed_at = NOW() - INTERVAL '8 years'");
    await holder.query('COMMIT');
    await holder.query('ALTER TABLE pro_confidentiality_acceptances ENABLE TRIGGER pro_confidentiality_acceptances_write_once');

    const lock = "hashtextextended('veripro_confidentiality_purge:' || COALESCE(current_schema(), ''), 0)";
    await holder.query('SELECT pg_advisory_lock(' + lock + ')');
    assert.equal(await purgeExpiredConfidentiality(c.pool), 0);
    assert.equal((await holder.query('SELECT count(*)::int AS n FROM pro_confidentiality_acceptances')).rows[0].n, 1);

    await holder.query('SELECT pg_advisory_unlock(' + lock + ')');
    holder.release();
    holder = null;

    const { Pool } = require('pg');
    const schema = (await c.pool.query('SELECT current_schema() AS name')).rows[0].name;
    const single = new Pool({ connectionString: url, max: 1, options: '-c search_path=' + schema + ',public' });
    try {
      assert.equal(await purgeExpiredConfidentiality(single), 1);
      const other = await c.pool.connect();
      try {
        const acquired = await other.query('SELECT pg_try_advisory_lock(' + lock + ') AS locked');
        assert.equal(acquired.rows[0].locked, true);
        await other.query('SELECT pg_advisory_unlock(' + lock + ')');
      } finally { other.release(); }
    } finally {
      await single.end();
    }
  } finally {
    if (holder) {
      await holder.query('ROLLBACK').catch(() => {});
      await holder.query('SELECT pg_advisory_unlock_all()').catch(() => {});
      holder.release();
    }
    await c.close();
  }
});

it('purge failure logs use the error class when there is no code', async () => {
  const original = global.setInterval;
  let callback;
  global.setInterval = (fn) => { callback = fn; return { unref() {} }; };
  const logs = [];
  try {
    scheduleConfidentialityPurge(async () => { throw new TypeError('private details'); }, { log: (line) => logs.push(line) });
  } finally {
    global.setInterval = original;
  }
  await callback();
  assert.deepEqual(logs, ['Confidentiality fingerprint purge failed: TypeError']);
});
