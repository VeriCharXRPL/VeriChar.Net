'use strict';
const { seedPgMembers, seedMemoryMember } = require('./helpers/seedVeriproMembers');

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { fixture } = require('./helpers/mobileBackendFixture');
const earnings = require('../src/earningsExport');

function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i += 1; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\r' && text[i + 1] === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; i += 1; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

function record(o = {}) {
  const needId = o.needId || randomUUID();
  return earnings.earningsRecord({
    id: o.id || randomUUID(), needId, status: o.status || 'released',
    closedAt: Object.hasOwn(o, 'closedAt') ? o.closedAt : '2026-05-01T00:00:00.000Z',
    amountDrops: o.amountDrops || '1000001',
    amountUsdCents: o.giftUsd ?? null,
  }, { id: needId, item: 'Blankets', quantity: 1, unitPriceDrops: '1000001', totalDrops: '1000001', amountUsdCents: Object.hasOwn(o, 'usd') ? o.usd : 25000 });
}

describe('reusable earnings and CSV helpers', () => {
  it('counts each need invoice once and never invents per-gift USD', () => {
    const needId = randomUUID();
    const rows = [
      record({ needId, amountDrops: '1000001' }),
      record({ needId, amountDrops: '2000002' }),
      record({ usd: null, amountDrops: '3' }),
      record({ status: 'refunded' }),
      record({ status: 'funded' }),
      record({ status: 'disputed' }),
      record({ status: 'cancelled' }),
      record({ closedAt: null }),
    ];
    rows.push(rows[0]);
    const page = earnings.buildEarningsPage(rows, { year: 2026, all: true });
    assert.equal(page.totals.count, 3);
    assert.equal(page.totals.needCount, 2);
    assert.equal(page.totals.amountDrops, '3000006');
    assert.equal(page.totals.amountXrp, '3.000006');
    assert.equal(page.totals.invoiceUsdCents, 25000);
    assert.equal(page.totals.invoiceUsd, '250.00');
    assert.equal(page.totals.giftUsdCents, null);
    assert.equal(page.totals.usdUnavailableCount, 3);
    assert.equal(page.totals.invoiceUsdUnavailableNeedCount, 1);
    assert.equal(page.missingClosedAtCount, 1);

    const csv = parseCsv(earnings.earningsCsv(earnings.earningsResponse(page, { year: 2026, vendorAddress: 'vendor' })));
    const header = csv[0];
    const counted = header.indexOf('invoice_usd_cents_counted');
    const orderSum = csv.slice(1).filter((r) => r[0] === 'order').reduce((sum, r) => sum + Number(r[counted] || 0), 0);
    assert.equal(orderSum, 25000);

    const withGift = earnings.buildEarningsPage([record({ giftUsd: 1234 })], { year: 2026 });
    assert.equal(withGift.totals.giftUsdCents, 1234);
    assert.equal(withGift.totals.usdUnavailableCount, 0);
  });

  it('neutralizes spreadsheet formulas and applies RFC 4180 quoting', () => {
    for (const value of ['=1+1', '+1', '-1', '@SUM(A1)', '\tcmd', '\rcmd', '\ncmd', '  =1']) {
      const out = earnings.csvCell(value);
      assert.ok(out.startsWith("'") || out.startsWith("\"'"), JSON.stringify(value) + ' -> ' + JSON.stringify(out));
    }
    assert.equal(earnings.csvCell('a,"b"\nc'), '"a,""b""\nc"');
    assert.equal(earnings.csvCell('plain'), 'plain');
    assert.equal(earnings.csvCell(null), '');
  });
});

function suite(label, postgres = false, skip = false) {
describe('vendor earnings API and stores (' + label + ')', { skip }, () => {
  async function setup(t) {
    const f = await fixture(t, { postgres });
    f.app = await f.addCharity();
    f.v = await f.account('vendor');
    return f;
  }

  it('requires a full vendor account session and rejects VeriPro wallet sessions', async (t) => {
    const f = await setup(t);
    for (const path of ['/v1/vendor/earnings', '/v1/vendor/earnings.csv']) {
      assert.equal((await f.call('GET', path)).status, 403);
      for (const role of ['charity', 'enterprise', 'donor', 'clinician']) {
        const s = await f.account(role, f.vendor.classicAddress);
        const r = await f.call('GET', path, { account: s.token });
        assert.equal(r.status, 403, r.text);
        assert.equal(r.body.error, 'account_mismatch');
      }
      for (const flags of [{ passcodeOk: false }, { secondFactorOk: false }, { passcodeOk: false, secondFactorOk: false }]) {
        const s = await f.account('vendor', f.vendor.classicAddress, flags);
        assert.equal((await f.call('GET', path, { account: s.token })).status, 403);
      }
      const pro = await f.walletSession(f.app, f.vendor.classicAddress);
      for (const auth of [{ bearer: pro }, { account: pro }, { bearer: pro, account: f.v.token }, { account: f.v.token, headers: { 'x-charity-session': pro } }]) {
        const r = await f.call('GET', path, auth);
        assert.equal(r.status, 401, r.text);
      }
      assert.equal((await f.call('GET', path, { bearer: f.v.token })).status, 403);
      assert.equal((await f.call('POST', path, { account: f.v.token })).status, 405);
    }
    await f.accounts.revokeSession(f.v.hash, f.clock);
    assert.equal((await f.call('GET', '/v1/vendor/earnings', { account: f.v.token })).status, 403);
  });

  it('includes only released escrows for this vendor, filtered by UTC settlement year', async (t) => {
    const f = await setup(t);
    const first = await f.addEscrow(f.app, { closedAt: '2026-01-01T00:00:00.000Z', amountDrops: '1000001', usd: 12001 });
    const last = await f.addEscrow(f.app, { closedAt: '2026-12-31T23:59:59.999Z', amountDrops: '2000002', usd: null });
    const previous = await f.addEscrow(f.app, { closedAt: '2025-12-31T23:59:59.999Z', usd: 90000 });
    const next = await f.addEscrow(f.app, { closedAt: '2027-01-01T00:00:00.000Z', usd: 80000 });
    await f.addEscrow(f.app, { status: 'refunded' });
    await f.addEscrow(f.app, { status: 'funded' });
    if (!postgres) {
      await f.addEscrow(f.app, { status: 'disputed' });
      await f.addEscrow(f.app, { status: 'cancelled' });
      await f.addEscrow(f.app, { status: 'pending' });
    }
    await f.addEscrow(f.app, { destination: xrpl.Wallet.generate().classicAddress });

    const r = await f.call('GET', '/v1/vendor/earnings?year=2026&taxYear=2026&timeZone=UTC', { account: f.v.token });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.body.network, 'testnet');
    assert.equal(r.body.year, 2026);
    assert.equal(r.body.taxYear, 2026);
    assert.equal(r.body.timeZone, 'UTC');
    assert.deepEqual(r.body.orders.map((o) => o.id), [last.id, first.id]);
    assert.equal(r.body.hasMore, false);
    assert.equal(r.body.nextCursor, null);
    assert.deepEqual(r.body.filter, {
      year: 2026, timeZone: 'UTC', from: '2026-01-01T00:00:00.000Z', to: '2027-01-01T00:00:00.000Z', dateField: 'closedAt',
    });
    assert.equal(r.body.totals.count, 2);
    assert.equal(r.body.totals.amountDrops, '3000003');
    assert.equal(r.body.totals.amountXrp, '3.000003');
    assert.equal(r.body.totals.invoiceUsdCents, 12001);
    assert.equal(r.body.totals.invoiceUsd, '120.01');
    assert.equal(r.body.totals.usdUnavailableCount, 2);
    assert.equal(r.body.totals.invoiceUsdUnavailableNeedCount, 1);
    const o = r.body.orders[1];
    assert.equal(o.closedAt, '2026-01-01T00:00:00.000Z');
    assert.equal(o.item, 'Winter blankets');
    assert.equal(o.quantity, 2);
    assert.equal(o.invoiceUsd, '120.01');
    assert.equal(o.totalXrp, '1.000001');
    assert.equal(o.currency, 'XRP');
    assert.equal(o.amountUsdCents, null);
    assert.equal(o.charityName, '');

    const p = await f.call('GET', '/v1/vendor/earnings?taxYear=2025', { account: f.v.token });
    assert.deepEqual(p.body.orders.map((x) => x.id), [previous.id]);
    const n = await f.call('GET', '/v1/vendor/earnings?year=2027', { account: f.v.token });
    assert.deepEqual(n.body.orders.map((x) => x.id), [next.id]);
    const current = await f.call('GET', '/v1/vendor/earnings', { account: f.v.token });
    assert.equal(current.body.year, new Date(f.clock).getUTCFullYear());

    if (postgres) {
      await f.pool.query('UPDATE charity_need_escrows SET closed_at = NULL WHERE id = $1', [previous.id]);
      const undated = await f.call('GET', '/v1/vendor/earnings?year=2026', { account: f.v.token });
      assert.equal(undated.body.undatedReleased, 1);
    }
  });

  it('paginates beyond 100 released orders with deterministic ties and exports the full year', async (t) => {
    const f = await setup(t);
    const ids = [];
    for (let i = 0; i < 123; i += 1) {
      const e = await f.addEscrow(f.app, {
        closedAt: i < 60 ? '2026-03-01T00:00:00.000Z' : new Date(Date.parse('2026-04-01T00:00:00.000Z') + i * 1000).toISOString(),
        amountDrops: '1000000', usd: 101,
      });
      ids.push(e);
    }
    const expected = [...ids].sort((a, b) => {
      const ia = ids.indexOf(a), ib = ids.indexOf(b);
      const ta = ia < 60 ? 0 : Date.parse('2026-04-01T00:00:00.000Z') + ia * 1000;
      const tb = ib < 60 ? 0 : Date.parse('2026-04-01T00:00:00.000Z') + ib * 1000;
      if (ta !== tb) return tb - ta;
      return a.id < b.id ? 1 : a.id > b.id ? -1 : 0;
    }).map((e) => e.id);

    const collected = [];
    let cursor = null;
    let pages = 0;
    do {
      const path = '/v1/vendor/earnings?taxYear=2026' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '');
      const r = await f.call('GET', path, { account: f.v.token });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body.limit, 50);
      assert.equal(r.body.totals.count, 123);
      assert.equal(r.body.totals.amountDrops, '123000000');
      assert.equal(r.body.totals.invoiceUsdCents, 123 * 101);
      collected.push(...r.body.orders.map((o) => o.id));
      cursor = r.body.nextCursor;
      assert.equal(r.body.hasMore, cursor !== null);
      pages += 1;
      assert.ok(pages <= 4);
    } while (cursor);
    assert.equal(pages, 3);
    assert.deepEqual(collected, expected);

    const max = await f.call('GET', '/v1/vendor/earnings?year=2026&limit=200', { account: f.v.token });
    assert.equal(max.body.orders.length, 123);
    for (const path of ['/v1/vendor/earnings?year=2026&format=csv', '/v1/vendor/earnings.csv?taxYear=2026']) {
      const csv = await f.call('GET', path, { account: f.v.token });
      assert.equal(csv.status, 200, csv.text);
      assert.match(csv.headers.get('content-type'), /^text\/csv/);
      assert.match(csv.headers.get('content-disposition'), /verichar-vendor-earnings-2026\.csv/);
      assert.equal(csv.headers.get('cache-control'), 'no-store');
      const rows = parseCsv(csv.text);
      assert.equal(rows.filter((r) => r[0] === 'order').length, 123);
      assert.equal(rows.filter((r) => r[0] === 'total').length, 1);
      assert.equal(earnings.BOOKKEEPING_NOTE, 'Testnet bookkeeping export for your records. These are payments for goods and services, not charitable donations, and this is not a Form 1099-K. VeriChar fee: 0%. Network fees are separate.');
      assert.equal(earnings.USD_NOTE, 'USD amounts are the invoice totals entered for each need and are counted once per need.');
      assert.ok(csv.text.includes(earnings.BOOKKEEPING_NOTE));
      assert.ok(csv.text.includes(earnings.USD_NOTE));
      assert.ok(csv.text.endsWith('\r\n'));
    }
  });

  it('validates query parameters and cursors', async (t) => {
    const f = await setup(t);
    await f.addEscrow(f.app);
    await f.addEscrow(f.app);
    const first = await f.call('GET', '/v1/vendor/earnings?year=2026&limit=1', { account: f.v.token });
    assert.equal(first.status, 200, first.text);
    const cursor = encodeURIComponent(first.body.nextCursor);
    const cases = [
      ['year=2025&taxYear=2026', 'conflicting_years'],
      ['year=26', 'invalid_year'],
      ['taxYear=', 'invalid_year'],
      ['year=2026&year=2026', 'duplicate_query_parameter'],
      ['limit=0', 'invalid_limit'],
      ['limit=201', 'invalid_limit'],
      ['limit=1.5', 'invalid_limit'],
      ['timeZone=America%2FChicago', 'invalid_time_zone'],
      ['format=xml', 'invalid_format'],
      ['cursor=bad', 'invalid_cursor'],
      ['year=2025&cursor=' + cursor, 'invalid_cursor'],
      ['vendor=' + f.vendor.classicAddress, 'invalid_query'],
      ['format=csv&limit=10', 'csv_pagination_not_supported'],
    ];
    for (const [query, error] of cases) {
      const r = await f.call('GET', '/v1/vendor/earnings?' + query, { account: f.v.token });
      assert.equal(r.status, 400, query + ' ' + r.text);
      assert.equal(r.body.error, error);
    }
    const empty = await f.call('GET', '/v1/vendor/earnings?year=2024', { account: f.v.token });
    assert.equal(empty.status, 200);
    assert.deepEqual(empty.body.orders, []);
    assert.equal(empty.body.totals.count, 0);
    assert.equal(empty.body.totals.amountDrops, '0');
  });

  it('exports neutralized CSV without GPS, tracking, contacts, or keys', async (t) => {
    const f = await setup(t);
    await f.addEscrow(f.app, { item: '=HYPERLINK("http://example.invalid")' });
    await f.setApp(f.app, { public_listing: true, public_name: '@Public Charity' });
    const json = await f.call('GET', '/v1/vendor/earnings?year=2026', { account: f.v.token });
    assert.equal(json.status, 200, json.text);
    assert.equal(json.body.orders[0].charityName, '@Public Charity');
    const csv = await f.call('GET', '/v1/vendor/earnings?year=2026&format=csv', { account: f.v.token });
    assert.equal(csv.status, 200, csv.text);
    const rows = parseCsv(csv.text);
    assert.equal(rows[1][rows[0].indexOf('item')], '\'=HYPERLINK("http://example.invalid")');
    for (const text of [json.text, csv.text]) {
      for (const secret of ['41.123456', '-87.654321', 'SECRET-TRACKING-123', 'private-contact@example.org',
        'Private Contact Person', 'SECRET-PRIVATE-KEY', 'Private delivery description', f.donor.classicAddress,
        f.charity.seed, f.vendor.seed]) {
        assert.equal(text.includes(secret), false, secret);
      }
    }
    assert.deepEqual(Object.keys(json.body.orders[0]).sort(), [
      'id', 'needId', 'item', 'quantity', 'charityName', 'invoiceUsd', 'totalXrp', 'currency',
      'giftId', 'status', 'closedAt', 'destinationTag', 'cancelAfter', 'amountDrops', 'amountXrp',
      'amountUsdCents', 'createTxHash', 'closeTxHash', 'need',
    ].sort());
  });

  it('keeps VeriPro jobs out of vendor earnings while allowing the reusable VeriPro scope', async (t) => {
    const f = await setup(t);
    const own = await f.addEscrow(f.app, { usd: 1000 });
    const pro = await f.addEscrow(f.app, { usd: 9000 });
    if (postgres) {
      await f.pool.query(
        "INSERT INTO veripro_members (id, member_role, organization_name, trade_category, jurisdiction, xrpl_address, public_record_source, public_record_id, contact_email) VALUES ($1, 'client', 'Pro Client', 'electrical', 'IL', $2, 'state_business_registry', 'record-1', 'pro@example.org')",
        ['pro-client', f.donor.classicAddress]);
      await f.pool.query(
        "INSERT INTO veripro_jobs (need_id, poster_member_id, trade_category, job_title, jurisdiction, scope_summary, amount_usd) VALUES ($1, 'pro-client', 'electrical', 'Repair', 'IL', 'Repair wiring', 90)",
        [pro.need.id]);
    } else {
      await seedMemoryMember(f.veripro, { id: 'pro-client', name: 'Pro Client', address: f.donor.classicAddress });
      await f.veripro.createJob({ needId: pro.need.id, posterMemberId: 'pro-client', amountUsd: 90 });
    }
    const r = await f.call('GET', '/v1/vendor/earnings?year=2026', { account: f.v.token });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.body.orders.map((o) => o.id), [own.id]);
    assert.equal(r.body.totals.invoiceUsdCents, 1000);

    const separate = await f.donors.listReleasedEarnings({
      destination: f.vendor.classicAddress, year: 2026, scope: 'veripro',
      sources: { deliveryStore: f.delivery, portalStore: f.portal, veriproStore: f.veripro, resolveCharity: f.resolveCharity },
    });
    assert.deepEqual(separate.orders.map((o) => o.id), [pro.id]);
    assert.equal(separate.totals.invoiceUsdCents, 9000);
  });
});
}

suite('memory');
suite('Postgres', true, !process.env.CHARITY_PORTAL_TEST_DATABASE_URL && 'set CHARITY_PORTAL_TEST_DATABASE_URL');
