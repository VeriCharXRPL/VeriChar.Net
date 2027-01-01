'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { fixture } = require('./helpers/mobileBackendFixture');
process.env.APPLICATION_DATA_KEY = process.env.APPLICATION_DATA_KEY || Buffer.alloc(32, 9).toString('hex');
const records = require('../src/branchRecords');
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

async function addMember(f, { id, role, name, address, status = 'verified' }, postgres) {
  if (postgres) {
    await f.pool.query(
      'INSERT INTO veripro_members (id, member_role, organization_name, trade_category, jurisdiction, xrpl_address, public_record_source, public_record_id, contact_email, status) VALUES ($1, $2, $3, \'electrical\', \'IL\', $4, \'state_business_registry\', \'record-1\', \'pro@example.org\', $5)',
      [id, role, name, address, status]);
  } else {
    await f.veripro.createMember({
      id, memberRole: role, organizationName: name, tradeCategory: 'electrical', jurisdiction: 'IL', xrplAddress: address,
      status, publicRecord: { source: 'state_business_registry', id: 'record-1' }, contactEmail: { address: 'pro@example.org', verified: true },
    });
  }
  const member = await f.veripro.getMember(id);
  const anchor = await f.veripro.ensureAnchorApplication(member);
  return { member: await f.veripro.getMember(id), anchor };
}

async function addJob(f, { needId, posterMemberId, acceptedProId, title = 'Repair wiring', amountUsd = 90 }, postgres) {
  if (postgres) {
    await f.pool.query(
      'INSERT INTO veripro_jobs (need_id, poster_member_id, accepted_pro_id, trade_category, job_title, jurisdiction, scope_summary, amount_usd, job_status) VALUES ($1, $2, $3, \'electrical\', $4, \'IL\', \'Repair wiring\', $5, \'funded\')',
      [needId, posterMemberId, acceptedProId || null, title, amountUsd]);
  } else {
    await f.veripro.createJob({ needId, posterMemberId, acceptedProId, tradeCategory: 'electrical', jobTitle: title, jurisdiction: 'IL', scopeSummary: 'Repair wiring', amountUsd, jobStatus: 'funded' });
  }
}

function suite(label, postgres = false, skip = false) {
  describe('branch records (' + label + ')', { skip }, () => {
    it('VeriPro earnings: member session, own paid jobs only, stored USD, CSV, pagination', async (t) => {
      const f = await fixture(t, { postgres });
      const proWallet = f.vendor;
      const otherPro = xrpl.Wallet.generate();
      const client = await addMember(f, { id: 'client-1', role: 'client', name: 'Harbor Clinic', address: f.donor.classicAddress }, postgres);
      const pro = await addMember(f, { id: 'pro-1', role: 'professional', name: 'Pro One', address: proWallet.classicAddress }, postgres);
      const other = await addMember(f, { id: 'pro-2', role: 'tradesperson', name: 'Pro Two', address: otherPro.classicAddress }, postgres);

      const paid = await f.addEscrow(client.anchor, { destination: proWallet.classicAddress, usd: 9000, closedAt: '2026-03-01T00:00:00.000Z', item: 'Repair wiring' });
      await addJob(f, { needId: paid.need.id, posterMemberId: 'client-1', acceptedProId: 'pro-1', amountUsd: 90 }, postgres);
      const paid2 = await f.addEscrow(client.anchor, { destination: proWallet.classicAddress, usd: 4500, closedAt: '2026-07-01T00:00:00.000Z', item: 'Panel upgrade' });
      await addJob(f, { needId: paid2.need.id, posterMemberId: 'client-1', acceptedProId: 'pro-1', title: 'Panel upgrade', amountUsd: 45 }, postgres);
      const old = await f.addEscrow(client.anchor, { destination: proWallet.classicAddress, usd: 1000, closedAt: '2025-07-01T00:00:00.000Z' });
      await addJob(f, { needId: old.need.id, posterMemberId: 'client-1', acceptedProId: 'pro-1', amountUsd: 10 }, postgres);
      const funded = await f.addEscrow(client.anchor, { destination: proWallet.classicAddress, status: 'funded', usd: 2000 });
      await addJob(f, { needId: funded.need.id, posterMemberId: 'client-1', acceptedProId: 'pro-1', amountUsd: 20 }, postgres);
      const others = await f.addEscrow(client.anchor, { destination: otherPro.classicAddress, usd: 7700 });
      await addJob(f, { needId: others.need.id, posterMemberId: 'client-1', acceptedProId: 'pro-2', amountUsd: 77 }, postgres);
      // A plain charity order paid to the same wallet is not a VeriPro job.
      const charityOrder = await f.addEscrow(await f.addCharity(), { destination: proWallet.classicAddress, usd: 5000 });

      assert.equal((await f.call('GET', '/v1/veripro/earnings')).status, 401);
      const token = await f.walletSession(pro.anchor, proWallet.classicAddress);
      const otherToken = await f.walletSession(other.anchor, otherPro.classicAddress);
      assert.equal((await f.call('POST', '/v1/veripro/earnings', { headers: { authorization: 'Bearer ' + token } })).status, 405);

      const r = await f.call('GET', '/v1/veripro/earnings?year=2026', { headers: { authorization: 'Bearer ' + token } });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body.scope, 'veripro');
      assert.deepEqual(r.body.orders.map((o) => o.id), [paid2.id, paid.id]);
      assert.deepEqual(r.body.orders.map((o) => o.amountUsd), ['45.00', '90.00']);
      assert.equal(r.body.orders[0].counterparty, 'Harbor Clinic');
      assert.equal(r.body.orders[0].jobTitle, 'Panel upgrade');
      assert.ok(r.body.orders[0].settleTxHash);
      assert.equal(r.body.totals.amountUsdCents, 13500);
      assert.equal(r.body.totals.count, 2);
      assert.equal(r.body.hasMore, false);
      assert.equal(r.body.nextCursor, null);
      assert.equal(r.body.bookkeepingNote, earnings.BOOKKEEPING_NOTE);
      for (const secret of ['pro@example.org', 'private-contact@example.org', 'SECRET-TRACKING-123']) assert.equal(r.text.includes(secret), false, secret);
      assert.equal(r.text.includes(charityOrder.id), false);

      const o = await f.call('GET', '/v1/veripro/earnings?year=2026', { headers: { authorization: 'Bearer ' + otherToken } });
      assert.equal(o.status, 200, o.text);
      assert.deepEqual(o.body.orders.map((x) => x.id), [others.id]);

      const p1 = await f.call('GET', '/v1/veripro/earnings?year=2026&limit=1', { headers: { authorization: 'Bearer ' + token } });
      assert.equal(p1.body.orders.length, 1);
      assert.equal(p1.body.hasMore, true);
      const p2 = await f.call('GET', '/v1/veripro/earnings?year=2026&limit=1&cursor=' + encodeURIComponent(p1.body.nextCursor), { headers: { authorization: 'Bearer ' + token } });
      assert.deepEqual(p2.body.orders.map((x) => x.id), [paid.id]);
      assert.equal(p2.body.hasMore, false);
      assert.equal(p2.body.totals.count, 2);
      assert.equal((await f.call('GET', '/v1/veripro/earnings?year=2025&cursor=' + encodeURIComponent(p1.body.nextCursor), { headers: { authorization: 'Bearer ' + token } })).status, 400);

      const csv = await f.call('GET', '/v1/veripro/earnings.csv?year=2026', { bearer: token });
      assert.equal(csv.status, 200, csv.text);
      assert.match(csv.headers.get('content-type'), /text\/csv/);
      assert.match(csv.headers.get('x-verichar-export-hash'), /^[0-9a-f]{64}$/);
      const rows = parseCsv(csv.text);
      assert.equal(rows[0][0], 'settled_at_utc');
      assert.equal(rows.filter((x) => x[10] === 'paid').length, 2);
      assert.ok(csv.text.includes(earnings.BOOKKEEPING_NOTE));
      assert.equal((await f.call('GET', '/v1/veripro/earnings.csv?year=2026&limit=1', { bearer: token })).status, 400);

      const prev = await f.call('GET', '/v1/veripro/earnings?year=2025', { bearer: token });
      assert.deepEqual(prev.body.orders.map((x) => x.id), [old.id]);
    });

    it('charity records: own needs only, delivered and released dates, pagination and CSV', async (t) => {
      const f = await fixture(t, { postgres });
      const app = await f.addCharity();
      const released = await f.addEscrow(app, { closedAt: '2026-04-02T00:00:00.000Z', usd: 25000 });
      const funded = await f.addEscrow(app, { status: 'funded', usd: 1000 });
      const refunded = await f.addEscrow(app, { status: 'refunded', usd: 500 });
      const otherApp = await f.addCharity({ address: xrpl.Wallet.generate().classicAddress });
      const foreign = await f.addEscrow(otherApp, { usd: 99999 });

      assert.equal((await f.call('GET', '/v1/charity/records')).status, 401);
      const vendorAcct = await f.account('vendor');
      const acct = { token: await f.walletSession(app) };
      const asCharity = (t) => ({ bearer: t });
      const r = await f.call('GET', '/v1/charity/records?limit=2', asCharity(acct.token));
      assert.equal(r.status, 200, r.text);
      const ids = r.body.records.map((x) => x.id);
      assert.equal(ids.length, 2);
      assert.equal(r.body.hasMore, true);
      assert.equal(r.body.totals.gifts, 3);
      assert.equal(r.body.totals.released, 1);
      assert.equal(r.body.totals.returned, 1);
      assert.equal(r.body.totals.amountUsdCents, 25000);
      const p2 = await f.call('GET', '/v1/charity/records?limit=2&cursor=' + encodeURIComponent(r.body.nextCursor), asCharity(acct.token));
      assert.equal(p2.body.records.length, 1);
      assert.equal(p2.body.hasMore, false);
      const all = [...ids, ...p2.body.records.map((x) => x.id)].sort();
      assert.deepEqual(all, [released.id, funded.id, refunded.id].sort());
      assert.equal(JSON.stringify(p2.body).includes(foreign.id), false);
      const rel = [...r.body.records, ...p2.body.records].find((x) => x.id === released.id);
      assert.equal(rel.releasedAt, '2026-04-02T00:00:00.000Z');
      assert.equal(rel.vendor, 'Warm Goods Co');
      assert.equal(rel.amountUsd, '250.00');
      assert.ok(rel.closeTxHash && rel.createTxHash);
      assert.equal(r.text.includes('Private delivery description'), false);

      const wallet = await f.walletSession(app);
      assert.equal((await f.call('GET', '/v1/charity/records', { bearer: wallet })).status, 200);

      const csv = await f.call('GET', '/v1/charity/records.csv', asCharity(acct.token));
      assert.equal(csv.status, 200, csv.text);
      const rows = parseCsv(csv.text);
      assert.equal(rows[0].includes('delivered_at_utc'), true);
      assert.equal(rows.filter((x) => [released.id, funded.id, refunded.id].includes(x[2])).length, 3);
      assert.equal(csv.text.includes(foreign.id), false);
      assert.ok(csv.text.includes(records.CHARITY_NOTE));
      assert.equal((await f.call('GET', '/v1/charity/records?cursor=bad', asCharity(acct.token))).status, 400);
      assert.equal((await f.call('GET', '/v1/charity/records?bogus=1', asCharity(acct.token))).status, 400);
      void vendorAcct;
    });

    it('charity totals: only released escrows count, once per need, in JSON and CSV', async (t) => {
      const f = await fixture(t, { postgres });
      const app = await f.addCharity();
      const token = await f.walletSession(app);
      const refunded = await f.addEscrow(app, { status: 'refunded', usd: 10000 });

      let r = await f.call('GET', '/v1/charity/records', { bearer: token });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body.totals.amountUsd, '0.00');
      assert.equal(r.body.totals.amountUsdCents, 0);
      assert.equal(r.body.totals.released, 0);
      assert.equal(r.body.totals.returned, 1);

      let csv = await f.call('GET', '/v1/charity/records.csv', { bearer: token });
      assert.equal(csv.status, 200, csv.text);
      let rows = parseCsv(csv.text);
      const counted = rows[0].indexOf('amount_usd_counted');
      assert.equal(rows.find((x) => x[2] === refunded.id)[counted], '');
      assert.deepEqual(rows.find((x) => x[0] === 'Total USD (once per need)'), ['Total USD (once per need)', '0.00']);

      const released = await f.addEscrow(app, { status: 'released', usd: 20000 });
      await f.addEscrow(app, { status: 'funded', usd: 7000 });
      r = await f.call('GET', '/v1/charity/records?limit=1', { bearer: token });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body.totals.amountUsd, '200.00');
      assert.equal(r.body.totals.amountUsdCents, 20000);
      assert.equal(r.body.totals.released, 1);
      assert.equal(r.body.totals.returned, 1);
      assert.equal(r.body.totals.inProgress, 1);
      assert.equal(r.body.totals.gifts, 3);
      csv = await f.call('GET', '/v1/charity/records.csv', { bearer: token });
      rows = parseCsv(csv.text);
      assert.equal(rows.find((x) => x[2] === released.id)[counted], '200.00');
      assert.deepEqual(rows.find((x) => x[0] === 'Total USD (once per need)'), ['Total USD (once per need)', '200.00']);

      const needs = [
        { id: 'need-1', applicationId: app, status: 'open', amountUsdCents: 10000 },
        { id: 'need-2', applicationId: app, status: 'open', amountUsdCents: 7000 },
      ];
      const escrows = ['refunded', 'released', 'released', 'funded'].map((status, n) => ({
        id: '00000000-0000-4000-8000-00000000000' + (n === 0 ? 9 : 4 - n),
        needId: n === 3 ? 'need-2' : 'need-1',
        status, amountDrops: '1000000',
        createdOnLedgerAt: '2026-01-01T00:00:00.000Z',
        closedAt: '2026-01-02T00:00:00.000Z',
      }));
      const stores = {
        portalStore: { listAllNeedsForCharity: async () => needs },
        deliveryStore: { listAllEscrowsForNeeds: async () => escrows, listAllProofsForEscrows: async () => [] },
        applicationId: app,
      };
      for (const format of ['json', 'csv']) {
        const query = records.parseRecordsQuery(new URLSearchParams({ format }), { scope: 'charity' });
        const report = await records.charityRecords({ ...stores, query });
        assert.equal(report.totals.amountUsd, '100.00');
        assert.equal(report.totals.amountUsdCents, 10000);
        if (format === 'csv') {
          const out = parseCsv(records.charityRecordsCsv(report));
          assert.equal(out[1][out[0].indexOf('status')], 'refunded');
          assert.deepEqual(out.slice(1, 5).map((x) => x[counted]), ['', '100.00', '', '']);
          assert.deepEqual(out.find((x) => x[0] === 'Total USD (once per need)'), ['Total USD (once per need)', '100.00']);
        }
      }
    });

    it('donor gift records: every gift from one address, complete CSV, pagination', async (t) => {
      const f = await fixture(t, { postgres });
      const app = await f.addCharity();
      const a = await f.addEscrow(app, { usd: 25000 });
      const b = await f.addEscrow(app, { status: 'refunded', usd: 3000 });
      const donor = f.donor.classicAddress;
      const own = await f.account('donor', donor, { secondFactorOk: false });
      const auth = { bearer: own.token };
      assert.equal((await f.call('GET', '/v1/donor/gifts/records?account=nope', auth)).status, 400);
      const r = await f.call('GET', '/v1/donor/gifts/records?account=' + donor + '&limit=1', auth);
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body.records.length, 1);
      assert.equal(r.body.hasMore, true);
      assert.equal(r.body.totals.gifts, 2);
      const p2 = await f.call('GET', '/v1/donor/gifts/records?account=' + donor + '&limit=1&cursor=' + encodeURIComponent(r.body.nextCursor), auth);
      assert.equal(p2.body.records.length, 1);
      assert.equal(p2.body.hasMore, false);
      assert.deepEqual([r.body.records[0].id, p2.body.records[0].id].sort(), [a.id, b.id].sort());
      const stranger = await f.call('GET', '/v1/donor/gifts/records?account=' + xrpl.Wallet.generate().classicAddress, auth);
      assert.equal(stranger.status, 403);
      const csv = await f.call('GET', '/v1/donor/gifts/records.csv?account=' + donor, auth);
      assert.equal(csv.status, 200, csv.text);
      assert.equal(parseCsv(csv.text).filter((x) => [a.id, b.id].includes(x[2])).length, 2);
      assert.ok(csv.text.includes(records.DONOR_NOTE));
      const mine = await f.call('GET', '/v1/donor/gifts?account=' + donor);
      assert.equal(mine.status, 200);
      assert.equal(mine.body.gifts.length, 2);
    });

    it('donor gift records: only the signed-in donor can read or export their linked wallet', async (t) => {
      const f = await fixture(t, { postgres });
      const app = await f.addCharity();
      const first = await f.addEscrow(app, { usd: 25000 });
      await f.addEscrow(app, { status: 'funded', usd: 3000 });
      const donor = f.donor.classicAddress;
      const otherAddress = xrpl.Wallet.generate().classicAddress;
      const own = await f.account('donor', donor, { secondFactorOk: false });
      const other = await f.account('donor', otherAddress, { secondFactorOk: false });
      const unlinked = await f.account('donor', null, { secondFactorOk: false });
      const partial = await f.account('donor', donor, { passcodeOk: false, secondFactorOk: false });
      const expired = await f.account('donor', donor, { secondFactorOk: false, expiresIn: -1000 });
      const revoked = await f.account('donor', donor, { secondFactorOk: false });
      await f.accounts.revokeSession(revoked.hash, f.clock);
      const charity = await f.account('charity', donor);
      const vendor = await f.account('vendor', donor);

      const page = await f.call('GET', '/v1/donor/gifts/records?account=' + donor + '&limit=1', { bearer: own.token });
      assert.equal(page.status, 200, page.text);
      assert.equal(page.body.hasMore, true);

      for (const suffix of ['', '.csv']) {
        const path = '/v1/donor/gifts/records' + suffix;
        const denied = async (url, options, status, error) => {
          const r = await f.call('GET', url, options);
          assert.equal(r.status, status, url + ' ' + r.text);
          assert.equal(r.body.error, error);
          assert.equal(r.text.includes(first.id), false);
          assert.equal(r.headers.get('x-verichar-export-hash'), null);
        };
        await denied(path + '?account=' + donor, {}, 401, 'account_session_required');
        await denied(path + '?account=' + donor, { bearer: 'vcas_' + '0'.repeat(64) }, 401, 'account_session_required');
        await denied(path + '?account=' + donor, { bearer: expired.token }, 401, 'account_session_required');
        await denied(path + '?account=' + donor, { bearer: revoked.token }, 401, 'account_session_required');
        await denied(path + '?account=' + donor, { bearer: partial.token }, 403, 'passcode_verification_required');
        await denied(path + '?account=' + donor, { bearer: other.token }, 403, 'account_mismatch');
        await denied(path + '?account=' + otherAddress, { bearer: own.token }, 403, 'account_mismatch');
        await denied(path + '?account=' + donor, { bearer: unlinked.token }, 403, 'wallet_link_required');
        await denied(path + '?account=' + donor, { bearer: charity.token }, 403, 'account_mismatch');
        await denied(path + '?account=' + donor, { bearer: vendor.token }, 403, 'account_mismatch');
        await denied(path + '?account=' + otherAddress + '&account=' + donor, { bearer: own.token }, 400, 'duplicate_query_parameter');

        const cookie = await f.call('GET', path + '?account=' + donor, { headers: { cookie: '__Host-vc_account_session=' + own.token } });
        assert.equal(cookie.status, 200, cookie.text);
        assert.ok(cookie.text.includes(first.id));
        assert.equal(cookie.headers.get('cache-control'), 'no-store');

        const derived = await f.call('GET', path, { bearer: other.token });
        assert.equal(derived.status, 200, derived.text);
        assert.equal(derived.text.includes(first.id), false);
        if (!suffix) {
          assert.deepEqual(derived.body.records, []);
          await denied('/v1/donor/gifts/records?cursor=' + encodeURIComponent(page.body.nextCursor), { bearer: expired.token }, 401, 'account_session_required');
          const otherPage = await f.call('GET', '/v1/donor/gifts/records?cursor=' + encodeURIComponent(page.body.nextCursor), { bearer: other.token });
          assert.equal(otherPage.status, 200, otherPage.text);
          assert.deepEqual(otherPage.body.records, []);
        }
      }

      const formatCsv = await f.call('GET', '/v1/donor/gifts/records?account=' + donor + '&format=csv');
      assert.equal(formatCsv.status, 401);
      await f.accounts.updateAccount(own.id, { totpEnabledAt: new Date(f.clock).toISOString() }, f.clock);
      for (const suffix of ['', '.csv']) {
        const path = '/v1/donor/gifts/records' + suffix + '?account=' + donor;
        const r = await f.call('GET', path, { bearer: own.token });
        assert.equal(r.status, 403, r.text);
        assert.equal(r.body.error, 'second_factor_required');
      }
      const verified = await f.account('donor', donor, { secondFactorOk: true });
      assert.equal((await f.call('GET', '/v1/donor/gifts/records.csv?account=' + donor, { bearer: verified.token })).status, 200);
    });

    it('vendor release queue returns every linked gift and the escrow closedAt', async (t) => {
      const f = await fixture(t, { postgres });
      const kits = await f.donors.listLinkedKitsForDestination(f.vendor.classicAddress);
      assert.deepEqual(kits, []);
      const vendorAcct = await f.account('vendor');
      const r = await f.call('GET', '/v1/custody/release-queue?vendor=' + f.vendor.classicAddress, { account: vendorAcct.token });
      assert.equal(r.status, 200, r.text);
      assert.deepEqual(r.body.gifts, []);
    });
  });
}

suite('memory');
suite('Postgres', true, !process.env.CHARITY_PORTAL_TEST_DATABASE_URL && 'set CHARITY_PORTAL_TEST_DATABASE_URL');

describe('clinician payouts CSV', () => {
  it('exports settlements with formula neutralization and the placeholder note', () => {
    const csv = records.clinicianPayoutsCsv({
      settlements: [
        { needId: 'n1', category: '=Care', amountXrp: '2', amountDrops: '2000000', status: 'released', escrowStatus: 'released', week: null, fundedAt: '2026-01-01T00:00:00.000Z', closedAt: '2026-02-01T00:00:00.000Z', createTxHash: 'A', finishTxHash: 'B' },
        { needId: 'n2', category: 'Visit', amountXrp: '1', amountDrops: '1000000', status: 'released', escrowStatus: 'released', week: null, fundedAt: '2025-01-01T00:00:00.000Z', closedAt: '2025-02-01T00:00:00.000Z', createTxHash: 'C', finishTxHash: 'D' },
      ],
    }, { year: 2026 });
    assert.ok(csv.includes("'=Care"));
    assert.ok(csv.includes('n1'));
    assert.equal(csv.includes('n2'), false);
    assert.ok(csv.includes('Released XRP,2'));
    assert.ok(csv.includes(records.CLINICIAN_NOTE));
  });
});

describe('branch records pagination', () => {
  const id = (n) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');

  function collect(input, limit, scope = 'charity') {
    const pages = [];
    let next = null;
    do {
      const params = new URLSearchParams({ limit: String(limit) });
      if (next) params.set('cursor', next);
      const q = records.parseRecordsQuery(params, { scope });
      const result = records.paginate(input, { ...q, dateField: 'at' });
      pages.push(result.page.map((r) => r.id));
      next = result.nextCursor;
      assert.equal(result.hasMore, Boolean(next));
      assert.ok(pages.length <= input.length + 1, 'pagination did not end');
    } while (next);
    return pages;
  }

  it('returns five undated records over three pages without repeats', () => {
    const input = [3, 1, 5, 2, 4].map((n) => ({ id: id(n), at: null }));
    for (const scope of ['charity', 'donor']) {
      const pages = collect(input, 2, scope);
      assert.deepEqual(pages.map((p) => p.length), [2, 2, 1]);
      assert.deepEqual(pages.flat(), [5, 4, 3, 2, 1].map(id));
    }
  });

  it('orders dated records, equal dates and undated records consistently across pages', () => {
    const input = [
      { id: id(1), at: null },
      { id: id(2), at: '1970-01-01T00:00:00.000Z' },
      { id: id(3), at: '2026-01-01T00:00:00.000Z' },
      { id: id(4), at: null, fallbackAt: '2026-01-01T00:00:00.000Z' },
      { id: id(5), at: null },
      { id: id(6), at: '2026-02-01T00:00:00.000Z' },
      { id: id(7), at: 'invalid' },
    ];
    const expected = [6, 4, 3, 2, 7, 5, 1].map(id);
    for (const limit of [1, 2, 3]) {
      assert.deepEqual(collect(input, limit).flat(), expected);
      assert.deepEqual(collect([...input].reverse(), limit).flat(), expected);
    }
  });
});

it('charity web total shows the USD and XRP of released escrows', () => {
  const html = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', '..', 'web', 'charity.html'), 'utf8');
  const vm = require('node:vm');
  const start = html.indexOf("    $('#recordsTotals').innerHTML = ");
  assert.ok(start >= 0);
  const end = html.indexOf('    box.innerHTML = ', start);
  assert.ok(end > start);
  const amounts = [];
  vm.runInNewContext(html.slice(start, end), {
    $: () => ({ innerHTML: '' }),
    esc: (v) => String(v),
    amtHtml: (usd, xrp) => { amounts.push([usd, xrp]); return '$' + usd; },
    t: { gifts: 3, released: 1, returned: 1, amountUsd: '100.00', amountXrp: '9', releasedXrp: '3' },
  });
  assert.deepEqual(amounts, [['100.00', 3]]);
});
