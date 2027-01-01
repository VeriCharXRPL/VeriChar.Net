'use strict';
const { seedPgMembers, seedMemoryMember } = require('./helpers/seedVeriproMembers');

const { randomUUID, randomBytes } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createDeliveryRoutes } = require('../src/deliveryApi');
const { createMemoryCharityPortalStore, createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore, createPgDeliveryStore } = require('../src/deliveryStore');
const { toXrplTime } = require('../src/xrplEpoch');

const PG_URL = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const hex = (n) => randomBytes(n).toString('hex').toUpperCase();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}
async function until(fn, label) {
  for (let i = 0; i < 200; i += 1) {
    if (await fn()) return;
    await sleep(10);
  }
  throw new Error('Timed out waiting for ' + label);
}

function people() {
  const address = () => xrpl.Wallet.generate().classicAddress;
  const charity = address();
  return {
    charity,
    donor: address(),
    appId: randomUUID(),
    one: { name: 'First Pro', address: address(), id: 'one-' + randomUUID() },
    two: { name: 'Second Pro', address: address(), id: 'two-' + randomUUID() },
    actor: { account: charity, method: 'wallet' },
  };
}

function harness(p, portalStore, deliveryStore) {
  const ledgerFacts = new Map();
  let beforeRead = null;
  let sequence = 1;
  const charity = { id: p.appId, kind: 'charity', status: 'verified', public_name: 'Relief Charity' };
  const ledger = {
    async validatedLedgerIndex() { return 5000000; },
    async readEscrow({ owner, sequence: seq }) {
      if (beforeRead) {
        const hook = beforeRead;
        beforeRead = null;
        await hook();
      }
      return ledgerFacts.get(owner + ':' + seq) || null;
    },
  };
  const routes = createDeliveryRoutes({
    sendJson() {}, readBody: async () => ({}), portalStore, deliveryStore,
    resolveCharity: async () => charity, ledger,
  });
  const create = () => portalStore.createNeed({
    id: randomUUID(), applicationId: p.appId, item: 'Winter coats', quantity: 1,
    unitPriceDrops: '1000000', totalDrops: '1000000', amountUsdCents: 10000, currency: 'XRP',
    vendorName: null, vendorAddress: null, description: 'Winter coats',
    listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 30,
  }, p.actor, { nowMs: Date.now() });
  const claim = (id, pro = p.one) => portalStore.claimNeed(id,
    { vendorName: pro.name, vendorAddress: pro.address, claimedByMemberId: pro.id },
    { account: pro.address, method: 'wallet' }, Date.now());
  const release = (id, pro = p.one) => portalStore.releaseClaim(id, { memberId: pro.id },
    { account: pro.address, method: 'wallet' }, Date.now());
  function facts(n, pro = p.one) {
    const f = {
      owner: p.donor, sequence: sequence++, destination: pro.address, destinationTag: n.destinationTag,
      amount: '1000000', condition: 'A0258020' + hex(32) + '810120',
      cancelAfter: toXrplTime(Date.now()) + 86400 * 2, finishAfter: null,
      createTxHash: hex(32), createdAt: new Date().toISOString(),
    };
    ledgerFacts.set(f.owner + ':' + f.sequence, f);
    return f;
  }
  async function link(id, f) {
    const loaded = await routes.shared.loadNeed(id);
    return routes.shared.linkFromLedger(loaded, f.owner, f.sequence);
  }
  const record = (id, f) => ({
    id: randomUUID(), needId: id, owner: f.owner, sequence: f.sequence, condition: f.condition,
    destination: f.destination, destinationTag: f.destinationTag, amountDrops: f.amount,
    cancelAfter: f.cancelAfter, finishAfter: null, createTxHash: f.createTxHash, createdOnLedgerAt: f.createdAt,
  });
  async function assertUntouched(id) {
    const n = await portalStore.getNeed(id);
    assert.equal(n.status, 'open');
    assert.equal(n.vendorAddress, null);
    assert.equal(n.claimedByMemberId, null);
    assert.deepEqual(await deliveryStore.listEscrowsForNeeds([id]), []);
    const events = await deliveryStore.listEvents([id]);
    assert.equal(events.filter((e) => e.action === 'escrow_linked').length, 0);
  }
  async function reclaimAndFund(id, f) {
    const claimed = await claim(id, p.two);
    assert.equal(claimed.conflict, undefined, JSON.stringify(claimed));
    assert.equal(claimed.vendorAddress, p.two.address);
    const stale = await link(id, f);
    assert.equal(stale.status, 409, JSON.stringify(stale));
    const n = await portalStore.getNeed(id);
    const linked = await link(id, facts(n, p.two));
    assert.equal(linked.status, 201, JSON.stringify(linked));
    assert.equal(linked.escrow.destination, p.two.address);
  }
  return { create, claim, release, facts, link, record, assertUntouched, reclaimAndFund, ledger, charity,
    setBeforeRead(fn) { beforeRead = fn; }, routes };
}

describe('memory escrow linking versus claim release', () => {
  let p, portalStore, deliveryStore, h, server;

  before(async () => {
    p = people();
    const charity = { id: p.appId, kind: 'charity', status: 'verified', public_name: 'Relief Charity' };
    portalStore = createMemoryCharityPortalStore({ resolveCharity: async () => charity });
    deliveryStore = createMemoryDeliveryStore();
    h = harness(p, portalStore, deliveryStore);
    const veriproStore = require('../src/veriproStore').createMemoryVeriProStore();
    await seedMemoryMember(veriproStore, p.one);
    await seedMemoryMember(veriproStore, p.two);
    server = createApiServer({
      veriproStore,
      corsOrigins: ['https://verichar.net'], rateLimiter: null, tokenRecords: [],
      charityPortalStore: portalStore, deliveryStore,
      resolveCharity: async () => charity, deliveryLedger: h.ledger,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      accountSecurityEnforced: false,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  });
  after(async () => {
    if (server) {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  async function postLink(id, f) {
    const res = await fetch('http://127.0.0.1:' + server.address().port + '/v1/deliveries/needs/' + id + '/escrows', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ owner: f.owner, sequence: f.sequence }),
    });
    return { status: res.status, body: await res.json() };
  }

  it('rejects an escrow when the claim is released during the ledger read and leaves the need claimable', async () => {
    const n = await h.create();
    await h.claim(n.id);
    const f = h.facts(n);
    h.setBeforeRead(async () => {
      const released = await h.release(n.id);
      assert.equal(released.vendorAddress, null, JSON.stringify(released));
    });
    const out = await postLink(n.id, f);
    assert.equal(out.status, 409, JSON.stringify(out));
    assert.equal(out.body.error, 'escrow_wrong_vendor');
    await h.assertUntouched(n.id);
    await h.reclaimAndFund(n.id, f);
  });

  it('rejects a stale destination when another pro reclaimed the need before the link', async () => {
    const n = await h.create();
    await h.claim(n.id);
    const f = h.facts(n);
    h.setBeforeRead(async () => {
      await h.release(n.id);
      const claimed = await h.claim(n.id, p.two);
      assert.equal(claimed.vendorAddress, p.two.address);
    });
    const out = await postLink(n.id, f);
    assert.equal(out.status, 409, JSON.stringify(out));
    assert.deepEqual(await deliveryStore.listEscrowsForNeeds([n.id]), []);
    const current = await portalStore.getNeed(n.id);
    assert.equal(current.vendorAddress, p.two.address);
    const good = await postLink(n.id, h.facts(n, p.two));
    assert.equal(good.status, 201, JSON.stringify(good));
  });
});

describe('memory escrow linking requires a payee lookup', () => {
  it('rejects links while unbound and accepts the current payee after createDeliveryRoutes binds it', async () => {
    const p = people();
    const charity = { id: p.appId, kind: 'charity', status: 'verified', public_name: 'Relief Charity' };
    const portalStore = createMemoryCharityPortalStore({ resolveCharity: async () => charity });
    const unbound = createMemoryDeliveryStore();
    const bound = createMemoryDeliveryStore();
    const h = harness(p, portalStore, bound);
    const n = await h.create();
    await h.claim(n.id);

    const entry = h.record(n.id, h.facts(n));
    assert.deepEqual(await unbound.linkEscrow(entry), { conflict: 'escrow_wrong_vendor' });
    assert.deepEqual(await unbound.listEscrowsForNeeds([n.id]), []);
    assert.deepEqual(await unbound.listEvents([n.id]), []);

    const stale = h.record(n.id, h.facts(n, p.two));
    assert.deepEqual(await bound.linkEscrow(stale), { conflict: 'escrow_wrong_vendor' });
    const linked = await bound.linkEscrow(entry);
    assert.equal(linked.conflict, undefined, JSON.stringify(linked));
    assert.equal(linked.destination, p.one.address);

    unbound.bindCurrentPayee((id) => portalStore.currentPayee(id));
    unbound.bindCurrentPayee(null);
    assert.deepEqual(await unbound.linkEscrow(entry), { conflict: 'escrow_wrong_vendor' });
    assert.deepEqual(await unbound.listEscrowsForNeeds([n.id]), []);
  });
});

if (PG_URL) {
  describe('Postgres concurrent escrow linking and claim release', () => {
    const { Pool } = require('pg');
    let p, pool, portalStore, deliveryStore, h;
    let hold = null;

    before(async () => {
      p = people();
      pool = new Pool({ connectionString: PG_URL, max: 6 });
      await require('../src/migrate').runMigrations({ pool, log() {} });
      await pool.query(
        'INSERT INTO applications (id, kind, status, public_listing, public_name, xrpl_account, private_data, private_nonce, private_auth_tag) ' +
        "VALUES ($1, 'charity', 'verified', TRUE, 'Relief Charity', $2, 'd', 'n', 't')", [p.appId, p.charity]);
      await seedPgMembers(pool, [p.one, p.two]);
      const wrapped = {
        query: (...args) => pool.query(...args),
        async connect() {
          const client = await pool.connect();
          let held = null;
          return {
            async query(sql, params) {
              const text = typeof sql === 'string' ? sql : (sql && sql.text) || '';
              if (text === 'COMMIT' && held) {
                const gate = held;
                held = null;
                gate.reached.resolve();
                await gate.resume.promise;
              }
              const result = await client.query(sql, params);
              if (hold && hold.match.test(text)) {
                held = hold;
                hold = null;
              }
              return result;
            },
            release(...args) { return client.release(...args); },
          };
        },
      };
      portalStore = createPgCharityPortalStore({ pool: wrapped });
      deliveryStore = createPgDeliveryStore({ pool: wrapped });
      h = harness(p, portalStore, deliveryStore);
    });

    after(async () => {
      if (!pool) return;
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SET LOCAL session_replication_role = replica');
        for (const table of ['donor_gift_requests', 'need_release_keys', 'charity_need_escrows', 'charity_need_events']) {
          await client.query('DELETE FROM ' + table + ' WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = $1)', [p.appId]);
        }
        await client.query('DELETE FROM charity_needs WHERE application_id = $1', [p.appId]);
        await client.query('DELETE FROM veripro_members WHERE id = ANY($1::text[])', [[p.one.id, p.two.id]]);
        await client.query('DELETE FROM applications WHERE id = $1', [p.appId]);
        await client.query('COMMIT');
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally {
        client.release();
        await pool.end();
      }
    });

    function pause(match) {
      hold = { match, reached: deferred(), resume: deferred() };
      return hold;
    }
    async function blocked() {
      const { rows } = await pool.query(
        'SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0');
      return rows[0].n > 0;
    }

    it('waits for an uncommitted release and then rejects the stale escrow', { timeout: 15000 }, async () => {
      const n = await h.create();
      await h.claim(n.id);
      const f = h.facts(n);
      const loaded = await h.routes.shared.loadNeed(n.id);
      const gate = pause(/UPDATE charity_needs\s+SET vendor_name = NULL/);
      const releasing = h.release(n.id);
      let linking;
      try {
        await Promise.race([gate.reached.promise, releasing.then((r) => { throw new Error('Release ended early: ' + JSON.stringify(r)); })]);
        let done = false;
        linking = h.routes.shared.linkFromLedger(loaded, f.owner, f.sequence).finally(() => { done = true; });
        await until(async () => done || await blocked(), 'link to block or finish');
      } finally {
        gate.resume.resolve();
      }
      const [released, linked] = await Promise.all([releasing, linking]);
      assert.equal(released.vendorAddress, null, JSON.stringify(released));
      assert.equal(linked.status, 409, JSON.stringify(linked));
      assert.equal(linked.body.error, 'escrow_wrong_vendor');
      await h.assertUntouched(n.id);
      await h.reclaimAndFund(n.id, f);
    });

    it('rejects a link after the claim was released and another pro claimed it', { timeout: 15000 }, async () => {
      const n = await h.create();
      await h.claim(n.id);
      const f = h.facts(n);
      h.setBeforeRead(async () => {
        await h.release(n.id);
        await h.claim(n.id, p.two);
      });
      const out = await h.link(n.id, f);
      assert.equal(out.status, 409, JSON.stringify(out));
      assert.deepEqual(await deliveryStore.listEscrowsForNeeds([n.id]), []);
      const current = await portalStore.getNeed(n.id);
      assert.equal(current.vendorAddress, p.two.address);
      const good = await h.link(n.id, h.facts(n, p.two));
      assert.equal(good.status, 201, JSON.stringify(good));
    });

    it('keeps the claim when linking holds the need first', { timeout: 15000 }, async () => {
      const n = await h.create();
      await h.claim(n.id);
      const f = h.facts(n);
      const gate = pause(/INSERT INTO charity_need_escrows/);
      const linking = h.link(n.id, f);
      let releasing;
      try {
        await Promise.race([gate.reached.promise, linking.then((r) => { throw new Error('Link ended early: ' + JSON.stringify(r)); })]);
        let done = false;
        releasing = h.release(n.id).finally(() => { done = true; });
        await until(async () => done || await blocked(), 'release to block or finish');
      } finally {
        gate.resume.resolve();
      }
      const [linked, released] = await Promise.all([linking, releasing]);
      assert.equal(linked.status, 201, JSON.stringify(linked));
      assert.equal(released.conflict, 'need_reserved', JSON.stringify(released));
      assert.equal((await portalStore.getNeed(n.id)).vendorAddress, p.one.address);
      // This ordering already serialized through the foreign key; also check a direct stale write.
      const other = await h.create();
      const refused = await deliveryStore.linkEscrow(h.record(other.id, h.facts(other)));
      assert.deepEqual(refused, { conflict: 'escrow_wrong_vendor' });
      await h.assertUntouched(other.id);
    });

    it('settles simultaneous releases and links into one consistent state without deadlocks', { timeout: 30000 }, async () => {
      for (let i = 0; i < 8; i += 1) {
        const n = await h.create();
        await h.claim(n.id);
        const f = h.facts(n);
        const [linked, released] = await Promise.all([h.link(n.id, f), h.release(n.id)]);
        const current = await portalStore.getNeed(n.id);
        const escrows = await deliveryStore.listEscrowsForNeeds([n.id]);
        if (linked.status === 201) {
          assert.equal(released.conflict, 'need_reserved', JSON.stringify(released));
          assert.equal(current.vendorAddress, p.one.address);
          assert.equal(escrows.length, 1);
          assert.equal(escrows[0].destination, current.vendorAddress);
        } else {
          assert.equal(linked.status, 409, JSON.stringify(linked));
          assert.equal(released.vendorAddress, null, JSON.stringify(released));
          await h.assertUntouched(n.id);
          const claimed = await h.claim(n.id, p.two);
          assert.equal(claimed.vendorAddress, p.two.address, JSON.stringify(claimed));
        }
      }
    });

    it('reports which charity needs are funded in the charity listing', { timeout: 15000 }, async () => {
      const n = await h.create();
      const stale = h.facts(n, p.two);
      await h.claim(n.id);
      const funded = async () => (await portalStore.listNeedsForCharity(p.appId)).find((row) => row.id === n.id).hasFunding;
      assert.equal(await funded(), false);
      const rejected = await h.link(n.id, stale);
      assert.equal(rejected.status, 409, JSON.stringify(rejected));
      assert.equal(await funded(), false);
      const linked = await h.link(n.id, h.facts(n));
      assert.equal(linked.status, 201, JSON.stringify(linked));
      assert.equal(await funded(), true);
    });
  });
}
