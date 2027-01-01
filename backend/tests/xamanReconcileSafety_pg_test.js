'use strict';

const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations } = require('../src/migrate');
const { createPgDonorStore } = require('../src/donorStore');
const kitLib = require('../src/releaseKit');

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const skip = !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL';

async function freshSchema({ migrationsDirectory } = {}) {
  const schema = `vc_donor_test_${randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: URL_ENV, max: 1 });
  await admin.query(`CREATE SCHEMA ${schema}`);
  const pool = new Pool({ connectionString: URL_ENV, max: 6, options: `-c search_path=${schema}` });
  await runMigrations({ pool, migrationsDirectory, log: () => {} });
  if (!migrationsDirectory) await runMigrations({ pool, log: () => {} }); // idempotent on re-run
  return {
    pool,
    async close() {
      await pool.end();
      await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.end();
    },
  };
}

const VENDOR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';

async function seedNeeds(pool, count) {
  // Minimal rows to reference (FKs only; the API suite covers publishing).
  const app = randomUUID();
  await pool.query(`INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status)
    VALUES ($1, 'charity', 'Sample Charity', '\\x00', '\\x00', '\\x00', 'verified')`, [app]);
  const ids = [];
  for (let i = 0; i < count; i += 1) {
    const id = randomUUID();
    ids.push(id);
    await pool.query(
      `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address,
         description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at)
       VALUES ($1, $2, 'Blankets', 1, 1000000, 1000000, 'Sample Vendor', $3, 'd', now() + interval '10 days', 21, $4, 'assigned', now())`,
      [id, app, VENDOR, 1000 + i]
    );
  }
  return ids;
}

/** A release kit made the way the donor's device makes it, for a sample need. */
let pairs;
async function partyPairs() {
  if (!pairs) pairs = { vendor: await kitLib.generatePartyKeyPair(), charity: await kitLib.generatePartyKeyPair() };
  return pairs;
}
async function kitFor(needId, tag) {
  const p = await partyPairs();
  const keys = { vendor: { publicKeyJwk: p.vendor.publicKeyJwk }, charity: { publicKeyJwk: p.charity.publicKeyJwk } };
  return kitLib.createReleaseKit({ need: { id: needId, vendorAddress: VENDOR, destinationTag: tag, totalDrops: '1000000' }, keys });
}
const record = (needId, kit, o = {}) => ({
  id: randomUUID(), needId, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
  destination: VENDOR, destinationTag: 1000, amountDrops: '1000000',
  cancelAfter: 900000000, method: 'manual', donorAccount: null, lastLedgerSequence: 5000,
  expiresAt: Date.now() + 15 * 60 * 1000, ...o,
});


const { createNoLlsReconciler } = require('../src/noLlsReconcile');

describe('Postgres reconcile release compares signed facts', { skip }, () => {
  let db;
  let store;
  let needs;
  before(async () => {
    db = await freshSchema();
    store = createPgDonorStore({ pool: db.pool });
    needs = await seedNeeds(db.pool, 4);
  });
  after(async () => { if (db) await db.close(); });

  for (const kind of ['no_lls', 'lls', 'lls_without_hash', 'unsigned']) {
    it('reconcile releases an unsigned read only if no signature was recorded: ' + kind, async () => {
      const needId = needs.shift();
      const kit = await kitFor(needId, 1000);
      const start = Date.now() - 16 * 60_000;
      const rec = record(needId, kit, { method: 'xaman', lastLedgerSequence: null, expiresAt: start + 15 * 60_000, startLedgerIndex: 1000 });
      const started = await store.startRequest(rec, start);
      assert.ok(!started.conflict, JSON.stringify(started));
      const uuid = randomUUID();
      await store.setPayload(rec.id, uuid);
      const xamanClient = {
        async getPayload() {
          if (kind === 'no_lls') await store.recordNoLlsPending(rec.id, { hash: 'A'.repeat(64), sequence: 77 });
          if (kind === 'lls') await store.recordSignedLls(rec.id, { hash: 'B'.repeat(64), lastLedgerSequence: 1010 });
          if (kind === 'lls_without_hash') await store.recordSignedLls(rec.id, { hash: null, lastLedgerSequence: 1010 });
          return { meta: { exists: true, uuid, resolved: false, signed: false, cancelled: false, expired: false, app_opened: true }, payload: { tx_type: 'EscrowCreate' }, response: {} };
        },
      };
      const reconciler = createNoLlsReconciler({
        donorStore: { ...store, listNoLlsCandidates: async () => [await store.getRequest(rec.id)] },
        deliveryStore: {}, ledger: {}, xamanClient, loadNeed: async () => null, linkFromLedger: async () => null, now: Date.now,
      });
      const summary = await reconciler.runOnce();
      const stored = await store.getRequest(rec.id);
      if (kind === 'unsigned') {
        assert.equal(summary.released, 1, JSON.stringify(summary));
        assert.equal(stored.xamanHold, false);
      } else {
        assert.equal(summary.released, 0, JSON.stringify(summary));
        assert.equal(summary.pending, 1, JSON.stringify(summary));
        assert.equal(stored.xamanHold, true);
        if (kind === 'no_lls') assert.equal(stored.noLlsPending, true);
        const other = await kitFor(needId, 1000);
        const next = await store.startRequest(record(needId, other), Date.now());
        assert.equal(next.conflict, 'need_reserved');
      }
    });
  }
});
