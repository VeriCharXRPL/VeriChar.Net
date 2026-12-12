'use strict';

/**
 * Donor side on Postgres: the full donor API contract on the Postgres stores, and the
 * database guarantees (a condition is used once, ever; one live reservation per need, even
 * under concurrent starts; the donor device's release kit is stored as sent and never
 * changed; each need's vendor and charity release keys are written once and differ; the
 * charity half is written once; there is no release condition pool), plus migration 009 on
 * a database from stage 5 that still had the pool table (it is dropped; old gifts keep
 * their refund path).
 * Runs only when CHARITY_PORTAL_TEST_DATABASE_URL is set, inside a fresh schema that is
 * dropped afterwards.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Pool } = require('pg');
const { runMigrations, MIGRATIONS_DIRECTORY } = require('../src/migrate');
const { createApplicationStore } = require('../src/applicationStore');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgNonceStore } = require('../src/walletProofNonces');
const { createPgDeliveryStore } = require('../src/deliveryStore');
const { createPgDonorStore } = require('../src/donorStore');
const { generateConditionPair } = require('../src/condition');
const kitLib = require('../src/releaseKit');
const { donorApiSuite } = require('./helpers/donorApiSuite');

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

donorApiSuite('Postgres', async () => {
  const db = await freshSchema();
  const applicationStore = createApplicationStore({ pool: db.pool });
  return {
    applicationStore,
    charityPortalStore: createPgCharityPortalStore({ pool: db.pool }),
    deliveryStore: createPgDeliveryStore({ pool: db.pool }),
    donorStore: createPgDonorStore({ pool: db.pool }),
    walletProofNonces: createPgNonceStore({ pool: db.pool }),
    verify: async (id, account) => {
      await applicationStore.review(id, 'in_review', 'reviewer-test');
      await applicationStore.review(id, 'verified', 'reviewer-test', { name: 'Harbor Family Shelter', summary: 'Family shelter.', account });
    },
    close: () => db.close(),
  };
}, { skip });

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
const CHARITY_WALLET = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';
const keyRecord = (needId, role, pair, o = {}) => ({
  needId, role, keyId: pair.keyId, publicKeyJwk: pair.publicKeyJwk, signerAddress: role === 'vendor' ? VENDOR : CHARITY_WALLET,
  signerPublicKey: `02${'A'.repeat(64)}`, signature: 'AB'.repeat(36), ...o,
});

const record = (needId, kit, o = {}) => ({
  id: randomUUID(), needId, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
  destination: VENDOR, destinationTag: 1000, amountDrops: '1000000',
  cancelAfter: 900000000, method: 'manual', donorAccount: null, lastLedgerSequence: 5000,
  expiresAt: Date.now() + 15 * 60 * 1000, ...o,
});

describe('donor tables enforce the rules in the database', { skip }, () => {
  let db;
  let store;
  let needIds;
  before(async () => {
    db = await freshSchema();
    store = createPgDonorStore({ pool: db.pool });
    needIds = await seedNeeds(db.pool, 4);
  });
  after(async () => { if (db) await db.close(); });

  it('lets only one of many concurrent starts reserve a need', async () => {
    const kits = await Promise.all(Array.from({ length: 5 }, () => kitFor(needIds[0], 1000)));
    const results = await Promise.all(kits.map((k) => store.startRequest(record(needIds[0], k))));
    assert.equal(results.filter((r) => r.condition).length, 1);
    assert.equal(results.filter((r) => r.conflict === 'need_reserved').length, 4);
  });

  it('stores the donor device kit as sent, and uses a condition once, ever', async () => {
    const kit = await kitFor(needIds[1], 1001);
    const started = await store.startRequest(record(needIds[1], kit, { destinationTag: 1001 }));
    assert.equal(started.condition, kit.condition);
    assert.equal(started.conditionSource, 'donor_device');
    assert.equal(started.sealedEnvelope, undefined, 'the request view carries no kit');
    const stored = await store.getReleaseKit(kit.condition);
    assert.deepEqual([stored.sealedEnvelope, stored.oracleShares], [kit.sealedEnvelope, kit.oracleShares]);
    // Same condition on another need (after this reservation): refused by UNIQUE.
    const again = await store.startRequest(record(needIds[2], kit));
    assert.equal(again.conflict, 'condition_already_used');
    // A condition an already linked escrow carries: refused by the trigger.
    const linkedKit = await kitFor(needIds[3], 1003);
    await db.pool.query(
      `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, destination_tag,
         amount_drops, cancel_after, create_tx_hash) VALUES ($1, $2, 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx', 9, $3, $4, 1003, 1000000, 900000000, $5)`,
      [randomUUID(), needIds[3], linkedKit.condition, VENDOR, 'A'.repeat(64)]
    );
    assert.equal((await store.startRequest(record(needIds[2], linkedKit))).conflict, 'condition_already_used');
  });

  it('refuses to change a stored kit, or to store a donor request without one', async () => {
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET sealed_envelope = '{}'::jsonb WHERE need_id = $1`, [needIds[1]]), /cannot be changed/);
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET oracle_shares = '[]'::jsonb WHERE need_id = $1`, [needIds[1]]), /cannot be changed/);
    const kit = await kitFor(needIds[2], 1002);
    await assert.rejects(db.pool.query(
      `INSERT INTO donor_gift_requests (id, need_id, condition, condition_source, destination, destination_tag, amount_drops, cancel_after,
         method, status, expires_at) VALUES ($1, $2, $3, 'donor_device', $4, 1002, 1000000, 900000000, 'manual', 'started', now() + interval '1 hour')`,
      [randomUUID(), needIds[2], kit.condition, VENDOR]
    ), /check/i);
    // A kit whose envelope names another condition than the row is refused too.
    const other = await kitFor(needIds[2], 1002);
    await assert.rejects(store.startRequest(record(needIds[2], kit, { sealedEnvelope: other.sealedEnvelope, destinationTag: 1002 })), /check/i);
  });

  it('has no release condition pool table', async () => {
    const { rows } = await db.pool.query("SELECT to_regclass('release_conditions') AS t");
    assert.equal(rows[0].t, null);
    assert.equal(store.conditionPoolStatus, undefined);
  });

  it('writes each need\'s vendor key and charity key once, and never the same key for both', async () => {
    const p = await partyPairs();
    const v = await store.registerReleaseKey(keyRecord(needIds[0], 'vendor', p.vendor));
    assert.deepEqual([v.existing, v.key.keyId, v.key.signerAddress], [false, p.vendor.keyId, VENDOR]);
    assert.equal((await store.registerReleaseKey(keyRecord(needIds[0], 'vendor', p.vendor))).existing, true);
    const other = await kitLib.generatePartyKeyPair();
    assert.equal((await store.registerReleaseKey(keyRecord(needIds[0], 'vendor', other))).conflict, 'release_key_already_registered');
    assert.equal((await store.registerReleaseKey(keyRecord(needIds[0], 'charity', p.vendor))).conflict, 'release_key_reused');
    await store.registerReleaseKey(keyRecord(needIds[0], 'charity', p.charity));
    const keys = await store.getReleaseKeys(needIds[0]);
    assert.deepEqual([keys.vendor.keyId, keys.charity.keyId], [p.vendor.keyId, p.charity.keyId]);
    assert.deepEqual((await store.listReleaseKeys([needIds[1]])).get(needIds[1]), { vendor: null, charity: null });
    await assert.rejects(db.pool.query("UPDATE need_release_keys SET key_id = $2 WHERE need_id = $1", [needIds[0], other.keyId]), /cannot be changed or removed/);
    await assert.rejects(db.pool.query('DELETE FROM need_release_keys WHERE need_id = $1', [needIds[0]]), /cannot be changed or removed/);
    await assert.rejects(db.pool.query(
      `INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, signer_public_key, signature)
       VALUES ($1, 'vendor', $2, $3::jsonb, $4, $5, $6)`,
      [needIds[1], other.keyId, JSON.stringify(other.privateKeyJwk), VENDOR, `02${'A'.repeat(64)}`, 'AB'.repeat(36)]
    ), /check/i, 'a private key is refused by the database');
    // The charity's device-bound key (charity portal): no raw signature, charity role only.
    const device = await kitLib.generateDeviceKeyPair();
    const viaPortal = await store.registerReleaseKey(keyRecord(needIds[1], 'charity', device, {
      signerPublicKey: null, signature: null, attestation: 'charity_wallet_session', keyProtection: 'device_webauthn',
    }));
    assert.deepEqual([viaPortal.key.attestation, viaPortal.key.keyProtection, viaPortal.key.signature], ['charity_wallet_session', 'device_webauthn', null]);
    const third = await kitLib.generatePartyKeyPair();
    await assert.rejects(db.pool.query(
      `INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address, attestation, key_protection)
       VALUES ($1, 'vendor', $2, $3::jsonb, $4, 'charity_wallet_session', 'device_webauthn')`,
      [needIds[1], third.keyId, JSON.stringify(third.publicKeyJwk), VENDOR]
    ), /attestation_shape/, 'a vendor key always needs the vendor wallet signature');
    await assert.rejects(db.pool.query(
      `INSERT INTO need_release_keys (need_id, role, key_id, public_key_jwk, signer_address)
       VALUES ($1, 'vendor', $2, $3::jsonb, $4)`,
      [needIds[1], third.keyId, JSON.stringify(third.publicKeyJwk), VENDOR]
    ), /attestation_shape/, 'a wallet_signature key without its signature is refused');
  });

  it('writes the charity half once, only for a linked donor-device gift', async () => {
    const kit = await kitFor(needIds[2], 1002);
    const started = await store.startRequest(record(needIds[2], kit, { destinationTag: 1002 }));
    assert.ok(started.id, JSON.stringify(started));
    const p = await partyPairs();
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: p.charity.privateKeyJwk, vendorKey: { publicKeyJwk: p.vendor.publicKeyJwk } });
    const statement = { kind: 'verichar/charity-half', halfHash: 'x' };
    assert.equal((await store.setCharityHalf(kit.condition, { half, statement })).conflict, 'gift_not_linked');
    const escrowId = randomUUID();
    await db.pool.query(
      `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, destination_tag,
         amount_drops, cancel_after, create_tx_hash) VALUES ($1, $2, 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx', 31, $3, $4, 1002, 1000000, 900000000, $5)`,
      [escrowId, needIds[2], kit.condition, VENDOR, 'C'.repeat(64)]
    );
    await store.markLinked(started.id, { escrowId, createTxHash: 'C'.repeat(64), donorAccount: CHARITY_WALLET });
    const saved = await store.setCharityHalf(kit.condition, { half, statement });
    assert.deepEqual([saved.existing, saved.kit.charityHalf.recipient], [false, 'vendor']);
    assert.equal((await store.setCharityHalf(kit.condition, { half, statement })).existing, true);
    const other = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: p.charity.privateKeyJwk, vendorKey: { publicKeyJwk: p.vendor.publicKeyJwk } });
    assert.equal((await store.setCharityHalf(kit.condition, { half: other, statement })).conflict, 'charity_half_already_set');
    await assert.rejects(db.pool.query("UPDATE donor_gift_requests SET charity_half = '{}'::jsonb WHERE condition = $1", [kit.condition]), /cannot be changed/);
    assert.deepEqual((await store.listLinkedKitsForDestination(VENDOR)).map((k) => k.condition), [kit.condition]);
    assert.equal((await store.setCharityHalf(`A0258020${'0'.repeat(64)}810120`, { half, statement })).conflict, 'release_kit_not_found');
  });

  it('keeps a linked request consistent and stores no readable secrets', async () => {
    await assert.rejects(db.pool.query(`UPDATE donor_gift_requests SET status = 'linked' WHERE need_id = $1`, [needIds[1]]), /check/i);
    const bad = await db.pool.query(
      `SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
        AND table_name IN ('donor_gift_requests', 'need_release_keys') AND column_name ~ '(fulfillment|preimage|seed|secret|private)'`
    );
    assert.equal(bad.rows.length, 0);
    const { rows } = await db.pool.query(`SELECT sealed_envelope::text || oracle_shares::text || COALESCE(charity_half::text, '') AS kit
      FROM donor_gift_requests WHERE sealed_envelope IS NOT NULL UNION ALL SELECT public_key_jwk::text FROM need_release_keys`);
    for (const r of rows) assert.doesNotMatch(r.kit, /A0228020|"d":|"threshold"/, 'no fulfillment, private key, or readable share');
  });
});

describe('migration 009 on a stage 5 database that still had the pool table', { skip }, () => {
  let db;
  let store;
  let needIds;
  const pool = [generateConditionPair().condition, generateConditionPair().condition];
  const oldRequest = randomUUID();
  before(async () => {
    const before009 = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-mig9-'));
    for (const f of fs.readdirSync(MIGRATIONS_DIRECTORY)) {
      if (f.endsWith('.sql') && f < '009') fs.copyFileSync(path.join(MIGRATIONS_DIRECTORY, f), path.join(before009, f));
    }
    db = await freshSchema({ migrationsDirectory: before009 });
    needIds = await seedNeeds(db.pool, 2);
    // What the stage 5 migration 008 had created on databases that ran it: the pool table
    // and a foreign key from donor_gift_requests.condition to it.
    await db.pool.query(`CREATE TABLE release_conditions (condition TEXT PRIMARY KEY, batch_id TEXT NOT NULL, uploaded_by TEXT NOT NULL,
      uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(), assigned_gift_id UUID, assigned_at TIMESTAMPTZ)`);
    await db.pool.query(`INSERT INTO release_conditions (condition, batch_id, uploaded_by) SELECT c, 'stage5', 'release-keys' FROM unnest($1::text[]) c`, [pool]);
    await db.pool.query('ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_condition_fkey FOREIGN KEY (condition) REFERENCES release_conditions(condition)');
    await db.pool.query(
      `INSERT INTO donor_gift_requests (id, need_id, condition, destination, destination_tag, amount_drops, cancel_after, method, status, expires_at)
       VALUES ($1, $2, $3, $4, 1000, 1000000, 900000000, 'manual', 'started', now() + interval '1 hour')`,
      [oldRequest, needIds[0], pool[0], VENDOR]
    );
    await runMigrations({ pool: db.pool, log: () => {} });
    await runMigrations({ pool: db.pool, log: () => {} }); // idempotent on re-run
    store = createPgDonorStore({ pool: db.pool });
  });
  after(async () => { if (db) await db.close(); });

  it('drops the pool table and its foreign key permanently', async () => {
    const { rows } = await db.pool.query("SELECT to_regclass('release_conditions') AS t");
    assert.equal(rows[0].t, null);
    const fks = await db.pool.query("SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass AND contype = 'f' AND conname = 'donor_gift_requests_condition_fkey'");
    assert.equal(fks.rows.length, 0);
  });

  it('labels the old gift legacy_stage5: readable and linkable (its refund path is unchanged), with no kit', async () => {
    const r = await store.getRequest(oldRequest);
    assert.deepEqual([r.condition, r.conditionSource, r.status], [pool[0], 'legacy_stage5', 'started']);
    assert.equal(await store.getReleaseKit(pool[0]), null, 'legacy gifts have no donor device kit');
    const escrowId = randomUUID();
    await db.pool.query(
      `INSERT INTO charity_need_escrows (id, need_id, escrow_owner, escrow_sequence, condition, destination, destination_tag,
         amount_drops, cancel_after, create_tx_hash) VALUES ($1, $2, 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx', 7, $3, $4, 1000, 1000000, 900000000, $5)`,
      [escrowId, needIds[0], pool[0], VENDOR, 'B'.repeat(64)]
    );
    const linked = await store.markLinked(oldRequest, { escrowId, createTxHash: 'B'.repeat(64), donorAccount: 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx' });
    assert.equal(linked.status, 'linked');
  });

  it('accepts new requests only from the donor device', async () => {
    await assert.rejects(db.pool.query(
      `INSERT INTO donor_gift_requests (id, need_id, condition, condition_source, destination, destination_tag, amount_drops, cancel_after, method, status, expires_at)
       VALUES ($1, $2, $3, 'legacy_stage5', $4, 1001, 1000000, 900000000, 'manual', 'started', now() + interval '1 hour')`,
      [randomUUID(), needIds[1], pool[1], VENDOR]
    ), /only on the donor's device/);
    const kit = await kitFor(needIds[1], 1001);
    // Reusing the legacy gift's condition is refused (used once, ever).
    const reuse = record(needIds[1], kit, { destinationTag: 1001, condition: pool[0], sealedEnvelope: { ...kit.sealedEnvelope, condition: pool[0] } });
    assert.equal((await store.startRequest(reuse)).conflict, 'condition_already_used');
    const started = await store.startRequest(record(needIds[1], kit, { destinationTag: 1001 }));
    assert.equal(started.conditionSource, 'donor_device');
  });
});
