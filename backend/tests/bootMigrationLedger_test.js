'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { randomBytes, randomUUID, createCipheriv } = require('node:crypto');
const { Pool, Client } = require('pg');
const appData = require('../src/applicationData');
const { withKeyHeader } = require('../src/sealedRecordKey');
const { runMigrations } = require('../src/migrate');
const resealLegacyPrivateData = (...args) => require('../src/resealPrivateData').resealLegacyPrivateData(...args);
const { start } = require('../src/server');

const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;
const KEY = randomBytes(32);
const OLD_KEY = randomBytes(32);
const OTHER_KEY = randomBytes(32);
const WALLET = 'rH1K1fcekQYN6ncdcayNY2WjHfGsB7f7ee';
const CUTOFF = Date.parse('2027-03-31T00:00:00Z');
const BEFORE = CUTOFF - 24 * 60 * 60 * 1000;
const originalNow = Date.now;
const saved = {};

function legacy(value, key = KEY, header = true) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const prefix = header ? withKeyHeader(key, Buffer.alloc(0)) : Buffer.alloc(0);
  if (header) cipher.setAAD(prefix);
  const data = Buffer.concat([prefix, cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return { data, nonce, authTag: cipher.getAuthTag() };
}
const plain = (enc) => ({ private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag });
const version = (data) => (data.length >= 4 && data.subarray(0, 3).toString('ascii') === 'VCK' ? data[3] : 0);

before(() => {
  for (const name of ['APPLICATION_DATA_KEY', 'APPLICATION_DATA_KEY_PREVIOUS', 'DATABASE_SSL']) saved[name] = process.env[name];
  process.env.APPLICATION_DATA_KEY = KEY.toString('hex');
  process.env.APPLICATION_DATA_KEY_PREVIOUS = OLD_KEY.toString('hex');
  process.env.DATABASE_SSL = 'false';
  Date.now = () => BEFORE;
});
after(() => {
  Date.now = originalNow;
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

it('legacy private data is refused from 2027-03-31 00:00 UTC while version 2 still opens', () => {
  const id = randomUUID();
  const value = { organizationName: 'Harbor Shelter' };
  const records = [legacy(value), legacy(value, KEY, false), legacy(value, OLD_KEY)];
  const bound = appData.encryptPrivateData(value, KEY, { id, kind: 'charity' });
  const unbound = appData.encryptPrivateData(value, KEY);
  try {
    Date.now = () => CUTOFF - 1;
    for (const enc of records) {
      assert.deepEqual(appData.decryptPrivateData({ id, kind: 'charity', ...plain(enc) }, KEY, OLD_KEY), value);
    }
    for (const time of [CUTOFF, CUTOFF + 1]) {
      Date.now = () => time;
      for (const enc of records) {
        assert.throws(() => appData.decryptPrivateData({ id, kind: 'charity', ...plain(enc) }, KEY, OLD_KEY), /private_data_legacy_format_expired/);
        assert.throws(() => appData.decryptPrivateData(plain(enc), KEY, OLD_KEY), /private_data_legacy_format_expired/);
      }
      assert.deepEqual(appData.decryptPrivateData({ id, kind: 'charity', ...plain(bound) }, KEY, OLD_KEY), value);
      assert.deepEqual(appData.decryptPrivateData(plain(unbound), KEY, OLD_KEY), value);
      assert.throws(() => appData.decryptPrivateData({ id: randomUUID(), kind: 'charity', ...plain(bound) }, KEY, OLD_KEY));
    }
  } finally {
    Date.now = () => BEFORE;
  }
});

async function fixture(t) {
  const schema = 'boot_audit_' + randomUUID().replace(/-/g, '');
  const admin = new Client({ connectionString: url });
  await admin.connect();
  await admin.query('CREATE SCHEMA ' + schema);
  const options = '-c search_path=' + schema;
  const scoped = new URL(url);
  scoped.searchParams.set('options', options);
  const pool = new Pool({ connectionString: url, options, max: 1, connectionTimeoutMillis: 3000 });
  t.after(async () => {
    await pool.end();
    try {
      await admin.query('DROP SCHEMA ' + schema + ' CASCADE');
    } finally {
      await admin.end();
    }
  });
  const migrate = () => runMigrations({ pool, log() {} });
  await migrate();

  async function boot({ migrationPool, env: extraEnv = {}, logs = [] } = {}) {
    const instance = http.createServer((req, res) => res.end('ok'));
    const listen = instance.listen.bind(instance);
    instance.listen = (port, callback) => listen(0, callback);
    let timer;
    try {
      const server = await Promise.race([
        start({
          env: {
            PORT: '3000',
            DATABASE_URL: scoped.toString(),
            DATABASE_SSL: 'false',
            APPLICATION_DATA_KEY: KEY.toString('hex'),
            APPLICATION_DATA_KEY_PREVIOUS: OLD_KEY.toString('hex'),
            RESEAL_AT_BOOT: 'true',
            ...extraEnv,
          },
          migrate: ({ connectionString }) => runMigrations({ connectionString, pool: migrationPool, log() {} }),
          createServer: () => instance,
          log(message) { logs.push(String(message)); },
        }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('boot did not finish')), 15000);
        }),
      ]);
      await new Promise((resolve) => server.close(resolve));
    } finally {
      clearTimeout(timer);
    }
  }
  return { pool, admin, schema, migrate, boot };
}

async function insertApp(pool, enc, id = randomUUID(), kind = 'charity') {
  await pool.query(
    "INSERT INTO applications (id, kind, public_name, private_data, private_nonce, private_auth_tag, status) VALUES ($1,$2,'Sample',$3,$4,$5,'verified')",
    [id, kind, enc.data, enc.nonce, enc.authTag]);
  return id;
}

async function insertAcceptance(pool, row) {
  await pool.query('ALTER TABLE pro_confidentiality_acceptances DISABLE TRIGGER pro_confidentiality_acceptances_insert');
  try {
    if (row.member) {
      await pool.query(
        "INSERT INTO pro_confidentiality_acceptances (member_id, account, version, text_sha256, accepted_text, accepted_at, platform) VALUES ($1,$2,$3,$4,'agreement',NOW(),'web')",
        [row.member, WALLET, row.version, 'b'.repeat(64)]);
    } else {
      await pool.query(
        "INSERT INTO pro_confidentiality_acceptances (version, text_sha256, accepted_at, account_fingerprint, account_fingerprint_key_id, scrubbed_at) VALUES ($1,$2,NOW(),$3,$4,NOW() - ($5::int * INTERVAL '1 year'))",
        [row.version, 'a'.repeat(64), row.marker.repeat(128), 'a'.repeat(16), row.years]);
    }
  } finally {
    await pool.query('ALTER TABLE pro_confidentiality_acceptances ENABLE TRIGGER pro_confidentiality_acceptances_insert');
  }
}

describe('boot migrations and re-encryption on Postgres', { skip: !url && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, () => {
  it('boots with one connection, scrubs orphans, and purges expired confidentiality records', async (t) => {
    const { pool, boot } = await fixture(t);
    await pool.query(
      "INSERT INTO veripro_members (id, member_role, organization_name, trade_category, jurisdiction, xrpl_address, public_record_source, public_record_id, contact_email) VALUES ('live-member','professional','Live Org','electrical','TX',$1,'state_contractor_license','123','ops@example.org')",
      [WALLET]);
    await pool.query(
      "INSERT INTO pro_confidentiality_acceptances (member_id, account, version, text_sha256, accepted_text, accepted_at, platform) VALUES ('live-member',$1,'live',$2,'agreement',NOW(),'web')",
      [WALLET, 'e'.repeat(64)]);
    await insertAcceptance(pool, { member: 'missing-member', version: 'orphan' });
    await insertAcceptance(pool, { version: 'expired', years: 8, marker: 'c' });
    await insertAcceptance(pool, { version: 'recent', years: 1, marker: 'd' });

    const locksDuringPurge = [];
    const observed = {
      get totalCount() { return pool.totalCount; },
      query: (...args) => pool.query(...args),
      async connect() {
        const client = await pool.connect();
        return {
          async query(sql, params) {
            if (typeof sql === 'string' && sql.startsWith('DELETE FROM pro_confidentiality_acceptances')) {
              const locks = await client.query("SELECT count(*)::int AS n FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted");
              locksDuringPurge.push(locks.rows[0].n);
            }
            return client.query(sql, params);
          },
          release: (error) => client.release(error),
        };
      },
    };
    await boot({ migrationPool: observed });
    assert.deepEqual(locksDuringPurge, [2]);
    const rows = (await pool.query(
      'SELECT version, member_id, account, accepted_text, account_fingerprint, scrubbed_at FROM pro_confidentiality_acceptances ORDER BY version')).rows;
    assert.deepEqual(rows.map((r) => r.version), ['live', 'orphan', 'recent']);
    assert.equal(rows[0].account, WALLET);
    assert.equal(rows[1].member_id, null);
    assert.equal(rows[1].account, null);
    assert.equal(rows[1].accepted_text, null);
    assert.match(rows[1].account_fingerprint, /^[0-9a-f]{128}$/);
    assert.ok(rows[1].scrubbed_at);
    await boot();
  });

  it('leaves fingerprints untouched when another process holds the purge lock', async (t) => {
    const { pool, admin, schema, boot } = await fixture(t);
    await insertAcceptance(pool, { version: 'expired', years: 8, marker: 'c' });
    const lock = "hashtextextended('veripro_confidentiality_purge:' || $1::text, 0)";
    await admin.query('SELECT pg_advisory_lock(' + lock + ')', [schema]);
    try {
      await boot();
      assert.equal((await pool.query("SELECT 1 FROM pro_confidentiality_acceptances WHERE version='expired'")).rowCount, 1);
    } finally {
      await admin.query('SELECT pg_advisory_unlock(' + lock + ')', [schema]);
    }
    await boot();
    assert.equal((await pool.query("SELECT 1 FROM pro_confidentiality_acceptances WHERE version='expired'")).rowCount, 0);
  });

  it('does not restore cleared destination tags when the 046 constraint was dropped manually', async (t) => {
    const { pool, schema, boot } = await fixture(t);
    const files = require('node:fs').readdirSync(require('node:path').join(__dirname, '..', 'migrations')).filter((f) => f.endsWith('.sql')).sort();
    const ledger = (await pool.query('SELECT filename, applied_at FROM schema_migrations ORDER BY filename')).rows;
    assert.deepEqual(ledger.map((r) => r.filename), files);
    for (const r of ledger) assert.ok(r.applied_at instanceof Date);

    const app = await insertApp(pool, appData.encryptPrivateData({ legalName: 'Sample' }, KEY));
    const cleared = randomUUID();
    await pool.query(
      "INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at, status) VALUES ($1,$2,'Deleted',1,1,1,'Vendor',$3,'Deleted',now() + interval '5 days',7,NULL,'assigned',now(),'withdrawn')",
      [cleared, app, WALLET]);

    const constraint = async () => (await pool.query(
      "SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_destination_tag_required'")).rowCount;
    const tag = async () => (await pool.query('SELECT destination_tag FROM charity_needs WHERE id=$1', [cleared])).rows[0].destination_tag;

    await pool.query('ALTER TABLE charity_needs DROP CONSTRAINT charity_needs_destination_tag_required');
    await boot();
    assert.equal(await tag(), null);
    assert.equal(await constraint(), 1);
    assert.deepEqual((await pool.query('SELECT filename, applied_at FROM schema_migrations ORDER BY filename')).rows, ledger);

    // Upgrade a database that applied 046 before the ledger existed.
    await pool.query('DROP TABLE ' + schema + '.schema_migrations');
    await boot();
    assert.equal(await tag(), null);
    assert.equal((await pool.query("SELECT 1 FROM schema_migrations WHERE filename='046_need_destination_tag_check.sql'")).rowCount, 1);
  });

  it('preserves cleared destination tags when the ledger exists but the 046 row is missing', async (t) => {
    const { pool, boot } = await fixture(t);
    const app = await insertApp(pool, legacy({ legalName: 'Sample' }));
    const cleared = randomUUID();
    await pool.query(
      "INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops, vendor_name, vendor_address, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source, destination_tag_assigned_at, status) VALUES ($1,$2,'Deleted',1,1,1,'Vendor',$3,'Deleted',now() + interval '5 days',7,NULL,'assigned',now(),'withdrawn')",
      [cleared, app, WALLET]);
    for (const drop of [false, true]) {
      await pool.query("DELETE FROM schema_migrations WHERE filename LIKE '046%'");
      if (drop) await pool.query('ALTER TABLE charity_needs DROP CONSTRAINT charity_needs_destination_tag_required');
      await boot();
      assert.equal((await pool.query('SELECT destination_tag FROM charity_needs WHERE id=$1', [cleared])).rows[0].destination_tag, null);
      assert.equal((await pool.query("SELECT 1 FROM schema_migrations WHERE filename='046_need_destination_tag_check.sql'")).rowCount, 1);
    }
  });

  it('commits or rolls back each migration together with its ledger row', async (t) => {
    const { pool } = await fixture(t);
    const fs = require('node:fs');
    const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(), 'vc-atomic-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const files = {
      '900_plain.sql': "-- COMMIT;\nCREATE TABLE IF NOT EXISTS atomic_plain (id INT, note TEXT DEFAULT 'COMMIT;');\nDO $$ BEGIN PERFORM 1; END $$;\n",
      '901_own.sql': "-- own transaction\nBEGIN;\nCREATE TABLE IF NOT EXISTS atomic_own (id INT);\nDO $body$ BEGIN PERFORM 'COMMIT;'; END $body$;\nCOMMIT;\n-- done\n",
    };
    for (const [name, sql] of Object.entries(files)) fs.writeFileSync(require('node:path').join(dir, name), sql);
    await pool.query("ALTER TABLE schema_migrations ADD CONSTRAINT reject_test_migrations CHECK (filename NOT IN ('900_plain.sql','901_own.sql'))");
    await assert.rejects(runMigrations({ pool, migrationsDirectory: dir, log() {} }), /reject_test_migrations/);
    assert.equal((await pool.query("SELECT to_regclass('atomic_plain') AS t")).rows[0].t, null);

    await pool.query('ALTER TABLE schema_migrations DROP CONSTRAINT reject_test_migrations');
    await pool.query("ALTER TABLE schema_migrations ADD CONSTRAINT reject_test_migrations CHECK (filename <> '901_own.sql')");
    await assert.rejects(runMigrations({ pool, migrationsDirectory: dir, log() {} }), /reject_test_migrations/);
    assert.notEqual((await pool.query("SELECT to_regclass('atomic_plain') AS t")).rows[0].t, null);
    assert.equal((await pool.query("SELECT to_regclass('atomic_own') AS t")).rows[0].t, null);
    assert.deepEqual((await pool.query("SELECT filename FROM schema_migrations WHERE filename LIKE '90%' ORDER BY filename")).rows,
      [{ filename: '900_plain.sql' }]);

    await pool.query('ALTER TABLE schema_migrations DROP CONSTRAINT reject_test_migrations');
    await runMigrations({ pool, migrationsDirectory: dir, log() {} });
    assert.notEqual((await pool.query("SELECT to_regclass('atomic_own') AS t")).rows[0].t, null);
    assert.deepEqual((await pool.query("SELECT filename FROM schema_migrations WHERE filename LIKE '90%' ORDER BY filename")).rows,
      [{ filename: '900_plain.sql' }, { filename: '901_own.sql' }]);

    fs.writeFileSync(require('node:path').join(dir, '902_broken.sql'), "BEGIN; CREATE TABLE IF NOT EXISTS atomic_broken (id INT); SELECT 1/0; COMMIT;");
    await assert.rejects(runMigrations({ pool, migrationsDirectory: dir, log() {} }), /division by zero/);
    assert.equal((await pool.query("SELECT to_regclass('atomic_broken') AS t")).rows[0].t, null);
    assert.equal((await pool.query("SELECT 1 FROM schema_migrations WHERE filename='902_broken.sql'")).rowCount, 0);
  });

  it('does not rewrite legacy private data at boot unless re-encryption is explicitly enabled', async (t) => {
    const { pool, boot } = await fixture(t);
    const id = await insertApp(pool, legacy({ organizationName: 'Unchanged' }));
    const read = async () => (await pool.query('SELECT private_data, private_nonce, private_auth_tag FROM applications WHERE id=$1', [id])).rows[0];
    const beforeBoot = await read();
    for (const flag of [undefined, 'false', 'TRUE', '1']) {
      await boot({ env: { RESEAL_AT_BOOT: flag } });
      assert.deepEqual(await read(), beforeBoot);
    }
    await boot({ env: { RESEAL_AT_BOOT: 'true' } });
    assert.equal(version((await read()).private_data), 2);
  });

  it('logs only the counts of remaining legacy private data at boot', async (t) => {
    const { pool, boot } = await fixture(t);
    const secret = { organizationName: 'Private Organization Name' };
    const id = await insertApp(pool, legacy(secret));
    await insertApp(pool, legacy(secret, KEY, false));
    await insertApp(pool, { data: Buffer.alloc(0), nonce: Buffer.alloc(0), authTag: Buffer.alloc(0) });
    const note = legacy({ note: 'Private reviewer note' });
    await pool.query(
      "INSERT INTO application_review_events (application_id, event_type, note_data, note_nonce, note_auth_tag, reviewer_id) VALUES ($1,'manual_check',$2,$3,$4,'reviewer')",
      [id, note.data, note.nonce, note.authTag]);
    const beforeBoot = (await pool.query('SELECT * FROM applications ORDER BY id')).rows;

    const logs = [];
    await boot({ logs, env: { RESEAL_AT_BOOT: undefined, APPLICATION_DATA_KEY: undefined } });
    assert.deepEqual(logs.filter((l) => l.startsWith('Legacy private data')), [
      'Legacy private data remaining: 3 (applications=2, application_review_events=1, charity_xaman_requests=0, delivery_location_evidence=0).',
    ]);
    assert.deepEqual((await pool.query('SELECT * FROM applications ORDER BY id')).rows, beforeBoot);
    assert.equal(logs.some((l) => l.includes('Private Organization Name') || l.includes('Private reviewer note') || l.includes(id)), false);

    logs.length = 0;
    await boot({ logs, env: { RESEAL_AT_BOOT: 'true' } });
    assert.deepEqual(logs.filter((l) => l.startsWith('Legacy private data')), [
      'Legacy private data remaining: 0 (applications=0, application_review_events=0, charity_xaman_requests=0, delivery_location_evidence=0).',
    ]);
  });

  it('re-encrypts every stored legacy value at boot, binding applications to their rows', async (t) => {
    const { pool, boot } = await fixture(t);
    const value = { organizationName: 'Harbor Shelter' };
    const a = await insertApp(pool, legacy(value));
    const b = await insertApp(pool, legacy(value, OLD_KEY, false), randomUUID(), 'veripro_member');
    const c = await insertApp(pool, legacy(value, KEY, false));
    const currentValue = { organizationName: 'Current' };
    const d = randomUUID();
    await insertApp(pool, appData.encryptPrivateData(currentValue, OLD_KEY, { id: d, kind: 'charity' }), d);
    const empty = await insertApp(pool, { data: Buffer.alloc(0), nonce: Buffer.alloc(0), authTag: Buffer.alloc(0) });
    const bad = legacy(value, OTHER_KEY);
    const unreadable = await insertApp(pool, bad);

    const note = legacy({ note: 'Reviewed' }, OLD_KEY);
    await pool.query(
      "INSERT INTO application_review_events (application_id, event_type, note_data, note_nonce, note_auth_tag, reviewer_id) VALUES ($1,'manual_check',$2,$3,$4,'reviewer'), ($1,'manual_check',NULL,NULL,NULL,'reviewer')",
      [a, note.data, note.nonce, note.authTag]);
    const ein = legacy({ ein: '12-3456789' }, KEY, false);
    const request = randomUUID();
    await pool.query(
      "INSERT INTO charity_xaman_requests (id, secret_hash, payload_uuid, nonce, message_hash, issued_at, ein_data, ein_nonce, ein_auth_tag, expires_at) VALUES ($1,$2,$3,$2,$2,NOW(),$4,$5,$6,NOW() + interval '10 minutes')",
      [request, 'a'.repeat(64), randomUUID(), ein.data, ein.nonce, ein.authTag]);
    const location = legacy({ latitude: 30.1, longitude: -97.7 });
    await pool.query('ALTER TABLE delivery_location_evidence DROP CONSTRAINT delivery_location_evidence_proof_id_fkey');
    await pool.query(
      "INSERT INTO delivery_location_evidence (id, proof_id, role, consent_version, consent_accepted_at, sealed_data, sealed_nonce, sealed_auth_tag) VALUES ($1,$2,'vendor','verichar/location-photo-consent/v1',NOW(),$3,$4,$5)",
      [randomUUID(), randomUUID(), location.data, location.nonce, location.authTag]);

    const snapshot = async () => {
      const out = {};
      for (const table of ['applications', 'application_review_events', 'charity_xaman_requests', 'delivery_location_evidence']) {
        out[table] = (await pool.query('SELECT * FROM ' + table + ' ORDER BY id')).rows;
      }
      return out;
    };
    const previous = await snapshot();
    await boot();
    const current = await snapshot();
    const apps = new Map(current.applications.map((r) => [r.id, r]));

    try {
      Date.now = () => CUTOFF;
      for (const id of [a, b, c]) {
        const row = apps.get(id);
        assert.equal(version(row.private_data), 2);
        assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(row, KEY, OLD_KEY), { value, usedPrevious: false });
        assert.throws(() => appData.decryptPrivateData({ ...row, id: randomUUID() }, KEY, OLD_KEY));
        assert.throws(() => appData.decryptPrivateData({
          private_data: row.private_data, private_nonce: row.private_nonce, private_auth_tag: row.private_auth_tag,
        }, KEY, OLD_KEY));
      }
      assert.deepEqual(appData.decryptPrivateData(apps.get(d), KEY, OLD_KEY), currentValue);
      const checks = [
        [current.application_review_events[0], 'note', { note: 'Reviewed' }],
        [current.charity_xaman_requests[0], 'ein', { ein: '12-3456789' }],
        [current.delivery_location_evidence[0], 'sealed', { latitude: 30.1, longitude: -97.7 }],
      ];
      for (const [row, prefix, expected] of checks) {
        assert.equal(version(row[prefix + '_data']), 2);
        assert.deepEqual(appData.decryptPrivateData({
          private_data: row[prefix + '_data'], private_nonce: row[prefix + '_nonce'], private_auth_tag: row[prefix + '_auth_tag'],
        }, KEY, OLD_KEY), expected);
      }
    } finally {
      Date.now = () => BEFORE;
    }
    for (const id of [d, empty, unreadable]) {
      assert.deepEqual(apps.get(id), previous.applications.find((r) => r.id === id));
    }
    assert.deepEqual(current.application_review_events[1], previous.application_review_events[1]);
    for (const id of [a, b, c]) {
      assert.deepEqual(apps.get(id).updated_at, previous.applications.find((r) => r.id === id).updated_at);
    }

    await boot();
    assert.deepEqual(await snapshot(), current);
  });

  it('resumes an interrupted batched sweep and preserves concurrent changes', async (t) => {
    const { pool } = await fixture(t);
    const ids = [];
    for (let i = 0; i < 5; i += 1) ids.push(await insertApp(pool, legacy({ n: i })));
    ids.sort();

    const client = await pool.connect();
    let updates = 0;
    const limits = [];
    const interrupted = {
      async query(sql, params) {
        if (sql.includes('FROM applications') && sql.includes('LIMIT')) limits.push(params[0]);
        if (sql.startsWith('UPDATE applications')) {
          updates += 1;
          if (updates === 3) throw new Error('interrupted');
        }
        return client.query(sql, params);
      },
    };
    try {
      await assert.rejects(
        resealLegacyPrivateData(interrupted, { key: KEY, previousKey: OLD_KEY, batchSize: 2, log() {} }),
        /interrupted/);
    } finally {
      client.release();
    }
    assert.deepEqual(limits, [2, 2]);
    const midway = (await pool.query('SELECT id, private_data FROM applications ORDER BY id')).rows;
    assert.deepEqual(midway.map((r) => version(r.private_data)), [2, 2, 1, 1, 1]);

    const second = await pool.connect();
    let changed = false;
    let result;
    try {
      result = await resealLegacyPrivateData({
        async query(sql, params) {
          if (!changed && sql.startsWith('UPDATE applications')) {
            changed = true;
            await second.query("UPDATE applications SET private_data=''::bytea, private_nonce=''::bytea, private_auth_tag=''::bytea WHERE id=$1", [params[0]]);
          }
          return second.query(sql, params);
        },
      }, { key: KEY, previousKey: OLD_KEY, batchSize: 2, log() {} });
    } finally {
      second.release();
    }
    assert.deepEqual(result, { resealed: 2, unreadable: 0, skipped: 1 });
    const final = (await pool.query('SELECT id, kind, private_data, private_nonce, private_auth_tag FROM applications ORDER BY id')).rows;
    assert.deepEqual(final[0].private_data, midway[0].private_data);
    assert.deepEqual(final[1].private_data, midway[1].private_data);
    assert.equal(final[2].private_data.length, 0);

    const late = await insertApp(pool, legacy({ late: true }));
    try {
      Date.now = () => CUTOFF;
      assert.deepEqual(
        await resealLegacyPrivateData(pool, { key: KEY, previousKey: OLD_KEY, log() {} }),
        { resealed: 0, unreadable: 1, skipped: 0 });
      assert.equal(version((await pool.query('SELECT private_data FROM applications WHERE id=$1', [late])).rows[0].private_data), 1);
    } finally {
      Date.now = () => BEFORE;
    }
    assert.deepEqual(
      await resealLegacyPrivateData(pool, { key: KEY, previousKey: OLD_KEY, log() {} }),
      { resealed: 1, unreadable: 0, skipped: 0 });
  });
});
