'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { start } = require('../src/server');
const { runMigrations } = require('../src/migrate');

const quiet = () => {};
const fakeServer = () => http.createServer((req, res) => res.end('ok'));
const close = (server) => new Promise((resolve) => server.close(resolve));
const freePort = async () => {
  const probe = http.createServer();
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await close(probe);
  return String(port);
};

describe('server boot and auto-migration', () => {
  it('skips migrations when DATABASE_URL is unset or blank', async () => {
    for (const DATABASE_URL of [undefined, '', '   ']) {
      let calls = 0;
      const server = await start({ env: { PORT: await freePort(), DATABASE_URL }, migrate: async () => { calls += 1; }, processPrivateData: async () => {}, createServer: fakeServer, log: quiet });
      assert.equal(calls, 0);
      assert.ok(server.listening);
      await close(server);
    }
  });

  it('runs migrations before listening when DATABASE_URL is set', async () => {
    const order = [];
    const server = await start({
      env: { PORT: await freePort(), DATABASE_URL: ' postgres://user@db.internal/app ' },
      migrate: async ({ connectionString }) => { order.push(`migrate:${connectionString}`); },
      processPrivateData: async () => {},
      createServer: () => { order.push('create'); return fakeServer(); },
      log: quiet,
    });
    assert.deepEqual(order, ['migrate:postgres://user@db.internal/app', 'create']);
    await close(server);
  });

  it('fails closed: a migration error stops boot and no server is created', async () => {
    let created = false;
    await assert.rejects(start({
      env: { PORT: await freePort(), DATABASE_URL: 'postgres://db/app' },
      migrate: async () => { throw new Error('migration boom'); },
      createServer: () => { created = true; return fakeServer(); },
      log: quiet,
    }), /migration boom/);
    assert.equal(created, false);
  });

  it('rejects an invalid PORT', async () => {
    await assert.rejects(start({ env: { PORT: '70000' }, log: quiet }), /PORT must be/);
  });

  it('runMigrations applies every .sql file in order on the given pool and leaves it open', async () => {
    const queries = [];
    let ended = false;
    const locks = [];
    const recorded = [];
    const pool = { query: async (sql, params) => { if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') return { rows: [] }; if (sql.startsWith('INSERT INTO schema_migrations')) { recorded.push(params[0]); return { rows: [] }; } if (sql.startsWith('DO $$') && sql.includes('CREATE TABLE IF NOT EXISTS schema_migrations')) return { rows: [] }; (/^SELECT pg_advisory_(un)?lock\(\$1\)$/.test(sql) ? locks : queries).push(sql); return { rows: sql.includes('pg_try_advisory_lock') ? [{ locked: true }] : [] }; }, end: async () => { ended = true; } };
    const applied = await runMigrations({ pool, log: quiet });
    assert.deepEqual(locks, ['SELECT pg_advisory_lock($1)', 'SELECT pg_advisory_unlock($1)']);
    assert.deepEqual(applied, [...applied].sort());
    assert.ok(applied.includes('001_applications.sql'));
    const cleanup = applied.indexOf('043_pro_confidentiality_acceptances.sql') + 1;
    assert.deepEqual(recorded, applied);
    assert.equal(queries.length, applied.length + 4);
    assert.match(queries[cleanup + 1], /^SELECT pg_try_advisory_lock/);
    assert.match(queries[cleanup + 3], /^SELECT pg_advisory_unlock/);
    assert.match(queries[cleanup + 2], /^DELETE FROM pro_confidentiality_acceptances[\s\S]*account_fingerprint IS NOT NULL AND scrubbed_at[\s\S]*LIMIT \$1/);
    assert.match(queries[cleanup], /^SELECT 1 FROM pro_confidentiality_acceptances WHERE account_fingerprint IS NULL/);
    const migrations = queries.filter((_, i) => i < cleanup || i > cleanup + 3);
    assert.equal(ended, false);
    for (const sql of migrations) assert.match(sql, /IF (NOT )?EXISTS/);
  });

  it('runMigrations refuses to run without a connection string or pool', async () => {
    await assert.rejects(runMigrations({ connectionString: '' }), /DATABASE_URL is required/);
  });
});
