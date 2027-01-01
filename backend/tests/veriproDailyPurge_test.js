'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { start } = require('../src/server');
const { purgeExpiredConfidentiality } = require('../src/veriproDeletion');

it('purges confidentiality fingerprints daily without overlapping runs and stops when the server closes', async () => {
  const originalError = console.error;
  const errors = [];
  console.error = (message) => errors.push(message);
  const originalInterval = global.setInterval;
  const daily = [];
  global.setInterval = function (callback, delay, ...args) {
    const timer = originalInterval.call(this, callback, delay, ...args);
    if (delay === 24 * 60 * 60 * 1000) daily.push({ callback, timer });
    return timer;
  };

  let migrations = 0;
  let calls = 0;
  let release;
  const batches = [];
  const pool = {
    async query(sql, params) {
      if (sql.includes('pg_try_advisory_lock')) return { rows: [{ locked: true }] };
      if (sql.includes('pg_advisory_unlock')) return { rows: [] };
      batches.push({ sql, params });
      return { rowCount: batches.length === 1 ? 1000 : 0 };
    },
  };
  let server;
  try {
    const instance = http.createServer((req, res) => res.end('ok'));
    let listen;
    const originalListen = instance.listen.bind(instance);
    instance.listen = (port, callback) => originalListen(0, callback);
    server = await start({
      env: { PORT: '3000', DATABASE_URL: 'postgres://localhost/app' },
      migrate: async () => { migrations += 1; },
      processPrivateData: async () => {},
      createServer: () => instance,
      log() {},
      purgeConfidentiality: async () => {
        calls += 1;
        if (calls === 1) await new Promise((done) => { release = done; });
        if (calls === 2) throw Object.assign(new Error('database unavailable: private details'), { code: 'ECONNREFUSED' });
        if (calls === 3) return purgeExpiredConfidentiality(pool);
      },
    });
  } finally {
    global.setInterval = originalInterval;
  }

  try {
    assert.equal(migrations, 1);
    assert.equal(daily.length, 1);
    assert.equal(daily[0].timer.hasRef(), false);
    assert.equal(calls, 0);

    const first = daily[0].callback();
    assert.equal(calls, 1);
    await daily[0].callback();
    assert.equal(calls, 1);
    release();
    await first;

    await daily[0].callback();
    assert.equal(calls, 2);
    assert.equal(errors.length, 1);
    assert.equal(errors[0], 'Confidentiality fingerprint purge failed: ECONNREFUSED');

    await daily[0].callback();
    assert.equal(calls, 3);
    assert.equal(batches.length, 2);
    for (const batch of batches) {
      assert.match(batch.sql, /^DELETE FROM pro_confidentiality_acceptances/);
      assert.deepEqual(batch.params, [1000]);
    }

    await new Promise((resolve) => server.close(resolve));
    server = null;
    assert.equal(daily[0].timer._destroyed, true);
  } finally {
    console.error = originalError;
    if (server) await new Promise((resolve) => server.close(resolve));
    for (const item of daily) clearInterval(item.timer);
  }
});
