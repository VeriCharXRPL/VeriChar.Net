'use strict';

/**
 * Registry sync hardening: EO BMF download timeouts are decoupled from Postgres insert time,
 * UNNEST bulk loads give the same rows as the old multi-row inserts, direct loads no longer use a
 * staging table (a rollback still restores the previous snapshot), and registryDatasets.js maps
 * timeouts / Postgres failures to stable codes and logs one safe line per failed dataset.
 *
 * Postgres parts run only when CHARITY_PORTAL_TEST_DATABASE_URL is set, in a fresh schema.
 */

const { randomBytes } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  BATCH_SIZE, IRS_EO_BMF_REGIONS, makeUnnestUpsert, syncEoBmfRegistry,
} = require('../src/irsRegistry');
const { errorCode, syncRegistryDatasets , getRegistryStatus } = require('../src/registryDatasets');
const { makeZip } = require('./helpers/zip');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const HEADER = 'EIN,NAME,STATE,SUBSECTION,DEDUCTIBILITY';
const eoRow = (n, name = `Org ${n}`, sub = '03') => `${String(n).padStart(9, '0')},"${name}",NY,${sub},1`;
const regionOf = (url) => url.match(/eo(\d)\.csv$/)[1];

function csvResponse(text, { chunkSize = 64, delayMs = 0 } = {}) {
  const buf = Buffer.from(text);
  async function* chunks() {
    for (let i = 0; i < buf.length; i += chunkSize) {
      if (delayMs) await sleep(delayMs);
      yield buf.subarray(i, i + chunkSize);
    }
  }
  return { ok: true, status: 200, body: chunks(), headers: { get: () => 'Thu, 17 Dec 2026 00:00:00 GMT' } };
}

function regionCsv(region, count = 12) {
  return [HEADER, ...Array.from({ length: count }, (_, i) => eoRow(Number(region) * 100_000 + i))].join('\n');
}

/** Fake pg client recording queries; EO BMF inserts can be slowed down. */
function fakeClient({ insertDelayMs = 0 } = {}) {
  const queries = [];
  return {
    queries,
    query: async (text, values) => {
      queries.push({ text, values });
      if (insertDelayMs && text.includes('UNNEST')) await sleep(insertDelayMs);
      if (text.includes('SELECT COUNT(*)')) return { rows: [{ count: '0' }] };
      return { rows: [] };
    },
    release: () => {},
  };
}

describe('EO BMF download timeouts are decoupled from database insert time', () => {
  it('a slow database (inserts far longer than the timeouts) never aborts a healthy download', async () => {
    const client = fakeClient({ insertDelayMs: 120 });
    const started = Date.now();
    await syncEoBmfRegistry({
      pool: { connect: async () => client },
      fetchImpl: async (url) => csvResponse(regionCsv(regionOf(url)), { chunkSize: 40 }),
      headersTimeoutMs: 150,
      idleTimeoutMs: 150,
    });
    assert.ok(Date.now() - started > 4 * 120, 'inserts really were slower than the timeouts');
    assert.equal(client.queries.at(-1).text, 'COMMIT');
  });

  it('a slow but progressing download (every chunk within the idle timeout) succeeds', async () => {
    const client = fakeClient();
    await syncEoBmfRegistry({
      pool: { connect: async () => client },
      fetchImpl: async (url) => csvResponse(regionCsv(regionOf(url)), { chunkSize: 50, delayMs: 25 }),
      headersTimeoutMs: 200,
      idleTimeoutMs: 200,
    });
    assert.equal(client.queries.at(-1).text, 'COMMIT');
  });

  it('a download whose headers never arrive times out cleanly and aborts the request', async () => {
    const client = fakeClient();
    let seenSignal;
    await assert.rejects(
      syncEoBmfRegistry({
        pool: { connect: async () => client },
        fetchImpl: (url, { signal }) => { seenSignal = signal; return new Promise(() => {}); },
        headersTimeoutMs: 60,
        idleTimeoutMs: 60,
      }),
      (error) => error.code === 'irs_eo_bmf_download_timeout_region_1'
        && error.phase === 'download_headers' && error.region === '1' && error.dataset === 'eo_bmf'
    );
    assert.equal(seenSignal.aborted, true);
    assert.ok(client.queries.some(({ text }) => text === 'ROLLBACK'));
    assert.equal(client.queries.some(({ text }) => text === 'COMMIT'), false);
  });

  it('a stalled body (no chunk within the idle timeout) times out cleanly and releases the stream', async () => {
    const client = fakeClient();
    let released = false;
    const stalledBody = {
      [Symbol.asyncIterator]() {
        let first = true;
        return {
          next: () => {
            if (first) {
              first = false;
              return Promise.resolve({ value: Buffer.from(`${HEADER}\n${eoRow(1)}\n`), done: false });
            }
            return new Promise(() => {});
          },
          return: async () => { released = true; return { done: true }; },
        };
      },
    };
    await assert.rejects(
      syncEoBmfRegistry({
        pool: { connect: async () => client },
        fetchImpl: async () => ({ ok: true, status: 200, body: stalledBody, headers: { get: () => null } }),
        headersTimeoutMs: 80,
        idleTimeoutMs: 80,
      }),
      (error) => error.code === 'irs_eo_bmf_download_timeout_region_1' && error.phase === 'download_body'
    );
    await sleep(5);
    assert.equal(released, true);
    assert.ok(client.queries.some(({ text }) => text === 'ROLLBACK'));
  });

  it('a timeout in a later region reports that region and the rows processed so far', async () => {
    const client = fakeClient();
    await assert.rejects(
      syncEoBmfRegistry({
        pool: { connect: async () => client },
        fetchImpl: async (url) => (regionOf(url) === '3' ? new Promise(() => {}) : csvResponse(regionCsv(regionOf(url)))),
        headersTimeoutMs: 60,
        idleTimeoutMs: 60,
      }),
      (error) => error.code === 'irs_eo_bmf_download_timeout_region_3' && error.region === '3'
        && error.rowsProcessed === 24
    );
  });
});

describe('EO BMF UNNEST bulk load', () => {
  it('builds array parameters and keeps the last record for an EIN repeated in a batch', () => {
    const rec = (ein, name) => ({
      ein, organizationName: name, state: 'NY', subsectionCode: '03', deductibilityCode: '1', sourceRegion: '1',
    });
    const q = makeUnnestUpsert([rec('000000001', 'First'), rec('000000002', 'Two'), rec('000000001', 'Last')], 'sid');
    assert.match(q.text, /UNNEST\(\$1::text\[\], \$2::text\[\]/);
    assert.match(q.text, /ON CONFLICT \(ein\) DO UPDATE/);
    assert.equal(q.values.length, 7);
    assert.deepEqual(q.values[0], ['000000001', '000000002']);
    assert.deepEqual(q.values[1], ['Last', 'Two']);
    assert.equal(q.values[6], 'sid');
    assert.equal(BATCH_SIZE, 4000);
  });

  it('uses UNNEST batches of up to 4,000 rows and passes record values only as parameters', async () => {
    const client = fakeClient();
    const rows = Array.from({ length: 8_500 }, (_, i) => eoRow(i + 1, "Robert'); DROP TABLE x;--"));
    await syncEoBmfRegistry({
      pool: { connect: async () => client },
      fetchImpl: async (url) => csvResponse(
        [HEADER, ...(regionOf(url) === '1' ? rows : [eoRow(900_000 + Number(regionOf(url)))])].join('\n'),
        { chunkSize: 65536 }
      ),
    });
    const inserts = client.queries.filter(({ text }) => text.includes('UNNEST'));
    assert.deepEqual(inserts.map(({ values }) => values[0].length), [4000, 4000, 500, 1, 1, 1]);
    assert.ok(inserts.every(({ text }) => !text.includes('DROP TABLE')));
    assert.ok(inserts[0].values[1][0].includes('DROP TABLE'));
    assert.equal(client.queries.some(({ text }) => /CREATE TEMP TABLE/i.test(text)), false);
  });
});

describe('registry sync error mapping', () => {
  const pgError = (code) => Object.assign(new Error('db failure'), { code, severity: 'ERROR' });

  it('maps timeouts, aborts, and Postgres failures to stable codes', () => {
    assert.equal(errorCode(Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' })), 'dataset_timeout');
    assert.equal(errorCode(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' })), 'dataset_timeout');
    const wrapped = new TypeError('fetch failed');
    wrapped.cause = Object.assign(new Error('timeout'), { name: 'TimeoutError' });
    assert.equal(errorCode(wrapped), 'dataset_timeout');
    assert.equal(errorCode(pgError('53100')), 'database_disk_full');
    assert.equal(errorCode(pgError('57014')), 'database_timeout');
    assert.equal(errorCode(pgError('53200')), 'database_out_of_memory');
    assert.equal(errorCode(pgError('42P01')), 'database_error');
    assert.equal(errorCode(Object.assign(new Error('irs_download_timeout'), { code: 'irs_download_timeout' })), 'irs_download_timeout');
    assert.equal(errorCode(Object.assign(new Error('x'), { code: 'irs_eo_bmf_download_timeout_region_2' })), 'irs_eo_bmf_download_timeout_region_2');
    assert.equal(errorCode(new Error('empty_pub78')), 'empty_pub78');
    assert.equal(errorCode(new Error('something odd happened')), 'sync_failed');
  });
});

/** Pool that records registry_sync_runs and lets a chosen statement fail. */
function recordingPool({ failOn } = {}) {
  const runs = [];
  const client = {
    query: async (text) => {
      if (text.includes('pg_try_advisory_lock')) return { rows: [{ ok: true }] };
      if (failOn && failOn.match.test(text)) throw failOn.error;
      if (text.includes('SELECT COUNT(*)')) return { rows: [{ count: '1' }] };
      return { rows: [] };
    },
    release: () => {},
  };
  return {
    runs,
    connect: async () => client,
    query: async (text, values) => {
      if (text.includes('INSERT INTO registry_sync_runs')) runs.push({ id: values[0], dataset: values[1] });
      if (text.includes('UPDATE registry_sync_runs')) {
        const run = runs.find((r) => r.id === values[0]);
        if (run) Object.assign(run, { status: values[1], finishedAt: values[2], recordCount: values[3], sourceUrls: values[4], lastModified: values[5], checksums: values[6], errorCode: values[7], recordCounts: values[8] });
      }
      return { rows: [] };
    },
  };
}

function zipResponse(name, text) {
  const buf = makeZip([[name, text]]);
  return {
    ok: true,
    status: 200,
    url: undefined,
    headers: { get: () => null },
    arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length),
  };
}

describe('registry sync failure logging', () => {
  it('logs one safe structured line for an EO BMF download timeout and records the timeout code', async () => {
    const pool = recordingPool();
    const lines = [];
    const result = await syncRegistryDatasets({
      pool,
      datasets: ['eo_bmf'],
      trigger: 'test',
      fetchImpl: async (url, { signal }) => {
        // Behave like fetch with an AbortSignal that fired: reject with its TimeoutError reason.
        if (regionOf(url) === '1') {
          await sleep(5);
          throw Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' });
        }
        return csvResponse(regionCsv(regionOf(url)));
      },
      logError: (line) => lines.push(line),
    });
    assert.deepEqual(result.results, [{ dataset: 'eo_bmf', status: 'failed', errorCode: 'dataset_timeout' }]);
    assert.equal(pool.runs[0].errorCode, 'dataset_timeout');
    assert.equal(lines.length, 1);
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.event, 'registry_dataset_sync_failed');
    assert.equal(entry.dataset, 'eo_bmf');
    assert.equal(entry.region, '1');
    assert.equal(entry.phase, 'download_headers');
    assert.equal(entry.errorName, 'TimeoutError');
    assert.equal(entry.errorCode, 'dataset_timeout');
    assert.equal(typeof entry.elapsedMs, 'number');
    assert.equal(lines[0].includes('\n'), false);
  });

  it('maps a Postgres disk-full error and never logs URLs, connection strings, or row data', async () => {
    const diskFull = Object.assign(
      new Error('could not extend file "base/16384/17000": wrote only 0 of 8192 bytes at block 12 postgres://user:secret@db.internal/verichar EIN 123456789 Lakeside'),
      { code: '53100', severity: 'ERROR' }
    );
    const pool = recordingPool({ failOn: { match: /UNNEST/, error: diskFull } });
    const lines = [];
    const result = await syncRegistryDatasets({
      pool,
      datasets: ['pub78'],
      trigger: 'test',
      fetchImpl: async () => zipResponse('data-download-pub78.txt', '\r\n123456789|Lakeside Food Pantry|Springfield|IL|United States|PC\r\n'),
      logError: (line) => lines.push(line),
    });
    assert.deepEqual(result.results, [{ dataset: 'pub78', status: 'failed', errorCode: 'database_disk_full' }]);
    assert.equal(lines.length, 1);
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.pgCode, '53100');
    assert.equal(entry.errorCode, 'database_disk_full');
    assert.equal(entry.phase, 'insert');
    assert.equal(entry.rowsProcessed, 1);
    assert.equal(entry.message, null);
    for (const secret of ['secret', 'postgres://', 'db.internal', '123456789', 'Lakeside', 'https://']) {
      assert.equal(lines[0].includes(secret), false, secret);
    }
  });

  it('reports a Pub 78 download timeout as irs_download_timeout', async () => {
    const pool = recordingPool();
    const lines = [];
    const result = await syncRegistryDatasets({
      pool,
      datasets: ['pub78'],
      trigger: 'test',
      fetchImpl: async () => { throw Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' }); },
      logError: (line) => lines.push(line),
    });
    assert.equal(result.results[0].errorCode, 'irs_download_timeout');
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.phase, 'download');
    assert.equal(entry.causeName, 'TimeoutError');
  });

  it('stores and returns separate OFAC entity, normalized-name, and XRP address counts', async () => {
    const pool = recordingPool();
    const origQuery = pool.query;
    pool.query = async (text, values) => {
      if (text.includes('SELECT DISTINCT ON (dataset, status =')) {
        return {
          rows: pool.runs.filter((r) => r.status === 'success').map((r) => ({
            dataset: r.dataset, status: r.status, started_at: new Date(), finished_at: r.finishedAt,
            record_count: r.recordCount, record_counts: r.recordCounts, source_urls: r.sourceUrls,
            last_modified: r.lastModified, checksums: r.checksums, error_code: r.errorCode,
          })),
        };
      }
      if (text.includes('SELECT DISTINCT ON (dataset)')) {
        return {
          rows: pool.runs.map((r) => ({
            dataset: r.dataset, status: r.status, started_at: new Date(), finished_at: r.finishedAt, error_code: r.errorCode,
          })),
        };
      }
      return origQuery(text, values);
    };
    const sdn = [
      '101,"ENTITY ONE","Entity","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","Digital Currency Address - XRP rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe;"',
      '102,"ENTITY TWO","Individual","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- "',
    ].join('\n');
    const alt = '101,1,"aka","ENTITY ONE ALIAS"\n';
    const comments = '101,""\n';
    const result = await syncRegistryDatasets({
      pool,
      datasets: ['ofac_sdn'],
      trigger: 'test',
      fetchImpl: async (url) => {
        const body = url.endsWith('SDN.CSV') ? sdn : url.endsWith('ALT.CSV') ? alt : comments;
        const buf = Buffer.from(body, 'utf8'); return { ok: true, status: 200, url, headers: { get: () => null }, text: async () => body, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) };
      },
    });
    assert.deepEqual(result.results, [{
      dataset: 'ofac_sdn',
      status: 'success',
      recordCount: 2,
      recordCounts: { entityCount: 2, indexedNameCount: 3, xrpAddressCount: 1 },
    }]);
    assert.deepEqual(pool.runs[0].recordCounts, { entityCount: 2, indexedNameCount: 3, xrpAddressCount: 1 });
    const status = await getRegistryStatus(pool);
    const ofac = status.datasets.find((d) => d.key === 'ofac_sdn');
    assert.equal(ofac.recordCount, 2);
    assert.deepEqual(ofac.recordCounts, { entityCount: 2, indexedNameCount: 3, xrpAddressCount: 1 });
  });

    it('a failing logger never breaks the sync result', async () => {
    const pool = recordingPool();
    const result = await syncRegistryDatasets({
      pool,
      datasets: ['eo_bmf'],
      trigger: 'test',
      fetchImpl: async () => ({ ok: false, status: 503, body: null, headers: { get: () => null } }),
      logError: () => { throw new Error('log sink down'); },
    });
    assert.equal(result.results[0].errorCode, 'irs_eo_bmf_download_failed_region_1');
  });
});

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

describe('registry loads on Postgres', { skip: !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, () => {
  const { Pool } = require('pg');
  const { runMigrations } = require('../src/migrate');
  let admin; let pool; let schema;

  before(async () => {
    schema = 'vc_regsync_test_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE SCHEMA ' + schema);
    pool = new Pool({ connectionString: URL_ENV, max: 4, options: '-c search_path=' + schema });
    await runMigrations({ pool, log: () => {} });
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin) { await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); await admin.end(); }
  });

  const EO_URLS = Object.fromEntries(IRS_EO_BMF_REGIONS.map((s) => [s.url, s.region]));
  function eoFetch(files, { failRegion } = {}) {
    return async (url) => {
      const region = EO_URLS[url];
      if (!region) return { ok: false, status: 404, body: null, headers: { get: () => null } };
      if (region === failRegion) return { ok: false, status: 500, body: null, headers: { get: () => null } };
      return csvResponse(files[region], { chunkSize: 4096 });
    };
  }
  const eoSnapshot = async () => (await pool.query(
    'SELECT ein, organization_name, state, subsection_code, deductibility_code, source_region FROM irs_eo_bmf_records ORDER BY ein'
  )).rows;

  it('EO BMF: multi-region load, duplicates across and within batches, and quoted names land exactly', async () => {
    const files = {
      1: [HEADER, eoRow(1, 'Alpha'), eoRow(2, 'Beta, Inc.'), ...Array.from({ length: 4_500 }, (_, i) => eoRow(10_000 + i))].join('\n'),
      // EIN 1 repeated in a later region: last wins. EIN 3 twice inside this region across a batch boundary.
      2: [HEADER, eoRow(1, 'Alpha renamed', '04'), eoRow(3, 'Gamma old'), ...Array.from({ length: 4_100 }, (_, i) => eoRow(100_000 + i)), eoRow(3, 'Gamma new')].join('\n'),
      3: [HEADER, '"000000004","Quote ""Q"" Org",TX,03,1', eoRow(2, 'Beta again')].join('\n'),
      4: [HEADER, eoRow(5, 'Abroad')].join('\n'),
    };
    const result = await syncEoBmfRegistry({ pool, fetchImpl: eoFetch(files) });
    const rows = await eoSnapshot();
    assert.equal(result.recordCount, rows.length);
    assert.equal(rows.length, 2 + 4_500 + 1 + 4_100 + 1 + 1);
    const byEin = Object.fromEntries(rows.map((r) => [r.ein, r]));
    assert.equal(byEin['000000001'].organization_name, 'Alpha renamed');
    assert.equal(byEin['000000001'].subsection_code, '04');
    assert.equal(byEin['000000001'].source_region, '2');
    assert.equal(byEin['000000002'].organization_name, 'Beta again');
    assert.equal(byEin['000000002'].source_region, '3');
    assert.equal(byEin['000000003'].organization_name, 'Gamma new');
    assert.equal(byEin['000000004'].organization_name, 'Quote "Q" Org');
    const run = (await pool.query('SELECT record_count, source_urls FROM irs_eo_bmf_sync_runs WHERE id = $1', [result.syncId])).rows[0];
    assert.equal(Number(run.record_count), rows.length);
    assert.equal(Object.keys(run.source_urls).length, 4);
    assert.equal((await pool.query('SELECT COUNT(DISTINCT sync_id)::int AS n FROM irs_eo_bmf_records')).rows[0].n, 1);
  });

  it('EO BMF: a failed later region rolls back and keeps the previous snapshot', async () => {
    const beforeRows = await eoSnapshot();
    const runsBefore = (await pool.query('SELECT COUNT(*)::int AS n FROM irs_eo_bmf_sync_runs')).rows[0].n;
    await assert.rejects(
      syncEoBmfRegistry({ pool, fetchImpl: eoFetch({ 1: regionCsv(1), 2: regionCsv(2) }, { failRegion: '3' }) }),
      (error) => error.message === 'irs_eo_bmf_download_failed_region_3' && error.region === '3'
    );
    assert.deepEqual(await eoSnapshot(), beforeRows);
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM irs_eo_bmf_sync_runs')).rows[0].n, runsBefore);
  });

  it('EO BMF: a malformed row in a later region rolls back and keeps the previous snapshot', async () => {
    const beforeRows = await eoSnapshot();
    await assert.rejects(
      syncEoBmfRegistry({ pool, fetchImpl: eoFetch({ 1: regionCsv(1), 2: regionCsv(2), 3: regionCsv(3), 4: `${HEADER}\n123,Bad EIN,NY,03,1` }) }),
      /invalid_ein/
    );
    assert.deepEqual(await eoSnapshot(), beforeRows);
  });

  it('EO BMF: a refresh replaces rows that are no longer in the IRS files', async () => {
    const files = { 1: regionCsv(1, 3), 2: regionCsv(2, 3), 3: regionCsv(3, 3), 4: regionCsv(4, 3) };
    const result = await syncEoBmfRegistry({ pool, fetchImpl: eoFetch(files), allowLargeDrop: true });
    assert.equal(result.recordCount, 12);
    assert.equal((await eoSnapshot()).length, 12);
  });

  function pipeFetch(pub78Text, revText) {
    const respond = (buf) => ({
      ok: true, status: 200, headers: { get: () => null },
      arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length),
    });
    return async (url) => {
      if (url.endsWith('data-download-pub78.zip')) return respond(makeZip([['data-download-pub78.txt', pub78Text]]));
      if (url.endsWith('data-download-revocation.zip')) return respond(makeZip([['data-download-revocation.txt', revText]]));
      return { ok: false, status: 404, headers: { get: () => null } };
    };
  }
  const pub78Line = (ein, status) => `${String(ein).padStart(9, '0')}|Name ${ein}|City|NY|United States|${status}`;
  const revLine = (ein, date, reinstated = '') => `${String(ein).padStart(9, '0')}|NAME ${ein}||1 MAIN|CITY|NY|10001|US|03|${date}|01-JAN-2020|${reinstated}`;

  it('Pub 78: UNNEST upsert keeps the last status for repeated EINs across batches; refresh replaces old rows', async () => {
    const lines = [];
    for (let i = 1; i <= 9_000; i += 1) lines.push(pub78Line(i, 'PC'));
    lines.push(pub78Line(1, 'PF')); // duplicate across batches: last wins
    lines.push(pub78Line(8_999, 'SO'));
    const first = await syncRegistryDatasets({
      pool, datasets: ['pub78'], trigger: 'test', fetchImpl: pipeFetch('\r\n' + lines.join('\r\n') + '\r\n\u001a', ''), logError: () => {},
    });
    assert.equal(first.results[0].status, 'success', JSON.stringify(first.results));
    assert.equal(first.results[0].recordCount, 9_000);
    const status = async (ein) => (await pool.query('SELECT deductibility_status FROM irs_pub78_records WHERE ein = $1', [ein])).rows[0]?.deductibility_status;
    assert.equal(await status(1), 'PF');
    assert.equal(await status(8_999), 'SO');

    const second = await syncRegistryDatasets({
      pool, datasets: ['pub78'], trigger: 'test', fetchImpl: pipeFetch([pub78Line(1, 'PC'), pub78Line(42, 'PC')].join('\n'), ''), logError: () => {}, allowLargeDrop: true,
    });
    assert.equal(second.results[0].recordCount, 2);
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM irs_pub78_records')).rows[0].n, 2);
  });

  it('Automatic revocation: keeps repeated EINs (multiple revocations) and rolls back on a malformed line', async () => {
    const lines = [];
    for (let i = 1; i <= 5_000; i += 1) lines.push(revLine(i, '15-NOV-2017'));
    lines.push(revLine(7, '15-MAY-2020', '01-JAN-2021'));
    const ok = await syncRegistryDatasets({
      pool, datasets: ['auto_revocation'], trigger: 'test', fetchImpl: pipeFetch('', lines.join('\n')), logError: () => {},
    });
    assert.equal(ok.results[0].status, 'success', JSON.stringify(ok.results));
    assert.equal(ok.results[0].recordCount, 5_001);
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM irs_auto_revocation_records WHERE ein = 7')).rows[0].n, 2);

    const logs = [];
    const bad = await syncRegistryDatasets({
      pool, datasets: ['auto_revocation'], trigger: 'test',
      fetchImpl: pipeFetch('', [revLine(9, '15-NOV-2017'), '1|2|3'].join('\n')), logError: (l) => logs.push(JSON.parse(l)),
    });
    assert.equal(bad.results[0].errorCode, 'pipe_column_count_mismatch');
    assert.equal(logs[0].dataset, 'auto_revocation');
    assert.equal(logs[0].rowsProcessed, 1);
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM irs_auto_revocation_records')).rows[0].n, 5_001);
  });

  it('Pub 78: a malformed line rolls back to the previous snapshot', async () => {
    const bad = await syncRegistryDatasets({
      pool, datasets: ['pub78'], trigger: 'test', fetchImpl: pipeFetch('not-an-ein|x|y|z|w|PC\n', ''), logError: () => {},
    });
    assert.equal(bad.results[0].status, 'failed');
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM irs_pub78_records')).rows[0].n, 2);
  });
});
