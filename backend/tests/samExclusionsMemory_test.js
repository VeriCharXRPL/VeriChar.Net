'use strict';

// Low-memory SAM.gov Exclusions sync (December 2026): the extract is staged to a private temporary
// file, the ZIP entry is inflated from disk in small pieces, and CSV records are parsed one at a
// time. These tests check that the streamed result is exactly what the whole-file parser gives,
// that PR #62 behaviour (400 missing-file lookback, storage redirect allowlist, no API key on
// record) is kept, that temporary files are always removed, and that a failed load never
// replaces the previous snapshot.

const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { makeZip } = require('./helpers/zip');
const {
  stageSamExclusions, streamSamExclusionKeys, samExtractFileName,
} = require('../src/samExclusionsSync');
const { parseSamExclusionsCsv } = require('../src/vendorRegistryCheck');
const { openSingleEntryFileStream, openSingleEntryStream } = require('../src/zipEntry');
const { syncRegistryDatasets } = require('../src/registryDatasets');

const KEY = 'test-sam-api-key-0123456789';
const NOW = Date.parse('2026-12-17T18:00:00Z');
const HEADER = '"Classification","Name","Prefix","First","Middle","Last","Suffix","Address 1","City","Unique Entity ID","Exclusion Type","Cross-Reference","Record Status"';
const ROWS = [
  '"Firm","Debarred Supply LLC","","","","","","1 Main St","Austin","F847A1795DE4","Ineligible (Proceedings Completed)","(also DS Wholesale); Debarred Supply Co aka DS Supply","Active"',
  '"Individual","","","John","Q","Excluded","","","","","Prohibition/Restriction","","Active"',
  '"Special Entity Designation","Caf\u00e9 \u00d1and\u00fa, S.A.","","","","","","","","UEI000000001","Ineligible","","Active"',
  // Quoted field spanning lines, an escaped quote, and a repeated name in the same row.
  '"Firm","Multi\r\nLine ""Quoted"" Org","","","","","","","","","Ineligible","Multi Line ""Quoted"" Org","Active"',
  '"Firm","Debarred Supply LLC","","","","","","","","F847A1795DE4","Ineligible","",""',
  '"Vessel","","","","","","","","","","Ineligible","",""',
];
const CSV = '\uFEFF' + [HEADER, ...ROWS].join('\r\n') + '\r\n\r\n';
const NAME = 'SAM_Exclusions_Public_Extract_V2_26351.ZIP';

async function tempDirs() {
  return (await fs.readdir(os.tmpdir())).filter((n) => n.startsWith('verichar-sam-')).sort();
}

/** The rows registryDatasets.js stored from parseSamExclusionsCsv before the streaming change. */
function legacyRows(csv) {
  const parsed = parseSamExclusionsCsv(Buffer.from(csv, 'utf8'));
  const rows = [];
  for (const [value, rowNos] of parsed.names) {
    if (!value || value.length > 400) continue;
    for (const r of rowNos) rows.push(['name', value, r]);
  }
  for (const [value, rowNos] of parsed.ueis) {
    if (!/^[A-Z0-9]{12}$/.test(value)) continue;
    for (const r of rowNos) rows.push(['uei', value, r]);
  }
  return { rows: [...new Set(rows.map((r) => r.join('\u0001')))].sort(), count: parsed.rows };
}

async function streamRows(filePath, opts = {}) {
  const source = await stageSamExclusions({ filePath, ...opts });
  try {
    const rows = [];
    const out = await streamSamExclusionKeys(source, async (batch) => { rows.push(...batch); }, { batchSize: 3 });
    return { rows: [...new Set(rows.map((r) => r.join('\u0001')))].sort(), count: out.rows, source: { ...source }, entryName: out.entryName };
  } finally {
    await source.cleanup();
  }
}

async function withFile(name, bytes, fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sam-mem-fixture-'));
  const file = path.join(dir, name);
  await fs.writeFile(file, bytes);
  try { return await fn(file); } finally { await fs.rm(dir, { recursive: true, force: true }); }
}

describe('SAM.gov Exclusions low-memory sync: streamed parsing equals the whole-file parser', () => {
  it('gives the same rows, record count, SHA-256, and entry name for a ZIP and a plain CSV', async () => {
    const zip = makeZip([[NAME.replace(/\.ZIP$/, '.CSV'), CSV]]);
    const expected = legacyRows(CSV);
    assert.ok(expected.rows.length >= 8);
    for (const [name, bytes] of [[NAME, zip], ['sam.csv', Buffer.from(CSV)], [NAME, makeZip([['x.CSV', CSV]], { method: 0 })]]) {
      await withFile(name, bytes, async (file) => {
        const got = await streamRows(file);
        assert.deepEqual(got.rows, expected.rows, name);
        assert.equal(got.count, expected.count, name);
        assert.equal(got.source.sha256, createHash('sha256').update(bytes).digest('hex'));
        assert.equal(got.source.bytes, bytes.length);
      });
    }
  });

  it('handles LF line ends, a missing final newline, blank lines, and multi-byte characters split across chunks', async () => {
    const variants = [
      [HEADER, ...ROWS].join('\n'),
      [HEADER, ...ROWS].join('\r\n') + '\r\n',
      '\n' + [HEADER, '', ...ROWS].join('\n') + '\n\n',
      CSV.replace(/\r\n/g, '\r\n'),
    ];
    for (const csv of variants) {
      await withFile('sam.csv', Buffer.from(csv, 'utf8'), async (file) => {
        const got = await streamRows(file);
        const expected = legacyRows(csv);
        assert.deepEqual(got.rows, expected.rows);
        assert.equal(got.count, expected.count);
      });
    }
  });

  it('fails closed exactly like the whole-file parser: missing header, malformed row, unfinished quote, empty file, bad CRC', async () => {
    const cases = [
      [makeZip([['x.CSV', '"Name"\r\n"Someone"\r\n']]), 'sam_dataset_invalid'],
      [makeZip([['x.CSV', HEADER + '\r\n']]), 'sam_dataset_invalid'],
      [makeZip([['x.CSV', HEADER + '\r\n"Firm","Too","Few"\r\n']]), 'sam_dataset_invalid'],
      [makeZip([['x.CSV', HEADER + '\r\n"Firm","Unfinished\r\n']]), 'sam_dataset_invalid'],
      [makeZip([['x.CSV', CSV]], { corruptCrc: true }), 'zip_crc_mismatch'],
      [makeZip([['a.CSV', CSV], ['b.CSV', CSV]]), 'zip_expected_one_file'],
      [Buffer.from(HEADER + '\r\n"Firm","Unfinished\r\n'), 'sam_dataset_invalid'],
    ];
    for (const [bytes, code] of cases) {
      const before = await tempDirs();
      await withFile(NAME, bytes, async (file) => {
        await assert.rejects(streamRows(file), { code }, code);
      });
      assert.deepEqual(await tempDirs(), before, 'temporary directory removed after a failure');
    }
  });

  it('reads the ZIP directory from disk with the same checks as the in-memory reader', async () => {
    const zip = makeZip([['x.CSV', CSV]]);
    await withFile(NAME, zip, async (file) => {
      const handle = await fs.open(file, 'r');
      try {
        const fromFile = await openSingleEntryFileStream(handle, zip.length);
        const chunks = [];
        for await (const c of fromFile.stream) chunks.push(c);
        const mem = openSingleEntryStream(zip);
        const memChunks = [];
        for await (const c of mem.stream) memChunks.push(c);
        assert.equal(Buffer.concat(chunks).toString('utf8'), Buffer.concat(memChunks).toString('utf8'));
        assert.equal(fromFile.entry.name, mem.entry.name);
      } finally {
        await handle.close();
      }
    });
  });
});

describe('SAM.gov Exclusions low-memory sync: streamed download keeps PR #62 behaviour', () => {
  const MISSING_BODY = JSON.stringify({
    detail: 'The File does not exist with the provided parameters.',
    errorCode: 'IIE', httpStatus: '400 BAD_REQUEST', source: 'Extracts Download API', title: 'Invalid Parameters',
  });
  const S3_BASE = 'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/';
  const TODAY = samExtractFileName(NOW);
  const YESTERDAY = samExtractFileName(NOW - 86_400_000);

  /** A reply whose body is only available as a web ReadableStream (as with real fetch). */
  function streamReply(status, { body = '', location } = {}) {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
    const h = { location, 'content-length': String(buf.length), 'last-modified': 'Wed, 16 Dec 2026 12:00:00 GMT' };
    return {
      status,
      headers: { get: (n) => h[n.toLowerCase()] ?? null },
      body: new ReadableStream({
        start(controller) {
          for (let i = 0; i < buf.length; i += 7) controller.enqueue(new Uint8Array(buf.subarray(i, i + 7)));
          controller.close();
        },
      }),
      text: async () => buf.toString('utf8'),
      arrayBuffer: async () => { throw new Error('the streamed path must not buffer the body'); },
    };
  }

  it('follows the 400 missing-file lookback and the allowed storage redirect, streams to disk, and records no API key', async () => {
    const s3 = S3_BASE + YESTERDAY + '?X-Amz-Signature=abc';
    const zip = makeZip([[YESTERDAY.replace(/\.ZIP$/, '.CSV'), CSV]]);
    const calls = [];
    const fetchImpl = async (url) => {
      calls.push(url);
      if (new URL(url).hostname === 'api.sam.gov') {
        const name = new URL(url).searchParams.get('fileName');
        return name === TODAY ? streamReply(400, { body: MISSING_BODY }) : streamReply(302, { location: s3 });
      }
      assert.equal(url, s3);
      return streamReply(200, { body: zip });
    };
    const before = await tempDirs();
    const source = await stageSamExclusions({ fetchImpl, apiKey: KEY, now: () => NOW });
    try {
      assert.equal(calls.length, 3);
      assert.equal(source.sha256, createHash('sha256').update(zip).digest('hex'));
      assert.equal(source.bytes, zip.length);
      assert.equal(source.fileName, YESTERDAY);
      assert.doesNotMatch(source.sourceUrl, /api_key|test-sam-api-key/);
      assert.equal((await fs.stat(source.path)).mode & 0o777, 0o600);
      const rows = [];
      const out = await streamSamExclusionKeys(source, async (b) => { rows.push(...b); });
      assert.equal(out.rows, legacyRows(CSV).count);
      assert.deepEqual([...new Set(rows.map((r) => r.join('\u0001')))].sort(), legacyRows(CSV).rows);
      assert.equal(out.entryName, YESTERDAY.replace(/\.ZIP$/, '.CSV'));
    } finally {
      await source.cleanup();
    }
    assert.deepEqual(await tempDirs(), before, 'temporary directory removed');
  });

  it('fails closed on a blocked redirect, an empty body, and a body over the size cap, leaving no temporary file', async () => {
    const before = await tempDirs();
    const blocked = async () => streamReply(302, { location: 'https://evil.example.com/Exclusions/Public%20V2/' + TODAY });
    await assert.rejects(stageSamExclusions({ fetchImpl: blocked, apiKey: KEY, now: () => NOW }), { code: 'sam_redirect_not_allowed' });
    const empty = async () => streamReply(200, { body: '' });
    await assert.rejects(stageSamExclusions({ fetchImpl: empty, apiKey: KEY, now: () => NOW }), { code: 'sam_dataset_empty' });
    const broken = async () => ({
      status: 200, headers: { get: () => null },
      body: new ReadableStream({ start(c) { c.enqueue(new Uint8Array([1, 2, 3])); c.error(new Error('connection reset')); } }),
    });
    await assert.rejects(stageSamExclusions({ fetchImpl: broken, apiKey: KEY, now: () => NOW }), { code: 'sam_download_failed' });
    const big = async (url) => {
      const r = streamReply(200, { body: 'x' });
      r.headers = { get: (n) => (n.toLowerCase() === 'content-length' ? String(201 * 1024 * 1024) : null) };
      return r;
    };
    await assert.rejects(stageSamExclusions({ fetchImpl: big, apiKey: KEY, now: () => NOW }), { code: 'sam_dataset_too_large' });
    assert.deepEqual(await tempDirs(), before);
  });
});

const URL_ENV = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

describe('SAM.gov Exclusions low-memory sync on Postgres', { skip: !URL_ENV && 'set CHARITY_PORTAL_TEST_DATABASE_URL' }, () => {
  const { Pool } = require('pg');
  const { runMigrations } = require('../src/migrate');
  let admin; let pool;

  let dbName;
  before(async () => {
    // Own database: the registry advisory lock is database-wide, so syncing in the shared test
    // database would make other test files' syncs see sync_in_progress.
    dbName = 'vc_sam_mem_' + randomBytes(6).toString('hex');
    admin = new Pool({ connectionString: URL_ENV, max: 1 });
    await admin.query('CREATE DATABASE ' + dbName);
    // Works for both postgres://user@host/db and socket URLs such as postgres://user@/db?host=/path.
    const url = URL_ENV.replace(/^(postgres(?:ql)?:\/\/[^/]*\/)[^?]*/, '$1' + dbName);
    pool = new Pool({ connectionString: url, max: 3 });
    await runMigrations({ pool, log: () => {} });
  });
  after(async () => {
    if (pool) await pool.end();
    if (admin && dbName) await admin.query('DROP DATABASE IF EXISTS ' + dbName);
    if (admin) await admin.end();
  });

  const syncFile = (file) => syncRegistryDatasets({
    pool, datasets: ['sam_exclusions'], trigger: 'test', sam: { filePath: file }, logError: () => {},
  });

  const snapshot = async () => (await pool.query(
    "SELECT kind, value, row_no FROM sam_exclusion_keys ORDER BY kind, value, row_no"
  )).rows;
  it('loads the streamed keys, and a failed later load keeps the previous snapshot and removes its temporary file', async () => {
    await withFile(NAME, makeZip([['x.CSV', CSV]]), async (file) => {
      const ok = await syncFile(file);
      assert.deepEqual(ok.results, [{ dataset: 'sam_exclusions', status: 'success', recordCount: legacyRows(CSV).count }]);
    });
    const good = await snapshot();
    assert.deepEqual(good.map((r) => [r.kind, r.value, r.row_no].join('\u0001')).sort(), legacyRows(CSV).rows);

    const before = await tempDirs();
    const replacement = CSV.replace('Debarred Supply LLC', 'Someone Else LLC');
    await withFile(NAME, makeZip([['x.CSV', replacement]], { corruptCrc: true }), async (file) => {
      const bad = await syncFile(file);
      assert.deepEqual(bad.results, [{ dataset: 'sam_exclusions', status: 'failed', errorCode: 'zip_crc_mismatch' }]);
    });
    assert.deepEqual(await snapshot(), good, 'CRC failure keeps the previous snapshot');

    // Put the good snapshot back, then make the final copy into the live table fail in the database.
    await withFile(NAME, makeZip([['x.CSV', CSV]]), async (file) => {
      assert.equal((await syncFile(file)).results[0].status, 'success');
    });
    assert.deepEqual(await snapshot(), good);
    await pool.query(`CREATE FUNCTION block_sam_swap() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'blocked for test'; END $$`);
    await pool.query('CREATE TRIGGER block_sam_swap BEFORE INSERT ON sam_exclusion_keys FOR EACH ROW EXECUTE FUNCTION block_sam_swap()');
    try {
      await withFile(NAME, makeZip([['x.CSV', replacement]]), async (file) => {
        const failed = await syncFile(file);
        assert.equal(failed.results[0].status, 'failed');
      });
    } finally {
      await pool.query('DROP TRIGGER block_sam_swap ON sam_exclusion_keys');
      await pool.query('DROP FUNCTION block_sam_swap()');
    }
    assert.deepEqual(await snapshot(), good, 'database failure keeps the previous snapshot');
    assert.deepEqual(await tempDirs(), before, 'temporary directories removed');
  });
});
