'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { DEFAULT_MAX_DROP_RATIO, checkDatasetRowCountDelta } = require('./datasetDeltaGuard');

const IRS_EO_BMF_REGIONS = Object.freeze([
  { region: '1', url: 'https://www.irs.gov/pub/irs-soi/eo1.csv' },
  { region: '2', url: 'https://www.irs.gov/pub/irs-soi/eo2.csv' },
  { region: '3', url: 'https://www.irs.gov/pub/irs-soi/eo3.csv' },
  { region: '4', url: 'https://www.irs.gov/pub/irs-soi/eo4.csv' },
]);

const REQUIRED_COLUMNS = ['EIN', 'NAME', 'STATE', 'SUBSECTION', 'DEDUCTIBILITY'];
const BATCH_SIZE = 4_000;
const MAX_CSV_RECORD_LENGTH = 16_384;
// Download guards. Neither timer runs while the sync is parsing or writing to Postgres, so a
// slow database can never abort a download that is still healthy (the old single
// AbortSignal.timeout(120 s) covered the inserts too and killed EO BMF region 2 on small instances).
const HEADERS_TIMEOUT_MS = 120_000; // request sent -> response headers received
const IDLE_TIMEOUT_MS = 120_000; // longest wait for the next body chunk from the network
function normalizeEin(value) {
  if (typeof value !== 'string') throw new Error('invalid_ein');
  const normalized = value.trim().replace(/-/g, '');
  if (!/^\d{9}$/.test(normalized)) throw new Error('invalid_ein');
  return normalized;
}

function parseCsvRecord(record) {
  const fields = [];
  let field = '';
  let inQuotes = false;
  let quoteClosed = false;

  for (let index = 0; index < record.length; index += 1) {
    const character = record[index];
    if (inQuotes) {
      if (character === '"' && record[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (character === '"') {
        inQuotes = false;
        quoteClosed = true;
      } else {
        field += character;
      }
    } else if (character === ',') {
      fields.push(field);
      field = '';
      quoteClosed = false;
    } else if (character === '"' && field === '' && !quoteClosed) {
      inQuotes = true;
    } else if (quoteClosed && character !== ' ' && character !== '\r') {
      throw new Error('invalid_csv_quote');
    } else if (!quoteClosed) {
      field += character;
    }
  }

  if (inQuotes) throw new Error('incomplete_csv_record');
  fields.push(field.replace(/\r$/, ''));
  return fields;
}

function isCompleteCsvRecord(record) {
  let inQuotes = false;
  for (let index = 0; index < record.length; index += 1) {
    if (record[index] !== '"') continue;
    if (inQuotes && record[index + 1] === '"') {
      index += 1;
    } else {
      inQuotes = !inQuotes;
    }
  }
  return !inQuotes;
}

async function* readCsvRecords(body, onChunk = () => {}) {
  if (!body || typeof body[Symbol.asyncIterator] !== 'function') {
    throw new Error('invalid_csv_body');
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  let pending = '';
  let record = '';

  for await (const chunk of body) {
    onChunk(chunk);
    pending += typeof chunk === 'string'
      ? chunk
      : decoder.decode(chunk, { stream: true });
    let newlineIndex = pending.indexOf('\n');
    while (newlineIndex !== -1) {
      const line = pending.slice(0, newlineIndex).replace(/\r$/, '');
      pending = pending.slice(newlineIndex + 1);
      record = record ? `${record}\n${line}` : line;
      if (record.length > MAX_CSV_RECORD_LENGTH) throw new Error('csv_record_too_large');
      if (isCompleteCsvRecord(record)) {
        if (record.trim()) yield parseCsvRecord(record);
        record = '';
      }
      newlineIndex = pending.indexOf('\n');
    }
  }

  pending += decoder.decode();
  if (pending) record = record ? `${record}\n${pending}` : pending;
  if (record) {
    if (!isCompleteCsvRecord(record)) throw new Error('incomplete_csv_record');
    yield parseCsvRecord(record);
  }
}

async function parseEoBmfCsv(body, region, onRecord, onChunk) {
  const rows = readCsvRecords(body, onChunk);
  const first = await rows.next();
  if (first.done) throw new Error('empty_eo_bmf_feed');

  const headers = first.value.map((header, index) => (
    (index === 0 ? header.replace(/^\uFEFF/, '') : header).trim().toUpperCase()
  ));
  const positions = Object.fromEntries(headers.map((header, index) => [header, index]));
  for (const column of REQUIRED_COLUMNS) {
    if (positions[column] === undefined) throw new Error(`missing_eo_bmf_column_${column.toLowerCase()}`);
  }

  let count = 0;
  for await (const fields of rows) {
    if (fields.length !== headers.length) throw new Error('invalid_eo_bmf_column_count');
    const record = {
      ein: normalizeEin(fields[positions.EIN]),
      organizationName: fields[positions.NAME].trim(),
      state: fields[positions.STATE].trim(),
      subsectionCode: fields[positions.SUBSECTION].trim(),
      deductibilityCode: fields[positions.DEDUCTIBILITY].trim(),
      sourceRegion: region,
    };
    if (!record.organizationName) throw new Error('empty_eo_bmf_organization_name');
    await onRecord(record);
    count += 1;
  }
  return count;
}


class EoBmfSyncError extends Error {
  constructor(code, details = {}) {
    super(code);
    this.name = 'EoBmfSyncError';
    this.code = code;
    Object.assign(this, details);
  }
}

function timeoutError(region, phase) {
  return new EoBmfSyncError(`irs_eo_bmf_download_timeout_region_${region}`, { phase, region });
}

function positiveMs(value, fallback) {
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

/**
 * Guards one region download with two timers that only count time spent waiting on the
 * network: `headersTimeoutMs` until the response headers arrive, then `idleTimeoutMs`
 * between body chunks. The idle timer is paused while the caller parses and inserts, so
 * database time never counts as download time. A timeout aborts the request and fails with
 * irs_eo_bmf_download_timeout_region_<n>, even if fetch ignores the abort signal.
 */
function createDownloadGuard({ region, headersTimeoutMs, idleTimeoutMs }) {
  const controller = new AbortController();
  let timer = null;
  let rejectAbort;
  const aborted = new Promise((_, reject) => { rejectAbort = reject; });
  aborted.catch(() => {});
  const guard = {
    signal: controller.signal,
    timedOut: false,
    arm(ms) {
      guard.pause();
      timer = setTimeout(() => {
        guard.timedOut = true;
        const error = timeoutError(region, guard.phase);
        rejectAbort(error);
        controller.abort(error);
      }, ms);
    },
    pause() {
      if (timer) clearTimeout(timer);
      timer = null;
    },
    phase: 'download_headers',
    headersTimeoutMs,
    idleTimeoutMs,
    /** Wait for a network promise, failing as soon as the guard times out. */
    async wait(promise) {
      try {
        return await Promise.race([promise, aborted]);
      } catch (error) {
        if (guard.timedOut) throw timeoutError(region, guard.phase);
        throw error;
      }
    },
  };
  return guard;
}

/** Body chunks, each awaited under the idle timer; the timer pauses between chunks. */
async function* guardedChunks(body, guard, region) {
  if (!body || typeof body[Symbol.asyncIterator] !== 'function') {
    throw new Error('invalid_csv_body');
  }
  const iterator = body[Symbol.asyncIterator]();
  guard.phase = 'download_body';
  try {
    for (;;) {
      guard.arm(guard.idleTimeoutMs);
      let step;
      try {
        step = await guard.wait(Promise.resolve().then(() => iterator.next()));
      } finally {
        guard.pause();
      }
      if (step.done) return;
      yield step.value;
    }
  } finally {
    guard.pause();
    if (guard.timedOut && typeof iterator.return === 'function') {
      Promise.resolve().then(() => iterator.return()).catch(() => {});
    }
  }
}

/** Last record wins for an EIN repeated inside one batch (ON CONFLICT cannot touch a row twice). */
function dedupeBatch(records) {
  if (records.length < 2) return records;
  const byEin = new Map();
  for (const record of records) byEin.set(record.ein, record);
  return byEin.size === records.length ? records : [...byEin.values()];
}

/**
 * One multi-row upsert per batch through UNNEST: six array parameters whatever the batch
 * size, so batches can be thousands of rows without thousands of bind parameters.
 */
function makeUnnestUpsert(records, syncId) {
  const rows = dedupeBatch(records);
  return {
    text: `INSERT INTO irs_eo_bmf_records
      (ein, organization_name, state, subsection_code, deductibility_code, source_region, sync_id)
     SELECT u.ein, u.organization_name, u.state, u.subsection_code, u.deductibility_code, u.source_region, $7::uuid
     FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
       AS u(ein, organization_name, state, subsection_code, deductibility_code, source_region)
     ON CONFLICT (ein) DO UPDATE SET
       organization_name = EXCLUDED.organization_name,
       state = EXCLUDED.state,
       subsection_code = EXCLUDED.subsection_code,
       deductibility_code = EXCLUDED.deductibility_code,
       source_region = EXCLUDED.source_region,
       sync_id = EXCLUDED.sync_id`,
    values: [
      rows.map((r) => r.ein),
      rows.map((r) => r.organizationName),
      rows.map((r) => r.state),
      rows.map((r) => r.subsectionCode),
      rows.map((r) => r.deductibilityCode),
      rows.map((r) => r.sourceRegion),
      syncId,
    ],
  };
}

function makeInsertQuery(tableName, records) {
  const values = [];
  const tuples = records.map((record, rowIndex) => {
    const offset = rowIndex * 6;
    values.push(
      record.ein,
      record.organizationName,
      record.state,
      record.subsectionCode,
      record.deductibilityCode,
      record.sourceRegion
    );
    return `($${offset + 1}, $${offset + 2}, $${offset + 3}, $${offset + 4}, $${offset + 5}, $${offset + 6})`;
  });
  return {
    text: `INSERT INTO ${tableName}
      (ein, organization_name, state, subsection_code, deductibility_code, source_region)
      VALUES ${tuples.join(', ')}
      ON CONFLICT (ein) DO UPDATE SET
        organization_name = EXCLUDED.organization_name,
        state = EXCLUDED.state,
        subsection_code = EXCLUDED.subsection_code,
        deductibility_code = EXCLUDED.deductibility_code,
        source_region = EXCLUDED.source_region`,
    values,
  };
}

async function syncEoBmfRegistry({
  pool,
  fetchImpl = globalThis.fetch,
  now = () => new Date(),
  headersTimeoutMs = HEADERS_TIMEOUT_MS,
  idleTimeoutMs = IDLE_TIMEOUT_MS,
  maxDropRatio = DEFAULT_MAX_DROP_RATIO,
  allowLargeDrop = false,
}) {
  if (!pool || typeof pool.connect !== 'function') throw new Error('database_pool_required');
  if (typeof fetchImpl !== 'function') throw new Error('fetch_unavailable');
  const headersMs = positiveMs(headersTimeoutMs, HEADERS_TIMEOUT_MS);
  const idleMs = positiveMs(idleTimeoutMs, IDLE_TIMEOUT_MS);

  const client = await pool.connect();
  const syncId = randomUUID();
  const sourceUrls = {};
  const lastModified = {};
  const checksums = {};
  // Safe diagnostics for registryDatasets.js if anything fails (no data rows, no secrets).
  const progress = { dataset: 'eo_bmf', phase: 'begin', region: null, rowsProcessed: 0 };

  try {
    await client.query('BEGIN');
    // No staging table: the new snapshot is written straight into irs_eo_bmf_records after a
    // transactional TRUNCATE, so a refresh keeps at most the old copy (held until COMMIT, so a
    // ROLLBACK still restores it) plus the new copy, instead of old + staging + new.
    const fetchedAt = now();
    progress.phase = 'sync_run';
    await client.query(
      `INSERT INTO irs_eo_bmf_sync_runs
         (id, fetched_at, source_urls, last_modified, checksums, record_count)
       VALUES ($1, $2, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, 0)`,
      [syncId, fetchedAt]
    );
    const prevRow = await client.query('SELECT COUNT(*)::bigint AS count FROM irs_eo_bmf_records');
    const previousCount = Number(prevRow.rows[0]?.count || 0);
    progress.phase = 'truncate';
    // TRUNCATE (transactional) frees the old snapshot at once; DELETE would leave ~2M dead
    // rows and roughly double the table on every sync until vacuum.
    await client.query('TRUNCATE irs_eo_bmf_records');

    for (const source of IRS_EO_BMF_REGIONS) {
      progress.region = source.region;
      progress.phase = 'download_headers';
      const guard = createDownloadGuard({ region: source.region, headersTimeoutMs: headersMs, idleTimeoutMs: idleMs });
      let response;
      guard.arm(headersMs);
      try {
        response = await guard.wait(Promise.resolve().then(() => fetchImpl(source.url, {
          signal: guard.signal,
          headers: { accept: 'text/csv' },
        })));
      } finally {
        guard.pause();
      }
      if (!response.ok || !response.body) {
        throw new Error(`irs_eo_bmf_download_failed_region_${source.region}`);
      }

      const digest = createHash('sha256');
      let batch = [];
      sourceUrls[source.region] = source.url;
      lastModified[source.region] = response.headers.get('last-modified');
      const flush = async () => {
        if (!batch.length) return;
        progress.phase = 'insert';
        const query = makeUnnestUpsert(batch, syncId);
        await client.query(query.text, query.values);
        batch = [];
      };
      let parsedCount;
      progress.phase = 'download_body';
      try {
        parsedCount = await parseEoBmfCsv(
          guardedChunks(response.body, guard, source.region),
          source.region,
          async (record) => {
            batch.push(record);
            progress.rowsProcessed += 1;
            if (batch.length >= BATCH_SIZE) await flush();
          },
          (chunk) => digest.update(chunk)
        );
        if (parsedCount === 0) throw new Error(`empty_irs_eo_bmf_region_${source.region}`);
        await flush();
      } catch (error) {
        if (progress.phase !== 'insert') progress.phase = guard.phase;
        throw error;
      }
      checksums[source.region] = digest.digest('hex');
    }

    progress.phase = 'finalize';
    progress.region = null;
    const stored = await client.query('SELECT COUNT(*) AS count FROM irs_eo_bmf_records WHERE sync_id = $1', [syncId]);
    const recordCount = Number(stored.rows[0].count);
    checkDatasetRowCountDelta({ dataset: 'eo_bmf', previousCount, nextCount: recordCount, maxDropRatio, allowLargeDrop });
    await client.query(
      `UPDATE irs_eo_bmf_sync_runs
       SET source_urls = $2, last_modified = $3, checksums = $4, record_count = $5
       WHERE id = $1`,
      [syncId, sourceUrls, lastModified, checksums, recordCount]
    );
    await client.query('COMMIT');
    return { syncId, fetchedAt, recordCount, sourceUrls, lastModified, checksums };
  } catch (error) {
    if (error && typeof error === 'object' && error.dataset === undefined) {
      try {
        Object.assign(error, {
          dataset: progress.dataset,
          phase: error.phase || progress.phase,
          region: error.region || progress.region,
          rowsProcessed: progress.rowsProcessed,
        });
      } catch { /* frozen error object: diagnostics stay minimal */ }
    }
    try {
      await client.query('ROLLBACK');
    } catch (rollbackError) {
      throw new AggregateError([error, rollbackError], 'IRS sync and rollback both failed.');
    }
    throw error;
  } finally {
    client.release();
  }
}

module.exports = {
  IRS_EO_BMF_REGIONS,
  BATCH_SIZE,
  HEADERS_TIMEOUT_MS,
  IDLE_TIMEOUT_MS,
  makeInsertQuery,
  makeUnnestUpsert,
  normalizeEin,
  parseCsvRecord,
  parseEoBmfCsv,
  syncEoBmfRegistry,
  DEFAULT_MAX_DROP_RATIO,
  checkDatasetRowCountDelta,
};