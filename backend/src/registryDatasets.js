'use strict';

/**
 * IRS, OFAC, and SAM.gov public datasets kept in Postgres, so the reviewer workflow, scheduled
 * re-screening, and the fail-closed screening gate (screeningGate.js) can screen one charity or
 * vendor at a time without loading whole files into memory.
 *
 * Sources (checked December 2026; all public, no account or key):
 * - IRS EO BMF: https://www.irs.gov/pub/irs-soi/eo1.csv … eo4.csv (irsRegistry.js)
 * - IRS Publication 78: https://apps.irs.gov/pub/epostcard/data-download-pub78.zip
 *   one pipe-delimited file: EIN|Legal Name|City|State|Country|Deductibility Status
 * - IRS Automatic Revocation: https://apps.irs.gov/pub/epostcard/data-download-revocation.zip
 *   EIN|Legal Name|DBA|Address|City|State|ZIP|Country|Exemption Type|Revocation Date|
 *   Revocation Posting Date|Exemption Reinstatement Date
 *   (Both from https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads)
 * - OFAC SDN legacy CSV: SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV from the Treasury Sanctions List
 *   Service (ofacDatasetSync.js; https only, Treasury hosts only).
 * - SAM.gov Public Exclusions extract (daily, every currently active exclusion) from the public
 *   SAM.gov download used by sam.gov/data-services (samExclusionsSync.js; https://sam.gov only,
 *   no API key, redirected only to GSA's falextracts.s3.amazonaws.com storage), or a
 *   hand-downloaded file in SAM_EXCLUSIONS_FILE.
 *
 * Every sync is fail-closed and atomic: a download, ZIP CRC-32, or format problem rolls
 * back and leaves the previous snapshot in place. Each attempt is logged in
 * registry_sync_runs with the SHA-256 of the exact bytes. Only one sync runs at a time
 * across the API and the cron job (Postgres advisory lock).
 *
 * Kept per record: EIN plus the codes the checks need. Names and addresses from the IRS
 * files are not stored (the EO BMF table, from the earlier sync, keeps the IRS name for the
 * reviewer's side-by-side legal-name check).
 */

const { createHash, randomUUID } = require('node:crypto');
const { normalizeEin, syncEoBmfRegistry, IRS_EO_BMF_REGIONS } = require('./irsRegistry');
const { syncOfacLegacyDatasets } = require('./ofacDatasetSync');
const { DEFAULT_MAX_DROP_RATIO, checkDatasetRowCountDelta } = require('./datasetDeltaGuard');
const { loadOfacSnapshots, registriesFromLookups, screenOfac } = require('./publicRegistryCheck');
const { openSingleEntryStream } = require('./zipEntry');
const { stageSamExclusions, streamSamExclusionKeys, SAM_PUBLIC_DOWNLOAD } = require('./samExclusionsSync');
const { normalizeName } = require('./publicRegistryCheck');

const IRS_BULK_BASE = 'https://apps.irs.gov/pub/epostcard/';
const SOURCES = Object.freeze({
  eo_bmf: Object.freeze({
    label: 'IRS Exempt Organizations Business Master File (EO BMF)',
    urls: IRS_EO_BMF_REGIONS.map((r) => r.url),
    staleAfterDays: 45,
  }),
  pub78: Object.freeze({
    label: 'IRS Publication 78 data',
    urls: [`${IRS_BULK_BASE}data-download-pub78.zip`],
    staleAfterDays: 45,
  }),
  auto_revocation: Object.freeze({
    label: 'IRS Automatic Revocation of Exemption list',
    urls: [`${IRS_BULK_BASE}data-download-revocation.zip`],
    staleAfterDays: 45,
  }),
  ofac_sdn: Object.freeze({
    label: 'U.S. Treasury OFAC SDN list (SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV)',
    urls: [
      'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV',
      'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV',
      'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_COMMENTS.CSV',
    ],
    staleAfterDays: 7,
  }),
  sam_exclusions: Object.freeze({
    label: 'SAM.gov Exclusions (Public V2 extract: debarred, suspended, or excluded parties)',
    urls: [`${SAM_PUBLIC_DOWNLOAD}SAM_Exclusions_Public_Extract_V2_YYDDD.ZIP?privacy=Public`],
    staleAfterDays: 7,
  }),
});
const DATASET_KEYS = Object.freeze(['ofac_sdn', 'pub78', 'auto_revocation', 'eo_bmf', 'sam_exclusions']);
const UEI_RE = /^[A-Z0-9]{12}$/;
const MAX_SCREEN_NAMES = 20;
const SYNC_TRIGGERS = new Set(['reviewer', 'cron', 'test']);
const ADVISORY_LOCK_KEY = 784210531; // arbitrary constant: "registry sync" lock
const BATCH_SIZE = 4_000; // rows per UNNEST insert (a few array parameters, whatever the size)
const MAX_ZIP_BYTES = 200 * 1024 * 1024;
const MAX_LINE_LENGTH = 16_384;
const RUNNING_STALE_MS = 2 * 60 * 60 * 1000;

class RegistrySyncError extends Error {
  constructor(code) {
    super(code);
    this.name = 'RegistrySyncError';
    this.code = code;
  }
}

const PG_ERROR_CODES = Object.freeze({
  '53100': 'database_disk_full', // disk_full
  '53200': 'database_out_of_memory', // out_of_memory
  '53300': 'database_too_many_connections', // too_many_connections
  '57014': 'database_timeout', // query_canceled (statement_timeout)
  '57P01': 'database_shutdown', // admin_shutdown
  '08000': 'database_connection_error',
  '08003': 'database_connection_error',
  '08006': 'database_connection_error',
  '08001': 'database_connection_error',
  '40001': 'database_serialization_failure',
  '40P01': 'database_deadlock',
});
const PG_CODE_RE = /^(?:[0-9][0-9A-Z]{4})$/;

function pgCodeOf(error) {
  for (const e of [error, error?.cause]) {
    if (e && typeof e.code === 'string' && PG_CODE_RE.test(e.code)) return e.code;
  }
  return null;
}

function isTimeout(error) {
  for (const e of [error, error?.cause]) {
    if (e && (e.name === 'TimeoutError' || e.name === 'AbortError')) return true;
  }
  return false;
}

function errorCode(error) {
  const pgCode = pgCodeOf(error);
  if (pgCode) return PG_ERROR_CODES[pgCode] || 'database_error';
  const code = typeof error?.code === 'string' && /^[a-z0-9_]{1,80}$/.test(error.code) ? error.code : null;
  if (code) return code;
  if (isTimeout(error)) return 'dataset_timeout';
  const message = typeof error?.message === 'string' ? error.message : '';
  if (/^[a-z0-9_]{1,80}$/.test(message)) return message;
  if (typeof error?.code === 'string' && PG_CODE_RE.test(error.code)) return 'database_error';
  return 'sync_failed';
}

/** One safe token or short text for logs: never URLs, connection strings, or free-form data. */
function safeToken(value, max = 80) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value);
  return /^[A-Za-z0-9_.:-]{1,80}$/.test(text) ? text.slice(0, max) : null;
}

/**
 * Safe failure message: our own snake_case codes, Node system error codes (ECONNRESET...),
 * or a fixed label. Anything else (which could echo URLs, SQL, or data) is not logged.
 */
function safeMessage(error) {
  const message = typeof error?.message === 'string' ? error.message : '';
  if (/^[a-z0-9_]{1,80}$/.test(message)) return message;
  if (/^(?:fetch failed|terminated|other side closed)$/i.test(message)) return message.toLowerCase().replace(/ /g, '_');
  return null;
}

/** HTTP status attached by a downloader to its safe error, or null. */
function httpStatusOf(error) {
  for (const e of [error, error?.cause]) {
    const status = e?.httpStatus;
    if (Number.isInteger(status) && status >= 100 && status <= 599) return status;
  }
  return null;
}

/** One structured, non-secret line per failed dataset so Render logs show the real cause. */
function logDatasetSyncFailure(dataset, error, elapsedMs, log = console.error) {
  const cause = error instanceof AggregateError && Array.isArray(error.errors) ? error.errors[0] : error;
  const entry = {
    event: 'registry_dataset_sync_failed',
    dataset,
    phase: safeToken(cause?.phase),
    region: safeToken(cause?.region),
    rowsProcessed: Number.isFinite(cause?.rowsProcessed) ? cause.rowsProcessed : null,
    elapsedMs: Math.max(0, Math.round(elapsedMs)),
    errorName: safeToken(cause?.name),
    code: safeToken(typeof cause?.code === 'string' && !PG_CODE_RE.test(cause.code) ? cause.code : null),
    pgCode: pgCodeOf(cause) || (typeof cause?.code === 'string' && PG_CODE_RE.test(cause.code) && /^[0-9]/.test(cause.code) ? cause.code : null),
    causeName: safeToken(cause?.cause?.name),
    causeCode: safeToken(cause?.cause?.code),
    message: safeMessage(cause),
    // Upstream HTTP status (for example SAM.gov 400/403/5xx), only when it is a real status.
    httpStatus: httpStatusOf(cause),
    errorCode: errorCode(error),
  };
  try {
    log(JSON.stringify(entry));
  } catch { /* logging must never break the sync */ }
}

/**
 * Stream lines from a byte stream (latin1: EINs, codes, and dates are ASCII; names are not
 * stored). Same rules as publicRegistryCheck.parsePipeFile: \u001a removed, blank lines
 * skipped, exact field count, fields trimmed.
 */
async function forEachPipeRecord(stream, columns, onRecord, onChunk = () => {}) {
  let pending = '';
  let count = 0;
  const handle = async (rawLine) => {
    const line = rawLine.replace(/\u001a/g, '').replace(/\r$/, '');
    if (!line.trim()) return;
    if (line.length > MAX_LINE_LENGTH) throw new RegistrySyncError('pipe_record_too_large');
    const fields = line.split('|');
    if (fields.length !== columns) throw new RegistrySyncError('pipe_column_count_mismatch');
    await onRecord(fields.map((f) => f.trim()));
    count += 1;
  };
  for await (const chunk of stream) {
    onChunk(chunk);
    pending += Buffer.isBuffer(chunk) ? chunk.toString('latin1') : String(chunk);
    let index = pending.indexOf('\n');
    while (index !== -1) {
      await handle(pending.slice(0, index));
      pending = pending.slice(index + 1);
      index = pending.indexOf('\n');
    }
    if (pending.length > MAX_LINE_LENGTH) throw new RegistrySyncError('pipe_record_too_large');
  }
  if (pending) await handle(pending);
  return count;
}

function einToInt(value) {
  return Number(normalizeEin(value));
}

function einFromInt(value) {
  return String(value).padStart(9, '0');
}

async function downloadZip(fetchImpl, url) {
  let response;
  try {
    response = await fetchImpl(url, { signal: AbortSignal.timeout(300_000), redirect: 'follow' });
  } catch (error) {
    if (isTimeout(error)) {
      // Keep timeouts distinguishable from other download failures in the run log.
      const timeout = new RegistrySyncError('irs_download_timeout');
      timeout.cause = error;
      throw timeout;
    }
    throw new RegistrySyncError('irs_download_failed');
  }
  if (!response || response.status !== 200) throw new RegistrySyncError('irs_http_error');
  const finalUrl = response.url ? new URL(response.url) : new URL(url);
  if (finalUrl.protocol !== 'https:' || !['apps.irs.gov', 'www.irs.gov'].includes(finalUrl.hostname)) {
    throw new RegistrySyncError('irs_redirect_not_allowed');
  }
  const declared = Number(response.headers?.get?.('content-length') || 0);
  if (declared > MAX_ZIP_BYTES) throw new RegistrySyncError('irs_archive_too_large');
  const raw = Buffer.from(await response.arrayBuffer());
  if (raw.length === 0) throw new RegistrySyncError('irs_archive_empty');
  if (raw.length > MAX_ZIP_BYTES) throw new RegistrySyncError('irs_archive_too_large');
  return { raw, lastModified: response.headers?.get?.('last-modified') || null };
}

async function insertBatch(client, table, columns, rows) {
  if (!rows.length) return;
  const values = [];
  const tuples = rows.map((row, r) => {
    values.push(...row);
    return `(${row.map((_, c) => `$${r * row.length + c + 1}`).join(', ')})`;
  });
  await client.query(`INSERT INTO ${table} (${columns.join(', ')}) VALUES ${tuples.join(', ')}`, values);
}

async function startRun(pool, dataset, trigger, now) {
  const id = randomUUID();
  await pool.query(
    `INSERT INTO registry_sync_runs (id, dataset, trigger, status, started_at)
     VALUES ($1, $2, $3, 'running', $4)`,
    [id, dataset, trigger, new Date(now())]
  );
  return id;
}

async function finishRun(pool, id, now, fields) {
  await pool.query(
    `UPDATE registry_sync_runs
     SET status = $2, finished_at = $3, record_count = $4, source_urls = $5,
         last_modified = $6, checksums = $7, error_code = $8, record_counts = $9
     WHERE id = $1`,
    [
      id,
      fields.status,
      new Date(now()),
      fields.recordCount ?? null,
      fields.sourceUrls || {},
      fields.lastModified || {},
      fields.checksums || {},
      fields.errorCode || null,
      fields.recordCounts || {},
    ]
  );
}

const UNNEST_TYPES = Object.freeze({ ein: 'int', deductibility_status: 'text', revocation_date: 'text', reinstatement_date: 'text' });

/** Multi-row insert of `rows` through UNNEST (one array parameter per column). */
async function insertRowsUnnest(client, table, columns, rows, { upsert = false } = {}) {
  if (!rows.length) return;
  const params = columns.map((_, c) => `$${c + 1}::${UNNEST_TYPES[columns[c]]}[]`);
  const conflict = upsert
    ? ` ON CONFLICT (ein) DO UPDATE SET ${columns.slice(1).map((c) => `${c} = EXCLUDED.${c}`).join(', ')}`
    : '';
  await client.query(
    `INSERT INTO ${table} (${columns.join(', ')})
     SELECT * FROM UNNEST(${params.join(', ')}) AS u(${columns.join(', ')})${conflict}`,
    columns.map((_, c) => rows.map((row) => row[c]))
  );
}

/** Load one IRS pipe-delimited ZIP into a table, atomically. */
async function previousSuccessRecordCount(client, dataset) {
  try {
    const res = await client.query(
      `SELECT record_count FROM registry_sync_runs WHERE dataset = $1 AND status = 'success' ORDER BY finished_at DESC LIMIT 1`,
      [dataset]
    );
    return Number(res.rows[0]?.record_count || 0);
  } catch {
    return 0;
  }
}

async function syncIrsPipeZip({ pool, fetchImpl, dataset, columns, table, tableColumns, toRow, dedupe, maxDropRatio = DEFAULT_MAX_DROP_RATIO, allowLargeDrop = false }) {
  const progress = { dataset, phase: 'download', region: null, rowsProcessed: 0 };
  const url = SOURCES[dataset].urls[0];
  let raw;
  let lastModified;
  try {
    ({ raw, lastModified } = await downloadZip(fetchImpl, url));
  } catch (error) {
    throw attachProgress(error, progress);
  }
  const digest = createHash('sha256');
  const client = await pool.connect();
  let count = 0;
  let entry = null;
  try {
    progress.phase = 'unzip';
    const opened = openSingleEntryStream(raw);
    entry = opened.entry;
    const { stream } = opened;
    progress.phase = 'begin';
    await client.query('BEGIN');
    // TRUNCATE first (transactional: ROLLBACK restores the old snapshot), then write the new
    // rows straight into the live table. No staging copy, so a refresh holds at most the old
    // copy plus the new copy on disk.
    const prevRow = await client.query(`SELECT COUNT(*)::bigint AS count FROM ${table}`);
    const previousCount = Number(prevRow.rows[0]?.count || 0);
    progress.phase = 'truncate';
    await client.query(`TRUNCATE ${table}`);
    let batch = dedupe ? new Map() : [];
    const flush = async () => {
      const rows = dedupe ? [...batch.values()] : batch;
      progress.phase = 'insert';
      // Last record wins for a repeated EIN, as in publicRegistryCheck.parsePub78.
      await insertRowsUnnest(client, table, tableColumns, rows, { upsert: dedupe });
      batch = dedupe ? new Map() : [];
    };
    progress.phase = 'parse';
    count = await forEachPipeRecord(stream, columns, async (fields) => {
      const row = toRow(fields);
      if (dedupe) batch.set(row[0], row); else batch.push(row);
      progress.rowsProcessed += 1;
      if ((dedupe ? batch.size : batch.length) >= BATCH_SIZE) await flush();
      progress.phase = 'parse';
    }, (chunk) => digest.update(chunk));
    await flush();
    if (count === 0) throw new RegistrySyncError(`empty_${dataset}`);
    progress.phase = 'finalize';
    const stored = await client.query(`SELECT COUNT(*)::bigint AS count FROM ${table}`);
    checkDatasetRowCountDelta({ dataset, previousCount, nextCount: Number(stored.rows[0].count), maxDropRatio, allowLargeDrop });
    await client.query('COMMIT');
    return {
      recordCount: Number(stored.rows[0].count),
      sourceUrls: { [entry.name]: url },
      lastModified: { [entry.name]: lastModified },
      checksums: { [entry.name]: digest.digest('hex') },
    };
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch { /* connection already failed */ }
    throw attachProgress(error, progress);
  } finally {
    client.release();
  }
}

/** Attach safe progress details to an error for the failure log (never throws). */
function attachProgress(error, progress) {
  if (error && typeof error === 'object' && error.dataset === undefined) {
    try {
      Object.assign(error, {
        dataset: progress.dataset,
        phase: error.phase || progress.phase,
        region: error.region || progress.region,
        rowsProcessed: Number.isFinite(error.rowsProcessed) ? error.rowsProcessed : progress.rowsProcessed,
      });
    } catch { /* frozen error */ }
  }
  return error;
}

function syncPub78({ pool, fetchImpl, maxDropRatio, allowLargeDrop }) {
  return syncIrsPipeZip({
    pool,
    fetchImpl,
    dataset: 'pub78',
    columns: 6,
    table: 'irs_pub78_records',
    tableColumns: ['ein', 'deductibility_status'],
    toRow: (f) => [einToInt(f[0]), f[5].slice(0, 40)],
    dedupe: true,
    maxDropRatio,
    allowLargeDrop,
  });
}

function syncAutoRevocation({ pool, fetchImpl, maxDropRatio, allowLargeDrop }) {
  return syncIrsPipeZip({
    pool,
    fetchImpl,
    dataset: 'auto_revocation',
    columns: 12,
    table: 'irs_auto_revocation_records',
    tableColumns: ['ein', 'revocation_date', 'reinstatement_date'],
    toRow: (f) => [einToInt(f[0]), f[9].slice(0, 20), f[11] ? f[11].slice(0, 20) : null],
    dedupe: false,
    maxDropRatio,
    allowLargeDrop,
  });
}

async function syncOfac({ pool, fetchImpl, now, syncId, maxDropRatio = DEFAULT_MAX_DROP_RATIO, allowLargeDrop = false }) {
  const synced = await syncOfacLegacyDatasets({ fetchImpl, now });
  // Fail closed: the three files must load with the same parser the screen uses.
  const check = loadOfacSnapshots(synced.datasets);
  if (check.problems.length) throw new RegistrySyncError('ofac_dataset_invalid');
  const distinctEntities = new Set();
  for (const ids of check.ofac.names.values()) for (const id of ids) distinctEntities.add(id);
  for (const ids of check.ofac.xrpAddresses.values()) for (const id of ids) distinctEntities.add(id);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const previousCount = await previousSuccessRecordCount(client, 'ofac_sdn');
    checkDatasetRowCountDelta({ dataset: 'ofac_sdn', previousCount, nextCount: distinctEntities.size, maxDropRatio, allowLargeDrop });
    for (const [name, raw] of Object.entries(synced.datasets)) {
      const file = synced.sync.files[name];
      await client.query(
        `INSERT INTO ofac_snapshot_files (name, raw, sha256, bytes, source_url, fetched_at, sync_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (name) DO UPDATE SET raw = EXCLUDED.raw, sha256 = EXCLUDED.sha256,
           bytes = EXCLUDED.bytes, source_url = EXCLUDED.source_url,
           fetched_at = EXCLUDED.fetched_at, sync_id = EXCLUDED.sync_id`,
        [name, raw, file.sha256, file.bytes, file.sourceUrl, new Date(file.fetchedAt), syncId]
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch { /* connection already failed */ }
    throw error;
  } finally {
    client.release();
  }
  const files = synced.sync.files;
  const recordCounts = {
    entityCount: distinctEntities.size,
    indexedNameCount: check.ofac.names.size,
    xrpAddressCount: synced.sync.xrpAddressCount,
  };
  return {
    // Count distinct OFAC SDN entities across SDN.CSV, ALT.CSV, and SDN_COMMENTS.CSV
    // (not only the labeled XRP address count); also store and expose entity,
    // distinct normalized name, and XRP address counts separately.
    recordCount: recordCounts.entityCount,
    indexedNameCount: recordCounts.indexedNameCount,
    xrpAddressCount: recordCounts.xrpAddressCount,
    recordCounts,
    sourceUrls: Object.fromEntries(Object.entries(files).map(([k, v]) => [k, v.sourceUrl])),
    lastModified: {},
    checksums: Object.fromEntries(Object.entries(files).map(([k, v]) => [k, v.sha256])),
  };
}

async function syncEoBmf({ pool, fetchImpl, now, maxDropRatio, allowLargeDrop }) {
  const result = await syncEoBmfRegistry({ pool, fetchImpl, now: () => new Date(now()), maxDropRatio, allowLargeDrop });
  return {
    recordCount: result.recordCount,
    sourceUrls: result.sourceUrls,
    lastModified: result.lastModified,
    checksums: result.checksums,
  };
}

/**
 * SAM.gov Exclusions: download (or read the operator's file), parse with the vendor review's
 * own parser, and swap the normalized name / UEI index in atomically. Any problem rolls back
 * and leaves the previous snapshot in place.
 */
async function syncSamExclusions({ pool, fetchImpl, now, sam = {}, maxDropRatio = DEFAULT_MAX_DROP_RATIO, allowLargeDrop = false }) {
  const progress = { dataset: 'sam_exclusions', phase: 'download', region: null, rowsProcessed: 0 };
  let source;
  try {
    source = await stageSamExclusions({
      fetchImpl, now, apiKey: sam.apiKey, filePath: sam.filePath, ...(sam.readFile ? { readFile: sam.readFile } : {}),
    });
  } catch (error) {
    throw attachProgress(error, progress);
  }
  try {
    const client = await pool.connect();
    let parsed;
    try {
      progress.phase = 'begin';
      await client.query('BEGIN');
      await client.query('CREATE TEMP TABLE sam_import (LIKE sam_exclusion_keys INCLUDING DEFAULTS) ON COMMIT DROP');
      progress.phase = 'parse';
      parsed = await streamSamExclusionKeys(source, async (batch) => {
        progress.phase = 'insert';
        try {
          await insertBatch(client, 'sam_import', ['kind', 'value', 'row_no'], batch);
        } catch (dbError) {
          // Keep database errors distinct from dataset format problems.
          throw Object.assign(new Error('sam_loader_failed'), { loaderError: dbError });
        }
        progress.rowsProcessed += batch.length;
        progress.phase = 'parse';
      }, { batchSize: BATCH_SIZE });
      if (parsed.keys === 0) throw new RegistrySyncError('empty_sam_exclusions');
      const previousCount = await previousSuccessRecordCount(client, 'sam_exclusions');
      checkDatasetRowCountDelta({ dataset: 'sam_exclusions', previousCount, nextCount: parsed.rows, maxDropRatio, allowLargeDrop });
      progress.phase = 'swap';
      await client.query('TRUNCATE sam_exclusion_keys');
      await client.query('INSERT INTO sam_exclusion_keys (kind, value, row_no) SELECT DISTINCT kind, value, row_no FROM sam_import');
      await client.query('COMMIT');
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* connection already failed */ }
      throw attachProgress(error, progress);
    } finally {
      client.release();
    }
    return {
      recordCount: parsed.rows,
      sourceUrls: { [parsed.entryName]: source.sourceUrl },
      lastModified: { [parsed.entryName]: source.lastModified },
      checksums: { [parsed.entryName]: source.sha256 },
    };
  } finally {
    await source.cleanup();
  }
}

const SYNCERS = Object.freeze({
  ofac_sdn: syncOfac,
  pub78: syncPub78,
  auto_revocation: syncAutoRevocation,
  eo_bmf: syncEoBmf,
  sam_exclusions: syncSamExclusions,
});

/** SAM.gov settings from the environment: the optional hand-downloaded file (apiKey is accepted but no longer used). */
function samOptionsFromEnv(env = process.env) {
  return { apiKey: env.SAM_GOV_API_KEY || undefined, filePath: env.SAM_EXCLUSIONS_FILE || undefined };
}

function normalizeDatasetList(datasets) {
  if (datasets == null) return [...DATASET_KEYS];
  if (!Array.isArray(datasets) || datasets.length === 0 || datasets.length > DATASET_KEYS.length) {
    throw new RegistrySyncError('invalid_datasets');
  }
  for (const d of datasets) if (!DATASET_KEYS.includes(d)) throw new RegistrySyncError('invalid_datasets');
  return DATASET_KEYS.filter((d) => datasets.includes(d));
}

/**
 * Download and load the requested datasets, one after another, under the advisory lock.
 * @returns {Promise<{ skipped?: 'sync_in_progress', results: { dataset, status, recordCount?, errorCode? }[] }>}
 */
async function syncRegistryDatasets({
  pool, datasets, trigger = 'reviewer', fetchImpl = globalThis.fetch, now = Date.now, onProgress = () => {},
  sam = samOptionsFromEnv(), logError = console.error, maxDropRatio = DEFAULT_MAX_DROP_RATIO, allowLargeDrop = false,
} = {}) {
  if (!pool || typeof pool.connect !== 'function') throw new RegistrySyncError('database_pool_required');
  if (!SYNC_TRIGGERS.has(trigger)) throw new RegistrySyncError('invalid_trigger');
  const list = normalizeDatasetList(datasets);
  const lockClient = await pool.connect();
  try {
    const locked = await lockClient.query('SELECT pg_try_advisory_lock($1) AS ok', [ADVISORY_LOCK_KEY]);
    if (!locked.rows[0].ok) return { skipped: 'sync_in_progress', results: [] };
    const results = [];
    try {
      for (const dataset of list) {
        onProgress({ dataset, status: 'running' });
        const runId = await startRun(pool, dataset, trigger, now);
        const startedMs = Date.now();
        try {
          const out = await SYNCERS[dataset]({ pool, fetchImpl, now, syncId: runId, sam, maxDropRatio, allowLargeDrop });
          await finishRun(pool, runId, now, { status: 'success', ...out });
          results.push({
            dataset,
            status: 'success',
            recordCount: out.recordCount,
            ...(out.recordCounts ? { recordCounts: out.recordCounts } : {}),
          });
        } catch (error) {
          const code = errorCode(error);
          logDatasetSyncFailure(dataset, error, Date.now() - startedMs, logError);
          await finishRun(pool, runId, now, { status: 'failed', errorCode: code });
          results.push({ dataset, status: 'failed', errorCode: code });
        }
        onProgress({ dataset, status: results.at(-1).status });
      }
    } finally {
      await lockClient.query('SELECT pg_advisory_unlock($1)', [ADVISORY_LOCK_KEY]);
    }
    return { results };
  } finally {
    lockClient.release();
  }
}

function freshness(fetchedAt, staleAfterDays, nowMs) {
  if (!fetchedAt) return { state: 'not_loaded', ageDays: null };
  const ageDays = Math.max(0, (nowMs - new Date(fetchedAt).getTime()) / 86_400_000);
  return { state: ageDays > staleAfterDays ? 'stale' : 'fresh', ageDays: Math.round(ageDays * 10) / 10 };
}

/** Freshness of every dataset for the reviewer. Never throws for an empty database. */
async function getRegistryStatus(pool, nowMs = Date.now()) {
  const latest = await pool.query(
    `SELECT DISTINCT ON (dataset, status = 'success') dataset, status, started_at, finished_at,
            record_count, record_counts, source_urls, last_modified, checksums, error_code
     FROM registry_sync_runs
     ORDER BY dataset, status = 'success', started_at DESC`
  );
  const lastAttempt = await pool.query(
    `SELECT DISTINCT ON (dataset) dataset, status, started_at, finished_at, error_code
     FROM registry_sync_runs ORDER BY dataset, started_at DESC`
  );
  const eoBmf = await pool.query(
    `SELECT fetched_at, record_count, last_modified, checksums FROM irs_eo_bmf_sync_runs
     ORDER BY fetched_at DESC LIMIT 1`
  );
  const success = Object.fromEntries(latest.rows.filter((r) => r.status === 'success').map((r) => [r.dataset, r]));
  const attempts = Object.fromEntries(lastAttempt.rows.map((r) => [r.dataset, r]));
  const datasets = DATASET_KEYS.map((key) => {
    const source = SOURCES[key];
    let loaded = success[key] || null;
    if (key === 'eo_bmf' && eoBmf.rows[0]) {
      // The EO BMF sync predates registry_sync_runs; its own table is authoritative.
      const r = eoBmf.rows[0];
      loaded = {
        finished_at: r.fetched_at, record_count: r.record_count, last_modified: r.last_modified, checksums: r.checksums,
      };
    }
    const attempt = attempts[key] || null;
    const running = attempt && attempt.status === 'running'
      && nowMs - new Date(attempt.started_at).getTime() < RUNNING_STALE_MS;
    return {
      key,
      label: source.label,
      sourceUrls: source.urls,
      staleAfterDays: source.staleAfterDays,
      loaded: Boolean(loaded),
      fetchedAt: loaded ? new Date(loaded.finished_at).toISOString() : null,
      recordCount: loaded ? Number(loaded.record_count) : null,
      recordCounts: loaded && loaded.record_counts && typeof loaded.record_counts === 'object' && Object.keys(loaded.record_counts).length
        ? loaded.record_counts
        : null,
      sourceLastModified: loaded ? loaded.last_modified || {} : {},
      checksums: loaded ? loaded.checksums || {} : {},
      ...freshness(loaded?.finished_at, source.staleAfterDays, nowMs),
      running: Boolean(running),
      lastAttempt: attempt ? {
        status: running ? 'running' : (attempt.status === 'running' ? 'interrupted' : attempt.status),
        startedAt: new Date(attempt.started_at).toISOString(),
        finishedAt: attempt.finished_at ? new Date(attempt.finished_at).toISOString() : null,
        errorCode: attempt.error_code || null,
      } : null,
    };
  });
  return {
    datasets,
    allLoaded: datasets.every((d) => d.loaded),
    allFresh: datasets.every((d) => d.state === 'fresh'),
    syncRunning: datasets.some((d) => d.running),
  };
}

/**
 * Per-EIN lookups shaped for publicRegistryCheck.evaluatePublicRegistries.
 * The OFAC index is cached by the SHA-256 of the three files.
 */
function createRegistryLookup(pool) {
  let ofacCache = { key: null, value: null };

  async function ofacSnapshots() {
    const meta = await pool.query('SELECT name, sha256 FROM ofac_snapshot_files ORDER BY name');
    if (meta.rows.length !== 3) return null;
    const key = meta.rows.map((r) => `${r.name}:${r.sha256}`).join('|');
    if (ofacCache.key === key) return ofacCache.value;
    const { rows } = await pool.query('SELECT name, raw FROM ofac_snapshot_files');
    const datasets = Object.fromEntries(rows.map((r) => [r.name, r.raw]));
    const value = loadOfacSnapshots(datasets);
    ofacCache = { key, value };
    return value;
  }

  async function latestChecksum(dataset) {
    const { rows } = await pool.query(
      `SELECT checksums FROM registry_sync_runs WHERE dataset = $1 AND status = 'success'
       ORDER BY started_at DESC LIMIT 1`,
      [dataset]
    );
    if (!rows[0]) return null;
    const values = Object.values(rows[0].checksums || {});
    return values.length === 1 ? values[0] : null;
  }

  return {
    /**
     * Exact screen of XRPL addresses against the loaded OFAC SDN snapshot (screeningGate.js).
     * @returns {Promise<{ loaded: boolean, hits: string[] }>} loaded false = no usable snapshot
     */
    async screenAddresses(addresses) {
      const snap = await ofacSnapshots();
      if (!snap || !snap.ofac) return { loaded: false, hits: [] };
      const list = (addresses || []).filter((a) => typeof a === 'string' && a);
      const hits = list.filter((a) => screenOfac(snap.ofac, { xrplAddresses: [a] }).xrplAddressMatches.length > 0);
      return { loaded: true, hits };
    },
    /**
     * Exact screen of names and Unique Entity IDs against the loaded SAM.gov Exclusions
     * extract (screeningGate.js), matched the same way as vendorRegistryCheck: normalized
     * names (token-sorted) and upper-case UEIs.
     * @returns {Promise<{ loaded: boolean, nameHits: string[], ueiHits: string[] }>}
     */
    async screenSamExclusions({ names = [], ueis = [] } = {}) {
      if (!(await latestChecksum('sam_exclusions'))) return { loaded: false, nameHits: [], ueiHits: [] };
      const nameKeys = [...new Set((names || []).slice(0, MAX_SCREEN_NAMES).map((n) => normalizeName(n)).filter(Boolean))];
      const ueiKeys = [...new Set((ueis || []).slice(0, MAX_SCREEN_NAMES).filter((u) => typeof u === 'string').map((u) => u.toUpperCase()).filter((u) => UEI_RE.test(u)))];
      if (!nameKeys.length && !ueiKeys.length) return { loaded: true, nameHits: [], ueiHits: [] };
      const { rows } = await pool.query(
        `SELECT DISTINCT kind, value FROM sam_exclusion_keys
         WHERE (kind = 'name' AND value = ANY($1::text[])) OR (kind = 'uei' AND value = ANY($2::text[]))`,
        [nameKeys, ueiKeys]
      );
      const nameHit = new Set(rows.filter((r) => r.kind === 'name').map((r) => r.value));
      return {
        loaded: true,
        nameHits: (names || []).filter((n) => nameHit.has(normalizeName(n))),
        ueiHits: rows.filter((r) => r.kind === 'uei').map((r) => r.value),
      };
    },
    /** @returns {Promise<{ registries: object, eoBmfRecord: object|null }>} */
    async forEin(ein) {
      const normalized = normalizeEin(ein);
      const asInt = Number(normalized);
      const eoRun = await pool.query('SELECT checksums FROM irs_eo_bmf_sync_runs ORDER BY fetched_at DESC LIMIT 1');
      let eoBmf = null;
      let eoBmfRecord = null;
      if (eoRun.rows[0]) {
        const rec = await pool.query(
          'SELECT ein, organization_name, state, subsection_code, deductibility_code FROM irs_eo_bmf_records WHERE ein = $1',
          [normalized]
        );
        const row = rec.rows[0];
        eoBmfRecord = row ? {
          ein: row.ein, name: row.organization_name, state: row.state, subsectionCode: row.subsection_code, deductibilityCode: row.deductibility_code,
        } : null;
        eoBmf = { checksums: eoRun.rows[0].checksums, record: eoBmfRecord ? { ein: row.ein, subsectionCode: row.subsection_code } : null };
      }
      const pub78Hash = await latestChecksum('pub78');
      let pub78 = null;
      if (pub78Hash) {
        const { rows } = await pool.query('SELECT deductibility_status FROM irs_pub78_records WHERE ein = $1', [asInt]);
        pub78 = new Map(rows[0] ? [[normalized, rows[0].deductibility_status]] : []);
      }
      const revocationHash = await latestChecksum('auto_revocation');
      let autoRevocation = null;
      if (revocationHash) {
        const { rows } = await pool.query(
          'SELECT revocation_date, reinstatement_date FROM irs_auto_revocation_records WHERE ein = $1',
          [asInt]
        );
        autoRevocation = new Map(rows.length ? [[normalized, rows.map((r) => ({
          revocationDate: r.revocation_date, reinstatementDate: r.reinstatement_date || null,
        }))]] : []);
      }
      const registries = registriesFromLookups({
        eoBmf,
        pub78,
        autoRevocation,
        ofacSnapshots: await ofacSnapshots(),
        hashes: { pub78: pub78Hash, autoRevocation: revocationHash },
      });
      return { registries, eoBmfRecord };
    },
  };
}

module.exports = {
  SOURCES,
  DATASET_KEYS,
  ADVISORY_LOCK_KEY,
  RegistrySyncError,
  errorCode,
  logDatasetSyncFailure,
  forEachPipeRecord,
  einFromInt,
  normalizeDatasetList,
  samOptionsFromEnv,
  syncRegistryDatasets,
  DEFAULT_MAX_DROP_RATIO,
  checkDatasetRowCountDelta,
  getRegistryStatus,
  createRegistryLookup,
};
