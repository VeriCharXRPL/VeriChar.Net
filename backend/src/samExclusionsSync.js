'use strict';

/**
 * Automated SAM.gov Exclusions download (M4 follow-up, December 2026). Same fail-closed
 * pattern as ofacDatasetSync.js: https only, official hosts only, size caps, SHA-256 of the
 * exact bytes, and the SAME parser the vendor review uses (vendorRegistryCheck
 * .parseSamExclusionsCsv), so the gift-start gate and the reviewer can never disagree on
 * what the file says. registryDatasets.js loads the result into Postgres.
 *
 * Source (GSA, checked December 2026: https://open.gsa.gov/api/sam-entity-extracts-api/):
 *   GET https://api.sam.gov/data-services/v1/extracts?api_key=KEY&fileName=SAM_Exclusions_Public_Extract_V2_YYDDD.ZIP
 *   - the Public Exclusions extract is produced every day (after 7 AM Eastern) and holds
 *     every party with a currently ACTIVE exclusion; YYDDD is the Julian date;
 *   - a SAM.gov "Public API Key" (personal or system account) is required. It is read from
 *     SAM_GOV_API_KEY, sent only to api.sam.gov, and never logged or stored (the recorded
 *     source URL has it removed).
 * Or, for an operator who downloads the extract by hand (or an offline test): a local file
 * (SAM_EXCLUSIONS_FILE / --sam-file), the ZIP or the CSV inside it.
 *
 * Kept: normalized names (legal name, First Last, First Middle Last, Cross-Reference
 * aliases) and Unique Entity IDs, exactly as parseSamExclusionsCsv indexes them. A match is
 * a screen for human review, not a federal responsibility determination.
 */

const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { openSingleEntryStream } = require('./zipEntry');
const { parseSamExclusionsCsv } = require('./vendorRegistryCheck');

const SAM_EXTRACTS_API = 'https://api.sam.gov/data-services/v1/extracts';
// api.sam.gov only. If GSA ever answers with a redirect to another host (for example a
// presigned storage URL), the sync fails closed with sam_redirect_not_allowed until that host
// is reviewed and added here, as ofacDatasetSync.js does for Treasury's bucket.
const ALLOWED_SAM_HOSTS = Object.freeze(new Set(['api.sam.gov']));
const MAX_BYTES = 200 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 300_000;
// Today's file appears after 7 AM Eastern; weekends and holidays can skip a day.
const LOOKBACK_DAYS = 4;
const API_KEY_RE = /^[A-Za-z0-9_-]{16,128}$/;

class SamSyncError extends Error {
  constructor(code) {
    super(code);
    this.name = 'SamSyncError';
    this.code = code;
  }
}

/** SAM_Exclusions_Public_Extract_V2_YYDDD.ZIP for a UTC day (YYDDD = Julian date). */
function samExtractFileName(ms) {
  const d = new Date(ms);
  const start = Date.UTC(d.getUTCFullYear(), 0, 1);
  const day = Math.floor((Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - start) / 86_400_000) + 1;
  return 'SAM_Exclusions_Public_Extract_V2_' + String(d.getUTCFullYear() % 100).padStart(2, '0') + String(day).padStart(3, '0') + '.ZIP';
}

/** The URL as recorded for provenance: no api_key, ever. */
function redactedUrl(url) {
  const u = new URL(url);
  u.searchParams.delete('api_key');
  return u.toString();
}

function assertSamUrl(url) {
  let parsed;
  try { parsed = new URL(url); } catch { throw new SamSyncError('sam_url_invalid'); }
  if (parsed.protocol !== 'https:' || !ALLOWED_SAM_HOSTS.has(parsed.hostname) || parsed.username || parsed.password) {
    throw new SamSyncError('sam_redirect_not_allowed');
  }
}

/** ZIP (exactly one CSV inside, CRC-checked) or plain CSV bytes -> { csv, entryName }. */
async function extractCsv(raw, fallbackName) {
  if (raw.length >= 4 && raw.readUInt32LE(0) === 0x04034b50) {
    let opened;
    try { opened = openSingleEntryStream(raw); } catch (e) { throw new SamSyncError(typeof e?.code === 'string' ? e.code : 'sam_archive_invalid'); }
    const chunks = [];
    let size = 0;
    try {
      for await (const chunk of opened.stream) {
        size += chunk.length;
        if (size > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
        chunks.push(chunk);
      }
    } catch (e) {
      if (e instanceof SamSyncError) throw e;
      throw new SamSyncError(typeof e?.code === 'string' && /^[a-z0-9_]{1,80}$/.test(e.code) ? e.code : 'sam_archive_invalid');
    }
    return { csv: Buffer.concat(chunks), entryName: opened.entry.name };
  }
  return { csv: raw, entryName: fallbackName };
}

function parseOrFail(csv) {
  try {
    return parseSamExclusionsCsv(csv);
  } catch {
    throw new SamSyncError('sam_dataset_invalid');
  }
}

async function download(fetchImpl, url, timeoutMs) {
  let response;
  try {
    response = await fetchImpl(url, { method: 'GET', redirect: 'follow', headers: { accept: 'application/zip, text/csv, */*' }, signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    throw new SamSyncError('sam_download_failed');
  }
  if (response && response.status === 404) return null;
  if (!response || response.status !== 200) throw new SamSyncError(response && (response.status === 401 || response.status === 403) ? 'sam_api_key_rejected' : 'sam_http_error');
  if (response.url) assertSamUrl(response.url);
  const declared = Number(response.headers?.get?.('content-length') || 0);
  if (declared > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
  let raw;
  try { raw = Buffer.from(await response.arrayBuffer()); } catch { throw new SamSyncError('sam_download_failed'); }
  if (raw.length === 0) throw new SamSyncError('sam_dataset_empty');
  if (raw.length > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
  return { raw, lastModified: response.headers?.get?.('last-modified') || null };
}

/**
 * Get, verify and parse the newest SAM.gov Public Exclusions extract. Fail-closed: no key and
 * no file, a non-official host, a bad archive, a missing header or an empty file all throw.
 * @returns {Promise<{ parsed: { names: Map, ueis: Map, rows: number }, fileName: string,
 *   sourceUrl: string, sha256: string, bytes: number, lastModified: string|null }>}
 */
async function fetchSamExclusions({
  fetchImpl = globalThis.fetch, apiKey, filePath, readFile = fs.readFile, now = Date.now, timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  let raw; let fileName; let sourceUrl; let lastModified = null;
  if (typeof filePath === 'string' && filePath.trim()) {
    try { raw = Buffer.from(await readFile(filePath.trim())); } catch { throw new SamSyncError('sam_file_unreadable'); }
    if (raw.length === 0) throw new SamSyncError('sam_dataset_empty');
    if (raw.length > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
    fileName = path.basename(filePath.trim());
    sourceUrl = 'file:' + fileName;
  } else {
    if (typeof apiKey !== 'string' || !API_KEY_RE.test(apiKey.trim())) throw new SamSyncError('sam_api_key_missing');
    if (typeof fetchImpl !== 'function') throw new SamSyncError('sam_fetch_unavailable');
    for (let back = 0; back <= LOOKBACK_DAYS && !raw; back += 1) {
      const name = samExtractFileName(now() - back * 86_400_000);
      const url = SAM_EXTRACTS_API + '?' + new URLSearchParams({ api_key: apiKey.trim(), fileName: name }).toString();
      const got = await download(fetchImpl, url, timeoutMs);
      if (got) { raw = got.raw; lastModified = got.lastModified; fileName = name; sourceUrl = redactedUrl(url); }
    }
    if (!raw) throw new SamSyncError('sam_extract_not_found');
  }
  const sha256 = createHash('sha256').update(raw).digest('hex');
  const { csv, entryName } = await extractCsv(raw, fileName);
  const parsed = parseOrFail(csv);
  return { parsed, fileName: entryName || fileName, sourceUrl, sha256, bytes: raw.length, lastModified };
}

module.exports = {
  SAM_EXTRACTS_API, ALLOWED_SAM_HOSTS, SamSyncError, samExtractFileName, redactedUrl, fetchSamExclusions,
};
