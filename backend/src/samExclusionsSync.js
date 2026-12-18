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
// api.sam.gov is the only request host. A redirect is followed only to GSA's official extract
// storage bucket (below); any other host fails closed with sam_redirect_not_allowed.
const ALLOWED_SAM_HOSTS = Object.freeze(new Set(['api.sam.gov']));
// The Extracts Download API answers an available file with HTTP 302 to GSA's official extract
// storage bucket. Only that https host, and only under the Public V2 exclusions folder, is an
// allowed redirect target. The API key is never sent there.
const SAM_EXTRACT_STORAGE_HOST = 'falextracts.s3.amazonaws.com';
const SAM_EXTRACT_STORAGE_PATH = '/Exclusions/Public V2/';
const MAX_REDIRECTS = 3;
const REDIRECT_STATUSES = Object.freeze(new Set([301, 302, 303, 307, 308]));
// SAM.gov answers HTTP 400 (not 404) when a daily file has not been published yet.
const MISSING_FILE_DETAIL = 'The File does not exist with the provided parameters';
const MAX_ERROR_BODY_BYTES = 16 * 1024;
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

/** Raw path still percent-encoded: no encoded dot, slash, backslash, or NUL (traversal tricks). */
function hasEncodedPathTrick(rawPath) {
  return /%(?:2e|2f|5c|00)/i.test(rawPath);
}

function hasTraversal(decodedPath) {
  return decodedPath.includes('\\') || decodedPath.includes('\0') || decodedPath.split('/').some((seg) => seg === '.' || seg === '..');
}

/**
 * Official hosts only. api.sam.gov over https for the request itself; a redirect may also land
 * on https://falextracts.s3.amazonaws.com under /Exclusions/Public V2/ (percent-encoded or not).
 * Anything else (http, credentials, a non-default port, another host or path, traversal) is
 * rejected with sam_redirect_not_allowed.
 */
function assertSamUrl(url, { redirect = false } = {}) {
  let parsed;
  try { parsed = new URL(url); } catch { throw new SamSyncError('sam_url_invalid'); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    throw new SamSyncError('sam_redirect_not_allowed');
  }
  if (ALLOWED_SAM_HOSTS.has(parsed.hostname)) return parsed;
  if (redirect && parsed.hostname === SAM_EXTRACT_STORAGE_HOST) {
    const rawPath = parsed.pathname;
    if (hasEncodedPathTrick(rawPath)) throw new SamSyncError('sam_redirect_not_allowed');
    let decoded;
    try { decoded = decodeURIComponent(rawPath); } catch { throw new SamSyncError('sam_redirect_not_allowed'); }
    if (hasTraversal(decoded) || !decoded.startsWith(SAM_EXTRACT_STORAGE_PATH) || decoded.length <= SAM_EXTRACT_STORAGE_PATH.length) {
      throw new SamSyncError('sam_redirect_not_allowed');
    }
    return parsed;
  }
  throw new SamSyncError('sam_redirect_not_allowed');
}

function httpError(code, status) {
  const error = new SamSyncError(code);
  if (Number.isInteger(status) && status >= 100 && status <= 599) error.httpStatus = status;
  return error;
}

/** Small error bodies only (never the dataset); null when unreadable or too large. */
async function readSmallText(response) {
  try {
    let text;
    if (typeof response.text === 'function') text = await response.text();
    else if (typeof response.arrayBuffer === 'function') text = Buffer.from(await response.arrayBuffer()).toString('utf8');
    else return null;
    if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_ERROR_BODY_BYTES) return null;
    return text;
  } catch {
    return null;
  }
}

/**
 * True only for SAM.gov's documented "file does not exist" 400 body:
 *   {"detail":"The File does not exist with the provided parameters.","errorCode":"IIE",
 *    "httpStatus":"400 BAD_REQUEST","source":"Extracts Download API","title":"Invalid Parameters"}
 * Every other 400 (bad key permissions, missing parameters, FOUO roles, ...) fails closed.
 */
function isMissingFileBody(text) {
  if (typeof text !== 'string') return false;
  let body;
  try { body = JSON.parse(text); } catch { return false; }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  const detail = typeof body.detail === 'string' ? body.detail.trim().replace(/\.$/, '') : null;
  if (detail !== MISSING_FILE_DETAIL) return false;
  if (body.source !== undefined && body.source !== 'Extracts Download API') return false;
  if (body.title !== undefined && body.title !== 'Invalid Parameters') return false;
  if (body.errorCode !== undefined && body.errorCode !== 'IIE') return false;
  return true;
}

/** Remove any api_key parameter before a URL is requested from the storage host. */
function withoutApiKey(parsed) {
  const clean = new URL(parsed.toString());
  for (const name of [...clean.searchParams.keys()]) if (name.toLowerCase() === 'api_key') clean.searchParams.delete(name);
  return clean.toString();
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
  const signal = AbortSignal.timeout(timeoutMs);
  let current = url;
  let onStorageHost = false;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    let response;
    try {
      // Manual redirects: every hop is checked before it is requested, and the storage host
      // never receives the API key (it is only ever in the api.sam.gov query string).
      response = await fetchImpl(current, { method: 'GET', redirect: 'manual', headers: { accept: 'application/zip, text/csv, */*' }, signal });
    } catch {
      throw new SamSyncError('sam_download_failed');
    }
    const status = response?.status;
    if (REDIRECT_STATUSES.has(status)) {
      const location = response.headers?.get?.('location');
      if (!location || hop === MAX_REDIRECTS) throw httpError('sam_redirect_not_allowed', status);
      let target;
      try { target = new URL(location, current); } catch { throw httpError('sam_redirect_not_allowed', status); }
      let checked;
      try { checked = assertSamUrl(target.toString(), { redirect: true }); } catch (e) {
        throw httpError(e instanceof SamSyncError ? e.code : 'sam_redirect_not_allowed', status);
      }
      onStorageHost = checked.hostname === SAM_EXTRACT_STORAGE_HOST;
      current = onStorageHost ? withoutApiKey(checked) : checked.toString();
      continue;
    }
    if (status === 404) return null;
    if (status === 400 && !onStorageHost && isMissingFileBody(await readSmallText(response))) return null;
    if (status !== 200) {
      throw httpError(status === 401 || status === 403 ? 'sam_api_key_rejected' : 'sam_http_error', status);
    }
    // A fetch implementation that followed redirects itself reports the final URL here.
    if (response.url) {
      try { assertSamUrl(response.url, { redirect: true }); } catch (e) {
        throw httpError(e instanceof SamSyncError ? e.code : 'sam_redirect_not_allowed', status);
      }
    }
    const declared = Number(response.headers?.get?.('content-length') || 0);
    if (declared > MAX_BYTES) throw httpError('sam_dataset_too_large', status);
    let raw;
    try { raw = Buffer.from(await response.arrayBuffer()); } catch { throw new SamSyncError('sam_download_failed'); }
    if (raw.length === 0) throw httpError('sam_dataset_empty', status);
    if (raw.length > MAX_BYTES) throw httpError('sam_dataset_too_large', status);
    return { raw, lastModified: response.headers?.get?.('last-modified') || null };
  }
  throw new SamSyncError('sam_redirect_not_allowed');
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
  SAM_EXTRACTS_API, ALLOWED_SAM_HOSTS, SAM_EXTRACT_STORAGE_HOST, SamSyncError, samExtractFileName, redactedUrl,
  assertSamUrl, isMissingFileBody, fetchSamExclusions,
};
