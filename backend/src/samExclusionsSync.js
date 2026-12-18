'use strict';

/**
 * Automated SAM.gov Exclusions download (M4 follow-up, December 2026). Same fail-closed
 * pattern as ofacDatasetSync.js: https only, official hosts only, size caps, SHA-256 of the
 * exact bytes, and the SAME parser the vendor review uses (vendorRegistryCheck
 * .parseSamExclusionsCsv), so the gift-start gate and the reviewer can never disagree on
 * what the file says. registryDatasets.js loads the result into Postgres.
 *
 * Source: the public download that the official SAM.gov Data Services page (sam.gov/data-services)
 * uses for this file, checked December 17, 2026:
 *   GET https://sam.gov/api/prod/fileextractservices/v1/api/download/Exclusions/Public%20V2/SAM_Exclusions_Public_Extract_V2_YYDDD.ZIP?privacy=Public
 *   - no API key is sent or needed; an available file answers HTTP 303 to GSA's official extract
 *     storage bucket https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/<same file>;
 *   - a daily file that is not published yet answers HTTP 204 (no content);
 *   - the Public Exclusions extract is produced every day (after 7 AM Eastern) and holds
 *     every party with a currently ACTIVE exclusion; YYDDD is the Julian date.
 * This replaced GSA's Extracts Download API (https://api.sam.gov/data-services/v1/extracts,
 * documented at https://open.gsa.gov/api/sam-entity-extracts-api/), which needs a SAM.gov
 * "Public API Key" and answered HTTP 429 (request limit) on December 17, 2026. No API key is
 * sent anywhere now; SAM_GOV_API_KEY is not used by this sync.
 * Or, for an operator who downloads the extract by hand (or an offline test): a local file
 * (SAM_EXCLUSIONS_FILE / --sam-file), the ZIP or the CSV inside it.
 *
 * Kept: normalized names (legal name, First Last, First Middle Last, Cross-Reference
 * aliases) and Unique Entity IDs, exactly as parseSamExclusionsCsv indexes them. A match is
 * a screen for human review, not a federal responsibility determination.
 */

const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { StringDecoder } = require('node:string_decoder');
const { openSingleEntryStream, openSingleEntryFileStream } = require('./zipEntry');
const { parseSamExclusionsCsv } = require('./vendorRegistryCheck');
const { parseCsvRecord } = require('./irsRegistry');
const { normalizeName } = require('./publicRegistryCheck');

const SAM_EXTRACTS_API = 'https://api.sam.gov/data-services/v1/extracts';
// Public download used by sam.gov/data-services (no API key).
const SAM_PUBLIC_DOWNLOAD = 'https://sam.gov/api/prod/fileextractservices/v1/api/download/Exclusions/Public%20V2/';
const SAM_PUBLIC_HOST = 'sam.gov';
const SAM_PUBLIC_PATH = '/api/prod/fileextractservices/v1/api/download/Exclusions/Public V2/';
const SAM_PUBLIC_FILE_RE = /^SAM_Exclusions_Public_Extract_V2_\d{5}\.ZIP$/;
// sam.gov (public download path only) is the only request host. A redirect is followed only to
// GSA's official extract storage bucket (below); any other host fails closed with
// sam_redirect_not_allowed.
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
const SAM_REQUIRED_HEADERS = Object.freeze([
  'Classification', 'Name', 'First', 'Middle', 'Last', 'Unique Entity ID', 'Exclusion Type', 'Cross-Reference',
]);
const UEI_RE = /^[A-Z0-9]{12}$/;
const MAX_KEY_LENGTH = 400; // sam_exclusion_keys.value CHECK (char_length(value) BETWEEN 1 AND 400)
const READ_CHUNK = 64 * 1024;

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

/** Public SAM.gov download URL for one daily Public V2 exclusions file (no API key). */
function samPublicDownloadUrl(fileName) {
  if (!SAM_PUBLIC_FILE_RE.test(fileName)) throw new SamSyncError('sam_url_invalid');
  return SAM_PUBLIC_DOWNLOAD + fileName + '?privacy=Public';
}

/** Raw path still percent-encoded: no encoded dot, slash, backslash, or NUL (traversal tricks). */
function hasEncodedPathTrick(rawPath) {
  return /%(?:2e|2f|5c|00)/i.test(rawPath);
}

function hasTraversal(decodedPath) {
  return decodedPath.includes('\\') || decodedPath.includes('\0') || decodedPath.split('/').some((seg) => seg === '.' || seg === '..');
}

/**
 * Official hosts only. https://sam.gov over the exact public download path of one daily Public V2
 * exclusions file, with only privacy=Public; a redirect may also land on
 * https://falextracts.s3.amazonaws.com under /Exclusions/Public V2/ (percent-encoded or not).
 * Anything else (http, credentials, a non-default port, another host or path, traversal) is
 * rejected with sam_redirect_not_allowed.
 */
function isPublicDownloadUrl(parsed) {
  if (parsed.hostname !== SAM_PUBLIC_HOST) return false;
  const rawPath = parsed.pathname;
  if (hasEncodedPathTrick(rawPath)) return false;
  let decoded;
  try { decoded = decodeURIComponent(rawPath); } catch { return false; }
  if (hasTraversal(decoded) || !decoded.startsWith(SAM_PUBLIC_PATH)) return false;
  if (!SAM_PUBLIC_FILE_RE.test(decoded.slice(SAM_PUBLIC_PATH.length))) return false;
  const keys = [...parsed.searchParams.keys()];
  return keys.length === 1 && keys[0] === 'privacy' && parsed.searchParams.get('privacy') === 'Public' && !parsed.hash;
}

function assertSamUrl(url, { redirect = false } = {}) {
  let parsed;
  try { parsed = new URL(url); } catch { throw new SamSyncError('sam_url_invalid'); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    throw new SamSyncError('sam_redirect_not_allowed');
  }
  if (isPublicDownloadUrl(parsed)) return parsed;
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

function zipErrorCode(e) {
  return typeof e?.code === 'string' && /^[a-z0-9_]{1,80}$/.test(e.code) ? e.code : 'sam_archive_invalid';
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
      throw new SamSyncError(zipErrorCode(e));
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

async function download(fetchImpl, url, timeoutMs, sink = null) {
  const signal = AbortSignal.timeout(timeoutMs);
  // The request itself must be the official public download URL.
  let current = assertSamUrl(url).toString();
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
    // The public download answers a not-yet-published daily file with HTTP 204 (no content).
    if (status === 204 && !onStorageHost) return null;
    if (status === 400 && !onStorageHost && isMissingFileBody(await readSmallText(response))) return null;
    if (status !== 200) {
      throw httpError('sam_http_error', status);
    }
    // A fetch implementation that followed redirects itself reports the final URL here.
    if (response.url) {
      try { assertSamUrl(response.url, { redirect: true }); } catch (e) {
        throw httpError(e instanceof SamSyncError ? e.code : 'sam_redirect_not_allowed', status);
      }
    }
    const declared = Number(response.headers?.get?.('content-length') || 0);
    if (declared > MAX_BYTES) throw httpError('sam_dataset_too_large', status);
    const lastModified = response.headers?.get?.('last-modified') || null;
    if (sink) {
      const bytes = await streamBodyToFile(response, sink, status);
      return { bytes, lastModified };
    }
    let raw;
    try { raw = Buffer.from(await response.arrayBuffer()); } catch { throw new SamSyncError('sam_download_failed'); }
    if (raw.length === 0) throw httpError('sam_dataset_empty', status);
    if (raw.length > MAX_BYTES) throw httpError('sam_dataset_too_large', status);
    return { raw, lastModified };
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
  fetchImpl = globalThis.fetch, filePath, readFile = fs.readFile, now = Date.now, timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  let raw; let fileName; let sourceUrl; let lastModified = null;
  if (typeof filePath === 'string' && filePath.trim()) {
    try { raw = Buffer.from(await readFile(filePath.trim())); } catch { throw new SamSyncError('sam_file_unreadable'); }
    if (raw.length === 0) throw new SamSyncError('sam_dataset_empty');
    if (raw.length > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
    fileName = path.basename(filePath.trim());
    sourceUrl = 'file:' + fileName;
  } else {
    if (typeof fetchImpl !== 'function') throw new SamSyncError('sam_fetch_unavailable');
    for (let back = 0; back <= LOOKBACK_DAYS && !raw; back += 1) {
      const name = samExtractFileName(now() - back * 86_400_000);
      const url = samPublicDownloadUrl(name);
      const got = await download(fetchImpl, url, timeoutMs);
      if (got) { raw = got.raw; lastModified = got.lastModified; fileName = name; sourceUrl = url; }
    }
    if (!raw) throw new SamSyncError('sam_extract_not_found');
  }
  const sha256 = createHash('sha256').update(raw).digest('hex');
  const { csv, entryName } = await extractCsv(raw, fileName);
  const parsed = parseOrFail(csv);
  return { parsed, fileName: entryName || fileName, sourceUrl, sha256, bytes: raw.length, lastModified };
}

// ------------------------------------------------------------------------------------------
// Low-memory sync path (December 2026): the extract is streamed to a private temporary file,
// the ZIP entry is inflated from that file in small pieces, and CSV records are parsed one at a
// time and handed to the loader in small batches. Nothing holds the whole CSV, its text, or
// the whole key index in memory. The recorded SHA-256 is still of the exact downloaded bytes.
// ------------------------------------------------------------------------------------------

/** Response body pieces: the fetch body stream when there is one, else the buffered body. */
async function* responseChunks(response) {
  const body = response?.body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return;
        if (value) yield value;
      }
    } finally {
      reader.releaseLock?.();
    }
  } else if (body && typeof body[Symbol.asyncIterator] === 'function') {
    yield* body;
  } else {
    yield Buffer.from(await response.arrayBuffer());
  }
}

/** Write the body to sink.path piece by piece, hashing the exact bytes and enforcing the size cap. */
async function streamBodyToFile(response, sink, status) {
  const handle = await fs.open(sink.path, 'w', 0o600);
  let bytes = 0;
  try {
    try {
      for await (const piece of responseChunks(response)) {
        const chunk = Buffer.isBuffer(piece) ? piece : Buffer.from(piece.buffer ?? piece, piece.byteOffset ?? 0, piece.byteLength ?? piece.length);
        bytes += chunk.length;
        if (bytes > MAX_BYTES) throw httpError('sam_dataset_too_large', status);
        sink.hash.update(chunk);
        await handle.write(chunk);
      }
    } catch (e) {
      if (e instanceof SamSyncError) throw e;
      throw new SamSyncError('sam_download_failed');
    }
  } finally {
    await handle.close();
  }
  if (bytes === 0) throw httpError('sam_dataset_empty', status);
  return bytes;
}

async function makeTempDir() {
  return fs.mkdtemp(path.join(os.tmpdir(), 'verichar-sam-'));
}

async function removeTempDir(dir) {
  if (dir) await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
}

async function* fileChunks(filePath) {
  const handle = await fs.open(filePath, 'r');
  try {
    for (;;) {
      const buf = Buffer.allocUnsafe(READ_CHUNK);
      const { bytesRead } = await handle.read(buf, 0, READ_CHUNK, null);
      if (bytesRead === 0) return;
      yield buf.subarray(0, bytesRead);
    }
  } finally {
    await handle.close();
  }
}

/**
 * Put the newest extract (download or operator file) on disk and return its provenance.
 * The caller must call source.cleanup() when done. Same fail-closed rules as fetchSamExclusions.
 */
async function stageSamExclusions({
  fetchImpl = globalThis.fetch, filePath, readFile, now = Date.now, timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const dir = await makeTempDir();
  try {
    const staged = path.join(dir, 'extract.bin');
    const hash = createHash('sha256');
    let bytes; let fileName; let sourceUrl; let lastModified = null;
    if (typeof filePath === 'string' && filePath.trim()) {
      const local = filePath.trim();
      fileName = path.basename(local);
      sourceUrl = 'file:' + fileName;
      if (typeof readFile === 'function') {
        // Injected reader (tests): same checks as fetchSamExclusions.
        let raw;
        try { raw = Buffer.from(await readFile(local)); } catch { throw new SamSyncError('sam_file_unreadable'); }
        if (raw.length === 0) throw new SamSyncError('sam_dataset_empty');
        if (raw.length > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
        hash.update(raw);
        bytes = raw.length;
        await fs.writeFile(staged, raw, { mode: 0o600 });
      } else {
        let size;
        try { size = (await fs.stat(local)).size; } catch { throw new SamSyncError('sam_file_unreadable'); }
        if (size === 0) throw new SamSyncError('sam_dataset_empty');
        if (size > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
        bytes = 0;
        const out = await fs.open(staged, 'w', 0o600);
        try {
          for await (const chunk of fileChunks(local)) {
            bytes += chunk.length;
            if (bytes > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
            hash.update(chunk);
            await out.write(chunk);
          }
        } catch (e) {
          if (e instanceof SamSyncError) throw e;
          throw new SamSyncError('sam_file_unreadable');
        } finally {
          await out.close();
        }
        if (bytes === 0) throw new SamSyncError('sam_dataset_empty');
      }
    } else {
      if (typeof fetchImpl !== 'function') throw new SamSyncError('sam_fetch_unavailable');
      let got = null;
      for (let back = 0; back <= LOOKBACK_DAYS && !got; back += 1) {
        const name = samExtractFileName(now() - back * 86_400_000);
        const url = samPublicDownloadUrl(name);
        got = await download(fetchImpl, url, timeoutMs, { path: staged, hash });
        if (got) { lastModified = got.lastModified; fileName = name; sourceUrl = url; }
      }
      if (!got) throw new SamSyncError('sam_extract_not_found');
      bytes = got.bytes;
    }
    return {
      path: staged, dir, fileName, sourceUrl, bytes, lastModified, sha256: hash.digest('hex'),
      cleanup: () => removeTempDir(dir),
    };
  } catch (error) {
    await removeTempDir(dir);
    throw error;
  }
}

/**
 * Byte stream of the CSV inside a staged extract: the inflated single ZIP entry (CRC-32 and
 * size checked at the end of the stream) or the plain CSV file itself.
 */
async function openStagedCsv(source) {
  const handle = await fs.open(source.path, 'r');
  let closed = false;
  const close = async () => { if (!closed) { closed = true; await handle.close().catch(() => {}); } };
  try {
    const head = Buffer.alloc(4);
    const { bytesRead } = await handle.read(head, 0, 4, 0);
    const isZip = bytesRead >= 4 && head.readUInt32LE(0) === 0x04034b50;
    if (!isZip) {
      async function* plain() {
        try { yield* fileChunksFromHandle(handle, source.bytes); } finally { await close(); }
      }
      return { entryName: source.fileName, stream: plain(), close };
    }
    let opened;
    try {
      // Same declared-size cap as the buffer reader (1 GiB); MAX_BYTES is enforced on the inflated bytes below.
      opened = await openSingleEntryFileStream(handle, source.bytes);
    } catch (e) {
      throw new SamSyncError(typeof e?.code === 'string' ? e.code : 'sam_archive_invalid');
    }
    async function* inflated() {
      let size = 0;
      try {
        for await (const chunk of opened.stream) {
          size += chunk.length;
          if (size > MAX_BYTES) throw new SamSyncError('sam_dataset_too_large');
          yield chunk;
        }
      } catch (e) {
        if (e instanceof SamSyncError) throw e;
        throw new SamSyncError(zipErrorCode(e));
      } finally {
        await close();
      }
    }
    return { entryName: opened.entry.name, stream: inflated(), close };
  } catch (error) {
    await close();
    throw error;
  }
}

async function* fileChunksFromHandle(handle, size) {
  let position = 0;
  while (position < size) {
    const buf = Buffer.allocUnsafe(Math.min(READ_CHUNK, size - position));
    const { bytesRead } = await handle.read(buf, 0, buf.length, position);
    if (bytesRead === 0) break;
    position += bytesRead;
    yield buf.subarray(0, bytesRead);
  }
}

/**
 * CSV records from a byte stream with exactly the rules of parseSamExclusionsCsv:
 * UTF-8, leading BOM removed, \u001a removed, lines split on \r?\n with a trailing \r removed,
 * lines joined with \n while the quote count is odd, blank records skipped, fields trimmed.
 */
async function* samCsvRecords(stream) {
  const decoder = new StringDecoder('utf8');
  let pending = '';
  let record = '';
  let quotes = 0;
  let first = true;
  const countQuotes = (line) => {
    let n = 0;
    for (let i = line.indexOf('"'); i !== -1; i = line.indexOf('"', i + 1)) n += 1;
    return n;
  };
  const finishLine = function* (rawLine) {
    let line = rawLine.replace(/\u001a/g, '').replace(/\r$/, '');
    if (first) { line = line.replace(/^\uFEFF/, ''); first = false; }
    record = record ? `${record}\n${line}` : line;
    quotes += countQuotes(line);
    if (quotes % 2 !== 0) return;
    if (record.trim()) yield parseCsvRecord(record).map((v) => v.trim());
    record = '';
    quotes = 0;
  };
  const consume = function* (text, final) {
    pending += text;
    let index = pending.indexOf('\n');
    while (index !== -1) {
      yield* finishLine(pending.slice(0, index));
      pending = pending.slice(index + 1);
      index = pending.indexOf('\n');
    }
    if (final && pending) {
      // split(/\r?\n/) leaves a final piece; lines() then removes its trailing \r.
      yield* finishLine(pending);
      pending = '';
    }
  };
  for await (const chunk of stream) {
    yield* consume(decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)), false);
  }
  yield* consume(decoder.end(), true);
  if (record.trim()) throw new Error('incomplete SAM exclusions record');
}

/**
 * Stream a staged extract and call onKeys(batch) with arrays of [kind, value, row_no], exactly
 * the rows registryDatasets.js stores from parseSamExclusionsCsv (names, First Last, First
 * Middle Last, Cross-Reference aliases, and UEIs; empty or > 400-character names skipped).
 * Fail-closed: header, format, ZIP CRC, or size problems throw SamSyncError.
 * @returns {Promise<{ rows: number, keys: number, entryName: string }>}
 */
async function streamSamExclusionKeys(source, onKeys, { batchSize = 4_000 } = {}) {
  const csv = await openStagedCsv(source);
  let header = null;
  let col = null;
  let rows = 0;
  let keys = 0;
  let batch = [];
  const seen = new Set(); // keys already emitted for the current row (parser uses a Set per row)
  const emit = (kind, value, row) => {
    const id = kind + '\u0000' + value;
    if (seen.has(id)) return;
    seen.add(id);
    batch.push([kind, value, row]);
    keys += 1;
  };
  try {
    for await (const f of samCsvRecords(csv.stream)) {
      if (!header) {
        header = f;
        col = Object.fromEntries(header.map((h, i) => [h, i]));
        for (const h of SAM_REQUIRED_HEADERS) {
          if (!(h in col)) throw new Error(`SAM exclusions header missing: ${h}`);
        }
        continue;
      }
      if (f.length !== header.length) throw new Error('malformed SAM exclusions record');
      rows += 1;
      seen.clear();
      const get = (h) => f[col[h]] || '';
      const name = (n) => { if (n && n.length <= MAX_KEY_LENGTH) emit('name', n, rows); };
      name(normalizeName(get('Name')));
      name(normalizeName(`${get('First')} ${get('Last')}`));
      name(normalizeName(`${get('First')} ${get('Middle')} ${get('Last')}`));
      for (const alias of get('Cross-Reference').split(/[;|]|\balso\b|\baka\b/i)) {
        name(normalizeName(alias.replace(/[()]/g, ' ')));
      }
      const uei = get('Unique Entity ID').toUpperCase();
      if (uei && UEI_RE.test(uei)) emit('uei', uei, rows);
      if (batch.length >= batchSize) {
        const out = batch;
        batch = [];
        await onKeys(out);
      }
    }
  } catch (e) {
    // Finish reading the entry so a ZIP CRC-32 / size problem is reported as such, as when the
    // whole CSV was inflated before parsing.
    let zipProblem = null;
    try { for await (const _ of csv.stream) { /* drain */ } } catch (z) { zipProblem = z; }
    await csv.close();
    if (e && e.loaderError) throw e.loaderError;
    if (zipProblem) throw zipProblem instanceof SamSyncError ? zipProblem : new SamSyncError(zipErrorCode(zipProblem));
    if (e instanceof SamSyncError) throw e;
    if (typeof e?.code === 'string' && /^(zip_|sam_)/.test(e.code)) throw new SamSyncError(zipErrorCode(e));
    throw new SamSyncError('sam_dataset_invalid');
  }
  if (!header) throw new SamSyncError('sam_dataset_invalid');
  if (rows === 0) throw new SamSyncError('sam_dataset_invalid');
  try {
    if (batch.length) await onKeys(batch);
  } catch (e) {
    throw e && e.loaderError ? e.loaderError : e;
  }
  return { rows, keys, entryName: csv.entryName || source.fileName };
}

module.exports = {
  SAM_EXTRACTS_API, SAM_PUBLIC_DOWNLOAD, SAM_EXTRACT_STORAGE_HOST, samPublicDownloadUrl, SamSyncError, samExtractFileName, redactedUrl,
  assertSamUrl, isMissingFileBody, fetchSamExclusions,
  stageSamExclusions, streamSamExclusionKeys,
};
