'use strict';

/**
 * Automated OFAC SDN dataset sync (digital-currency addresses). Report-only, fail-closed.
 *
 * Source: U.S. Treasury OFAC Sanctions List Service (official exports).
 *   https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_ADVANCED.XML
 *   https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV
 *   https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV
 *   https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_COMMENTS.CSV
 *
 * Formats understood by parseOfacSdnXrpAddresses():
 * - SDN Advanced XML: <FeatureType ID="n">Digital Currency Address - XRP</FeatureType> in the
 *   reference values; each <Feature FeatureTypeID="n"> carries the address in
 *   <VersionDetail>, inside a <DistinctParty FixedRef="..."> (the SDN entity number).
 * - Classic SDN XML (sdn.xml): <id><idType>Digital Currency Address - XRP</idType>
 *   <idNumber>r...</idNumber></id> inside <sdnEntry><uid>...</uid>.
 * - Legacy CSV (SDN.CSV / SDN_COMMENTS.CSV): "Digital Currency Address - XRP r...;" in the
 *   Remarks text, first field = entity number.
 * Any other checksum-valid classic r-address found anywhere in the text is also reported,
 * marked labeled: false, so a reviewer sees it (a screen for review, not a legal finding).
 *
 * fetchOfacSdnXrpDataset() fails closed (throws OfacSyncError) on: non-https or
 * non-Treasury URL, HTTP non-200, timeout, empty body, or a body that is not a recognised
 * OFAC format. Success records the source URL, fetch time, SHA-256 of the exact bytes,
 * byte length, format, and entry count. Nothing here writes to the ledger, signs, or
 * blocks anyone: hits go to runScheduledScreening for human review.
 */

const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { parseOfacCsv } = require('./publicRegistryCheck');

const OFAC_EXPORTS_BASE_URL = 'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/';
const OFAC_LEGACY_FILES = Object.freeze({ ofacSdn: 'SDN.CSV', ofacAlt: 'ALT.CSV', ofacSdnComments: 'SDN_COMMENTS.CSV' });
const ALLOWED_OFAC_HOSTS = Object.freeze(new Set([
  'sanctionslistservice.ofac.treas.gov',
  'ofac.treasury.gov',
  'www.treasury.gov',
]));
// The Sanctions List Service answers each export with a redirect to a short-lived presigned
// URL in Treasury's AWS GovCloud bucket. Allowed as a redirect target only, never as the URL
// a caller configures. The presigned URL is not recorded (sourceUrl stays the Treasury URL).
const ALLOWED_OFAC_REDIRECT_HOSTS = Object.freeze(new Set([
  'wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com',
]));
const XRP_FEATURE_LABEL = 'Digital Currency Address - XRP';
const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_BYTES = 512 * 1024 * 1024;
const CLASSIC_ADDRESS_TOKEN = /(?<![1-9A-HJ-NP-Za-km-z])r[1-9A-HJ-NP-Za-km-z]{24,34}(?![1-9A-HJ-NP-Za-km-z])/g;
const XRP_IN_REMARKS = /Digital Currency Address - XRP\s+(r[1-9A-HJ-NP-Za-km-z]{24,34})/g;

class OfacSyncError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'OfacSyncError';
    this.code = code;
  }
}

function toText(raw) {
  if (typeof raw === 'string') return raw;
  if (raw instanceof Uint8Array) return Buffer.from(raw).toString('utf8');
  throw new OfacSyncError('ofac_dataset_malformed', 'raw OFAC dataset must be a string or bytes');
}

function sha256Hex(raw) {
  return createHash('sha256').update(typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw).digest('hex');
}

function detectFormat(text) {
  const head = text.slice(0, 4096).replace(/^\uFEFF/, '').trimStart();
  if (head.startsWith('<')) {
    if (/<Sanctions[\s>]/.test(text.slice(0, 8192))) return 'sdn_advanced_xml';
    if (/<sdnList[\s>]/.test(text.slice(0, 8192))) return 'sdn_xml';
    return null;
  }
  if (/^\d+,/.test(head)) return 'ofac_legacy_csv';
  return null;
}

function decodeXml(value) {
  return value.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, '&').trim();
}

function addEntry(map, address, entry) {
  const existing = map.get(address);
  if (!existing) {
    map.set(address, { address, entityNumbers: entry.entityNumber ? [entry.entityNumber] : [], labeled: entry.labeled });
    return;
  }
  if (entry.entityNumber && !existing.entityNumbers.includes(entry.entityNumber)) existing.entityNumbers.push(entry.entityNumber);
  existing.labeled = existing.labeled || entry.labeled;
}

function parseAdvancedXml(text, found) {
  const typeIds = [...text.matchAll(/<FeatureType\b[^>]*\bID="(\d+)"[^>]*>\s*Digital Currency Address - XRP\s*<\/FeatureType>/g)]
    .map((m) => m[1]);
  if (!/<DistinctParties[\s>]/.test(text) && !/<ReferenceValueSets[\s>]/.test(text)) {
    throw new OfacSyncError('ofac_dataset_malformed', 'SDN advanced XML is missing its sections');
  }
  if (typeIds.length === 0) return;
  const partyStarts = [...text.matchAll(/<DistinctParty\b[^>]*\bFixedRef="(\d+)"/g)].map((m) => ({ index: m.index, ref: m[1] }));
  const entityAt = (index) => {
    let lo = 0;
    let hi = partyStarts.length - 1;
    let ref = null;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (partyStarts[mid].index <= index) { ref = partyStarts[mid].ref; lo = mid + 1; } else hi = mid - 1;
    }
    return ref;
  };
  for (const typeId of typeIds) {
    const featureRe = new RegExp(`<Feature\\b[^>]*\\bFeatureTypeID="${typeId}"[^>]*>([\\s\\S]*?)</Feature>`, 'g');
    for (const m of text.matchAll(featureRe)) {
      for (const d of m[1].matchAll(/<VersionDetail\b[^>]*>([^<]*)<\/VersionDetail>/g)) {
        const address = decodeXml(d[1]);
        if (xrpl.isValidClassicAddress(address)) addEntry(found, address, { entityNumber: entityAt(m.index), labeled: true });
      }
    }
  }
}

function parseClassicXml(text, found) {
  for (const entry of text.matchAll(/<sdnEntry\b[^>]*>([\s\S]*?)<\/sdnEntry>/g)) {
    const uid = /<uid>\s*(\d+)\s*<\/uid>/.exec(entry[1])?.[1] || null;
    for (const id of entry[1].matchAll(/<id\b[^>]*>([\s\S]*?)<\/id>/g)) {
      const type = /<idType>([^<]*)<\/idType>/.exec(id[1])?.[1];
      const number = /<idNumber>([^<]*)<\/idNumber>/.exec(id[1])?.[1];
      if (type && decodeXml(type) === XRP_FEATURE_LABEL && number) {
        const address = decodeXml(number);
        if (xrpl.isValidClassicAddress(address)) addEntry(found, address, { entityNumber: uid, labeled: true });
      }
    }
  }
}

function parseLegacyCsv(text, found) {
  let records;
  try {
    records = parseOfacCsv(text, 2);
  } catch (error) {
    throw new OfacSyncError('ofac_dataset_malformed', `OFAC CSV: ${error.message}`);
  }
  for (const fields of records) {
    const joined = fields.slice(1).filter(Boolean).join(' ');
    for (const m of joined.matchAll(XRP_IN_REMARKS)) {
      if (xrpl.isValidClassicAddress(m[1])) addEntry(found, m[1], { entityNumber: fields[0], labeled: true });
    }
    for (const m of joined.matchAll(CLASSIC_ADDRESS_TOKEN)) {
      if (!found.has(m[0]) && xrpl.isValidClassicAddress(m[0])) addEntry(found, m[0], { entityNumber: fields[0], labeled: false });
    }
  }
  return records.length;
}

/**
 * Pure parser. Extracts XRP addresses from an official OFAC SDN dataset (advanced XML,
 * classic XML, or legacy CSV). Throws OfacSyncError on empty or unrecognised input.
 * @param {string|Uint8Array} rawText
 * @returns {{ format: string, sha256: string, bytes: number, entryCount: number,
 *   labeledCount: number, addresses: { address: string, entityNumbers: string[], labeled: boolean }[] }}
 */
function parseOfacSdnXrpAddresses(rawText) {
  const text = toText(rawText);
  if (!text.trim()) throw new OfacSyncError('ofac_dataset_empty', 'OFAC dataset is empty');
  const format = detectFormat(text);
  if (!format) throw new OfacSyncError('ofac_dataset_malformed', 'not a recognised OFAC SDN XML or CSV dataset');
  const found = new Map();
  if (format === 'sdn_advanced_xml') parseAdvancedXml(text, found);
  else if (format === 'sdn_xml') parseClassicXml(text, found);
  else parseLegacyCsv(text, found);

  if (format !== 'ofac_legacy_csv') {
    // Unlabeled checksum-valid classic addresses anywhere else in the XML (review only).
    for (const m of text.matchAll(CLASSIC_ADDRESS_TOKEN)) {
      if (!found.has(m[0]) && xrpl.isValidClassicAddress(m[0])) addEntry(found, m[0], { entityNumber: null, labeled: false });
    }
  }
  const addresses = [...found.values()]
    .map((e) => ({ ...e, entityNumbers: [...e.entityNumbers].sort() }))
    .sort((a, b) => (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));
  return {
    format,
    sha256: sha256Hex(typeof rawText === 'string' ? rawText : Buffer.from(rawText)),
    bytes: typeof rawText === 'string' ? Buffer.byteLength(rawText) : rawText.length,
    entryCount: addresses.length,
    labeledCount: addresses.filter((a) => a.labeled).length,
    addresses,
  };
}

/** https only, Treasury / OFAC hosts only (no SSRF, no look-alike mirrors). */
function assertOfacUrl(url, { allowRedirectHosts = false } = {}) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new OfacSyncError('ofac_url_invalid', 'OFAC URL is not a valid URL');
  }
  const hostAllowed = ALLOWED_OFAC_HOSTS.has(parsed.hostname)
    || (allowRedirectHosts && ALLOWED_OFAC_REDIRECT_HOSTS.has(parsed.hostname));
  if (parsed.protocol !== 'https:' || !hostAllowed || parsed.username || parsed.password) {
    throw new OfacSyncError('ofac_url_not_allowed', 'OFAC URL must be https on an official Treasury / OFAC host');
  }
  return parsed.toString();
}

/**
 * Fetch one official OFAC dataset and parse its XRP addresses. Fail-closed.
 * @param {{ fetchImpl?: Function, url?: string, timeoutMs?: number, now?: () => number }} [opts]
 * @returns {Promise<{ sourceUrl: string, fetchedAt: string, sha256: string, bytes: number,
 *   format: string, entryCount: number, labeledCount: number, addresses: object[], raw: Buffer }>}
 */
async function fetchOfacSdnXrpDataset({
  fetchImpl = globalThis.fetch,
  url = `${OFAC_EXPORTS_BASE_URL}SDN_ADVANCED.XML`,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  now = Date.now,
} = {}) {
  const sourceUrl = assertOfacUrl(url);
  if (typeof fetchImpl !== 'function') throw new OfacSyncError('ofac_fetch_unavailable', 'no fetch implementation');
  let response;
  try {
    response = await fetchImpl(sourceUrl, {
      method: 'GET',
      redirect: 'follow',
      headers: { accept: 'text/xml, text/csv, application/xml, */*' },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new OfacSyncError('ofac_fetch_failed', `OFAC fetch failed: ${error?.name === 'TimeoutError' ? 'timeout' : 'network error'}`);
  }
  if (!response || response.status !== 200) {
    throw new OfacSyncError('ofac_http_error', `OFAC fetch returned HTTP ${response?.status ?? 'unknown'}`);
  }
  // A redirect anywhere other than Treasury hosts or Treasury's published-exports bucket fails closed.
  if (response.url) assertOfacUrl(response.url, { allowRedirectHosts: true });
  let raw;
  try {
    raw = Buffer.from(await response.arrayBuffer());
  } catch {
    throw new OfacSyncError('ofac_fetch_failed', 'OFAC response body could not be read');
  }
  if (raw.length === 0) throw new OfacSyncError('ofac_dataset_empty', 'OFAC dataset is empty');
  if (raw.length > MAX_BYTES) throw new OfacSyncError('ofac_dataset_too_large', 'OFAC dataset exceeds the size cap');
  const parsed = parseOfacSdnXrpAddresses(raw);
  return { sourceUrl, fetchedAt: new Date(now()).toISOString(), ...parsed, raw };
}

/** Base URL for the legacy files: OFAC_SDN_SYNC_URL (directory URL) or the official exports. */
function resolveSyncBaseUrl(value) {
  const base = typeof value === 'string' && value.trim() ? value.trim() : OFAC_EXPORTS_BASE_URL;
  const normalized = assertOfacUrl(base.endsWith('/') ? base : `${base}/`);
  return normalized;
}

/**
 * Fetch SDN.CSV, ALT.CSV, and SDN_COMMENTS.CSV (the files runScheduledScreening already
 * screens) from the official exports. Any single failure fails the whole sync closed.
 * @returns {Promise<{ datasets: { ofacSdn: Buffer, ofacAlt: Buffer, ofacSdnComments: Buffer },
 *   sync: object }>}
 */
async function syncOfacLegacyDatasets({
  fetchImpl = globalThis.fetch,
  baseUrl,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  now = Date.now,
  previousCounts = null,
  maxDropRatio = DEFAULT_MAX_DROP_RATIO,
  allowLargeDrop = false,
} = {}) {
  const base = resolveSyncBaseUrl(baseUrl);
  const datasets = {};
  const files = {};
  const xrpAddresses = new Map();
  for (const [name, file] of Object.entries(OFAC_LEGACY_FILES)) {
    const result = await fetchOfacSdnXrpDataset({ fetchImpl, url: new URL(file, base).toString(), timeoutMs, now });
    if (result.format !== 'ofac_legacy_csv') {
      throw new OfacSyncError('ofac_dataset_malformed', `${file} is not an OFAC legacy CSV`);
    }
    const rowCount = parseOfacCsv(result.raw.toString('utf8')).length;
    if (previousCounts && previousCounts[name] !== undefined && previousCounts[name] !== null) {
      checkDatasetRowCountDelta({
        dataset: name,
        previousCount: previousCounts[name],
        nextCount: rowCount,
        maxDropRatio,
        allowLargeDrop,
      });
    }
    datasets[name] = result.raw;
    files[name] = {
      sourceUrl: result.sourceUrl,
      fetchedAt: result.fetchedAt,
      sha256: result.sha256,
      bytes: result.bytes,
      rowCount,
      xrpEntryCount: result.entryCount,
    };
    for (const a of result.addresses) {
      if (a.labeled) xrpAddresses.set(a.address, a);
    }
  }
  return {
    datasets,
    sync: {
      policy: 'verichar/ofac-sync/v1',
      source: 'U.S. Treasury OFAC Sanctions List Service',
      baseUrl: base,
      files,
      xrpAddressCount: xrpAddresses.size,
      xrpAddresses: [...xrpAddresses.keys()].sort(),
      reportOnly: true,
    },
  };
}

const { DEFAULT_MAX_DROP_RATIO, checkDatasetRowCountDelta } = require('./datasetDeltaGuard');

module.exports = {
  OFAC_EXPORTS_BASE_URL,
  OFAC_LEGACY_FILES,
  ALLOWED_OFAC_HOSTS,
  ALLOWED_OFAC_REDIRECT_HOSTS,
  XRP_FEATURE_LABEL,
  OfacSyncError,
  parseOfacSdnXrpAddresses,
  fetchOfacSdnXrpDataset,
  syncOfacLegacyDatasets,
  resolveSyncBaseUrl,
  assertOfacUrl,
  DEFAULT_MAX_DROP_RATIO,
  checkDatasetRowCountDelta,
};
