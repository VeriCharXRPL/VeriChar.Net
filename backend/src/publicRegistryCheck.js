'use strict';

/**
 * Deterministic public-registry check for an organization credential.
 * Off-chain. Reads official public snapshots the caller downloaded; makes no network calls.
 *
 * Sources (formats checked against the publishers):
 * - IRS EO BMF: existing sync in src/irsRegistry.js (per-region SHA-256 checksums).
 * - IRS Publication 78 and Automatic Revocation of Exemption List, pipe-delimited ASCII:
 *   https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads
 *   Pub 78:      EIN|Legal Name|City|State|Country|Deductibility Status
 *   Revocation:  EIN|Legal Name|DBA|Address|City|State|ZIP|Country|Exemption Type|
 *                Revocation Date|Revocation Posting Date|Exemption Reinstatement Date
 * - OFAC SDN legacy CSV (no header, null "-0-"): SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV
 *   https://ofac.treasury.gov/system/files/126/dat_spec.txt
 *   https://ofac.treasury.gov/sdn-list-data-formats-data-schemas/tutorial-on-the-use-of-list-related-legacy-flat-files
 *   Remarks over 1,000 characters spill into SDN_COMMENTS.CSV, so it is required:
 *   digital currency identifiers ("Digital Currency Address - XRP r...") live there.
 *
 * Fail-closed: a missing or unreadable dataset, an active IRS auto-revocation, or any
 * OFAC SDN name or XRPL-address match makes the organization ineligible. OFAC name
 * matching is exact on normalized tokens; it is a screen, not a legal determination,
 * and a hit needs human review before anything is cleared.
 */

const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { hashCanonical } = require('./auditMemo');
const { IRS_EO_BMF_REGIONS, normalizeEin, parseCsvRecord } = require('./irsRegistry');

const POLICY = 'verichar/public-registries/v1';
const REQUIRED_DATASETS = Object.freeze([
  'eoBmf', 'pub78', 'autoRevocation', 'ofacSdn', 'ofacAlt', 'ofacSdnComments',
]);
const LOADED = Symbol('verichar.publicRegistries');
const XRP_ADDRESS_IN_REMARKS = /Digital Currency Address - XRP\s+(r[1-9A-HJ-NP-Za-km-z]{24,34})/g;

function sha256Hex(raw) {
  return createHash('sha256').update(typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw).digest('hex');
}

function toText(raw) {
  return typeof raw === 'string' ? raw : Buffer.from(raw).toString('utf8');
}

function isRaw(raw) {
  return typeof raw === 'string' || raw instanceof Uint8Array;
}

/** Upper-case, strip accents and punctuation, sort tokens: "Doe, John" === "JOHN DOE". */
function normalizeName(name) {
  if (typeof name !== 'string') return '';
  return name.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toUpperCase()
    .replace(/[^A-Z0-9]+/g, ' ').trim().split(' ').filter(Boolean).sort().join(' ');
}

function lines(text) {
  return text.replace(/\u001a/g, '').split(/\r?\n/).map((line) => line.replace(/\r$/, ''));
}

function parsePipeFile(raw, columns, onRecord) {
  for (const line of lines(toText(raw))) {
    if (!line.trim()) continue;
    const fields = line.split('|');
    if (fields.length !== columns) throw new Error(`expected ${columns} pipe-delimited fields`);
    onRecord(fields.map((field) => field.trim()));
  }
}

/** Pub 78 → Map(EIN → deductibility status). */
function parsePub78(raw) {
  const map = new Map();
  parsePipeFile(raw, 6, (f) => { map.set(normalizeEin(f[0]), f[5]); });
  if (map.size === 0) throw new Error('empty Pub 78 snapshot');
  return map;
}

/** Auto-revocation list → Map(EIN → [{ revocationDate, reinstatementDate }]). */
function parseAutoRevocation(raw) {
  const map = new Map();
  parsePipeFile(raw, 12, (f) => {
    const ein = normalizeEin(f[0]);
    if (!map.has(ein)) map.set(ein, []);
    map.get(ein).push({ revocationDate: f[9], reinstatementDate: f[11] || null });
  });
  if (map.size === 0) throw new Error('empty auto-revocation snapshot');
  return map;
}

/** OFAC legacy CSV records (quoted fields may span lines; "-0-" is null). */
function parseOfacCsv(raw, minColumns) {
  const records = [];
  let pending = '';
  for (const line of lines(toText(raw))) {
    pending = pending ? `${pending}\n${line}` : line;
    if ((pending.match(/"/g) || []).length % 2 !== 0) continue;
    if (pending.trim()) {
      const fields = parseCsvRecord(pending).map((v) => (v.trim() === '-0-' ? null : v.trim()));
      if (fields.length < minColumns || !/^\d+$/.test(fields[0] || '')) {
        throw new Error('malformed OFAC CSV record');
      }
      records.push(fields);
    }
    pending = '';
  }
  if (pending.trim()) throw new Error('incomplete OFAC CSV record');
  if (records.length === 0) throw new Error('empty OFAC snapshot');
  return records;
}

function addTo(map, key, value) {
  if (!key) return;
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(value);
}

function buildOfacIndex(sdnRaw, altRaw, commentsRaw) {
  const remarks = new Map();
  const names = new Map();
  for (const f of parseOfacCsv(sdnRaw, 12)) {
    addTo(names, normalizeName(f[1]), f[0]);
    remarks.set(f[0], f[11] || '');
  }
  for (const f of parseOfacCsv(altRaw, 4)) addTo(names, normalizeName(f[3]), f[0]);
  // Spillover text continues the truncated Remarks field exactly where it stopped.
  for (const f of parseOfacCsv(commentsRaw, 2)) {
    remarks.set(f[0], `${remarks.get(f[0]) || ''}${f[1] || ''}`);
  }
  const xrpAddresses = new Map();
  for (const [entNum, text] of remarks) {
    for (const match of text.matchAll(XRP_ADDRESS_IN_REMARKS)) {
      if (xrpl.isValidClassicAddress(match[1])) addTo(xrpAddresses, match[1], entNum);
    }
  }
  return { names, xrpAddresses };
}

function validateEoBmf(eoBmf) {
  const checksums = eoBmf?.checksums;
  if (!checksums || typeof checksums !== 'object') throw new Error('EO BMF checksums required');
  for (const { region } of IRS_EO_BMF_REGIONS) {
    if (!/^[a-f0-9]{64}$/.test(checksums[region] || '')) {
      throw new Error(`EO BMF region ${region} checksum missing`);
    }
  }
  if (eoBmf.record != null && typeof eoBmf.record !== 'object') throw new Error('invalid EO BMF record');
  return { checksums: { ...checksums }, record: eoBmf.record ?? null };
}

/**
 * Load only the three OFAC SDN legacy files (SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV).
 * Shared by the charity check above and the vendor check in vendorRegistryCheck.js, so
 * there is exactly one OFAC parser. Fail-closed: a missing or unreadable file is a
 * problem code, never a silent pass.
 * @returns {{ ofac: object|null, hashes: object, problems: string[] }}
 */
function loadOfacSnapshots(datasets = {}) {
  const names = ['ofacSdn', 'ofacAlt', 'ofacSdnComments'];
  const missing = names.filter((n) => datasets[n] == null);
  if (missing.length) {
    return { ofac: null, hashes: {}, problems: missing.map((n) => `dataset_missing:${n}`) };
  }
  try {
    if (!names.every((n) => isRaw(datasets[n]))) throw new Error('raw snapshot bytes required');
    const ofac = buildOfacIndex(datasets.ofacSdn, datasets.ofacAlt, datasets.ofacSdnComments);
    const hashes = Object.fromEntries(names.map((n) => [n, sha256Hex(datasets[n])]));
    return { ofac, hashes, problems: [] };
  } catch {
    return { ofac: null, hashes: {}, problems: ['dataset_invalid:ofacSdn'] };
  }
}

/**
 * Screen names (legal name, DBAs, aliases) and XRPL addresses against a loaded OFAC index.
 * Exact match on normalized tokens; a hit is a screen for human review, not a legal finding.
 * @returns {{ nameMatches: number[], xrplAddressMatches: number[] }}
 */
function screenOfac(ofac, { names = [], xrplAddresses = [] } = {}) {
  const nameHits = new Set();
  for (const name of names) {
    const normalized = normalizeName(name);
    if (normalized) for (const hit of ofac.names.get(normalized) || []) nameHits.add(hit);
  }
  const addressHits = new Set();
  for (const address of xrplAddresses) {
    if (address) for (const hit of ofac.xrpAddresses.get(address) || []) addressHits.add(hit);
  }
  const sort = (set) => [...set].sort((a, b) => a - b);
  return { nameMatches: sort(nameHits), xrplAddressMatches: sort(addressHits) };
}

/**
 * Parse every snapshot once and hash its exact bytes.
 * @param {{ eoBmf?: { checksums: object, record: object|null }, pub78?: string|Buffer,
 *   autoRevocation?: string|Buffer, ofacSdn?: string|Buffer, ofacAlt?: string|Buffer,
 *   ofacSdnComments?: string|Buffer }} datasets
 */
function loadPublicRegistries(datasets = {}) {
  if (datasets[LOADED]) return datasets;
  const hashes = {};
  const problems = [];
  const index = { [LOADED]: true, hashes, problems };
  const load = (name, fn) => {
    const raw = datasets[name];
    if (raw == null) { problems.push(`dataset_missing:${name}`); return; }
    try {
      if (name !== 'eoBmf' && !isRaw(raw)) throw new Error('raw snapshot bytes required');
      fn(raw);
      if (name !== 'eoBmf') hashes[name] = sha256Hex(raw);
    } catch {
      problems.push(`dataset_invalid:${name}`);
    }
  };
  load('eoBmf', (raw) => {
    index.eoBmf = validateEoBmf(raw);
    hashes.eoBmf = hashCanonical(index.eoBmf.checksums);
  });
  load('pub78', (raw) => { index.pub78 = parsePub78(raw); });
  load('autoRevocation', (raw) => { index.autoRevocation = parseAutoRevocation(raw); });
  const ofac = loadOfacSnapshots(datasets);
  Object.assign(hashes, ofac.hashes);
  problems.push(...ofac.problems);
  if (ofac.ofac) index.ofac = ofac.ofac;
  return Object.freeze(index);
}

/**
 * Build the same loaded-registries index from per-organization lookups instead of whole
 * files, so the server can screen one EIN against snapshots kept in Postgres without
 * holding every record in memory (registryDatasets.js). Every decision still comes from
 * evaluatePublicRegistries below. Pass null for a dataset that is not loaded: it becomes
 * dataset_missing:<name> and the evaluation fails closed.
 * @param {{ eoBmf: { checksums: object, record: object|null }|null,
 *   pub78: Map<string,string>|null, autoRevocation: Map<string,object[]>|null,
 *   ofacSnapshots: { ofac: object|null, hashes: object, problems: string[] }|null,
 *   hashes?: { pub78?: string, autoRevocation?: string } }} lookups
 */
function registriesFromLookups({ eoBmf, pub78, autoRevocation, ofacSnapshots, hashes = {} } = {}) {
  const outHashes = {};
  const problems = [];
  const index = { [LOADED]: true, hashes: outHashes, problems };
  if (eoBmf == null) problems.push('dataset_missing:eoBmf');
  else {
    try {
      index.eoBmf = validateEoBmf(eoBmf);
      outHashes.eoBmf = hashCanonical(index.eoBmf.checksums);
    } catch {
      problems.push('dataset_invalid:eoBmf');
    }
  }
  const mapped = (name, value) => {
    if (value == null) { problems.push(`dataset_missing:${name}`); return; }
    if (!(value instanceof Map) || !/^[a-f0-9]{64}$/.test(hashes[name] || '')) {
      problems.push(`dataset_invalid:${name}`);
      return;
    }
    index[name] = value;
    outHashes[name] = hashes[name];
  };
  mapped('pub78', pub78);
  mapped('autoRevocation', autoRevocation);
  if (ofacSnapshots == null) {
    problems.push('dataset_missing:ofacSdn', 'dataset_missing:ofacAlt', 'dataset_missing:ofacSdnComments');
  } else {
    Object.assign(outHashes, ofacSnapshots.hashes || {});
    problems.push(...(ofacSnapshots.problems || []));
    if (ofacSnapshots.ofac) index.ofac = ofacSnapshots.ofac;
  }
  return Object.freeze(index);
}

/**
 * Evaluate one organization against every required public registry.
 * Same inputs always give the same report and the same auditData hash.
 * @returns {{ eligible: boolean, shouldRevoke: boolean, reasons: string[], checks: object,
 *   datasetHashes: object, auditData: object }}
 */
function evaluatePublicRegistries({ ein, legalName, xrplAddress, datasets } = {}) {
  const registries = loadPublicRegistries(datasets);
  const reasons = [...registries.problems];
  const checks = {};

  let normalizedEin = null;
  try { normalizedEin = normalizeEin(ein); } catch { reasons.push('invalid_ein'); }
  const normalizedName = normalizeName(legalName);
  if (!normalizedName) reasons.push('invalid_legal_name');
  if (xrplAddress != null && !xrpl.isValidClassicAddress(xrplAddress)) {
    reasons.push('invalid_xrpl_address');
  }

  if (normalizedEin && registries.eoBmf) {
    const record = registries.eoBmf.record;
    let found = false;
    try { found = !!record && normalizeEin(String(record.ein)) === normalizedEin; } catch { found = false; }
    checks.eoBmf = { found: !!found, subsectionCode: found ? String(record.subsectionCode) : null };
    if (!found) reasons.push('eo_bmf_not_found');
    else if (checks.eoBmf.subsectionCode !== '03') reasons.push('eo_bmf_not_501c3');
  }
  if (normalizedEin && registries.pub78) {
    const status = registries.pub78.get(normalizedEin) ?? null;
    checks.pub78 = { listed: status !== null, deductibilityStatus: status };
    if (status === null) reasons.push('pub78_not_listed');
  }
  if (normalizedEin && registries.autoRevocation) {
    const events = registries.autoRevocation.get(normalizedEin) || [];
    const active = events.filter((e) => !e.reinstatementDate);
    checks.autoRevocation = { listed: events.length > 0, activeRevocations: active.length };
    if (active.length) reasons.push('irs_auto_revoked');
  }
  if (registries.ofac) {
    checks.ofacSdn = screenOfac(registries.ofac, {
      names: normalizedName ? [legalName] : [],
      xrplAddresses: xrplAddress ? [xrplAddress] : [],
    });
    if (checks.ofacSdn.nameMatches.length) reasons.push('ofac_sdn_name_match');
    if (checks.ofacSdn.xrplAddressMatches.length) reasons.push('ofac_sdn_xrpl_address_match');
  }

  const sortedReasons = [...new Set(reasons)].sort();
  const eligible = sortedReasons.length === 0;
  const datasetHashes = Object.fromEntries(Object.entries(registries.hashes).sort());
  // Hashes and decision codes only: safe to hash into an on-chain audit memo.
  const auditData = {
    policy: POLICY,
    eligible,
    shouldRevoke: !eligible,
    reasons: sortedReasons,
    datasets: datasetHashes,
    subjectHash: hashCanonical({
      ein: normalizedEin, legalName: normalizedName, xrplAddress: xrplAddress ?? null,
    }),
    checksHash: hashCanonical(checks),
  };
  return {
    eligible,
    shouldRevoke: !eligible,
    reasons: sortedReasons,
    checks,
    datasetHashes,
    auditData,
  };
}

module.exports = {
  POLICY,
  REQUIRED_DATASETS,
  normalizeName,
  parsePub78,
  parseAutoRevocation,
  parseOfacCsv,
  buildOfacIndex,
  loadOfacSnapshots,
  screenOfac,
  loadPublicRegistries,
  registriesFromLookups,
  evaluatePublicRegistries,
  sha256Hex,
  isRaw,
  lines,
};
