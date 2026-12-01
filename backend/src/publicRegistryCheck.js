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
  if (['ofacSdn', 'ofacAlt', 'ofacSdnComments'].every((n) => datasets[n] != null)) {
    load('ofacSdn', () => {
      index.ofac = buildOfacIndex(datasets.ofacSdn, datasets.ofacAlt, datasets.ofacSdnComments);
      hashes.ofacAlt = sha256Hex(datasets.ofacAlt);
      hashes.ofacSdnComments = sha256Hex(datasets.ofacSdnComments);
    });
  } else {
    for (const n of ['ofacSdn', 'ofacAlt', 'ofacSdnComments']) {
      if (datasets[n] == null) problems.push(`dataset_missing:${n}`);
    }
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
    const nameHits = normalizedName ? [...(registries.ofac.names.get(normalizedName) || [])] : [];
    const addressHits = xrplAddress ? [...(registries.ofac.xrpAddresses.get(xrplAddress) || [])] : [];
    checks.ofacSdn = {
      nameMatches: nameHits.sort((a, b) => a - b),
      xrplAddressMatches: addressHits.sort((a, b) => a - b),
    };
    if (nameHits.length) reasons.push('ofac_sdn_name_match');
    if (addressHits.length) reasons.push('ofac_sdn_xrpl_address_match');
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
  loadPublicRegistries,
  evaluatePublicRegistries,
  sha256Hex,
};
