'use strict';

/**
 * Clinician screening sources for the fail-closed care screening gate
 * (screeningGate.createCareScreeningGate). Spec §2: provider identity is NOT PHI; all sources
 * here are public provider data. Codes only are recorded (clinician_screening_results).
 *
 *   HHS-OIG LEIE  https://oig.hhs.gov/exclusions/downloadables/UPDATED.csv (monthly; header
 *                 verified 12-10-2026). Many rows carry NPI 0000000000, so matching is:
 *                 exact NPI (non-zero) => hit; normalized individual name (First Last, First
 *                 Middle Last, token-sorted like publicRegistryCheck.normalizeName) or business
 *                 name AND the same STATE => review (blocked until a reviewer clears it for
 *                 this LEIE file). Stale after 45 days, like the IRS sets.
 *   CMS NPPES     https://npiregistry.cms.hhs.gov/api/?version=2.1&number=<NPI> (v1.0/2.0 are
 *                 retired). "Issuance of an NPI does not ensure or validate that the Health Care
 *                 Provider is Licensed or Credentialed": necessary, not sufficient. Checks:
 *                 exactly one result, basic.status "A", enumeration type, taxonomy allowed for
 *                 the block's category, LOCATION state, and the name.
 *   State boards  Primary-source lookups recorded by a VeriChar reviewer (clinician_licenses).
 *                 Expired => 403; not verified within 90 days => 503 stale; none / pending => 503.
 */

const { createHash, hkdfSync, randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const { normalizeName, loadOfacSnapshots, screenOfac } = require('./publicRegistryCheck');
const care = require('./careVouchers');

const LEIE_URL = 'https://oig.hhs.gov/exclusions/downloadables/UPDATED.csv';
const LEIE_HEADER = Object.freeze(['LASTNAME', 'FIRSTNAME', 'MIDNAME', 'BUSNAME', 'GENERAL', 'SPECIALTY', 'UPIN', 'NPI', 'DOB', 'ADDRESS', 'CITY', 'STATE', 'ZIP', 'EXCLTYPE', 'EXCLDATE', 'REINDATE', 'WAIVERDATE', 'WVRSTATE']);
const ALLOWED_LEIE_HOSTS = Object.freeze(new Set(['oig.hhs.gov', 'www.oig.hhs.gov']));
const LEIE_STALE_AFTER_DAYS = 45;
const LEIE_MAX_BYTES = 200 * 1024 * 1024;
const NPPES_API = 'https://npiregistry.cms.hhs.gov/api/';
const NPPES_HOST = 'npiregistry.cms.hhs.gov';
const NPPES_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const LICENSE_MAX_AGE_DAYS = 90;
const BATCH_SIZE = 1000;
const LEIE_PLACEHOLDER_SENTINELS = Object.freeze(new Set(['', '000000000', '0000000000', 'NULL', 'N/A', 'NA', 'NONE', 'UNKNOWN']));

function isPlaceholderSentinel(value) {
  if (typeof value !== 'string') return true;
  const trimmed = value.trim().toUpperCase();
  if (LEIE_PLACEHOLDER_SENTINELS.has(trimmed)) return true;
  return /^0{9,10}$/.test(trimmed);
}

class CareScreeningError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CareScreeningError';
    this.code = code;
  }
}

// ---------------------------------------------------------------- LEIE

/** RFC 4180 CSV (quoted fields, doubled quotes, CRLF or LF). */
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i += 1; } else quoted = false;
      } else field += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(field); field = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i += 1;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += ch;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => !(r.length === 1 && r[0] === ''));
}

/**
 * Index the LEIE file: [{ kind: 'npi'|'name'|'busname', value, state, rowNo }]. The header must
 * be exactly the verified HHS-OIG header (a changed layout fails closed: leie_header_changed).
 */
function parseLeieCsv(text) {
  const rows = parseCsv(String(text).replace(/^\uFEFF/, ''));
  if (!rows.length) throw new CareScreeningError('leie_empty');
  const header = rows[0].map((h) => h.trim().toUpperCase());
  if (header.join(',') !== LEIE_HEADER.join(',')) throw new CareScreeningError('leie_header_changed');
  const col = Object.fromEntries(LEIE_HEADER.map((h, i) => [h, i]));
  const keys = [];
  let records = 0;
  for (let r = 1; r < rows.length; r += 1) {
    const cells = rows[r];
    if (cells.length < LEIE_HEADER.length) continue;
    records += 1;
    const rowNo = r;
    const get = (h) => String(cells[col[h]] || '').trim();
    const stateRaw = get('STATE').toUpperCase();
    const state = /^[A-Z]{2}$/.test(stateRaw) ? stateRaw : '';
    const npi = get('NPI');
    if (/^[0-9]{10}$/.test(npi) && !isPlaceholderSentinel(npi)) keys.push({ kind: 'npi', value: npi, state, rowNo });
    const first = isPlaceholderSentinel(get('FIRSTNAME')) ? '' : get('FIRSTNAME');
    const last = isPlaceholderSentinel(get('LASTNAME')) ? '' : get('LASTNAME');
    const mid = isPlaceholderSentinel(get('MIDNAME')) ? '' : get('MIDNAME');
    if (first && last) {
      const a = normalizeName(first + ' ' + last);
      if (a) keys.push({ kind: 'name', value: a, state, rowNo });
      if (mid) {
        const b = normalizeName(first + ' ' + mid + ' ' + last);
        if (b && b !== a) keys.push({ kind: 'name', value: b, state, rowNo });
      }
    }
    const busRaw = get('BUSNAME');
    const bus = isPlaceholderSentinel(busRaw) ? '' : normalizeName(busRaw);
    if (bus) keys.push({ kind: 'busname', value: bus, state, rowNo });
  }
  if (!records) throw new CareScreeningError('leie_empty');
  return { records, keys: keys.filter((k) => k.value.length <= 400) };
}

/** Name keys a clinician is screened under (individual legal name and display name). */
function screeningNameKeys(names) {
  return [...new Set((names || []).filter((n) => typeof n === 'string').map((n) => normalizeName(n)).filter(Boolean))];
}

/** Screen against an in-memory LEIE index (tests, local runs). */
function createMemoryLeieIndex(parsed, { fetchedAtMs = Date.now(), syncId = randomUUID(), sha256 = null } = {}) {
  const keys = parsed ? parsed.keys : [];
  return {
    status: (nowMs) => leieStatusFrom(parsed ? { finished_at: new Date(fetchedAtMs), record_count: parsed.records, checksums: { 'UPDATED.csv': sha256 }, id: syncId } : null, nowMs),
    async screen({ npi, names = [], state }) {
      if (!parsed) return { loaded: false };
      const nameKeys = screeningNameKeys(names);
      const cleanNpi = typeof npi === 'string' && !isPlaceholderSentinel(npi) ? npi.trim() : '';
      const npiHit = Boolean(cleanNpi) && keys.some((k) => k.kind === 'npi' && k.value === cleanNpi);
      const nameHit = keys.some((k) => (k.kind === 'name' || k.kind === 'busname') && nameKeys.includes(k.value) && k.state === state);
      return { loaded: true, syncId, npiHit, nameHit };
    },
  };
}

function leieStatusFrom(row, nowMs) {
  if (!row) return { key: 'leie', label: 'HHS-OIG LEIE', staleAfterDays: LEIE_STALE_AFTER_DAYS, loaded: false, state: 'not_loaded', fetchedAt: null, recordCount: null, syncId: null };
  const fetchedAt = new Date(row.finished_at).toISOString();
  const ageDays = Math.max(0, (nowMs - Date.parse(fetchedAt)) / 86_400_000);
  return {
    key: 'leie', label: 'HHS-OIG LEIE', sourceUrls: [LEIE_URL], staleAfterDays: LEIE_STALE_AFTER_DAYS, loaded: true,
    fetchedAt, recordCount: Number(row.record_count), checksums: row.checksums || {}, syncId: row.id,
    state: ageDays > LEIE_STALE_AFTER_DAYS ? 'stale' : 'fresh', ageDays: Math.round(ageDays * 10) / 10,
  };
}

/** Latest successful LEIE sync (registry_sync_runs). Never throws for an empty database. */
async function getLeieStatus(pool, nowMs = Date.now()) {
  const { rows } = await pool.query(
    "SELECT id, finished_at, record_count, checksums FROM registry_sync_runs WHERE dataset = 'leie' AND status = 'success' ORDER BY started_at DESC LIMIT 1"
  );
  return leieStatusFrom(rows[0] || null, nowMs);
}

function createLeieLookup(pool) {
  return {
    async screen({ npi, names = [], state }) {
      const status = await getLeieStatus(pool);
      if (!status.loaded) return { loaded: false };
      const nameKeys = screeningNameKeys(names);
      const cleanNpi = typeof npi === 'string' && !isPlaceholderSentinel(npi) ? npi.trim() : '';
      const { rows } = await pool.query(
        "SELECT DISTINCT kind FROM leie_exclusion_keys WHERE ($1 <> '' AND kind = 'npi' AND value = $1) OR (kind IN ('name', 'busname') AND value = ANY($2::text[]) AND state = $3)",
        [cleanNpi, nameKeys, typeof state === 'string' ? state : '']
      );
      return { loaded: true, syncId: status.syncId, npiHit: rows.some((r) => r.kind === 'npi'), nameHit: rows.some((r) => r.kind !== 'npi') };
    },
  };
}

function assertLeieUrl(url) {
  let u;
  try { u = new URL(url); } catch { throw new CareScreeningError('leie_url_invalid'); }
  if (u.protocol !== 'https:' || !ALLOWED_LEIE_HOSTS.has(u.hostname) || u.username || u.password) throw new CareScreeningError('leie_url_not_allowed');
}

/** Download (official host only, https, size cap) or read a local copy; SHA-256 of the exact bytes. */
async function fetchLeie({ fetchImpl = globalThis.fetch, url = LEIE_URL, filePath = null, readFile = fs.readFile, timeoutMs = 300_000 } = {}) {
  let raw;
  let sourceUrl;
  if (filePath) {
    raw = Buffer.from(await readFile(filePath));
    sourceUrl = 'file:UPDATED.csv';
  } else {
    assertLeieUrl(url);
    let response;
    try {
      response = await fetchImpl(url, { redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
    } catch {
      throw new CareScreeningError('leie_download_failed');
    }
    if (response.status >= 300 && response.status < 400) throw new CareScreeningError('leie_redirect_not_allowed');
    if (!response.ok) throw new CareScreeningError('leie_download_failed');
    const declared = Number(response.headers?.get?.('content-length') || 0);
    if (declared > LEIE_MAX_BYTES) throw new CareScreeningError('leie_too_large');
    raw = Buffer.from(await response.arrayBuffer());
    sourceUrl = url;
  }
  if (!raw.length) throw new CareScreeningError('leie_empty');
  if (raw.length > LEIE_MAX_BYTES) throw new CareScreeningError('leie_too_large');
  const parsed = parseLeieCsv(raw.toString('utf8'));
  return { parsed, sha256: createHash('sha256').update(raw).digest('hex'), sourceUrl };
}

/**
 * Load the LEIE file into leie_exclusion_keys atomically, with provenance in
 * registry_sync_runs (dataset 'leie'). A failed run is recorded with its error code only.
 */
async function syncLeie({ pool, fetchImpl, now = Date.now, trigger = 'cron', filePath = null, url = LEIE_URL } = {}) {
  const id = randomUUID();
  await pool.query("INSERT INTO registry_sync_runs (id, dataset, trigger, status, started_at) VALUES ($1, 'leie', $2, 'running', $3)", [id, trigger, new Date(now())]);
  const finish = (fields) => pool.query(
    'UPDATE registry_sync_runs SET status = $2, finished_at = $3, record_count = $4, source_urls = $5, checksums = $6, error_code = $7 WHERE id = $1',
    [id, fields.status, new Date(now()), fields.recordCount ?? null, fields.sourceUrls || {}, fields.checksums || {}, fields.errorCode || null]
  );
  try {
    const got = await fetchLeie({ fetchImpl, url, filePath });
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('TRUNCATE leie_exclusion_keys');
      const keys = got.parsed.keys;
      for (let i = 0; i < keys.length; i += BATCH_SIZE) {
        const slice = keys.slice(i, i + BATCH_SIZE);
        const values = [];
        const tuples = slice.map((k, j) => { values.push(k.kind, k.value, k.state, k.rowNo); return '($' + (j * 4 + 1) + ', $' + (j * 4 + 2) + ', $' + (j * 4 + 3) + ', $' + (j * 4 + 4) + ')'; });
        await client.query('INSERT INTO leie_exclusion_keys (kind, value, state, row_no) VALUES ' + tuples.join(', ') + ' ON CONFLICT DO NOTHING', values);
      }
      await client.query('COMMIT');
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* connection already failed */ }
      throw error;
    } finally {
      client.release();
    }
    await finish({ status: 'success', recordCount: got.parsed.records, sourceUrls: { 'UPDATED.csv': got.sourceUrl }, checksums: { 'UPDATED.csv': got.sha256 } });
    return { id, status: 'success', recordCount: got.parsed.records, sha256: got.sha256 };
  } catch (error) {
    const code = error instanceof CareScreeningError ? error.code : 'leie_sync_failed';
    await finish({ status: 'failed', errorCode: code });
    return { id, status: 'failed', errorCode: code };
  }
}

// ---------------------------------------------------------------- NPPES (v2.1)

/** NPPES NPI Registry client. version=2.1 always (v1.0 / v2.0 are retired). */
function createNppesClient({ fetchImpl = globalThis.fetch, timeoutMs = 8000 } = {}) {
  return {
    async lookup(npi) {
      if (!care.npiLuhnOk(npi)) throw new CareScreeningError('invalid_npi');
      const url = new URL(NPPES_API);
      url.searchParams.set('version', '2.1');
      url.searchParams.set('number', npi);
      if (url.protocol !== 'https:' || url.hostname !== NPPES_HOST) throw new CareScreeningError('nppes_url_not_allowed');
      let response;
      try {
        response = await fetchImpl(url.toString(), { redirect: 'manual', headers: { accept: 'application/json' }, signal: AbortSignal.timeout(timeoutMs) });
      } catch {
        throw new CareScreeningError('nppes_unavailable');
      }
      if (!response || !response.ok) throw new CareScreeningError('nppes_unavailable');
      let json;
      try { json = await response.json(); } catch { throw new CareScreeningError('nppes_unavailable'); }
      if (!json || typeof json !== 'object' || json.Errors) throw new CareScreeningError('nppes_unavailable');
      return json;
    },
  };
}

/**
 * Evaluate one NPPES v2.1 response for a clinician (and, when given, a block's category and
 * service state). Returns { outcome: 'clear' } or { outcome: 'hit', reason }.
 */
function evaluateNppes(json, { npi, npiType, legalName, practiceState, category = null, serviceState = null }) {
  const results = Array.isArray(json && json.results) ? json.results : [];
  if (Number(json && json.result_count) !== 1 || results.length !== 1) return { outcome: 'hit', reason: 'npi_not_found' };
  const r = results[0];
  if (String(r.number) !== npi) return { outcome: 'hit', reason: 'npi_not_found' };
  const basic = r.basic || {};
  if (basic.status !== 'A') return { outcome: 'hit', reason: 'npi_inactive' };
  if (r.enumeration_type !== npiType) return { outcome: 'hit', reason: 'npi_type_mismatch' };
  const nppesName = npiType === 'NPI-1'
    ? normalizeName([basic.first_name, basic.last_name].filter(Boolean).join(' '))
    : normalizeName(basic.organization_name || '');
  const attested = normalizeName(legalName || '');
  // Individuals: First + Last must be inside the attested legal name (middle names allowed).
  const nameOk = npiType === 'NPI-1'
    ? Boolean(nppesName) && nppesName.split(' ').every((t) => attested.split(' ').includes(t))
    : Boolean(nppesName) && nppesName === attested;
  if (!nameOk) return { outcome: 'hit', reason: 'npi_name_mismatch' };
  const location = (Array.isArray(r.addresses) ? r.addresses : []).find((a) => a && a.address_purpose === 'LOCATION');
  if (!location || location.state !== practiceState) return { outcome: 'hit', reason: 'npi_practice_state_mismatch' };
  if (serviceState && location.state !== serviceState) return { outcome: 'hit', reason: 'npi_service_state_mismatch' };
  const codes = (Array.isArray(r.taxonomies) ? r.taxonomies : []).map((t) => t && t.code).filter((c) => typeof c === 'string');
  if (!codes.length) return { outcome: 'hit', reason: 'npi_taxonomy_missing' };
  if (category && !codes.some((c) => care.taxonomyAllowed(c, category))) return { outcome: 'hit', reason: 'npi_taxonomy_not_allowed' };
  return { outcome: 'clear', reason: null, taxonomyCodes: codes };
}

// ---------------------------------------------------------------- state licenses

/**
 * Primary-source license eligibility for a block (state = service state, profession allowed
 * for the category). Fail closed:
 *   none / pending_review        503 screening_unavailable (datasets ['state_license'])
 *   verified > 90 days ago       503 screening_stale       (datasets ['state_license'])
 *   expired (status or date)     403 clinician_license_expired
 *   inactive / disciplined       403 clinician_license_inactive
 */
function evaluateLicense(licenses, { state, category, nowMs = Date.now() }) {
  const professions = category && care.SERVICE_CATEGORIES[category] ? care.SERVICE_CATEGORIES[category].professions : care.LICENSE_PROFESSIONS;
  const mine = (licenses || []).filter((l) => l.state === state && professions.includes(l.profession));
  if (!mine.length) return { ok: false, status: 503, error: 'screening_unavailable', datasets: ['state_license'] };
  const today = new Date(nowMs).toISOString().slice(0, 10);
  const verdicts = mine.map((l) => {
    if (l.status === 'pending_review') return { ok: false, status: 503, error: 'screening_unavailable', datasets: ['state_license'] };
    if (l.status === 'expired' || String(l.expiresOn) < today) return { ok: false, status: 403, error: 'clinician_license_expired' };
    if (l.status !== 'active') return { ok: false, status: 403, error: 'clinician_license_inactive' };
    if (nowMs - Date.parse(l.verifiedAt) > LICENSE_MAX_AGE_DAYS * 86_400_000) return { ok: false, status: 503, error: 'screening_stale', datasets: ['state_license'] };
    return { ok: true, expiresOn: l.expiresOn };
  });
  const good = verdicts.find((v) => v.ok);
  if (good) return good;
  // Prefer the most definite refusal: a 403 (expired / inactive) over a 503.
  return verdicts.find((v) => v.status === 403) || verdicts[0];
}

// ---------------------------------------------------------------- OFAC names (Postgres)

/** OFAC SDN NAME screen of the clinician / clinic (the address screen is registryDatasets'). */
function createCareRegistryLookup(pool) {
  let cache = { key: null, value: null };
  return {
    async screenOfacNames(names) {
      const meta = await pool.query('SELECT name, sha256 FROM ofac_snapshot_files ORDER BY name');
      if (meta.rows.length !== 3) return { loaded: false, nameHits: [] };
      const key = meta.rows.map((r) => r.name + ':' + r.sha256).join('|');
      if (cache.key !== key) {
        const { rows } = await pool.query('SELECT name, raw FROM ofac_snapshot_files');
        cache = { key, value: loadOfacSnapshots(Object.fromEntries(rows.map((r) => [r.name, r.raw]))) };
      }
      if (!cache.value || !cache.value.ofac) return { loaded: false, nameHits: [] };
      const list = (names || []).filter((n) => typeof n === 'string' && n.trim());
      const out = screenOfac(cache.value.ofac, { names: list });
      return { loaded: true, nameHits: out.nameMatches || out.nameHits || [] };
    },
  };
}

// ---------------------------------------------------------------- sealed provider data

/** AES-256-GCM key for clinician provider data (legal name, license numbers). */
function deriveClinicianDataKey(applicationDataKey) {
  if (!Buffer.isBuffer(applicationDataKey) || applicationDataKey.length !== 32) throw new CareScreeningError('clinician_data_key_missing');
  return Buffer.from(hkdfSync('sha256', applicationDataKey, Buffer.from('verichar/clinician-data'), Buffer.from('v1 clinician provider data'), 32));
}

module.exports = {
  LEIE_URL,
  assertLeieUrl,
  LEIE_HEADER,
  LEIE_STALE_AFTER_DAYS,
  NPPES_API,
  NPPES_MAX_AGE_MS,
  LICENSE_MAX_AGE_DAYS,
  CareScreeningError,
  parseCsv,
  parseLeieCsv,
  screeningNameKeys,
  createMemoryLeieIndex,
  getLeieStatus,
  createLeieLookup,
  fetchLeie,
  syncLeie,
  createNppesClient,
  evaluateNppes,
  evaluateLicense,
  createCareRegistryLookup,
  deriveClinicianDataKey,
};
