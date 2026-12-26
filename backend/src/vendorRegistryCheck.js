'use strict';

/**
 * Deterministic public-registry check for a "VeriChar Verified" vendor.
 * Off-chain and stateless. Reads public snapshots and lookups the caller already made;
 * makes no network calls; never stores anything.
 *
 * What a VeriChar Verified vendor is checked against (see verificationStandards.js):
 * 1. U.S. Treasury OFAC SDN (SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV): the legal name, every
 *    DBA, every officer / alias, and the XRPL payout wallet. Reuses the single OFAC parser
 *    in publicRegistryCheck.js (loadOfacSnapshots / screenOfac); nothing is re-parsed here.
 * 2. SAM.gov Exclusions public extract (SAM_Exclusions_Public_V2 CSV), read by header
 *    name, never by column position, because GSA's layout and the file it ships differ:
 *    https://open.gsa.gov/api/sam-entity-extracts-api/
 *    Every row in that extract is an active exclusion. A name, alias (Cross-Reference), or
 *    Unique Entity ID match is ineligible until a human reviews it.
 * 3. SAM.gov entity registration (optional; many small vendors are not registered). If the
 *    caller supplies one, it must be Active and unexpired, and its UEI is also screened
 *    against the exclusions extract.
 * 4. Secretary of State business-entity record: status must read as active / good standing,
 *    from an https government source (.gov or .us host), retrieved within 31 days.
 * 5. Domain control: a DNS TXT record or /.well-known/ file the caller fetched must contain
 *    the exact one-time token `verichar-site-verification=<token>`.
 * 6. XRPL wallet ownership: a walletProof.js proof for the payout address, bound to the
 *    vendor's EIN. The EIN is used only inside the off-chain proof and the subject hash.
 * 7. Optional licenses (state contractor / merchant license, BBB profile): if supplied,
 *    each must be active.
 *
 * Fail-closed: anything missing, malformed, stale, or matching makes the vendor
 * ineligible. The output carries only hashes and reason codes, safe for a verichar/*
 * audit memo. It is VeriChar's dated screen of public records, not a legal sanctions
 * clearance, a federal responsibility determination, or a license verification by the state.
 */

const xrpl = require('xrpl');
const { hashCanonical } = require('./auditMemo');
const { normalizeEin, parseCsvRecord } = require('./irsRegistry');
const { VENDOR_TIERS } = require('./applicationData');
const {
  loadOfacSnapshots, screenOfac, normalizeName, sha256Hex, isRaw, lines,
} = require('./publicRegistryCheck');
const { verifyOwnershipProof } = require('./walletProof');

const POLICY = 'verichar/vendor-registries/v1';
const REQUIRED_DATASETS = Object.freeze(['ofacSdn', 'ofacAlt', 'ofacSdnComments', 'samExclusions']);
const SAM_REQUIRED_HEADERS = Object.freeze([
  'Classification', 'Name', 'First', 'Middle', 'Last', 'Unique Entity ID', 'Exclusion Type', 'Cross-Reference',
]);
const GOOD_STANDING = Object.freeze(new Set([
  'ACTIVE', 'GOOD STANDING', 'IN GOOD STANDING', 'ACTIVE GOOD STANDING', 'ACTIVE IN GOOD STANDING',
  'ACTIVE COMPLIANCE', 'ACTIVE OWES CURRENT YEAR ANNUAL REPORT', 'EXISTING', 'CURRENT',
]));
const STATE_RECORD_MAX_AGE_MS = 31 * 24 * 60 * 60 * 1000;
const UEI_RE = /^[A-Z0-9]{12}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const STATE_RE = /^[A-Z]{2}$/;
const TOKEN_PREFIX = 'verichar-site-verification=';
const MAX_NAMES = 20;

const status = (value) => (typeof value === 'string'
  ? value.toUpperCase().replace(/[^A-Z]+/g, ' ').trim() : '');

/**
 * Parse the SAM.gov Exclusions public extract CSV. Header row required; quoted fields may
 * span lines. Returns { names: Map(normName → Set(row)), ueis: Map(UEI → Set(row)), rows }.
 */
function parseSamExclusionsCsv(raw) {
  if (!isRaw(raw)) throw new Error('raw snapshot bytes required');
  const text = typeof raw === 'string' ? raw : Buffer.from(raw).toString('utf8');
  const records = [];
  let pending = '';
  for (const line of lines(text.replace(/^\uFEFF/, ''))) {
    pending = pending ? `${pending}\n${line}` : line;
    if ((pending.match(/"/g) || []).length % 2 !== 0) continue;
    if (pending.trim()) records.push(parseCsvRecord(pending).map((v) => v.trim()));
    pending = '';
  }
  if (pending.trim()) throw new Error('incomplete SAM exclusions record');
  const header = records.shift();
  if (!header) throw new Error('empty SAM exclusions snapshot');
  const col = Object.fromEntries(header.map((h, i) => [h, i]));
  for (const h of SAM_REQUIRED_HEADERS) {
    if (!(h in col)) throw new Error(`SAM exclusions header missing: ${h}`);
  }
  if (records.length === 0) throw new Error('empty SAM exclusions snapshot');
  const names = new Map();
  const ueis = new Map();
  const add = (map, key, row) => {
    if (!key) return;
    if (!map.has(key)) map.set(key, new Set());
    map.get(key).add(row);
  };
  records.forEach((f, idx) => {
    if (f.length !== header.length) throw new Error('malformed SAM exclusions record');
    const row = idx + 1;
    const get = (h) => f[col[h]] || '';
    add(names, normalizeName(get('Name')), row);
    add(names, normalizeName(`${get('First')} ${get('Last')}`), row);
    add(names, normalizeName(`${get('First')} ${get('Middle')} ${get('Last')}`), row);
    // Cross-Reference holds other names / aliases; separators vary, so split broadly.
    for (const alias of get('Cross-Reference').split(/[;|]|\balso\b|\baka\b/i)) {
      add(names, normalizeName(alias.replace(/[()]/g, ' ')), row);
    }
    const uei = get('Unique Entity ID').toUpperCase();
    if (uei) add(ueis, uei, row);
  });
  return { names, ueis, rows: records.length };
}

function isGovSource(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' && /\.(gov|us)$/i.test(u.hostname);
  } catch {
    return false;
  }
}

function stringList(value) {
  if (value == null) return [];
  if (!Array.isArray(value) || value.length > MAX_NAMES) return null;
  if (!value.every((v) => typeof v === 'string' && v.trim().length > 0 && v.length <= 200)) return null;
  return value;
}

/**
 * Evaluate one vendor for VeriChar Verified status. Same inputs → same report and hashes.
 * @param {object} input
 * @param {string} input.legalName
 * @param {string[]} [input.dbaNames]
 * @param {string[]} [input.officerNames]   names/aliases; only ever hashed, never returned
 * @param {string} input.ein                 kept off-chain; only inside the subject hash
 * @param {string} input.payoutAddress       classic XRPL address (escrow Destination)
 * @param {string} input.tier                'oracle_integrated' | 'proof_of_delivery'
 * @param {object} input.stateRegistration   { jurisdiction, entityStatus, sourceUrl, retrievedAt }
 * @param {object} [input.samRegistration]   { uei, registrationStatus, expirationDate }
 * @param {object} input.domainProof         { domain, method, token, observedValues[] }
 * @param {object} input.walletProof         { challenge, publicKey, signature }
 * @param {object[]} [input.licenses]        [{ kind, jurisdiction, status }]
 * @param {object} input.datasets            { ofacSdn, ofacAlt, ofacSdnComments, samExclusions }
 * @param {number} [input.nowMs]
 */
function evaluateVendorRegistries(input = {}) {
  const {
    legalName, ein, payoutAddress, tier, stateRegistration, samRegistration,
    domainProof, walletProof, datasets = {}, nowMs = Date.now(),
  } = input;
  if (!Number.isSafeInteger(nowMs)) throw new Error('nowMs must be a millisecond timestamp');
  const reasons = [];
  const checks = {};
  const hashes = {};

  // Identity inputs.
  let normalizedEin = null;
  try { normalizedEin = normalizeEin(ein); } catch { reasons.push('invalid_ein'); }
  const normalizedName = normalizeName(legalName);
  if (!normalizedName) reasons.push('invalid_legal_name');
  const dbaNames = stringList(input.dbaNames);
  const officerNames = stringList(input.officerNames);
  if (dbaNames === null) reasons.push('invalid_dba_names');
  if (officerNames === null) reasons.push('invalid_officer_names');
  const validPayout = typeof payoutAddress === 'string' && xrpl.isValidClassicAddress(payoutAddress);
  if (!validPayout) reasons.push('invalid_payout_address');
  if (typeof tier !== 'string' || !VENDOR_TIERS.has(tier)) reasons.push('invalid_vendor_tier');
  checks.tier = VENDOR_TIERS.has(tier) ? tier : null;

  // 1. OFAC SDN — one shared parser.
  const ofac = loadOfacSnapshots(datasets);
  Object.assign(hashes, ofac.hashes);
  reasons.push(...ofac.problems);
  if (ofac.ofac) {
    const screened = screenOfac(ofac.ofac, {
      names: [...(normalizedName ? [legalName] : []), ...(dbaNames || []), ...(officerNames || [])],
      xrplAddresses: validPayout ? [payoutAddress] : [],
    });
    checks.ofacSdn = { namesScreened: 1 + (dbaNames || []).length + (officerNames || []).length, ...screened };
    if (screened.nameMatches.length) reasons.push('ofac_sdn_name_match');
    if (screened.xrplAddressMatches.length) reasons.push('ofac_sdn_xrpl_address_match');
  }

  // 3. SAM.gov registration (optional input, validated if present).
  let samUei = null;
  if (samRegistration != null) {
    const uei = typeof samRegistration.uei === 'string' ? samRegistration.uei.toUpperCase() : '';
    const active = status(samRegistration.registrationStatus) === 'ACTIVE';
    const exp = Date.parse(samRegistration.expirationDate);
    const unexpired = Number.isFinite(exp) && exp >= nowMs;
    checks.samRegistration = { provided: true, ueiValid: UEI_RE.test(uei), active, unexpired };
    if (!UEI_RE.test(uei)) reasons.push('sam_uei_invalid');
    else samUei = uei;
    if (!active) reasons.push('sam_registration_inactive');
    if (!unexpired) reasons.push('sam_registration_expired');
  } else {
    checks.samRegistration = { provided: false };
  }

  // 2. SAM.gov exclusions.
  if (datasets.samExclusions == null) {
    reasons.push('dataset_missing:samExclusions');
  } else {
    try {
      const sam = parseSamExclusionsCsv(datasets.samExclusions);
      hashes.samExclusions = sha256Hex(datasets.samExclusions);
      const nameRows = new Set();
      for (const n of [legalName, ...(dbaNames || []), ...(officerNames || [])]) {
        const key = normalizeName(n);
        if (key) for (const r of sam.names.get(key) || []) nameRows.add(r);
      }
      const ueiRows = samUei ? [...(sam.ueis.get(samUei) || [])] : [];
      checks.samExclusions = {
        rowsInSnapshot: sam.rows,
        nameMatches: [...nameRows].sort((a, b) => a - b),
        ueiMatches: ueiRows.sort((a, b) => a - b),
      };
      if (nameRows.size) reasons.push('sam_exclusion_name_match');
      if (ueiRows.length) reasons.push('sam_exclusion_uei_match');
    } catch {
      reasons.push('dataset_invalid:samExclusions');
    }
  }

  // 4. Secretary of State good standing.
  if (!stateRegistration || typeof stateRegistration !== 'object') {
    reasons.push('state_registration_missing');
    checks.stateRegistration = { provided: false };
  } else {
    const jurisdiction = String(stateRegistration.jurisdiction || '').toUpperCase();
    const retrieved = Date.parse(stateRegistration.retrievedAt);
    const fresh = Number.isFinite(retrieved) && retrieved <= nowMs + 60000
      && nowMs - retrieved <= STATE_RECORD_MAX_AGE_MS;
    const goodStanding = GOOD_STANDING.has(status(stateRegistration.entityStatus));
    const govSource = isGovSource(stateRegistration.sourceUrl);
    checks.stateRegistration = {
      provided: true, jurisdiction: STATE_RE.test(jurisdiction) ? jurisdiction : null, goodStanding, govSource, fresh,
    };
    if (!STATE_RE.test(jurisdiction)) reasons.push('state_jurisdiction_invalid');
    if (!goodStanding) reasons.push('state_not_good_standing');
    if (!govSource) reasons.push('state_source_not_government');
    if (!fresh) reasons.push('state_record_stale');
  }

  // 5. Domain control.
  if (!domainProof || typeof domainProof !== 'object') {
    reasons.push('domain_proof_missing');
    checks.domain = { provided: false };
  } else {
    const domain = typeof domainProof.domain === 'string' ? domainProof.domain.trim().toLowerCase() : '';
    const method = domainProof.method;
    const token = typeof domainProof.token === 'string' ? domainProof.token : '';
    const observed = Array.isArray(domainProof.observedValues) ? domainProof.observedValues : [];
    const domainValid = DOMAIN_RE.test(domain);
    const methodValid = method === 'dns_txt' || method === 'well_known';
    const tokenValid = TOKEN_RE.test(token);
    const matched = tokenValid && observed.some((v) => typeof v === 'string' && v.trim() === `${TOKEN_PREFIX}${token}`);
    checks.domain = { provided: true, domainHash: domainValid ? sha256Hex(domain) : null, method: methodValid ? method : null, matched };
    if (!domainValid) reasons.push('domain_invalid');
    if (!methodValid) reasons.push('domain_method_invalid');
    if (!tokenValid) reasons.push('domain_token_invalid');
    else if (!matched) reasons.push('domain_token_not_found');
  }

  // 6. XRPL wallet ownership (bound to the same EIN and payout address).
  if (!walletProof || typeof walletProof !== 'object') {
    reasons.push('wallet_proof_missing');
    checks.walletProof = { provided: false };
  } else {
    const proof = verifyOwnershipProof({ ...walletProof, nowMs });
    let einMatches = false;
    try { einMatches = !!normalizedEin && normalizeEin(walletProof.challenge?.ein) === normalizedEin; } catch { einMatches = false; }
    const addressMatches = proof.address != null && proof.address === payoutAddress;
    checks.walletProof = {
      provided: true, valid: proof.valid, reason: proof.reason, addressMatches, einMatches, challengeHash: proof.challengeHash,
    };
    if (!proof.valid) reasons.push(`wallet_proof_${proof.reason}`);
    if (!addressMatches) reasons.push('wallet_proof_address_mismatch');
    if (!einMatches) reasons.push('wallet_proof_ein_mismatch');
  }

  // 7. Optional licenses.
  if (input.licenses != null) {
    const list = Array.isArray(input.licenses) ? input.licenses : null;
    if (!list || list.length > 10) {
      reasons.push('licenses_invalid');
    } else {
      checks.licenses = list.map((l) => ({
        kind: typeof l?.kind === 'string' ? l.kind.slice(0, 60) : null,
        active: GOOD_STANDING.has(status(l?.status)),
      }));
      if (checks.licenses.some((l) => !l.active || !l.kind)) reasons.push('license_not_active');
    }
  }

  const sortedReasons = [...new Set(reasons)].sort();
  const eligible = sortedReasons.length === 0;
  const datasetHashes = Object.fromEntries(Object.entries(hashes).sort());
  const auditData = {
    policy: POLICY,
    eligible,
    shouldRevoke: !eligible,
    reasons: sortedReasons,
    datasets: datasetHashes,
    subjectHash: hashCanonical({
      ein: normalizedEin,
      legalName: normalizedName,
      dbaNames: (dbaNames || []).map(normalizeName).sort(),
      officerNames: (officerNames || []).map(normalizeName).sort(),
      payoutAddress: validPayout ? payoutAddress : null,
    }),
    checksHash: hashCanonical(checks),
  };
  return { eligible, shouldRevoke: !eligible, reasons: sortedReasons, checks, datasetHashes, auditData };
}

module.exports = {
  POLICY,
  REQUIRED_DATASETS,
  SAM_REQUIRED_HEADERS,
  TOKEN_PREFIX,
  STATE_RECORD_MAX_AGE_MS,
  parseSamExclusionsCsv,
  evaluateVendorRegistries,
};
