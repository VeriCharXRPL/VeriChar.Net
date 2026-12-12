/*
 * VeriChar Enterprise Core — shared, dependency-free logic for the Corporate & Enterprise
 * Portal. The SAME file runs in Node (backend/src/enterprisePortal.js serves it through
 * /v1/enterprise/*) and, copied verbatim, inline in enterprise.html for offline mode. A
 * test asserts the inline copy is byte-identical, so the browser and the API always
 * compute the same policy hash, the same eligible pool, and the same selection hash.
 *
 *   - PORTAL_CONFIG: every filter dimension (Who / What / Where / When / Why, Time / Cost /
 *     Money, IRS / 501(c)(3), XRPL ledger fields), the policy rule schema, the chooser
 *     schema, editable cost-model assumptions, the labeled sandbox roster, guardrails.
 *   - validatePolicy(): normalizes a corporate automated-giving policy, reports every
 *     error and warning, and returns a deterministic SHA-256 hash over canonical JSON.
 *   - matchCharities(): filtered random charity chooser with a seeded, reproducible
 *     SHA-256 ranking and a selection hash an auditor can recompute.
 *
 * Pure and stateless: nothing is stored, signed, submitted, or moved. Wallet secrets are
 * refused. Giving is not live on Mainnet, so the only bundled data is a roster of
 * fictional charities with never-issued "00-" EIN prefixes, labeled wherever it is used.
 */
(function (root, factory) {
  const lib = factory();
  if (typeof module === 'object' && module.exports) module.exports = lib;
  else root.VeriCharEnterpriseCore = lib;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // --- SHA-256 (FIPS 180-4) over UTF-8, dependency-free ---------------------------------
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  function sha256(text) {
    const bytes = new TextEncoder().encode(String(text));
    const bitLen = bytes.length * 8;
    const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
    view.setUint32(padded.length - 4, bitLen >>> 0);
    const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const w = new Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(off + i * 4);
      for (let i = 16; i < 64; i += 1) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i += 1) {
        const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    return h.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
  }

  // Canonical JSON identical to backend/src/auditMemo.js canonicalize(): sorted keys,
  // JSON.stringify for primitives, no undefined or non-finite numbers.
  function canonicalize(value) {
    if (value === null) return 'null';
    const type = typeof value;
    if (type === 'string' || type === 'boolean') return JSON.stringify(value);
    if (type === 'number') {
      if (!Number.isFinite(value)) throw new Error('canonical JSON cannot include non-finite numbers');
      return JSON.stringify(value);
    }
    if (type !== 'object') throw new Error(`canonical JSON cannot include ${type}`);
    if (Array.isArray(value)) return `[${value.map((item) => canonicalize(item)).join(',')}]`;
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => {
      if (value[key] === undefined) throw new Error(`canonical JSON cannot include undefined at key ${key}`);
      return `${JSON.stringify(key)}:${canonicalize(value[key])}`;
    }).join(',')}}`;
  }
  const hashCanonical = (value) => sha256(canonicalize(value));

  function defaultRandomSeed() {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  const PORTAL_VERSION = 1;
  const SANDBOX_LABEL = 'Testnet Sandbox Dataset — Live Mainnet Grants Disabled';
  const SELECTION_ALGORITHM = 'verichar/seeded-sha256-rank/v1';
  const POLICY_HASH_ALGORITHM = 'sha256(canonical-json(normalized_policy))';

  const CATEGORIES = Object.freeze([
    'food_security', 'housing_shelter', 'disaster_relief', 'health_medical', 'education',
    'youth_family', 'veterans', 'environment', 'animal_welfare', 'community_development',
  ]);
  const CATEGORY_LABELS = Object.freeze({
    food_security: 'Food security', housing_shelter: 'Housing & shelter', disaster_relief: 'Disaster relief',
    health_medical: 'Health & medical', education: 'Education', youth_family: 'Youth & family',
    veterans: 'Veterans', environment: 'Environment', animal_welfare: 'Animal welfare',
    community_development: 'Community development',
  });
  const US_STATES = Object.freeze([
    'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'DC', 'FL', 'GA', 'HI', 'ID', 'IL', 'IN', 'IA', 'KS',
    'KY', 'LA', 'ME', 'MD', 'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ', 'NM', 'NY', 'NC',
    'ND', 'OH', 'OK', 'OR', 'PA', 'RI', 'SC', 'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY',
    'PR', 'GU', 'VI', 'AS', 'MP',
  ]);
  const TIERS = Object.freeze(['tier1', 'tier2']);
  const IRS_STATUSES = Object.freeze(['pub78_verified', 'bmf_listed', 'unverified', 'revoked']);
  const CADENCES = Object.freeze(['one_time', 'daily', 'weekly', 'monthly', 'quarterly', 'trigger']);
  const TRIGGERS = Object.freeze(['disaster_declaration', 'urgent_need_match', 'inventory_shortfall']);
  const SEED_MODES = Object.freeze(['published_per_cycle', 'fixed']);
  const ESCROW_STATES = Object.freeze(['locked', 'released', 'canceled', 'expired']);
  const RAILS = Object.freeze(['XRP', 'RLUSD-bridged', 'USD-bridged', 'EUR-bridged', 'BTC-onramp', 'ETH-onramp']);

  // Valid IRS EIN prefixes (irs.gov "Valid EINs" campus table). 00 is never issued, which is
  // why the sandbox roster uses it: a sandbox EIN can never collide with a real organization.
  const VALID_EIN_PREFIXES = Object.freeze(new Set([
    '01', '02', '03', '04', '05', '06', '10', '11', '12', '13', '14', '15', '16', '20', '21', '22', '23',
    '24', '25', '26', '27', '30', '31', '32', '33', '34', '35', '36', '37', '38', '39', '40', '41', '42',
    '43', '44', '45', '46', '47', '48', '50', '51', '52', '53', '54', '55', '56', '57', '58', '59', '60',
    '61', '62', '63', '64', '65', '66', '67', '68', '71', '72', '73', '74', '75', '76', '77', '80', '81',
    '82', '83', '84', '85', '86', '87', '88', '90', '91', '92', '93', '94', '95', '98', '99',
  ]));

  const SOURCES = Object.freeze({
    xrpl_escrow: 'https://xrpl.org/docs/concepts/payment-types/escrow',
    xrpl_escrow_create: 'https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate',
    xrpl_transaction_cost: 'https://xrpl.org/docs/concepts/transactions/transaction-cost',
    xrpl_consensus: 'https://xrpl.org/docs/concepts/consensus-protocol',
    xrpl_memos: 'https://xrpl.org/docs/references/protocol/transactions/common-fields',
    xrpl_known_amendments: 'https://xrpl.org/resources/known-amendments',
    testnet_explorer: 'https://testnet.xrpl.org/',
    irs_eos: 'https://apps.irs.gov/app/eos/',
    irs_bulk_downloads: 'https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads',
    irs_form_990_downloads: 'https://www.irs.gov/charities-non-profits/form-990-series-downloads',
    irs_eo_bmf: 'https://www.irs.gov/charities-non-profits/exempt-organizations-business-master-file-extract-eo-bmf',
    irs_501c3_requirements: 'https://www.irs.gov/charities-non-profits/charitable-organizations/exemption-requirements-501c3-organizations',
    irs_valid_ein_prefixes: 'https://www.irs.gov/businesses/small-businesses-self-employed/how-eins-are-assigned-and-valid-ein-prefixes',
    ofac_sanctions_search: 'https://sanctionssearch.ofac.treas.gov/',
  });

  class PortalError extends Error {
    constructor(code, message) {
      super(message || code);
      this.name = 'PortalError';
      this.code = code;
    }
  }

  const deepFreeze = (o) => {
    if (o && typeof o === 'object' && !Object.isFrozen(o)) {
      Object.freeze(o);
      for (const v of Object.values(o)) deepFreeze(v);
    }
    return o;
  };

  const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

  // --- Sandbox roster ---------------------------------------------------------------------
  // Fictional organizations. Every record carries sandbox: true and a 00- EIN prefix.
  const ROSTER_ROWS = [
    ['Harborlight Food Collective', 'food_security', 'IL', 'pub78_verified', 'tier1', 4200, 9, 2025, '2026-11-02'],
    ['Prairie Table Pantry Network', 'food_security', 'IA', 'pub78_verified', 'tier2', 1800, 12, 2025, null],
    ['Gulf Coast Rapid Relief', 'disaster_relief', 'LA', 'pub78_verified', 'tier1', 12500, 7, 2025, '2026-09-18'],
    ['Cascade Wildfire Recovery Fund', 'disaster_relief', 'OR', 'pub78_verified', 'tier1', 9800, 11, 2024, null],
    ['Riverbend Family Shelter', 'housing_shelter', 'MO', 'pub78_verified', 'tier2', 3100, 14, 2025, '2026-10-21'],
    ['Northstar Housing Alliance', 'housing_shelter', 'MN', 'bmf_listed', 'tier1', 7600, 16, 2024, null],
    ['Mesa Community Clinic', 'health_medical', 'AZ', 'pub78_verified', 'tier1', 6400, 10, 2025, null],
    ['Bluegrass Mobile Health', 'health_medical', 'KY', 'pub78_verified', 'tier2', 2200, 13, 2023, null],
    ['Lakeshore Literacy Project', 'education', 'MI', 'pub78_verified', 'tier2', 1500, 8, 2025, '2026-11-20'],
    ['Desert Bloom STEM Academy', 'education', 'NM', 'bmf_listed', 'tier2', 2900, 18, 2024, null],
    ['Bayside Youth Mentors', 'youth_family', 'CA', 'pub78_verified', 'tier1', 5300, 12, 2025, null],
    ['Piedmont Family Bridge', 'youth_family', 'NC', 'pub78_verified', 'tier2', 1200, 15, 2025, null],
    ['Liberty Veterans Outreach', 'veterans', 'TX', 'pub78_verified', 'tier1', 8800, 9, 2025, '2026-08-30'],
    ['Granite State Vets Home', 'veterans', 'NH', 'unverified', 'tier2', 2600, 21, 2022, null],
    ['Evergreen Watershed Trust', 'environment', 'WA', 'pub78_verified', 'tier2', 3400, 11, 2025, null],
    ['Sunbelt Tree Canopy Fund', 'environment', 'GA', 'pub78_verified', 'tier2', 1900, 17, 2024, null],
    ['Second Chance Animal Rescue', 'animal_welfare', 'CO', 'pub78_verified', 'tier2', 1100, 13, 2025, null],
    ['Keystone Humane Partners', 'animal_welfare', 'PA', 'revoked', 'tier2', 2400, 24, 2021, null],
    ['Main Street Renewal Co-op', 'community_development', 'OH', 'pub78_verified', 'tier1', 6900, 10, 2025, null],
    ['Delta Neighbors United', 'community_development', 'MS', 'bmf_listed', 'tier2', 1700, 19, 2024, null],
    ['Empire Food Rescue', 'food_security', 'NY', 'pub78_verified', 'tier1', 10200, 8, 2025, '2026-11-25'],
    ['Sunshine Storm Response', 'disaster_relief', 'FL', 'pub78_verified', 'tier1', 15000, 6, 2025, null],
    ['High Plains Warm Homes', 'housing_shelter', 'KS', 'pub78_verified', 'tier2', 2050, 12, 2025, null],
    ['Capitol Free Clinic', 'health_medical', 'DC', 'pub78_verified', 'tier1', 5600, 9, 2025, null],
  ];

  const SANDBOX_ROSTER = deepFreeze(ROSTER_ROWS.map((row, i) => {
    const [name, category, state, irsStatus, tier, needUsd, overheadPct, form990Year, lastFunded] = row;
    const n = String(i + 1).padStart(2, '0');
    return {
      id: `sbx-ch-${n}`,
      name: `${name} (Sandbox)`,
      ein: `00-00000${n}`,
      category,
      state,
      country: 'US',
      irs_status: irsStatus,
      verification_tier: tier,
      need_usd: needUsd,
      overhead_pct: overheadPct,
      form990_year: form990Year,
      last_funded: lastFunded,
      ofac_clean: true,
      sandbox: true,
    };
  }));
  const SANDBOX_ROSTER_HASH = hashCanonical(SANDBOX_ROSTER.map((r) => ({ ...r })));

  // --- EIN --------------------------------------------------------------------------------
  function validateEin(value) {
    if (typeof value !== 'string') return { valid_format: false, normalized: null, reason: 'not_a_string' };
    const digits = value.replace(/[\s-]/g, '');
    if (!/^\d{9}$/.test(digits) || !/^\d{2}-?\d{7}$/.test(value.trim())) {
      return { valid_format: false, normalized: null, reason: 'must_be_nine_digits_nn_nnnnnnn' };
    }
    const prefix = digits.slice(0, 2);
    const normalized = `${prefix}-${digits.slice(2)}`;
    if (prefix === '00') return { valid_format: true, normalized, valid_irs_prefix: false, reason: 'sandbox_prefix_00_never_issued_by_irs' };
    if (!VALID_EIN_PREFIXES.has(prefix)) return { valid_format: true, normalized, valid_irs_prefix: false, reason: 'prefix_not_issued_by_irs' };
    return { valid_format: true, normalized, valid_irs_prefix: true, reason: null };
  }

  // --- Policy validation ------------------------------------------------------------------
  const POLICY_SCHEMA = deepFreeze({
    policy_name: { type: 'string', max_length: 80, required: true },
    reporting_currency: { type: 'enum', values: ['USD'], default: 'USD' },
    caps: {
      annual_usd: { type: 'number', min: 1, max: 1e10, required: true },
      monthly_usd: { type: 'number', min: 1, max: 1e10, required: true },
      per_grant_usd: { type: 'number', min: 1, max: 1e10, required: true },
      per_vendor_usd: { type: 'number', min: 1, max: 1e10, required: false },
      per_charity_pct: { type: 'number', min: 0.01, max: 100, required: true, note: 'Max share of the annual cap any one charity may receive.' },
      annual_xrp: { type: 'number', min: 0.000001, max: 1e11, required: false },
      per_grant_xrp: { type: 'number', min: 0.000001, max: 1e11, required: false },
    },
    dual_approval_threshold_usd: { type: 'number', min: 0, max: 1e10, required: true, note: 'Grants at or above this need two internal approvers before the company signs its own escrow.' },
    cadence: { type: 'enum', values: CADENCES, required: true },
    trigger: { type: 'enum', values: TRIGGERS, required_when: 'cadence = trigger' },
    cancel_after_days: { type: 'integer', min: 1, max: 365, required: true, note: 'Mandatory escrow expiry (CancelAfter). After it, anyone may submit EscrowCancel and funds return to the giver.' },
    eligibility: {
      require_irs_501c3: { type: 'boolean', default: true },
      require_pub78: { type: 'boolean', default: true },
      require_ofac_clean: { type: 'boolean', const: true, note: 'Sanctions screening is not optional.' },
      max_form990_age_years: { type: 'integer', min: 1, max: 5, default: 3 },
      max_overhead_pct: { type: 'number', min: 0, max: 100, default: 25 },
      min_transparency_score: { type: 'integer', min: 0, max: 100, default: 0 },
      verification_tiers: { type: 'enum[]', values: TIERS, min_items: 1, default: TIERS },
      categories: { type: 'enum[]', values: CATEGORIES, min_items: 1, default: CATEGORIES },
      countries: { type: 'iso2[]', default: ['US'] },
      states: { type: 'enum[]', values: US_STATES, default: [], note: 'Empty means every state.' },
    },
    random_chooser: {
      enabled: { type: 'boolean', default: false },
      picks_per_cycle: { type: 'integer', min: 1, max: 25, default: 3 },
      exclude_funded_within_days: { type: 'integer', min: 0, max: 365, default: 90 },
      seed_mode: { type: 'enum', values: SEED_MODES, default: 'published_per_cycle' },
    },
  });

  const POLICY_TOP_KEYS = new Set(['policy_name', 'reporting_currency', 'caps', 'dual_approval_threshold_usd', 'cadence', 'trigger', 'cancel_after_days', 'eligibility', 'random_chooser']);

  // Mirrors auditMemo SECRET_DATA_KEYS (a test keeps them in sync). Wallet seeds, keys,
  // preimages, and fulfillments are refused anywhere in a request, at any depth.
  const SECRET_KEYS = new Set([
    'fulfillment', 'preimage', 'seed', 'secret', 'privatekey', 'private_key', 'familyseed',
    'family_seed', 'mnemonic', 'passphrase', 'master_key', 'masterkey', 'master_seed',
    'masterseed', 'seed_hex', 'seedhex', 'secret_key', 'secretkey', 'key_hex', 'keyhex', 'wallet_seed',
    'sealingkey', 'sealing_key', 'keyshare', 'keyshares', 'key_shares',
  ]);
  function hasSecretKey(value) {
    if (value === null || typeof value !== 'object') return false;
    if (Array.isArray(value)) return value.some(hasSecretKey);
    return Object.keys(value).some((k) => SECRET_KEYS.has(k.toLowerCase()) || hasSecretKey(value[k]));
  }
  function assertNoSecrets(body) {
    if (hasSecretKey(body)) throw new PortalError('secret_fields_not_accepted');
  }

  function validatePolicy(input) {
    if (!isPlainObject(input)) throw new PortalError('invalid_policy', 'policy must be a JSON object');
    assertNoSecrets(input);
    const policy = isPlainObject(input.policy) && Object.keys(input).length === 1 ? input.policy : input;
    assertNoSecrets(policy);
    const errors = [];
    const warnings = [];
    const err = (path, code, message) => errors.push({ path, code, message });
    const warn = (path, code, message) => warnings.push({ path, code, message });

    for (const key of Object.keys(policy)) {
      if (!POLICY_TOP_KEYS.has(key)) err(key, 'unknown_field', `Unknown field "${key}".`);
    }
    const num = (obj, key, spec, path) => {
      const v = obj?.[key];
      if (v === undefined || v === null || v === '') {
        if (spec.required) err(path, 'required', 'Required.');
        return spec.default === undefined ? undefined : spec.default;
      }
      const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
      if (typeof n !== 'number' || !Number.isFinite(n)) { err(path, 'not_a_number', 'Must be a number.'); return undefined; }
      if (spec.type === 'integer' && !Number.isInteger(n)) { err(path, 'not_an_integer', 'Must be a whole number.'); return undefined; }
      if (n < spec.min || n > spec.max) { err(path, 'out_of_range', `Must be between ${spec.min} and ${spec.max}.`); return undefined; }
      return Math.round(n * 1e6) / 1e6;
    };
    const bool = (obj, key, spec, path) => {
      const v = obj?.[key];
      if (v === undefined) return spec.default;
      if (typeof v !== 'boolean') { err(path, 'not_a_boolean', 'Must be true or false.'); return spec.default; }
      return v;
    };
    const enumArr = (obj, key, spec, path) => {
      const v = obj?.[key];
      if (v === undefined) return [...spec.default];
      if (!Array.isArray(v)) { err(path, 'not_an_array', 'Must be an array.'); return [...spec.default]; }
      const out = [];
      for (const item of v) {
        const s = typeof item === 'string' ? item.trim() : item;
        const val = (spec.type === 'iso2[]' || spec.values === US_STATES) && typeof s === 'string' ? s.toUpperCase() : s;
        const ok = spec.type === 'iso2[]' ? typeof val === 'string' && /^[A-Z]{2}$/.test(val) : spec.values.includes(val);
        if (!ok) { err(path, 'invalid_value', `Invalid value ${JSON.stringify(item)}.`); continue; }
        if (!out.includes(val)) out.push(val);
      }
      if (spec.min_items && out.length < spec.min_items) err(path, 'empty', 'Select at least one.');
      return out.sort();
    };
    const checkKeys = (obj, schema, path) => {
      if (obj === undefined) return {};
      if (!isPlainObject(obj)) { err(path, 'not_an_object', 'Must be an object.'); return {}; }
      for (const k of Object.keys(obj)) if (!Object.hasOwn(schema, k)) err(`${path}.${k}`, 'unknown_field', `Unknown field "${k}".`);
      return obj;
    };

    // Name
    let policyName = policy.policy_name;
    if (typeof policyName !== 'string' || !policyName.trim()) { err('policy_name', 'required', 'Give the policy a name.'); policyName = ''; }
    else if (policyName.trim().length > 80) err('policy_name', 'too_long', 'At most 80 characters.');
    policyName = typeof policyName === 'string' ? policyName.trim().replace(/\s+/g, ' ').slice(0, 80) : '';
    const currency = policy.reporting_currency === undefined ? 'USD' : policy.reporting_currency;
    if (currency !== 'USD') err('reporting_currency', 'invalid_value', 'Only USD reporting is supported.');

    // Caps
    const capsIn = policy.caps === undefined ? (err('caps', 'required', 'Caps are required.'), {}) : checkKeys(policy.caps, POLICY_SCHEMA.caps, 'caps');
    const caps = {};
    for (const [k, spec] of Object.entries(POLICY_SCHEMA.caps)) {
      const v = num(capsIn, k, spec, `caps.${k}`);
      if (v !== undefined) caps[k] = v;
    }
    if (caps.per_grant_usd !== undefined && caps.monthly_usd !== undefined && caps.per_grant_usd > caps.monthly_usd) err('caps.per_grant_usd', 'exceeds_monthly_cap', 'Per-grant cap cannot exceed the monthly cap.');
    if (caps.monthly_usd !== undefined && caps.annual_usd !== undefined && caps.monthly_usd > caps.annual_usd) err('caps.monthly_usd', 'exceeds_annual_cap', 'Monthly cap cannot exceed the annual cap.');
    if (caps.per_vendor_usd !== undefined && caps.annual_usd !== undefined && caps.per_vendor_usd > caps.annual_usd) err('caps.per_vendor_usd', 'exceeds_annual_cap', 'Per-vendor cap cannot exceed the annual cap.');
    if (caps.per_grant_xrp !== undefined && caps.annual_xrp !== undefined && caps.per_grant_xrp > caps.annual_xrp) err('caps.per_grant_xrp', 'exceeds_annual_cap', 'Per-grant XRP cap cannot exceed the annual XRP cap.');
    if (caps.monthly_usd !== undefined && caps.annual_usd !== undefined && caps.monthly_usd * 12 < caps.annual_usd) warn('caps.annual_usd', 'annual_cap_unreachable', 'Twelve months at the monthly cap is below the annual cap; the annual cap can never be reached.');
    if (caps.per_charity_pct !== undefined && caps.annual_usd !== undefined && caps.per_grant_usd !== undefined
      && (caps.annual_usd * caps.per_charity_pct) / 100 < caps.per_grant_usd) warn('caps.per_charity_pct', 'concentration_below_grant', 'The per-charity concentration limit is smaller than one maximum grant.');

    const dual = num(policy, 'dual_approval_threshold_usd', POLICY_SCHEMA.dual_approval_threshold_usd, 'dual_approval_threshold_usd');
    if (dual !== undefined && caps.per_grant_usd !== undefined && dual > caps.per_grant_usd) warn('dual_approval_threshold_usd', 'never_triggers', 'Threshold is above the per-grant cap, so dual approval never applies.');

    // Cadence
    const cadence = policy.cadence;
    if (!CADENCES.includes(cadence)) err('cadence', cadence === undefined ? 'required' : 'invalid_value', `One of ${CADENCES.join(', ')}.`);
    let trigger = null;
    if (cadence === 'trigger') {
      if (!TRIGGERS.includes(policy.trigger)) err('trigger', 'required', `Trigger cadence needs one of ${TRIGGERS.join(', ')}.`);
      else trigger = policy.trigger;
    } else if (policy.trigger !== undefined && policy.trigger !== null) {
      warn('trigger', 'ignored', 'Trigger is only used when cadence is "trigger".');
    }
    const cancelAfterDays = num(policy, 'cancel_after_days', POLICY_SCHEMA.cancel_after_days, 'cancel_after_days');

    // Eligibility
    const eIn = checkKeys(policy.eligibility, POLICY_SCHEMA.eligibility, 'eligibility');
    const es = POLICY_SCHEMA.eligibility;
    const eligibility = {
      require_irs_501c3: bool(eIn, 'require_irs_501c3', es.require_irs_501c3, 'eligibility.require_irs_501c3'),
      require_pub78: bool(eIn, 'require_pub78', es.require_pub78, 'eligibility.require_pub78'),
      require_ofac_clean: true,
      max_form990_age_years: num(eIn, 'max_form990_age_years', es.max_form990_age_years, 'eligibility.max_form990_age_years'),
      max_overhead_pct: num(eIn, 'max_overhead_pct', es.max_overhead_pct, 'eligibility.max_overhead_pct'),
      min_transparency_score: num(eIn, 'min_transparency_score', es.min_transparency_score, 'eligibility.min_transparency_score'),
      verification_tiers: enumArr(eIn, 'verification_tiers', es.verification_tiers, 'eligibility.verification_tiers'),
      categories: enumArr(eIn, 'categories', es.categories, 'eligibility.categories'),
      countries: enumArr(eIn, 'countries', es.countries, 'eligibility.countries'),
      states: enumArr(eIn, 'states', es.states, 'eligibility.states'),
    };
    if (eIn.require_ofac_clean === false) err('eligibility.require_ofac_clean', 'not_optional', 'OFAC screening is mandatory and cannot be disabled.');
    if (eligibility.require_pub78 && !eligibility.require_irs_501c3) warn('eligibility.require_pub78', 'implies_501c3', 'Pub 78 listing implies 501(c)(3) status; require_irs_501c3 was treated as true.');
    if (eligibility.require_pub78) eligibility.require_irs_501c3 = true;
    if (!eligibility.require_irs_501c3) warn('eligibility.require_irs_501c3', 'deductibility_not_assured', 'Without 501(c)(3) status, gifts may not be tax-deductible.');
    if (eligibility.states.length && !eligibility.countries.includes('US')) err('eligibility.states', 'requires_us', 'US states need "US" in countries.');

    // Random chooser
    const rIn = checkKeys(policy.random_chooser, POLICY_SCHEMA.random_chooser, 'random_chooser');
    const rs = POLICY_SCHEMA.random_chooser;
    const seedMode = rIn.seed_mode === undefined ? rs.seed_mode.default : rIn.seed_mode;
    if (!SEED_MODES.includes(seedMode)) err('random_chooser.seed_mode', 'invalid_value', `One of ${SEED_MODES.join(', ')}.`);
    const randomChooser = {
      enabled: bool(rIn, 'enabled', rs.enabled, 'random_chooser.enabled'),
      picks_per_cycle: num(rIn, 'picks_per_cycle', rs.picks_per_cycle, 'random_chooser.picks_per_cycle'),
      exclude_funded_within_days: num(rIn, 'exclude_funded_within_days', rs.exclude_funded_within_days, 'random_chooser.exclude_funded_within_days'),
      seed_mode: seedMode,
    };
    if (randomChooser.enabled && cadence === 'one_time') warn('random_chooser.enabled', 'single_cycle', 'One-time cadence runs the chooser once.');

    const valid = errors.length === 0;
    const normalized = valid ? {
      v: PORTAL_VERSION,
      policy_name: policyName,
      reporting_currency: 'USD',
      caps,
      dual_approval_threshold_usd: dual,
      cadence,
      trigger,
      cancel_after_days: cancelAfterDays,
      eligibility,
      random_chooser: randomChooser,
      network: 'testnet',
      custody: 'none',
    } : null;
    // Derived planning numbers: cycles per year and the most a single cycle may spend.
    const cyclesPerYear = { one_time: 1, daily: 365, weekly: 52, monthly: 12, quarterly: 4, trigger: null }[cadence] ?? null;
    return {
      valid,
      errors,
      warnings,
      normalized_policy: normalized,
      policy_hash: valid ? hashCanonical(normalized) : null,
      hash_algorithm: POLICY_HASH_ALGORITHM,
      derived: valid ? {
        cycles_per_year: cyclesPerYear,
        max_spend_per_cycle_usd: cyclesPerYear
          ? Math.min(caps.annual_usd, caps.monthly_usd * Math.max(1, 12 / cyclesPerYear)) : null,
        even_spend_per_cycle_usd: cyclesPerYear
          ? Math.round(Math.min(caps.annual_usd / cyclesPerYear, caps.monthly_usd * Math.max(1, 12 / cyclesPerYear)) * 100) / 100 : null,
        max_per_charity_usd: Math.round(caps.annual_usd * caps.per_charity_pct) / 100,
        min_grants_to_reach_annual_cap: Math.ceil(caps.annual_usd / caps.per_grant_usd),
      } : null,
      network: 'testnet',
      executes_funds_movement: false,
      custody: 'none',
      stored: false,
    };
  }

  // --- Filtered random charity chooser ----------------------------------------------------
  const MATCHER_KEYS = new Set([
    'categories', 'states', 'countries', 'require_irs_501c3', 'require_pub78', 'verification_tiers',
    'min_need_usd', 'max_need_usd', 'max_grant_usd', 'max_overhead_pct', 'min_form990_year', 'exclude_ids',
    'exclude_funded_within_days', 'as_of', 'picks', 'audit_seed', 'candidates',
  ]);
  const MAX_CANDIDATES = 200;
  const ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
  const SEED_RE = /^[\x20-\x7E]{1,128}$/;
  const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

  function parseDate(value, code) {
    if (typeof value !== 'string' || !DATE_RE.test(value)) throw new PortalError(code);
    const t = Date.parse(`${value}T00:00:00Z`);
    if (!Number.isFinite(t) || new Date(t).toISOString().slice(0, 10) !== value) throw new PortalError(code);
    return t;
  }

  function normalizeCandidate(raw, i) {
    if (!isPlainObject(raw)) throw new PortalError('invalid_candidates', `candidates[${i}] must be an object`);
    const id = raw.id;
    if (typeof id !== 'string' || !ID_RE.test(id)) throw new PortalError('invalid_candidates', `candidates[${i}].id`);
    const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, 120) : id;
    const category = CATEGORIES.includes(raw.category) ? raw.category : null;
    const state = typeof raw.state === 'string' ? raw.state.toUpperCase() : null;
    const country = typeof raw.country === 'string' && /^[A-Za-z]{2}$/.test(raw.country) ? raw.country.toUpperCase() : 'US';
    const irs = IRS_STATUSES.includes(raw.irs_status) ? raw.irs_status : 'unverified';
    const tier = TIERS.includes(raw.verification_tier) ? raw.verification_tier : null;
    const needUsd = Number.isFinite(Number(raw.need_usd)) ? Number(raw.need_usd) : null;
    const overhead = Number.isFinite(Number(raw.overhead_pct)) ? Number(raw.overhead_pct) : null;
    const form990 = Number.isInteger(Number(raw.form990_year)) ? Number(raw.form990_year) : null;
    let lastFunded = null;
    if (raw.last_funded !== undefined && raw.last_funded !== null && raw.last_funded !== '') {
      parseDate(raw.last_funded, 'invalid_candidates');
      lastFunded = raw.last_funded;
    }
    const ein = typeof raw.ein === 'string' ? (validateEin(raw.ein).normalized || null) : null;
    return {
      id, name, ein, category, state, country, irs_status: irs, verification_tier: tier,
      need_usd: needUsd, overhead_pct: overhead, form990_year: form990, last_funded: lastFunded,
      ofac_clean: raw.ofac_clean === true, sandbox: raw.sandbox === true,
    };
  }

  function enumFilter(value, allowed, code) {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) throw new PortalError(code);
    const out = [];
    for (const v of value) {
      const s = typeof v === 'string' ? v.trim() : v;
      const norm = allowed === 'iso2' ? (typeof s === 'string' && /^[A-Za-z]{2}$/.test(s) ? s.toUpperCase() : null)
        : (allowed === US_STATES && typeof s === 'string' ? s.toUpperCase() : s);
      if (norm === null || (allowed !== 'iso2' && !allowed.includes(norm))) throw new PortalError(code);
      if (!out.includes(norm)) out.push(norm);
    }
    return out.sort();
  }

  function optNumber(value, code, min = 0, max = 1e12) {
    if (value === undefined || value === null || value === '') return null;
    const n = Number(value);
    if (!Number.isFinite(n) || n < min || n > max) throw new PortalError(code);
    return n;
  }

  function drawHash(seed, id) {
    return sha256(`${SELECTION_ALGORITHM}|${seed}|${id}`);
  }

  function matchCharities(body, { nowMs = Date.now(), randomSeed = defaultRandomSeed } = {}) {
    if (!isPlainObject(body)) throw new PortalError('invalid_request');
    assertNoSecrets(body);
    for (const key of Object.keys(body)) if (!MATCHER_KEYS.has(key)) throw new PortalError('unknown_field', key);

    const picks = body.picks === undefined ? 3 : body.picks;
    if (!Number.isInteger(picks) || picks < 1 || picks > 25) throw new PortalError('invalid_picks');
    let seed;
    let seedSource;
    // Named audit_seed (never "seed") so it can't be confused with a wallet seed, which is refused.
    if (body.audit_seed === undefined || body.audit_seed === null || body.audit_seed === '') {
      seed = randomSeed();
      seedSource = 'server_generated';
    } else {
      if (typeof body.audit_seed !== 'string' || !SEED_RE.test(body.audit_seed)) throw new PortalError('invalid_audit_seed');
      seed = body.audit_seed;
      seedSource = 'caller_supplied';
    }
    const asOf = body.as_of === undefined || body.as_of === null
      ? new Date(nowMs).toISOString().slice(0, 10) : body.as_of;
    const asOfMs = parseDate(asOf, 'invalid_as_of');

    const excludeIds = body.exclude_ids === undefined ? [] : body.exclude_ids;
    if (!Array.isArray(excludeIds) || excludeIds.length > 500 || excludeIds.some((x) => typeof x !== 'string' || !ID_RE.test(x))) {
      throw new PortalError('invalid_exclude_ids');
    }
    const criteria = {
      categories: enumFilter(body.categories, CATEGORIES, 'invalid_categories'),
      states: enumFilter(body.states, US_STATES, 'invalid_states'),
      countries: enumFilter(body.countries, 'iso2', 'invalid_countries'),
      require_irs_501c3: body.require_irs_501c3 === undefined ? true : body.require_irs_501c3,
      require_pub78: body.require_pub78 === undefined ? false : body.require_pub78,
      verification_tiers: enumFilter(body.verification_tiers, TIERS, 'invalid_verification_tiers'),
      min_need_usd: optNumber(body.min_need_usd, 'invalid_min_need_usd'),
      max_need_usd: optNumber(body.max_need_usd, 'invalid_max_need_usd'),
      max_grant_usd: optNumber(body.max_grant_usd, 'invalid_max_grant_usd'),
      max_overhead_pct: optNumber(body.max_overhead_pct, 'invalid_max_overhead_pct', 0, 100),
      min_form990_year: optNumber(body.min_form990_year, 'invalid_min_form990_year', 1990, 2100),
      exclude_ids: [...new Set(excludeIds)].sort(),
      exclude_funded_within_days: optNumber(body.exclude_funded_within_days, 'invalid_exclude_funded_within_days', 0, 3650),
      as_of: asOf,
      picks,
      always_enforced: ['ofac_clean', 'irs_status_not_revoked'],
    };
    if (typeof criteria.require_irs_501c3 !== 'boolean' || typeof criteria.require_pub78 !== 'boolean') throw new PortalError('invalid_irs_requirement');
    if (criteria.min_need_usd !== null && criteria.max_need_usd !== null && criteria.min_need_usd > criteria.max_need_usd) throw new PortalError('invalid_need_range');

    let records;
    let datasetSource;
    if (body.candidates !== undefined) {
      if (!Array.isArray(body.candidates) || body.candidates.length === 0 || body.candidates.length > MAX_CANDIDATES) {
        throw new PortalError('invalid_candidates');
      }
      records = body.candidates.map(normalizeCandidate);
      if (new Set(records.map((r) => r.id)).size !== records.length) throw new PortalError('duplicate_candidate_ids');
      datasetSource = 'caller_supplied';
    } else {
      records = SANDBOX_ROSTER.map((r) => ({ ...r }));
      datasetSource = 'verichar_sandbox_roster_v1';
    }

    const excluded = {
      ofac: 0, irs_revoked: 0, irs_status: 0, category: 0, region: 0, verification_tier: 0,
      need_size: 0, overhead: 0, form990_recency: 0, exclusion_list: 0, recently_funded: 0,
    };
    const exclude = new Set(criteria.exclude_ids);
    const dayMs = 86400000;
    const eligible = [];
    for (const r of records) {
      let reason = null;
      if (!r.ofac_clean) reason = 'ofac';
      else if (r.irs_status === 'revoked') reason = 'irs_revoked';
      else if (criteria.require_pub78 && r.irs_status !== 'pub78_verified') reason = 'irs_status';
      else if (criteria.require_irs_501c3 && !['pub78_verified', 'bmf_listed'].includes(r.irs_status)) reason = 'irs_status';
      else if (criteria.categories.length && !criteria.categories.includes(r.category)) reason = 'category';
      else if (criteria.countries.length && !criteria.countries.includes(r.country)) reason = 'region';
      else if (criteria.states.length && !criteria.states.includes(r.state)) reason = 'region';
      else if (criteria.verification_tiers.length && !criteria.verification_tiers.includes(r.verification_tier)) reason = 'verification_tier';
      else if ((criteria.min_need_usd !== null && !(r.need_usd >= criteria.min_need_usd))
        || (criteria.max_need_usd !== null && !(r.need_usd <= criteria.max_need_usd))) reason = 'need_size';
      else if (criteria.max_overhead_pct !== null && !(r.overhead_pct <= criteria.max_overhead_pct)) reason = 'overhead';
      else if (criteria.min_form990_year !== null && !(r.form990_year >= criteria.min_form990_year)) reason = 'form990_recency';
      else if (exclude.has(r.id)) reason = 'exclusion_list';
      else if (criteria.exclude_funded_within_days !== null && r.last_funded) {
        const age = (asOfMs - Date.parse(`${r.last_funded}T00:00:00Z`)) / dayMs;
        if (age >= 0 && age < criteria.exclude_funded_within_days) reason = 'recently_funded';
      }
      if (reason) excluded[reason] += 1;
      else eligible.push(r);
    }
    eligible.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const poolIds = eligible.map((r) => r.id);
    const ranked = eligible
      .map((r) => ({ r, h: drawHash(seed, r.id) }))
      .sort((a, b) => (a.h < b.h ? -1 : a.h > b.h ? 1 : 0));
    const chosen = ranked.slice(0, Math.min(picks, ranked.length));
    const datasetHash = hashCanonical(records);
    const criteriaHash = hashCanonical(criteria);
    const selectedIds = chosen.map((c) => c.r.id);
    const selectionHash = hashCanonical({
      algorithm: SELECTION_ALGORITHM, criteria_hash: criteriaHash, dataset_hash: datasetHash,
      audit_seed: seed, pool_ids: poolIds, selected_ids: selectedIds,
    });

    return {
      network: 'testnet',
      dataset: {
        source: datasetSource,
        label: datasetSource === 'verichar_sandbox_roster_v1' ? SANDBOX_LABEL : 'Caller-supplied dataset (analyzed statelessly, not stored)',
        record_count: records.length,
        dataset_hash: datasetHash,
      },
      algorithm: SELECTION_ALGORITHM,
      algorithm_description: 'Eligible records are sorted by id. Each gets draw_hash = SHA-256("verichar/seeded-sha256-rank/v1|" + audit_seed + "|" + id). The picks are the lowest draw hashes. selection_hash = SHA-256 over canonical JSON of { algorithm, criteria_hash, dataset_hash, audit_seed, pool_ids, selected_ids }.',
      criteria,
      criteria_hash: criteriaHash,
      audit_seed: seed,
      audit_seed_source: seedSource,
      candidate_pool_count: poolIds.length,
      pool_ids: poolIds,
      excluded_counts: excluded,
      selected: chosen.map((c, i) => {
        const grant = criteria.max_grant_usd !== null && Number.isFinite(c.r.need_usd)
          ? Math.min(c.r.need_usd, criteria.max_grant_usd) : c.r.need_usd;
        return { rank: i + 1, draw_hash: c.h, suggested_grant_usd: grant, ...c.r };
      }),
      selection_hash: selectionHash,
      shortfall: picks > poolIds.length ? picks - poolIds.length : 0,
      executes_funds_movement: false,
      custody: 'none',
      stored: false,
    };
  }

  // --- Portal configuration ---------------------------------------------------------------
  const dim = (key, label, type, description, xrpl = null) => ({ key, label, type, description, xrpl_field: xrpl });

  const PORTAL_CONFIG = deepFreeze({
    version: PORTAL_VERSION,
    name: 'VeriChar Corporate & Enterprise Portal',
    network_guardrails: {
      network: 'testnet',
      mainnet_enabled: false,
      live_grants_enabled: false,
      verichar_custody: 'none',
      verichar_signs_transactions: false,
      closed_product_doors: ['POST /v1/donations', 'POST /v1/receipts', 'POST /v1/charities/{id}/verify', 'POST /v1/networks/{network}/transactions'],
      note: 'Analytics, policy validation, and the chooser are read-only. Every grant is the company\'s own conditional escrow, signed in its own wallet.',
    },
    sandbox: {
      label: SANDBOX_LABEL,
      roster: SANDBOX_ROSTER,
      roster_hash: SANDBOX_ROSTER_HASH,
      note: 'Fictional organizations. EIN prefix 00 is never issued by the IRS, so sandbox EINs cannot match a real charity.',
    },
    dimensions: {
      who: [
        dim('charity', 'Charity', 'string', 'Charity that listed the need. Receives nothing directly.', 'Credential subject'),
        dim('vendor', 'Vendor', 'string', 'Escrow Destination: the only account that can be paid.', 'Escrow.Destination'),
        dim('giver', 'Giver', 'string', 'Corporate wallet or salted employee reference (never a name).', 'Escrow.Account'),
      ],
      what: [
        dim('need', 'Need / item', 'string', 'Itemized need (item, quantity, unit price).', 'verichar/escrow-create memo data hash'),
        dim('need_hash', 'Need hash', 'hex64', 'SHA-256 of the canonical need listing.', 'Memos'),
      ],
      where: [
        dim('state', 'State', 'enum', 'US state or territory of the charity.', null),
        dim('country', 'Country', 'iso2', 'Country of the charity.', null),
      ],
      when: [
        dim('created', 'Escrow created', 'datetime', 'Validated close time of EscrowCreate.', 'EscrowCreate ledger close_time'),
        dim('verified', 'Delivery verified', 'datetime', 'When proof of delivery was confirmed.', 'verichar/vendor-* memo'),
        dim('settled', 'Settled', 'datetime', 'Validated close time of EscrowFinish or EscrowCancel.', 'EscrowFinish / EscrowCancel'),
        dim('cancel_after', 'Expiry (CancelAfter)', 'datetime', 'After this, anyone may cancel and funds return to the giver.', 'Escrow.CancelAfter'),
      ],
      why: [dim('category', 'Cause', 'enum', 'Cause category.', null)],
      time: [
        dim('delivery_days', 'Delivery cycle (days)', 'number', 'EscrowCreate to verified delivery. Physical logistics, not the ledger.', null),
        dim('settlement_seconds', 'Settlement after proof (s)', 'number', 'Verified delivery to validated EscrowFinish.', 'EscrowFinish'),
      ],
      cost: [
        dim('network_fee_drops', 'Network fees (drops)', 'integer', 'Total XRPL transaction cost burned.', 'Fee'),
        dim('legacy_cost_usd', 'Legacy rail cost (est.)', 'number', 'Estimated intermediary cost on traditional rails, from your own assumptions.', null),
      ],
      money: [
        dim('amount_usd', 'Amount (USD equiv.)', 'number', 'Reporting value at escrow creation.', null),
        dim('amount', 'Escrowed amount', 'amount', 'XRP drops, or an issued token where the issuer allows trust line locking.', 'EscrowCreate.Amount'),
        dim('rail', 'Rail / currency', 'enum', 'How the donor funded the escrow.', null),
        dim('status', 'Escrow status', 'enum', ESCROW_STATES.join(' | '), 'Escrow ledger entry / outcome tx'),
      ],
      irs: [
        dim('ein', 'EIN', 'string', 'NN-NNNNNNN. Checked against the IRS EO BMF and Pub 78 datasets.', null),
        dim('irs_status', 'IRS status', 'enum', IRS_STATUSES.join(' | '), null),
        dim('form990_year', 'Latest Form 990 year', 'integer', 'Most recent filed Form 990 series return.', null),
      ],
      xrpl: [
        dim('create_tx', 'EscrowCreate hash', 'hex64', 'Transaction hash.', 'tx'),
        dim('finish_tx', 'EscrowFinish hash', 'hex64', 'Transaction hash (vendor paid).', 'tx'),
        dim('cancel_tx', 'EscrowCancel hash', 'hex64', 'Transaction hash (returned).', 'tx'),
        dim('condition_hash', 'Condition', 'hex', 'PREIMAGE-SHA-256 crypto-condition.', 'Escrow.Condition'),
        dim('memo_hash', 'Audit memo data hash', 'hex64', 'Hash-only verichar/* memo.', 'Memos'),
        dim('verification_tier', 'Verification tier', 'enum', 'tier1 (own oracle, Plan v8: registered vendor key + verified charity device/vault key, 2-of-2 release) | tier2 (vendor-signed, charity-countersigned PoD).', 'verichar/vendor-* memo'),
      ],
    },
    enums: {
      categories: CATEGORIES, category_labels: CATEGORY_LABELS, states: US_STATES, tiers: TIERS,
      irs_statuses: IRS_STATUSES, cadences: CADENCES, triggers: TRIGGERS, seed_modes: SEED_MODES,
      escrow_states: ESCROW_STATES, rails: RAILS,
    },
    policy_schema: POLICY_SCHEMA,
    matcher_schema: {
      endpoint: 'POST /v1/enterprise/charity-matcher',
      algorithm: SELECTION_ALGORITHM,
      max_candidates: MAX_CANDIDATES,
      max_picks: 25,
      fields: [...MATCHER_KEYS],
      always_enforced: ['ofac_clean', 'irs_status_not_revoked'],
    },
    cost_model: {
      note: 'Every number here is an editable assumption, not a measured VeriChar result. Replace them with your own rates.',
      xrpl_reference_fee_drops: 10,
      xrpl_reference_fee_source: SOURCES.xrpl_transaction_cost,
      escrow_finish_with_fulfillment_fee_drops: '330 + 10 per 16 bytes of fulfillment (scaled to the reference fee)',
      ledger_close_seconds: '3–5 (typical)',
      ledger_close_source: SOURCES.xrpl_consensus,
      default_assumptions: {
        legacy_intermediary_pct: 3.0,
        legacy_fixed_fee_usd: 25,
        legacy_settlement_days: 3,
        legacy_reconciliation_hours_per_grant: 1.5,
        staff_cost_usd_per_hour: 65,
        verichar_reconciliation_hours_per_grant: 0.1,
        xrp_usd_reference: 2.0,
      },
    },
    sources: SOURCES,
    endpoints: [
      'GET /v1/enterprise/portal-config',
      'GET /v1/enterprise/analytics-schema',
      'POST /v1/enterprise/policy/validate',
      'POST /v1/enterprise/charity-matcher',
    ],
  });


  function getPortalConfig() {
    return PORTAL_CONFIG;
  }

  return {
    PORTAL_VERSION,
    PORTAL_CONFIG,
    SANDBOX_LABEL,
    SANDBOX_ROSTER,
    SANDBOX_ROSTER_HASH,
    SELECTION_ALGORITHM,
    CATEGORIES,
    CATEGORY_LABELS,
    US_STATES,
    TIERS,
    IRS_STATUSES,
    ESCROW_STATES,
    RAILS,
    SOURCES,
    SECRET_KEYS,
    VALID_EIN_PREFIXES,
    PortalError,
    sha256,
    canonicalize,
    hashCanonical,
    drawHash,
    getPortalConfig,
    matchCharities,
    validateEin,
    validatePolicy,
  };
}));
