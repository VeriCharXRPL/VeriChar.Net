'use strict';

/**
 * Corporate & Enterprise Portal: shared core (enterpriseCore.js), server wrapper
 * (enterprisePortal.js), read-only API routes, the standalone enterprise.html page, the
 * static publish script, and the unchanged guardrails. No network and no ledger.
 */

const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');

const { createApiServer } = require('../src/api');
const { SECURITY_HEADERS, createRateLimiter } = require('../src/securityHeaders');
const { hashCanonical: auditHashCanonical, assertNoSecretKeys } = require('../src/auditMemo');
const core = require('../src/enterpriseCore');
const portal = require('../src/enterprisePortal');

const ROOT = path.join(__dirname, '..', '..');
const PAGE = fs.readFileSync(repoFile('enterprise.html'), 'utf8');
const CORE_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'enterpriseCore.js'), 'utf8');
const sha = (t) => createHash('sha256').update(t, 'utf8').digest('hex');
const HEX64 = /^[a-f0-9]{64}$/;

const VALID_POLICY = Object.freeze({
  policy_name: 'FY2027 Community Giving',
  caps: { annual_usd: 250000, monthly_usd: 25000, per_grant_usd: 10000, per_vendor_usd: 60000, per_charity_pct: 12 },
  dual_approval_threshold_usd: 5000,
  cadence: 'monthly',
  cancel_after_days: 30,
  eligibility: {
    require_irs_501c3: true, require_pub78: true, require_ofac_clean: true, max_form990_age_years: 3,
    max_overhead_pct: 20, verification_tiers: ['tier2', 'tier1'], categories: ['food_security', 'disaster_relief'],
    countries: ['us'], states: ['tx', 'IL'],
  },
  random_chooser: { enabled: true, picks_per_cycle: 3, exclude_funded_within_days: 90, seed_mode: 'published_per_cycle' },
});
const clone = (o) => JSON.parse(JSON.stringify(o));

function startServer(opts = {}) {
  const server = createApiServer({
    tokenRecords: [],
    openTestnetClient: async () => { throw new Error('no ledger in unit tests'); },
    applicationStore: { listPublicCharities: async () => [], ping: async () => true },
    xrplProbe: async () => ({ status: 'ok', validated_ledger: 1, server_state: 'full' }),
    monitoringEnv: {},
    railsEnv: {},
    rateLimiter: null,
    now: () => Date.parse('2026-11-30T18:00:00Z'),
    ...opts,
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    resolve({ server, baseUrl: `http://127.0.0.1:${server.address().port}` });
  }));
}
const post = (baseUrl, p, body) => fetch(`${baseUrl}${p}`, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: typeof body === 'string' ? body : JSON.stringify(body),
});

// ---------------------------------------------------------------------------------------
describe('enterprise core primitives', () => {
  it('dependency-free SHA-256 matches node:crypto (ASCII, UTF-8, block boundaries)', () => {
    for (const input of ['', 'abc', 'é漢🙂', 'a'.repeat(55), 'b'.repeat(56), 'c'.repeat(64), 'd'.repeat(1000)]) {
      assert.equal(core.sha256(input), sha(input), JSON.stringify(input.slice(0, 10)));
    }
  });

  it('canonical hash is identical to auditMemo.hashCanonical', () => {
    const samples = [VALID_POLICY, core.SANDBOX_ROSTER.map((r) => ({ ...r })), { b: [1, 'x', null, true], a: { z: 0.5, y: -3 } }];
    for (const s of samples) assert.equal(core.hashCanonical(s), auditHashCanonical(clone(s)));
  });

  it('refuses every secret key auditMemo refuses', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'auditMemo.js'), 'utf8');
    const block = /const SECRET_DATA_KEYS = new Set\(\[([\s\S]*?)\]\)/.exec(src)[1];
    const keys = [...block.matchAll(/'([^']+)'/g)].map((m) => m[1]);
    assert.ok(keys.length >= 8);
    for (const k of keys) assert.ok(core.SECRET_KEYS.has(k), `core missing secret key ${k}`);
  });

  it('EIN validator: format, IRS-issued prefixes, sandbox 00 prefix', () => {
    assert.equal(core.validateEin('12-3456789').valid_irs_prefix, true);
    assert.equal(core.validateEin('123456789').normalized, '12-3456789');
    assert.equal(core.validateEin('07-1234567').valid_irs_prefix, false);
    assert.equal(core.validateEin('00-0000001').reason, 'sandbox_prefix_00_never_issued_by_irs');
    assert.equal(core.validateEin('12-34567').valid_format, false);
    assert.equal(core.validateEin('1-23456789').valid_format, false);
  });

  it('sandbox roster is fictional, labeled, and can never collide with a real EIN', () => {
    assert.equal(core.SANDBOX_ROSTER.length, 24);
    for (const r of core.SANDBOX_ROSTER) {
      assert.equal(r.sandbox, true);
      assert.match(r.name, /\(Sandbox\)$/);
      assert.match(r.ein, /^00-\d{7}$/);
    }
    assert.equal(core.SANDBOX_LABEL, 'Testnet Sandbox Dataset — Live Mainnet Grants Disabled');
  });
});

// ---------------------------------------------------------------------------------------
describe('policy validation (unit)', () => {
  it('normalizes a valid policy and hashes it deterministically', () => {
    const r = portal.validatePolicy(clone(VALID_POLICY));
    assert.equal(r.valid, true, JSON.stringify(r.errors));
    assert.match(r.policy_hash, HEX64);
    assert.deepEqual(r.normalized_policy.eligibility.countries, ['US']);
    assert.deepEqual(r.normalized_policy.eligibility.states, ['IL', 'TX']);
    assert.deepEqual(r.normalized_policy.eligibility.verification_tiers, ['tier1', 'tier2']);
    assert.equal(r.normalized_policy.custody, 'none');
    assert.equal(r.executes_funds_movement, false);
    assert.equal(r.policy_hash, auditHashCanonical(r.normalized_policy));
    // Same rules, different key order and array order: same hash.
    const reordered = { cadence: 'monthly', ...clone(VALID_POLICY) };
    reordered.eligibility.verification_tiers = ['tier1', 'tier2'];
    reordered.eligibility.states = ['IL', 'TX'];
    assert.equal(portal.validatePolicy(reordered).policy_hash, r.policy_hash);
    // Any change to a rule changes the hash.
    const changed = clone(VALID_POLICY); changed.caps.per_grant_usd = 9999;
    assert.notEqual(portal.validatePolicy(changed).policy_hash, r.policy_hash);
    assert.equal(r.derived.max_per_charity_usd, 30000);
    assert.equal(r.derived.min_grants_to_reach_annual_cap, 25);
  });

  it('reports cap violations, mandatory OFAC, trigger, expiry, and unknown fields', () => {
    const bad = clone(VALID_POLICY);
    bad.caps.per_grant_usd = 400000; // > monthly
    bad.caps.monthly_usd = 300000; // > annual
    bad.caps.per_vendor_usd = 999999; // > annual
    bad.eligibility.require_ofac_clean = false;
    bad.cadence = 'trigger';
    bad.cancel_after_days = 0;
    bad.eligibility.categories = ['crypto_casino'];
    bad.surprise = 1;
    const r = portal.validatePolicy(bad);
    assert.equal(r.valid, false);
    assert.equal(r.policy_hash, null);
    assert.equal(r.normalized_policy, null);
    const codes = r.errors.map((e) => `${e.path}:${e.code}`);
    for (const expected of [
      'caps.per_grant_usd:exceeds_monthly_cap', 'caps.monthly_usd:exceeds_annual_cap', 'caps.per_vendor_usd:exceeds_annual_cap',
      'eligibility.require_ofac_clean:not_optional', 'trigger:required', 'cancel_after_days:out_of_range',
      'eligibility.categories:invalid_value', 'surprise:unknown_field',
    ]) assert.ok(codes.includes(expected), `missing ${expected} in ${codes.join(', ')}`);
  });

  it('warns when the annual cap is unreachable or dual approval never triggers', () => {
    const p = clone(VALID_POLICY); p.caps.monthly_usd = 10000; p.dual_approval_threshold_usd = 50000;
    const r = portal.validatePolicy(p);
    assert.equal(r.valid, true);
    const w = r.warnings.map((x) => x.code);
    assert.ok(w.includes('annual_cap_unreachable'));
    assert.ok(w.includes('never_triggers'));
  });

  it('refuses secrets at any depth', () => {
    for (const body of [{ ...clone(VALID_POLICY), seed: 'sXXXX' }, { ...clone(VALID_POLICY), caps: { ...VALID_POLICY.caps, secret: 'x' } }, { policy: { ...clone(VALID_POLICY), random_chooser: { private_key: 'x' } } }]) {
      assert.throws(() => portal.validatePolicy(body), (e) => e.code === 'secret_fields_not_accepted');
      assert.throws(() => core.validatePolicy(body), (e) => e.code === 'secret_fields_not_accepted');
    }
  });
});

// ---------------------------------------------------------------------------------------
describe('filtered random charity chooser (unit)', () => {
  const base = { audit_seed: 'board-2026-q4-cycle-12', picks: 3, as_of: '2026-11-30' };

  it('is reproducible: same criteria + seed + dataset → same picks and selection hash', () => {
    const a = portal.matchCharities({ ...base });
    const b = portal.matchCharities({ ...base, categories: [] });
    assert.equal(a.selection_hash, b.selection_hash);
    assert.deepEqual(a.selected.map((s) => s.id), b.selected.map((s) => s.id));
    assert.equal(a.selected.length, 3);
    assert.equal(a.audit_seed_source, 'caller_supplied');
    assert.equal(a.dataset.label, 'Testnet Sandbox Dataset — Live Mainnet Grants Disabled');
    const c = portal.matchCharities({ ...base, audit_seed: 'a-different-seed' });
    assert.notEqual(c.selection_hash, a.selection_hash);
  });

  it('an auditor can recompute every draw hash and the selection hash independently', () => {
    const r = portal.matchCharities({ ...base, categories: ['disaster_relief', 'food_security'] });
    const ranked = r.pool_ids.map((id) => ({ id, h: sha(`verichar/seeded-sha256-rank/v1|${r.audit_seed}|${id}`) }))
      .sort((x, y) => (x.h < y.h ? -1 : 1));
    assert.deepEqual(r.selected.map((s) => s.id), ranked.slice(0, 3).map((x) => x.id));
    r.selected.forEach((s, i) => assert.equal(s.draw_hash, ranked[i].h));
    assert.equal(r.criteria_hash, auditHashCanonical(r.criteria));
    assert.equal(r.selection_hash, auditHashCanonical({
      algorithm: r.algorithm, criteria_hash: r.criteria_hash, dataset_hash: r.dataset.dataset_hash,
      audit_seed: r.audit_seed, pool_ids: r.pool_ids, selected_ids: r.selected.map((s) => s.id),
    }));
  });

  it('filters by cause, geography, IRS status, tier, need, overhead, 990 year, exclusions, and recent funding', () => {
    const r = portal.matchCharities({
      ...base, picks: 25, categories: ['food_security', 'disaster_relief', 'housing_shelter'], states: ['il', 'LA', 'NY', 'FL', 'MO', 'MN'],
      require_pub78: true, verification_tiers: ['tier1'], min_need_usd: 1000, max_need_usd: 14000, max_overhead_pct: 15,
      min_form990_year: 2025, exclude_ids: ['sbx-ch-03'], exclude_funded_within_days: 30,
    });
    for (const s of r.selected) {
      assert.ok(['food_security', 'disaster_relief', 'housing_shelter'].includes(s.category));
      assert.ok(['IL', 'LA', 'NY', 'FL', 'MO', 'MN'].includes(s.state));
      assert.equal(s.irs_status, 'pub78_verified');
      assert.equal(s.verification_tier, 'tier1');
      assert.ok(s.need_usd >= 1000 && s.need_usd <= 14000 && s.overhead_pct <= 15 && s.form990_year >= 2025);
      assert.notEqual(s.id, 'sbx-ch-03');
    }
    // sbx-ch-21 (NY) was funded 2026-11-25, inside the 30-day window.
    assert.ok(!r.pool_ids.includes('sbx-ch-21'));
    assert.ok(r.excluded_counts.recently_funded >= 1);
    assert.ok(r.excluded_counts.exclusion_list === 1);
    assert.equal(r.candidate_pool_count, r.pool_ids.length);
  });

  it('never selects revoked or non-OFAC-clean organizations, even with any IRS status allowed', () => {
    const r = portal.matchCharities({ ...base, picks: 25, require_irs_501c3: false });
    assert.ok(!r.pool_ids.includes('sbx-ch-18')); // revoked
    assert.equal(r.excluded_counts.irs_revoked, 1);
    const own = portal.matchCharities({ ...base, candidates: [
      { id: 'a', category: 'education', irs_status: 'pub78_verified', verification_tier: 'tier2', ofac_clean: false },
      { id: 'b', category: 'education', irs_status: 'pub78_verified', verification_tier: 'tier2', ofac_clean: true },
    ] });
    assert.deepEqual(own.pool_ids, ['b']);
    assert.equal(own.excluded_counts.ofac, 1);
    assert.equal(own.dataset.source, 'caller_supplied');
  });

  it('handles an empty pool cleanly', () => {
    const r = portal.matchCharities({ ...base, categories: ['veterans'], states: ['WY'] });
    assert.equal(r.candidate_pool_count, 0);
    assert.deepEqual(r.selected, []);
    assert.equal(r.shortfall, 3);
    assert.match(r.selection_hash, HEX64);
  });

  it('generates a published seed when none is given and caps max_grant', () => {
    const r = portal.matchCharities({ picks: 1, max_grant_usd: 100, as_of: '2026-11-30' }, { randomSeed: () => 'fixed-test-seed' });
    assert.equal(r.audit_seed, 'fixed-test-seed');
    assert.equal(r.audit_seed_source, 'server_generated');
    assert.equal(r.selected[0].suggested_grant_usd, 100);
    const live = portal.matchCharities({ picks: 1 });
    assert.match(live.audit_seed, /^[a-f0-9]{32}$/);
  });

  it('rejects bad input, and a "seed" key is treated as a wallet secret', () => {
    const cases = [
      [{ seed: 'x' }, 'secret_fields_not_accepted'], [{ picks: 0 }, 'invalid_picks'], [{ picks: 26 }, 'invalid_picks'],
      [{ categories: ['nope'] }, 'invalid_categories'], [{ states: ['ZZ'] }, 'invalid_states'], [{ as_of: '2026-02-30' }, 'invalid_as_of'],
      [{ audit_seed: 'x'.repeat(129) }, 'invalid_audit_seed'], [{ min_need_usd: 10, max_need_usd: 5 }, 'invalid_need_range'],
      [{ unexpected: 1 }, 'unknown_field'], [{ candidates: [] }, 'invalid_candidates'],
      [{ candidates: [{ id: 'a' }, { id: 'a' }] }, 'duplicate_candidate_ids'],
    ];
    for (const [body, code] of cases) assert.throws(() => portal.matchCharities(body), (e) => e.code === code, code);
  });
});

// ---------------------------------------------------------------------------------------
describe('enterprise API routes', () => {
  let server; let baseUrl;
  before(async () => ({ server, baseUrl } = await startServer()));
  after(() => server.close());

  it('GET /v1/enterprise/portal-config returns schema, dimensions, policy rules, and guardrails', async () => {
    const res = await fetch(`${baseUrl}/v1/enterprise/portal-config`);
    assert.equal(res.status, 200);
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) assert.equal(res.headers.get(name), value, name);
    const body = await res.json();
    assert.deepEqual(body.network_guardrails.network, 'testnet');
    assert.equal(body.network_guardrails.mainnet_enabled, false);
    assert.equal(body.network_guardrails.verichar_custody, 'none');
    assert.equal(body.network_guardrails.live_grants_enabled, false);
    for (const d of ['who', 'what', 'where', 'when', 'why', 'time', 'cost', 'money', 'irs', 'xrpl']) assert.ok(body.dimensions[d].length > 0, d);
    for (const k of ['caps', 'cadence', 'cancel_after_days', 'eligibility', 'random_chooser', 'dual_approval_threshold_usd']) assert.ok(body.policy_schema[k], k);
    assert.equal(body.sandbox.label, 'Testnet Sandbox Dataset — Live Mainnet Grants Disabled');
    assert.equal(body.sandbox.roster.length, 24);
    assert.equal(body.matcher_schema.algorithm, 'verichar/seeded-sha256-rank/v1');
    assert.ok(body.endpoints.includes('POST /v1/enterprise/charity-matcher'));
    assert.match(body.cost_model.note, /assumption/i);
    const wrong = await fetch(`${baseUrl}/v1/enterprise/portal-config`, { method: 'POST', body: '{}' });
    assert.equal(wrong.status, 405);
  });

  it('POST /v1/enterprise/policy/validate: valid 200, cap violations 422, secrets 400', async () => {
    const ok = await post(baseUrl, '/v1/enterprise/policy/validate', VALID_POLICY);
    assert.equal(ok.status, 200);
    const okBody = await ok.json();
    assert.equal(okBody.valid, true);
    assert.equal(okBody.policy_hash, core.validatePolicy(clone(VALID_POLICY)).policy_hash, 'API hash equals in-browser core hash');
    assert.equal(okBody.stored, false);
    assert.equal(okBody.executes_funds_movement, false);

    const bad = clone(VALID_POLICY); bad.caps.per_grant_usd = 50000;
    const r422 = await post(baseUrl, '/v1/enterprise/policy/validate', bad);
    assert.equal(r422.status, 422);
    const b422 = await r422.json();
    assert.equal(b422.valid, false);
    assert.ok(b422.errors.some((e) => e.code === 'exceeds_monthly_cap'));

    for (const body of [{ ...VALID_POLICY, seed: 'sEdXXXX' }, { ...VALID_POLICY, eligibility: { ...VALID_POLICY.eligibility, private_key: 'x' } }, { ...VALID_POLICY, fulfillment: 'A0' }]) {
      const res = await post(baseUrl, '/v1/enterprise/policy/validate', body);
      assert.equal(res.status, 400);
      assert.equal((await res.json()).error, 'secret_fields_not_accepted');
    }
    assert.equal((await post(baseUrl, '/v1/enterprise/policy/validate', '{not json')).status, 400);
    assert.equal((await post(baseUrl, '/v1/enterprise/policy/validate', '[]')).status, 400);
    assert.equal((await fetch(`${baseUrl}/v1/enterprise/policy/validate`)).status, 405);
  });

  it('POST /v1/enterprise/charity-matcher: deterministic, reproducible, empty pool, errors', async () => {
    const body = { audit_seed: 'board-2026-q4-cycle-12', picks: 3, categories: ['disaster_relief', 'food_security', 'health_medical'] };
    const a = await (await post(baseUrl, '/v1/enterprise/charity-matcher', body)).json();
    const b = await (await post(baseUrl, '/v1/enterprise/charity-matcher', body)).json();
    assert.equal(a.selection_hash, b.selection_hash);
    assert.equal(a.criteria.as_of, '2026-11-30', 'as_of defaults to the server clock date and is part of the criteria');
    assert.equal(a.selection_hash, core.matchCharities({ ...body, as_of: '2026-11-30' }).selection_hash, 'browser core reproduces the API draw');
    assert.equal(a.executes_funds_movement, false);
    assert.equal(a.custody, 'none');

    const empty = await post(baseUrl, '/v1/enterprise/charity-matcher', { categories: ['veterans'], states: ['WY'], audit_seed: 'x' });
    assert.equal(empty.status, 200);
    assert.equal((await empty.json()).candidate_pool_count, 0);

    const secret = await post(baseUrl, '/v1/enterprise/charity-matcher', { seed: 'sEdSomething' });
    assert.equal(secret.status, 400);
    assert.equal((await secret.json()).error, 'secret_fields_not_accepted');
    const unknown = await post(baseUrl, '/v1/enterprise/charity-matcher', { favourite: 1 });
    assert.deepEqual(await unknown.json(), { error: 'unknown_field', field: 'favourite' });
    assert.equal((await post(baseUrl, '/v1/enterprise/charity-matcher', { picks: 99 })).status, 400);
    assert.equal((await fetch(`${baseUrl}/v1/enterprise/charity-matcher`)).status, 405);
  });

  it('new POST routes count against the POST rate limit', async () => {
    const limited = await startServer({ rateLimiter: createRateLimiter({ env: {}, generalLimit: 50, postLimit: 2 }) });
    try {
      const codes = [];
      for (let i = 0; i < 3; i += 1) codes.push((await post(limited.baseUrl, '/v1/enterprise/charity-matcher', { audit_seed: 's' })).status);
      assert.deepEqual(codes, [200, 200, 429]);
    } finally { limited.server.close(); }
  });

  it('guardrails unchanged: four doors 403, Mainnet 404, credentials POST 405, no seed endpoints', async () => {
    for (const route of ['/v1/donations', '/v1/receipts', '/v1/charities/abc/verify', '/v1/networks/testnet/transactions']) {
      const res = await fetch(`${baseUrl}${route}`, { method: 'POST', body: '{}' });
      assert.equal(res.status, 403, route);
      assert.equal((await res.json()).error, 'compliance_closed');
    }
    assert.equal((await fetch(`${baseUrl}/v1/networks/mainnet/xaman/escrow-payload`, { method: 'POST', body: '{}' })).status, 404);
    assert.equal((await fetch(`${baseUrl}/v1/networks/testnet/credentials`, { method: 'POST', body: '{}' })).status, 405);
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'enterprisePortal.js'), 'utf8')
      + fs.readFileSync(path.join(__dirname, '..', 'src', 'enterpriseCore.js'), 'utf8');
    assert.doesNotMatch(src, /Wallet\.(fromSeed|generate)|\.sign\(|submitAndWait|client\.submit/);
    assert.throws(() => assertNoSecretKeys({ seed: 'x' }));
    const { XRPL_WS_URL } = require('../src/config');
    assert.match(XRPL_WS_URL, /altnet|testnet/);
  });
});

// ---------------------------------------------------------------------------------------
describe('enterprise.html standalone portal', () => {
  const inlineScripts = [...PAGE.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/(?:ld\+)?json")([^>]*)>([\s\S]*?)<\/script>/g)];

  it('every inline script passes node --check', () => {
    assert.ok(inlineScripts.length >= 2);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verichar-enterprise-'));
    try {
      inlineScripts.forEach((m, i) => {
        const file = path.join(dir, `inline-${i}.js`);
        fs.writeFileSync(file, m[2]);
        execFileSync(process.execPath, ['--check', file]);
      });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('ships the shared core byte-for-byte (run scripts/sync-enterprise-core.js after edits)', () => {
    const block = /<script id="vc-core">\n([\s\S]*?)<\/script>/.exec(PAGE);
    assert.ok(block, 'vc-core block present');
    assert.equal(block[1], CORE_SRC);
  });

  it('the inline core runs standalone in a browser-like global and matches the API logic', () => {
    const block = /<script id="vc-core">\n([\s\S]*?)<\/script>/.exec(PAGE)[1];
    const ctx = { TextEncoder, crypto: globalThis.crypto };
    ctx.globalThis = ctx;
    vm.createContext(ctx);
    vm.runInContext(block, ctx);
    const lib = ctx.VeriCharEnterpriseCore;
    assert.ok(lib && typeof lib.matchCharities === 'function');
    const body = { audit_seed: 'board', picks: 4, as_of: '2026-11-30', categories: ['education', 'youth_family', 'veterans'] };
    assert.equal(lib.matchCharities(clone(body)).selection_hash, portal.matchCharities(clone(body)).selection_hash);
    assert.equal(lib.validatePolicy(clone(VALID_POLICY)).policy_hash, portal.validatePolicy(clone(VALID_POLICY)).policy_hash);
  });

  it('has zero external script, stylesheet, or font dependencies', () => {
    const scriptSrcs = [...PAGE.matchAll(/<script[^>]*\bsrc=["']([^"']+)/g)].map((m) => m[1]);
    // Fund a grant (December 2026) uses the same first-party release-kit, post-quantum, and key-vault
    // files as Donate and Account, pinned with SRI. No third-party scripts.
    assert.deepEqual(scriptSrcs, ['/assets/verichar-pq.js', '/assets/verichar-release-kit.js', '/assets/verichar-key-vault.js', '/assets/verichar-xaman-watch.js']);
    assert.doesNotMatch(PAGE, /<link[^>]+rel=["']stylesheet["']/i);
    assert.doesNotMatch(PAGE, /@import|fonts\.googleapis|cdn\.|unpkg|jsdelivr|cdnjs/i);
    assert.doesNotMatch(PAGE, /\beval\(|new Function\(/);
  });

  it('labels Sandbox Mode clearly and offers Live API and Import modes', () => {
    assert.ok(PAGE.includes('Testnet Sandbox Dataset — Live Mainnet Grants Disabled') || PAGE.includes('SANDBOX_LABEL'));
    assert.match(PAGE, /data-mode="live"[^>]*>Live Testnet API</);
    assert.match(PAGE, /data-mode="sandbox"[^>]*>Interactive Sandbox</);
    assert.match(PAGE, /data-mode="import"[^>]*>Import JSON \/ CSV</);
    assert.match(PAGE, /Mainnet grants disabled/);
    assert.match(PAGE, /sandbox · not on ledger/);
    for (const tab of ['overview', 'analytics', 'audit', 'uploads', 'profile', 'rules', 'chooser', 'irs', 'method']) assert.match(PAGE, new RegExp(`data-tab="${tab}"`));
    assert.match(PAGE, /<tbody id="xBody"><\/tbody>/, 'the data explorer lives on inside the Audit Trail view');
    assert.match(PAGE, /explorer: 'audit'/, 'legacy #explorer links open the Audit Trail view');
    assert.match(PAGE, /https:\/\/apps\.irs\.gov\/app\/eos\//);
    assert.match(PAGE, /href="\/index\.html"/);
  });

  it('makes no invented live claims: live mode charts show an explicit empty state', () => {
    assert.match(PAGE, /No live \$\{esc\(what\)\} yet/);
    assert.doesNotMatch(PAGE, /trusted by|customers served|partnered with/i);
  });

  it('index.html links to the portal and the publish script ships it at /enterprise.html and /enterprise', () => {
    assert.match(fs.readFileSync(repoFile('index.html'), 'utf8'), /href="\/enterprise\.html"/);
    execFileSync('sh', [path.join(ROOT, 'scripts', 'publish-static-site.sh')]);
    const out = path.join(ROOT, 'site-publish');
    assert.equal(fs.readFileSync(path.join(out, 'enterprise.html'), 'utf8'), PAGE);
    assert.equal(fs.readFileSync(path.join(out, 'enterprise', 'index.html'), 'utf8'), PAGE);
    assert.ok(fs.existsSync(path.join(out, 'index.html')));
    assert.ok(!fs.existsSync(path.join(out, 'backend')));
  });
});
