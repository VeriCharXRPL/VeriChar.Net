'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const fs = require('node:fs');
const path = require('node:path');
const {
  MAINNET_GATES, ALL_GATES: ALL_GATES_EXPORT, CORE_MAINNET_GATES, CARE_VOUCHER_GATES, SCOPES,
  REQUIRED_CORE_GATE_IDS, REQUIRED_CARE_GATE_IDS, REQUIRED_GATE_IDS, missingRequiredGateIds, assertRequiredGatesPresent, STATUSES, CATEGORIES, CARE_COUNSEL_GATE_IDS, evaluateMainnetReadiness, evaluateCareVoucherReadiness,
} = require('../src/mainnetReadiness');
const { CLOSED } = require('../src/compliance');
const { assertTestnetUrl } = require('../src/config');
const { createApiServer } = require('../src/api');

const REQUIRED_GATES = [
  'testnet_e2e_escrow', 'multisig_2of2_disable_master', 'zero_custody_fulfillment', 'deposit_auth_preauth',
  'permissionless_escrow_cancel', 'two_tier_vendor_verification', 'zero_signing_seed_endpoints',
  'independent_security_audit', 'key_ceremony_signer_custody', 'penetration_test', 'incident_response_runbook',
  'non_custodial_legal_opinion', 'charity_verification_signoff', 'sanctions_screening', 'privacy_review',
  // H-1: Goods-scope legal gates (the care gates no longer cover these for Goods Mainnet).
  'irc170_goods_completed_gift_review', 'goods_charity_solicitation_platform_review', 'il_dacpa_applicability_review',
  'bipa_webauthn_counsel_review', 'unclaimed_property_cancelafter_review',
  'live_intake_database_turnstile', 'production_monitoring', 'oracle_partner_and_pod_pilot', 'founder_signoff',
];
// Phase 2 care vouchers: the ten licensed-counsel sign-offs (spec §5.3), all failing closed.
const CARE_GATES = [
  'hipaa_non_ba_opinion', 'state_health_privacy_opinion', 'aks_ekra_stark_opinion', 'cpom_fee_splitting_survey',
  'irc170_care_voucher_opinion', 'charity_solicitation_platform_review', 'offramp_partner_msb_review',
  'tax_info_reporting_opinion', 'clinician_credentialing_policy', 'care_terms_privacy_copy',
];
const ALL_GATES = [...REQUIRED_GATES, ...CARE_GATES];

describe('Mainnet readiness gate', () => {
  it('lists every required gate with id, category, status, blocker flag, and evidence', () => {
    assert.deepEqual(MAINNET_GATES.map((g) => g.id).sort(), [...ALL_GATES].sort());
    for (const g of MAINNET_GATES) {
      assert.ok(CATEGORIES.includes(g.category), g.id);
      assert.ok(STATUSES.includes(g.status), g.id);
      assert.equal(g.blocker_for_mainnet, true, g.id);
      assert.ok(g.evidence.length > 10, g.id);
    }
    assert.ok(Object.isFrozen(MAINNET_GATES));
  });

  it('splits the 34 gates into 24 core (Goods Mainnet) and 10 care-voucher counsel gates, all still visible', () => {
    assert.equal(MAINNET_GATES.length, 34);
    assert.equal(ALL_GATES_EXPORT, MAINNET_GATES, 'ALL_GATES is the full, truthful list');
    assert.deepEqual(CORE_MAINNET_GATES.map((g) => g.id).sort(), [...REQUIRED_GATES].sort());
    assert.deepEqual(CARE_VOUCHER_GATES.map((g) => g.id).sort(), [...CARE_GATES].sort());
    assert.equal(CORE_MAINNET_GATES.length + CARE_VOUCHER_GATES.length, MAINNET_GATES.length);
    assert.deepEqual([...SCOPES], ['goods', 'care_vouchers']);
    for (const g of CORE_MAINNET_GATES) assert.equal(g.scope, 'goods', g.id);
    for (const g of CARE_VOUCHER_GATES) assert.equal(g.scope, 'care_vouchers', g.id);
    for (const list of [CORE_MAINNET_GATES, CARE_VOUCHER_GATES]) assert.ok(Object.isFrozen(list));
    assert.ok(Object.isFrozen(MAINNET_GATES[0]));
    assert.ok(CORE_MAINNET_GATES.every((g) => g.blocker_for_mainnet === true) && CARE_VOUCHER_GATES.every((g) => g.blocker_for_mainnet === true));
  });

  it('marks only Testnet-proven technical gates (plus the production-verified intake config) verified, and every sign-off gate pending', () => {
    // live_intake_database_turnstile is verified by the live production monitoring check
    // (database ok, APPLICATION_DATA_KEY valid, Turnstile secret present); it is not a sign-off.
    const VERIFIED_OPERATIONAL = new Set(['live_intake_database_turnstile']);
    for (const g of MAINNET_GATES) {
      if (g.category === 'technical_xrpl' || VERIFIED_OPERATIONAL.has(g.id)) assert.equal(g.status, 'verified_testnet', g.id);
      else assert.equal(g.status, 'pending_signoff', g.id);
    }
  });

  it('cites evidence files that exist in the repo', () => {
    const root = path.join(__dirname, '..', '..');
    for (const g of MAINNET_GATES.filter((x) => x.status === 'verified_testnet')) {
      for (const file of g.evidence.match(/backend\/[\w/]+\.js/g) || []) {
        assert.ok(fs.existsSync(path.join(root, file)), `${g.id}: ${file}`);
      }
    }
  });

  it('is not ready for Mainnet while any gate is pending sign-off', () => {
    const result = evaluateMainnetReadiness();
    assert.equal(result.ready_for_mainnet, false);
    assert.equal(result.active_network, 'testnet');
    assert.equal(result.mainnet_enabled, false);
    assert.equal(result.summary.total, ALL_GATES.length);
    assert.equal(result.summary.pending_signoff, 16 + CARE_GATES.length);
    assert.deepEqual(result.summary.by_scope, {
      goods: { total: 24, verified_testnet: 8, pending_signoff: 16 },
      care_vouchers: { total: 10, verified_testnet: 0, pending_signoff: 10 },
    });
    // Goods Mainnet blocks on the 16 open core gates only; the care counsel gates are listed separately.
    assert.equal(result.blockers.length, 16);
    for (const id of CARE_GATES) assert.ok(!result.blockers.includes(id), id);
    assert.deepEqual([...result.care_voucher_blockers].sort(), [...CARE_GATES].sort());
    assert.deepEqual([...result.care_vouchers.blockers].sort(), [...CARE_GATES].sort());
    assert.equal(result.care_vouchers.ready_for_production, false);
    assert.equal(result.gates.length, 34);
    assert.equal(result.gates.filter((g) => g.scope === 'care_vouchers').length, 10);
    assert.ok(result.blockers.includes('founder_signoff'));
    assert.equal(result.guardrails.compliance_care_vouchers_closed, true);
    assert.equal(result.guardrails.config_testnet_only, true);
    assert.equal(result.guardrails.compliance_mainnet_closed, true);
  });

  it('fails closed on malformed, duplicate, unknown-status, or empty gate lists', () => {
    assert.equal(evaluateMainnetReadiness({ gates: [] }).ready_for_mainnet, false);
    const allVerified = MAINNET_GATES.map((g) => ({ ...g, status: 'verified_testnet' }));
    assert.equal(evaluateMainnetReadiness({ gates: [...allVerified.slice(1), { ...allVerified[1] }] }).ready_for_mainnet, false);
    assert.equal(evaluateMainnetReadiness({ gates: [...allVerified.slice(1), { ...allVerified[0], status: 'approved' }] }).ready_for_mainnet, false);
    assert.equal(evaluateMainnetReadiness({ gates: [...allVerified.slice(1), { ...allVerified[0], blocker_for_mainnet: false }] }).ready_for_mainnet, false);
    assert.equal(evaluateMainnetReadiness({ gates: [...allVerified.slice(1), { ...allVerified[0], evidence: '' }] }).ready_for_mainnet, false);
  });

  it('even a fully signed checklist opens nothing: config and compliance stay Testnet-only', () => {
    const allVerified = MAINNET_GATES.map((g) => ({ ...g, status: 'verified_testnet' }));
    const result = evaluateMainnetReadiness({ gates: allVerified });
    assert.equal(result.ready_for_mainnet, true);
    assert.equal(result.mainnet_enabled, false);
    assert.equal(CLOSED.mainnet, false);
    assert.throws(() => assertTestnetUrl('wss://xrplcluster.com'), /not an allowed Testnet host/);
    assert.throws(() => assertTestnetUrl('wss://s1.ripple.com'), /not an allowed Testnet host/);
    // Wave 5 pre-QA: a Mainnet allowlist host is reported as mainnet (reporting only; nothing opens).
    assert.equal(evaluateMainnetReadiness({ gates: allVerified, wsUrl: 'wss://s1.ripple.com' }).active_network, 'mainnet');
  });

  it('Goods Mainnet readiness ignores the care-voucher counsel gates; care vouchers and Mainnet itself stay closed in source', () => {
    const coreSigned = MAINNET_GATES.map((g) => (g.scope === 'goods' ? { ...g, status: 'verified_testnet' } : g));
    const goods = evaluateMainnetReadiness({ gates: coreSigned });
    assert.equal(goods.ready_for_mainnet, true, 'ordinary goods gifts are not blocked by healthcare counsel');
    assert.deepEqual(goods.blockers, []);
    assert.equal(goods.mainnet_enabled, false);
    assert.equal(goods.care_vouchers.ready_for_production, false);
    assert.deepEqual([...goods.care_voucher_blockers].sort(), [...CARE_GATES].sort());
    assert.equal(evaluateCareVoucherReadiness({ gates: coreSigned }).ready_for_production, false);
    assert.equal(CLOSED.mainnet, false);
    assert.equal(CLOSED.careVouchers, false);
    // Any single open core gate still blocks goods, whatever the care gates say.
    const careSigned = MAINNET_GATES.map((g) => (g.scope === 'care_vouchers' ? { ...g, status: 'verified_testnet' } : g));
    const careOnly = evaluateMainnetReadiness({ gates: careSigned });
    assert.equal(careOnly.ready_for_mainnet, false);
    assert.equal(careOnly.blockers.length, 16);
    assert.deepEqual(careOnly.care_voucher_blockers, []);
    assert.equal(careOnly.care_vouchers.ready_for_production, false, 'CLOSED.careVouchers is false in source');
    // Malformed gates block the scope their id belongs to; an unknown id or an unreadable id is a core (goods) blocker.
    const brokenCare = coreSigned.map((g) => (g.id === 'hipaa_non_ba_opinion' ? { ...g, evidence: '' } : g));
    const brokenCareResult = evaluateMainnetReadiness({ gates: brokenCare });
    assert.equal(brokenCareResult.ready_for_mainnet, true);
    assert.ok(brokenCareResult.care_voucher_blockers.includes('hipaa_non_ba_opinion'));
    const unknown = evaluateMainnetReadiness({ gates: [...coreSigned, { ...coreSigned[0], id: 'brand_new_gate', status: 'pending_signoff' }] });
    assert.equal(unknown.ready_for_mainnet, false);
    assert.ok(unknown.blockers.includes('brand_new_gate'));
    const brokenCore = evaluateMainnetReadiness({ gates: coreSigned.map((g) => (g.id === 'founder_signoff' ? { ...g, status: 'approved' } : g)) });
    assert.equal(brokenCore.ready_for_mainnet, false);
    assert.equal(evaluateMainnetReadiness({ gates: [...coreSigned, null] }).ready_for_mainnet, false);
    assert.equal(evaluateMainnetReadiness({ gates: [...coreSigned.slice(1), { ...coreSigned[1] }] }).ready_for_mainnet, false, 'duplicate core gate');
  });

  it('H-1: the five Goods-scope legal gates exist, are pending_signoff, and are Goods (not care) scoped', () => {
    const GOODS_LEGAL = [
      'irc170_goods_completed_gift_review', 'goods_charity_solicitation_platform_review', 'il_dacpa_applicability_review',
      'bipa_webauthn_counsel_review', 'unclaimed_property_cancelafter_review',
    ];
    for (const id of GOODS_LEGAL) {
      const g = MAINNET_GATES.find((x) => x.id === id);
      assert.ok(g, id);
      assert.equal(g.scope, 'goods', id);
      assert.equal(g.status, 'pending_signoff', id);
      assert.equal(g.category, 'legal_compliance', id);
      assert.equal(g.blocker_for_mainnet, true, id);
      assert.ok(!CARE_COUNSEL_GATE_IDS.includes(id), id);
      assert.ok(CORE_MAINNET_GATES.some((x) => x.id === id), id);
    }
    // The statutes the gates name are spelled out so counsel and reviewers can find them.
    const text = GOODS_LEGAL.map((id) => MAINNET_GATES.find((x) => x.id === id)).map((g) => g.title).join(' ');
    for (const needle of ['IRC 170', '225 ILCS 460', 'CA AB 488', '205 ILCS 731', '740 ILCS 14', 'CancelAfter']) assert.ok(text.includes(needle), needle);
    // With only the Goods legal gates still open, Goods Mainnet stays blocked (no coupling to the care gates).
    const onlyGoodsLegalOpen = MAINNET_GATES.map((g) => ({ ...g, status: GOODS_LEGAL.includes(g.id) ? 'pending_signoff' : 'verified_testnet' }));
    const r = evaluateMainnetReadiness({ gates: onlyGoodsLegalOpen });
    assert.equal(r.ready_for_mainnet, false);
    assert.deepEqual([...r.blockers].sort(), [...GOODS_LEGAL].sort());
    // Care gates verified must not satisfy a Goods gate.
    const careSignedGoodsLegalOpen = MAINNET_GATES.map((g) => ({ ...g, status: g.scope === 'care_vouchers' ? 'verified_testnet' : (GOODS_LEGAL.includes(g.id) ? 'pending_signoff' : 'verified_testnet') }));
    assert.equal(evaluateMainnetReadiness({ gates: careSignedGoodsLegalOpen }).ready_for_mainnet, false);
  });

  it('required gate-id invariant: canonical Goods and Care ids are all present, with the right scope', () => {
    assert.equal(REQUIRED_CORE_GATE_IDS.length, 24);
    assert.equal(REQUIRED_CARE_GATE_IDS.length, 10);
    assert.equal(REQUIRED_GATE_IDS.length, 34);
    assert.deepEqual([...REQUIRED_CORE_GATE_IDS].sort(), [...REQUIRED_GATES].sort(), 'canonical Goods ids are written out, not derived');
    assert.deepEqual([...REQUIRED_CARE_GATE_IDS].sort(), [...CARE_GATES].sort());
    assert.equal(new Set(REQUIRED_GATE_IDS).size, REQUIRED_GATE_IDS.length, 'no id is both Goods and Care');
    assert.ok(Object.isFrozen(REQUIRED_CORE_GATE_IDS) && Object.isFrozen(REQUIRED_CARE_GATE_IDS) && Object.isFrozen(REQUIRED_GATE_IDS));
    assert.deepEqual(missingRequiredGateIds(MAINNET_GATES), []);
    assert.equal(assertRequiredGatesPresent(MAINNET_GATES), true);
    for (const id of REQUIRED_CORE_GATE_IDS) assert.equal(MAINNET_GATES.find((g) => g.id === id).scope, 'goods', id);
    for (const id of REQUIRED_CARE_GATE_IDS) assert.equal(MAINNET_GATES.find((g) => g.id === id).scope, 'care_vouchers', id);
  });

  it('required gate-id invariant: omitting ANY required gate id fails closed and can never flip ready_for_mainnet to true', () => {
    // Every gate verified: the only thing that can stop readiness is a missing required id.
    const allVerified = MAINNET_GATES.map((g) => ({ ...g, status: 'verified_testnet' }));
    assert.equal(evaluateMainnetReadiness({ gates: allVerified }).ready_for_mainnet, true, 'control: full list verified');
    for (const id of REQUIRED_GATE_IDS) {
      const without = allVerified.filter((g) => g.id !== id);
      assert.deepEqual(missingRequiredGateIds(without), [id], id);
      assert.throws(() => assertRequiredGatesPresent(without), new RegExp(id), id);
      const goods = evaluateMainnetReadiness({ gates: without });
      const care = evaluateCareVoucherReadiness({ gates: without });
      if (REQUIRED_CORE_GATE_IDS.includes(id)) {
        assert.equal(goods.ready_for_mainnet, false, 'core gate removed: ' + id);
        assert.ok(goods.blockers.includes(id), id);
        assert.deepEqual(goods.missing_required_gates, [id], id);
      } else {
        // A removed care gate keeps care vouchers closed and never touches Goods readiness.
        assert.equal(goods.ready_for_mainnet, true, 'care gate removed does not block Goods: ' + id);
        assert.ok(care.blockers.includes(id), id);
        assert.equal(care.ready_for_production, false, id);
        assert.ok(goods.care_voucher_blockers.includes(id), id);
      }
    }
    // Wholesale removal: dropping every Goods legal gate at once, or emptying the list, is still not ready.
    assert.equal(evaluateMainnetReadiness({ gates: allVerified.filter((g) => g.category !== 'legal_compliance') }).ready_for_mainnet, false);
    assert.equal(evaluateMainnetReadiness({ gates: [] }).ready_for_mainnet, false);
    assert.equal(evaluateCareVoucherReadiness({ gates: [] }).ready_for_production, false);
    // Renaming a required id is the same as removing it.
    const renamed = allVerified.map((g) => (g.id === 'irc170_goods_completed_gift_review' ? { ...g, id: 'irc170_goods_renamed' } : g));
    assert.equal(evaluateMainnetReadiness({ gates: renamed }).ready_for_mainnet, false);
  });

  it('required gate-id invariant: the module refuses to load if a gate is deleted from the source list', () => {
    const { spawnSync } = require('node:child_process');
    const file = path.join(__dirname, '..', 'src', 'mainnetReadiness.js');
    const original = fs.readFileSync(file, 'utf8');
    // Load a copy of the source with one required gate block removed and confirm require() throws.
    const marker = "  gate('il_dacpa_applicability_review'";
    const start = original.indexOf(marker);
    assert.ok(start > 0);
    const end = original.indexOf("  gate('", start + marker.length);
    const mutated = original.slice(0, start) + original.slice(end);
    const tmp = path.join(__dirname, '..', 'src', '.mainnetReadiness_mutation_check.js');
    fs.writeFileSync(tmp, mutated);
    try {
      const run = spawnSync(process.execPath, ['-e', "require(process.argv[1])", tmp], { encoding: 'utf8' });
      assert.notEqual(run.status, 0, 'module must fail to load');
      assert.match(run.stderr, /required gate id\(s\) missing: il_dacpa_applicability_review/);
    } finally {
      fs.rmSync(tmp, { force: true });
    }
  });

  it('MAINNET_READINESS.md lists the same gates', () => {
    const doc = fs.readFileSync(repoFile('MAINNET_READINESS.md'), 'utf8');
    for (const id of ALL_GATES) assert.ok(doc.includes(`\`${id}\``), id);
  });

  it('care vouchers: ten counsel gates, all legal_compliance and pending, and care stays closed even when all are signed', () => {
    assert.deepEqual([...CARE_COUNSEL_GATE_IDS].sort(), [...CARE_GATES].sort());
    for (const id of CARE_GATES) {
      const g = MAINNET_GATES.find((x) => x.id === id);
      assert.deepEqual([g.category, g.status, g.blocker_for_mainnet], ['legal_compliance', 'pending_signoff', true], id);
    }
    const now = evaluateCareVoucherReadiness();
    assert.equal(now.ready_for_production, false);
    assert.deepEqual([...now.blockers].sort(), [...CARE_GATES].sort());
    assert.equal(now.compliance_care_vouchers_closed, true);
    // A missing or malformed gate is a blocker (fail closed).
    assert.ok(evaluateCareVoucherReadiness({ gates: MAINNET_GATES.filter((g) => g.id !== 'hipaa_non_ba_opinion') }).blockers.includes('hipaa_non_ba_opinion'));
    assert.equal(evaluateCareVoucherReadiness({ gates: null }).blockers.length, CARE_GATES.length);
    const allSigned = MAINNET_GATES.map((g) => ({ ...g, status: 'verified_testnet' }));
    const signed = evaluateCareVoucherReadiness({ gates: allSigned });
    assert.deepEqual(signed.blockers, []);
    assert.equal(signed.ready_for_production, false, 'compliance.js CLOSED.careVouchers is false in source');
    assert.equal(CLOSED.careVouchers, false);
  });
});

describe('Mainnet readiness API', () => {
  let server;
  let baseUrl;

  before(async () => {
    server = createApiServer({ tokenRecords: [] });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it('serves public read-only readiness JSON', async () => {
    const response = await fetch(`${baseUrl}/v1/mainnet/readiness`);
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.ready_for_mainnet, false);
    assert.equal(body.active_network, 'testnet');
    assert.equal(body.gates.length, ALL_GATES.length);
    assert.equal(body.blockers.length, 16);
    assert.equal(body.care_voucher_blockers.length, 10);
    assert.equal(body.care_vouchers.ready_for_production, false);
    assert.equal(body.gates.filter((g) => g.scope === 'care_vouchers').length, 10);
  });

  it('refuses writes to the readiness endpoint', async () => {
    const response = await fetch(`${baseUrl}/v1/mainnet/readiness`, { method: 'POST', body: '{}' });
    assert.equal(response.status, 405);
  });

  it('still answers Mainnet ledger paths with network_unavailable', async () => {
    const response = await fetch(`${baseUrl}/v1/networks/mainnet/vendor-verification/verify`, { method: 'POST', body: '{}' });
    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { error: 'network_unavailable' });
  });
});

describe('Mainnet readiness: active_network reporting (Wave 5 pre-QA)', () => {
  const { spawnSync } = require('node:child_process');
  const backendRoot = path.join(__dirname, '..');
  const report = (env, wsUrl) => {
    const code = 'const r = require("./src/mainnetReadiness").evaluateMainnetReadiness(' + (wsUrl ? JSON.stringify({ wsUrl }) : '') + '); console.log(JSON.stringify([r.active_network, r.guardrails.config_testnet_only, r.mainnet_enabled]));';
    const out = spawnSync(process.execPath, ['-e', code], { cwd: backendRoot, env: { ...process.env, NETWORK: 'testnet', MAINNET_ENABLED: 'false', XRPL_WS_URL: 'wss://s.altnet.rippletest.net:51233', ...env }, encoding: 'utf8' });
    assert.equal(out.status, 0, out.stderr);
    return JSON.parse(out.stdout.trim());
  };
  it('reports testnet on Testnet, mainnet on public or dedicated Mainnet RPC hosts, unknown otherwise; opens nothing', () => {
    assert.deepEqual(report({}), ['testnet', true, false]);
    assert.deepEqual(report({}, 'wss://xrplcluster.com'), ['mainnet', false, false]);
    assert.deepEqual(report({}, 'wss://s2.ripple.com/'), ['mainnet', false, false]);
    const DEDICATED = 'wss://mainnet-rpc.example-provider.com/v1/token';
    const mainnet = { NETWORK: 'mainnet', MAINNET_ENABLED: 'true', XRPL_WS_URL: undefined, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED };
    assert.deepEqual(report(mainnet), ['mainnet', false, false], 'dedicated endpoint is the default XRPL_WS_URL on Mainnet');
    assert.deepEqual(report(mainnet, 'wss://mainnet-rpc.example-provider.com/other'), ['mainnet', false, false]);
    assert.deepEqual(report({}, DEDICATED), ['unknown', false, false], 'dedicated host not configured on this process');
    for (const bad of ['ws://xrplcluster.com', 'wss://user:pass@xrplcluster.com', 'wss://devnet.xrpl-labs.com', 'not a url']) {
      assert.deepEqual(report({}, bad), ['unknown', false, false], bad);
    }
  });
});
