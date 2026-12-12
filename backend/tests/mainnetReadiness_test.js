'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  MAINNET_GATES, STATUSES, CATEGORIES, CARE_COUNSEL_GATE_IDS, evaluateMainnetReadiness, evaluateCareVoucherReadiness,
} = require('../src/mainnetReadiness');
const { CLOSED } = require('../src/compliance');
const { assertTestnetUrl } = require('../src/config');
const { createApiServer } = require('../src/api');

const REQUIRED_GATES = [
  'testnet_e2e_escrow', 'multisig_2of2_disable_master', 'zero_custody_fulfillment', 'deposit_auth_preauth',
  'permissionless_escrow_cancel', 'two_tier_vendor_verification', 'zero_signing_seed_endpoints',
  'independent_security_audit', 'key_ceremony_signer_custody', 'penetration_test', 'incident_response_runbook',
  'non_custodial_legal_opinion', 'charity_verification_signoff', 'sanctions_screening', 'privacy_review',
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
    assert.equal(result.summary.pending_signoff, 11 + CARE_GATES.length);
    for (const id of CARE_GATES) assert.ok(result.blockers.includes(id), id);
    assert.ok(result.blockers.includes('founder_signoff'));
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
    assert.equal(evaluateMainnetReadiness({ gates: allVerified, wsUrl: 'wss://s1.ripple.com' }).active_network, 'unknown');
  });

  it('MAINNET_READINESS.md lists the same gates', () => {
    const doc = fs.readFileSync(path.join(__dirname, '..', '..', 'MAINNET_READINESS.md'), 'utf8');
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
