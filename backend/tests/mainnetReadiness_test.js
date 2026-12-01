'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { MAINNET_GATES, STATUSES, CATEGORIES, evaluateMainnetReadiness } = require('../src/mainnetReadiness');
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

describe('Mainnet readiness gate', () => {
  it('lists every required gate with id, category, status, blocker flag, and evidence', () => {
    assert.deepEqual(MAINNET_GATES.map((g) => g.id).sort(), [...REQUIRED_GATES].sort());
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
    assert.equal(result.summary.total, REQUIRED_GATES.length);
    assert.equal(result.summary.pending_signoff, 11);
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
    for (const id of REQUIRED_GATES) assert.ok(doc.includes(`\`${id}\``), id);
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
    assert.equal(body.gates.length, REQUIRED_GATES.length);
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
