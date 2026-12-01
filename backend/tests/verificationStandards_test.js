'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  STATUSES, SOURCES, CHARITY_REASON_CODES, VENDOR_REASON_CODES, getVerificationStandards,
} = require('../src/verificationStandards');
const { evaluatePublicRegistries } = require('../src/publicRegistryCheck');
const { VENDOR_TIERS } = require('../src/applicationData');
const { CLOSED } = require('../src/compliance');
const { createApiServer } = require('../src/api');

const ALLOWED_HOSTS = /(^|\.)(irs\.gov|treasury\.gov|gsa\.gov|sam\.gov|usa\.gov|sba\.gov|xrpl\.org|propublica\.org|bbb\.org)$/;

function walk(value, fn, at = 'standards') {
  fn(value, at);
  if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) walk(v, fn, `${at}.${k}`);
}

describe('verification standards spec', () => {
  const s = getVerificationStandards();

  it('is frozen, Testnet-only, and never claims live giving', () => {
    assert.ok(Object.isFrozen(s));
    assert.ok(Object.isFrozen(s.charity.verichar_verified.checks));
    assert.equal(s.network, 'testnet');
    assert.equal(s.giving_live, false);
    assert.equal(s.founder, 'Brianne Salato');
    for (const p of s.donor.programs) assert.equal(p.live, false, p.id);
  });

  it('every item has a known status, and every source is an official https publisher', () => {
    walk(s, (v, at) => {
      if (v && typeof v === 'object' && 'status' in v && typeof v.status === 'string') {
        assert.ok(STATUSES.includes(v.status), `${at}: ${v.status}`);
      }
    });
    for (const [id, source] of Object.entries(SOURCES)) {
      const url = new URL(source.url);
      assert.equal(url.protocol, 'https:', id);
      assert.match(url.hostname, ALLOWED_HOSTS, id);
      assert.equal(source.id, id);
    }
    walk(s, (v, at) => {
      if (at.endsWith('.sources') && Array.isArray(v)) for (const id of v) assert.ok(SOURCES[id], `${at}: unknown source ${id}`);
    });
  });

  it('charity VeriChar Verified covers every required public .gov check and on-chain step', () => {
    const v = s.charity.verichar_verified;
    const ids = v.checks.map((c) => c.id);
    for (const id of ['eo_bmf', 'pub78', 'auto_revocation', 'form_990', 'ofac', 'state', 'domain', 'wallet']) assert.ok(ids.includes(id), id);
    const onChain = v.on_chain.map((c) => c.id);
    for (const id of ['credential_create', 'gating', 'auto_recheck_revoke', 'revoke_only_checker', 'multisig_issue']) assert.ok(onChain.includes(id), id);
    const sourceIds = v.checks.flatMap((c) => c.sources || []);
    for (const id of ['irs_teos', 'irs_eo_bmf', 'irs_pub78', 'irs_auto_revocation', 'irs_990', 'propublica_990', 'ofac_sdn', 'state_ag', 'sos_registration']) {
      assert.ok(sourceIds.includes(id), id);
    }
  });

  it('documents exactly the reason codes publicRegistryCheck.js can emit', () => {
    const emitted = new Set();
    const variants = [
      {}, { ein: 'x', legalName: '', xrplAddress: 'x', datasets: {} },
      { ein: '123456789', legalName: 'X', datasets: { eoBmf: 'x', pub78: 'x', autoRevocation: 'x', ofacSdn: 'x', ofacAlt: 'x', ofacSdnComments: 'x' } },
    ];
    for (const v of variants) for (const r of evaluatePublicRegistries(v).reasons) emitted.add(r.replace(/:.*/, ':<dataset>'));
    for (const r of emitted) assert.ok(CHARITY_REASON_CODES.includes(r), r);
    // Codes from fixtures elsewhere (credential_lifecycle_test.js) must also be documented.
    for (const r of ['eo_bmf_not_found', 'eo_bmf_not_501c3', 'pub78_not_listed', 'irs_auto_revoked', 'ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match']) {
      assert.ok(CHARITY_REASON_CODES.includes(r), r);
    }
    assert.ok(VENDOR_REASON_CODES.includes('sam_exclusion_uei_match'));
  });

  it('vendor tiers match intake tiers, and Tier 1 requires two independent oracle roles', () => {
    const tiers = s.vendor.fulfillment_tiers;
    assert.deepEqual(tiers.map((t) => t.id).sort(), [...VENDOR_TIERS].sort());
    const t1 = tiers.find((t) => t.id === 'oracle_integrated');
    assert.deepEqual([...t1.required_oracle_roles], ['vendor_fulfillment', 'delivery_confirmation']);
    const t2 = tiers.find((t) => t.id === 'proof_of_delivery');
    assert.ok(t2.countersigner_roles.includes('charity'));
  });

  it('cited modules exist in the repo', () => {
    const root = path.join(__dirname, '..', '..');
    walk(s, (v) => {
      if (typeof v === 'string') for (const f of v.match(/backend\/src\/[\w]+\.js/g) || []) assert.ok(fs.existsSync(path.join(root, f)), f);
    });
  });

  it('donor fees: 0% VeriChar fee, XRPL network fee only, yield is roadmap with honest risk limits', () => {
    assert.equal(s.donor.fees.verichar_fee_percent, 0);
    assert.equal(s.donor.fees.escrow_finish_fee_drops_standard_fulfillment, '350');
    const y = s.donor.programs.find((p) => p.id === 'yield_for_good');
    assert.equal(y.status, 'roadmap');
    const limits = y.honest_limits.join(' ');
    assert.match(limits, /track record/);
    assert.match(limits, /audit/);
    assert.match(limits, /No APY is promised/);
    assert.match(limits, /uncollateralized/);
    assert.equal(s.donor.programs.find((p) => p.id === 'from_dust_to_dreams').status, 'roadmap');
  });

  it('states every guardrail and every product door is still closed', () => {
    assert.equal(s.guardrails.mainnet_api, '404 network_unavailable');
    assert.equal(s.guardrails.product_doors, '403 compliance_closed');
    assert.deepEqual([...s.guardrails.product_doors_closed].sort(), Object.keys(CLOSED).sort());
    assert.match(s.guardrails.signing_seed_endpoints, /405/);
  });

  it('contains no fabricated statistics or personal data', () => {
    const text = JSON.stringify(s);
    assert.doesNotMatch(text, /@[a-z0-9-]+\.[a-z]/i);
    assert.doesNotMatch(text, /\b\d{2}-\d{7}\b/);
    assert.doesNotMatch(text, /\bAPY\b(?! is promised)/);
  });
});

describe('verification standards and enterprise schema API', () => {
  let server;
  let baseUrl;
  before(async () => {
    server = createApiServer({ tokenRecords: [], corsOrigins: ['https://verichar.net'] });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });
  after(async () => { await new Promise((resolve) => server.close(resolve)); });

  it('GET /v1/verification-standards serves the spec with CORS for the site', async () => {
    const response = await fetch(`${baseUrl}/v1/verification-standards`, { headers: { origin: 'https://verichar.net' } });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('access-control-allow-origin'), 'https://verichar.net');
    const body = await response.json();
    assert.deepEqual(body, JSON.parse(JSON.stringify(getVerificationStandards())));
  });

  it('GET /v1/enterprise/analytics-schema serves the schema with no metrics', async () => {
    const response = await fetch(`${baseUrl}/v1/enterprise/analytics-schema`);
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.live_metrics, null);
    assert.equal(body.giving_live, false);
  });

  it('both specs are read-only', async () => {
    for (const p of ['/v1/verification-standards', '/v1/enterprise/analytics-schema']) {
      for (const method of ['POST', 'PUT', 'DELETE']) {
        const response = await fetch(`${baseUrl}${p}`, { method, body: method === 'DELETE' ? undefined : '{}' });
        assert.equal(response.status, 405, `${method} ${p}`);
        assert.equal(response.headers.get('allow'), 'GET');
      }
    }
  });

  it('existing guardrails are untouched', async () => {
    const creds = await fetch(`${baseUrl}/v1/networks/testnet/credentials`, { method: 'POST', body: '{}' });
    assert.equal(creds.status, 405);
    for (const [p, action] of [['/v1/donations', 'acceptDonation'], ['/v1/receipts', 'issueTaxReceipt'],
      ['/v1/charities/abc/verify', 'markCharityVerified'], ['/v1/networks/testnet/transactions', 'submitLedgerTransaction']]) {
      const r = await fetch(`${baseUrl}${p}`, { method: 'POST', body: '{}' });
      assert.equal(r.status, 403, p);
      assert.deepEqual(await r.json(), { error: 'compliance_closed', action });
    }
    const mainnet = await fetch(`${baseUrl}/v1/networks/mainnet/vendor-verification/verify`, { method: 'POST', body: '{}' });
    assert.equal(mainnet.status, 404);
    assert.deepEqual(await mainnet.json(), { error: 'network_unavailable' });
  });
});
