'use strict';

/**
 * Testnet-only sandbox EIN 99-0000001 (reviewer demos). Verifies:
 *  1. On Testnet the sandbox EIN passes the 4 automatic registry checks, even with no datasets,
 *     with the Testnet-only label, while wallet proof and the 6 manual checks are still required.
 *  2. On Testnet other EINs (99-0000002) get no sandbox treatment.
 *  3. On Mainnet (and undefined / other networks) the sandbox EIN gets zero sandbox treatment.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const {
  TESTNET_SANDBOX_EIN, TESTNET_SANDBOX_NOTE, isTestnetSandboxEin, sandboxScreeningDetails,
} = require('../src/testnetSandboxEin');
const { evaluateChecklist, MANUAL_KEYS } = require('../src/reviewerChecklist');
const { screenCharity } = require('../src/charityRescreen');
const { registriesFromLookups } = require('../src/publicRegistryCheck');

const NOW = Date.parse('2026-12-17T22:00:00Z');
const ACCOUNT = 'rUSNJWe8ezj5tQ4oQG2vcuwTZaWgMgpnrW';
const REGISTRY_KEYS = ['eo_bmf', 'pub78', 'auto_revocation', 'ofac'];

// A screening recorded while no IRS/OFAC dataset is loaded (fails closed).
const unloadedScreening = {
  createdAt: new Date(NOW - 1000).toISOString(),
  reviewerId: 'reviewer-1',
  reasons: ['dataset_missing:eoBmf', 'dataset_missing:pub78'],
  datasetProblems: ['dataset_missing:eoBmf', 'dataset_missing:pub78'],
  checks: {},
  eligible: false,
};
const allManual = Object.fromEntries(MANUAL_KEYS.map((k) => [k, {
  result: 'pass', evidenceUrl: 'https://www.example.gov/record', reviewerId: 'reviewer-1', createdAt: new Date(NOW - 500).toISOString(),
}]));
const walletProof = { at: new Date(NOW - 2000).toISOString(), account: ACCOUNT };

function evaluate(extra) {
  return evaluateChecklist({
    screening: unloadedScreening, walletProof, applicationAccount: ACCOUNT, manualChecks: allManual, nowMs: NOW, ...extra,
  });
}
const item = (c, key) => c.items.find((i) => i.key === key);
const emptyLookup = { async forEin() { return { registries: registriesFromLookups({}), eoBmfRecord: null }; } };

describe('Testnet sandbox EIN helper', () => {
  it('matches only 99-0000001 and only when the network is exactly testnet', () => {
    assert.equal(TESTNET_SANDBOX_EIN, '990000001');
    assert.equal(isTestnetSandboxEin('990000001', 'testnet'), true);
    assert.equal(isTestnetSandboxEin('99-0000001', 'testnet'), true);
    assert.equal(isTestnetSandboxEin('99-0000002', 'testnet'), false);
    assert.equal(isTestnetSandboxEin('123456789', 'testnet'), false);
    for (const network of ['mainnet', undefined, null, '', 'TESTNET', 'devnet', 'Testnet']) {
      assert.equal(isTestnetSandboxEin('990000001', network), false, String(network));
    }
    for (const ein of [null, undefined, 990000001, '99000000', '9900000011', '99000000a']) {
      assert.equal(isTestnetSandboxEin(ein, 'testnet'), false, String(ein));
    }
  });
});

describe('checklist evaluator with the Testnet sandbox EIN', () => {
  it('testnet + 99-0000001: 4 registry checks pass with the sandbox label even when datasets are not loaded', () => {
    const c = evaluate({ ein: '99-0000001', network: 'testnet' });
    for (const key of REGISTRY_KEYS) {
      assert.equal(item(c, key).status, 'complete', key);
      assert.equal(item(c, key).detail, 'testnet_sandbox', key);
      assert.equal(item(c, key).sandboxNote, TESTNET_SANDBOX_NOTE, key);
    }
    assert.match(TESTNET_SANDBOX_NOTE, /Testnet-only sandbox EIN 99-0000001 \(disabled on Mainnet\)/);
    assert.equal(c.complete, true);
  });

  it('testnet + 99-0000001: wallet proof and the 6 manual checks are still required before Verify', () => {
    const noWallet = evaluate({ ein: '990000001', network: 'testnet', walletProof: null });
    assert.equal(noWallet.complete, false);
    assert.deepEqual(noWallet.missing, ['wallet']);
    const noManual = evaluate({ ein: '990000001', network: 'testnet', manualChecks: {} });
    assert.equal(noManual.complete, false);
    assert.deepEqual(noManual.missing.slice().sort(), MANUAL_KEYS.slice().sort());
    assert.equal(MANUAL_KEYS.length, 6);
    const wrongWallet = evaluate({ ein: '990000001', network: 'testnet', walletProof: { ...walletProof, account: 'raUWnoxnqAvWWnAPsp32ibCvaPsDc2Vk5q' } });
    assert.equal(wrongWallet.complete, false);
    assert.ok(wrongWallet.missing.includes('wallet'));
  });

  it('testnet + 99-0000002: no sandbox treatment', () => {
    const c = evaluate({ ein: '99-0000002', network: 'testnet' });
    for (const key of REGISTRY_KEYS) assert.notEqual(item(c, key).status, 'complete', key);
    assert.equal(c.screeningState, 'datasets_not_loaded');
    assert.equal(c.complete, false);
  });

  it('mainnet / undefined network + 99-0000001: strictly fail-closed, Verify stays blocked', () => {
    for (const network of ['mainnet', undefined]) {
      const c = evaluate({ ein: '99-0000001', network });
      for (const key of REGISTRY_KEYS) {
        assert.notEqual(item(c, key).status, 'complete', key + ' ' + network);
        assert.equal(item(c, key).sandboxNote, undefined);
      }
      assert.equal(c.complete, false);
      for (const key of REGISTRY_KEYS) assert.ok(c.missing.includes(key), key);
    }
    // No screening at all on Mainnet: still incomplete.
    const none = evaluate({ ein: '99-0000001', network: 'mainnet', screening: null });
    assert.equal(none.complete, false);
  });
});

describe('automatic registry screen with the Testnet sandbox EIN', () => {
  const pd = (taxId) => ({ taxId, organizationName: 'VeriChar Testnet Demo Charity', xrplAccount: ACCOUNT });

  it('testnet + 99-0000001: eligible, no dataset problems, labeled sandbox', async () => {
    const { details, eoBmfRecord } = await screenCharity({ privateData: pd('990000001'), lookup: emptyLookup, network: 'testnet' });
    assert.equal(eoBmfRecord, null);
    assert.equal(details.eligible, true);
    assert.deepEqual(details.reasons, []);
    assert.deepEqual(details.datasetProblems, []);
    assert.equal(details.sandbox, true);
    assert.equal(details.sandboxNote, TESTNET_SANDBOX_NOTE);
    assert.deepEqual(details, sandboxScreeningDetails());
  });

  it('testnet + 99-0000002: normal screen, fails closed without datasets', async () => {
    const { details } = await screenCharity({ privateData: pd('990000002'), lookup: emptyLookup, network: 'testnet' });
    assert.equal(details.eligible, false);
    assert.equal(details.sandbox, undefined);
    assert.ok(details.datasetProblems.length > 0);
  });

  it('mainnet / undefined + 99-0000001: normal screen, fails closed without datasets', async () => {
    for (const network of ['mainnet', undefined]) {
      const { details } = await screenCharity({ privateData: pd('990000001'), lookup: emptyLookup, network });
      assert.equal(details.eligible, false, String(network));
      assert.equal(details.sandbox, undefined);
      assert.ok(details.datasetProblems.length > 0);
    }
  });
});

describe('reviewer API end to end (child process per network)', () => {
  function runChild(network) {
    const env = { ...process.env, SANDBOX_CHILD_NETWORK: network };
    if (network === 'mainnet') env.MAINNET_ENABLED = 'true';
    const r = spawnSync(process.execPath, [path.join(__dirname, 'helpers', 'testnetSandboxEinChild.js')], { env, encoding: 'utf8', timeout: 120000 });
    const line = (r.stdout || '').split('\n').find((l) => l.startsWith('RESULT '));
    assert.ok(line, 'child produced no result: ' + (r.stderr || '').slice(-2000));
    return JSON.parse(line.slice(7));
  }

  it('testnet: 99-0000001 verifies after wallet proof + 6 manual checks; 99-0000002 stays blocked', () => {
    const r = runChild('testnet');
    assert.equal(r.network, 'testnet');
    assert.equal(r.sandbox.screen.sandbox, true);
    assert.equal(r.sandbox.screen.sandboxNote, TESTNET_SANDBOX_NOTE);
    assert.deepEqual(r.sandbox.registryStatuses, ['complete', 'complete', 'complete', 'complete']);
    assert.equal(r.sandbox.verifyBeforeManual.status, 409);
    assert.equal(r.sandbox.verifyBeforeManual.error, 'verification_checklist_incomplete');
    assert.equal(r.sandbox.verify.status, 200);
    assert.equal(r.sandbox.sessionRegistryStatus, 'testnet_sandbox');
    assert.equal(r.other.screen.sandbox, undefined);
    assert.equal(r.other.verify.status, 409);
    assert.equal(r.other.verify.error, 'verification_checklist_incomplete');
  });

  it('mainnet: 99-0000001 gets no sandbox treatment and Verify stays blocked', () => {
    const r = runChild('mainnet');
    assert.equal(r.network, 'mainnet');
    assert.equal(r.sandbox.screen.sandbox, undefined);
    assert.ok(r.sandbox.registryStatuses.every((s) => s !== 'complete'));
    assert.equal(r.sandbox.verify.status, 409);
    assert.equal(r.sandbox.verify.error, 'verification_checklist_incomplete');
    assert.notEqual(r.sandbox.sessionRegistryStatus, 'testnet_sandbox');
  });
});
