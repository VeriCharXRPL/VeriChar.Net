'use strict';

// M2: the server refuses to start on Mainnet unless every readiness gate is signed off.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { start, assertMainnetStartAllowed } = require('../src/server');

const READY = () => ({ ready_for_mainnet: true, blockers: [] });
const ROOT = path.join(__dirname, '..');

describe('Mainnet startup gate (M2)', () => {
  it('Testnet starts as before (no readiness requirement)', () => {
    assert.deepEqual(assertMainnetStartAllowed({ env: {} }), { network: 'testnet', ready: false, enforced: false });
    assert.equal(assertMainnetStartAllowed({ env: { NETWORK: 'testnet' } }).network, 'testnet');
  });
  it('NETWORK=mainnet without MAINNET_ENABLED is refused by config.js', () => {
    assert.throws(() => assertMainnetStartAllowed({ env: { NETWORK: 'mainnet' } }), /Mainnet is closed/);
  });
  it('NETWORK=mainnet with MAINNET_ENABLED but unsigned gates is refused (the real gates are pending today)', () => {
    assert.throws(() => assertMainnetStartAllowed({ env: { NETWORK: 'mainnet', MAINNET_ENABLED: 'true' } }), /readiness gates are not signed off/);
    assert.throws(() => assertMainnetStartAllowed({ env: { NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }, evaluate: () => { throw new Error('x'); } }), /readiness check failed/);
  });
  it('even when ready, Mainnet requires account security and rate limiting', () => {
    const env = { NETWORK: 'mainnet', MAINNET_ENABLED: 'true' };
    assert.equal(assertMainnetStartAllowed({ env, evaluate: READY }).enforced, true);
    assert.throws(() => assertMainnetStartAllowed({ env: { ...env, ACCOUNT_SECURITY_ENFORCED: 'false' }, evaluate: READY }), /ACCOUNT_SECURITY_ENFORCED/);
    assert.throws(() => assertMainnetStartAllowed({ env: { ...env, RATE_LIMIT_DISABLED: 'true' }, evaluate: READY }), /RATE_LIMIT_DISABLED/);
  });
  it('start() fails before migrating or listening', async () => {
    let migrated = false; let created = false;
    await assert.rejects(start({ env: { NETWORK: 'mainnet', MAINNET_ENABLED: 'true', DATABASE_URL: 'postgres://x' }, migrate: async () => { migrated = true; }, createServer: () => { created = true; }, log: () => {} }), /not signed off/);
    assert.equal(migrated, false);
    assert.equal(created, false);
  });
  it('no stale "Testnet only" claims in code that now follows the active network', () => {
    assert.doesNotMatch(fs.readFileSync(path.join(ROOT, 'src', 'releaseEngine.js'), 'utf8'), /refuses any non-Testnet endpoint/);
    assert.doesNotMatch(fs.readFileSync(path.join(ROOT, 'src', 'client.js'), 'utf8'), /configured testnet/);
  });
});
