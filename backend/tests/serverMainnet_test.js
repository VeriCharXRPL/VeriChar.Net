'use strict';

// M2: the server refuses to start on Mainnet unless every readiness gate is signed off.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { start, assertMainnetStartAllowed } = require('../src/server');

const READY = () => ({ ready_for_mainnet: true, blockers: [] });
const MAINNET_ENV = Object.freeze({
  NETWORK: 'mainnet',
  MAINNET_ENABLED: 'true',
  APPLICATION_DATA_KEY: '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6',
  VAULT_VERIFIER_PEPPER: '7b2e9c4a1d6f8035b2e4d6f8103a5c7e9b1d3f507284a6c8e0f123456789abcd',
  DATABASE_URL: 'postgres://verichar:pw@db.example.com:5432/verichar',
  TURNSTILE_SECRET_KEY: 'turnstile-secret',
  CARRIER_WEBHOOK_SECRET: 'carrier-webhook-secret',
  // Wave 5 pre-QA: Mainnet boot also requires a dedicated provider RPC.
  XRPL_MAINNET_DEDICATED_WSS_URL: 'wss://mainnet-rpc.example-provider.com/v1/placeholder',
});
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
    const env = { ...MAINNET_ENV };
    assert.equal(assertMainnetStartAllowed({ env, evaluate: READY }).enforced, true);
    assert.throws(() => assertMainnetStartAllowed({ env: { ...env, ACCOUNT_SECURITY_ENFORCED: 'false' }, evaluate: READY }), /ACCOUNT_SECURITY_ENFORCED/);
    assert.throws(() => assertMainnetStartAllowed({ env: { ...env, RATE_LIMIT_DISABLED: 'true' }, evaluate: READY }), /RATE_LIMIT_DISABLED/);
  });
  it('Wave 5: Mainnet boot fails closed unless the production environment is complete and safe (checked without touching process.env)', () => {
    const before = { ...process.env };
    const refuse = (patch, pattern) => assert.throws(() => assertMainnetStartAllowed({ env: { ...MAINNET_ENV, ...patch }, evaluate: READY }), (e) => {
      assert.match(e.message, /SECURITY: NETWORK=mainnet needs a complete, safe production environment/);
      assert.match(e.message, pattern);
      assert.match(e.message, /Refusing to start/);
      assert.ok(!e.message.includes('turnstile-secret') && !e.message.includes('carrier-webhook-secret') && !e.message.includes(MAINNET_ENV.APPLICATION_DATA_KEY) && !e.message.includes('pw@'));
      return true;
    });
    refuse({ APPLICATION_DATA_KEY: undefined }, /APPLICATION_DATA_KEY is not set/);
    refuse({ APPLICATION_DATA_KEY: 'abc' }, /APPLICATION_DATA_KEY must be 32 bytes/);
    refuse({ APPLICATION_DATA_KEY: '00'.repeat(32) }, /APPLICATION_DATA_KEY looks low-entropy/);
    refuse({ APPLICATION_DATA_KEY: 'ab'.repeat(32) }, /low-entropy/);
    refuse({ DATABASE_URL: undefined }, /DATABASE_URL is not set/);
    refuse({ DATABASE_URL: 'mysql://u:p@h/db' }, /DATABASE_URL must be a postgres/);
    refuse({ DATABASE_URL: 'postgres://u:p@h.example/db?sslmode=disable' }, /sslmode=disable/);
    for (const off of ['false', '0', 'off', 'no', 'disable', 'disabled']) refuse({ DATABASE_SSL: off }, /DATABASE_SSL must not disable/);
    refuse({ TURNSTILE_SECRET_KEY: '' }, /TURNSTILE_SECRET_KEY is not set/);
    refuse({ CARRIER_WEBHOOK_SECRET: undefined }, /CARRIER_WEBHOOK_SECRET is not set/);
    refuse({ APPLICATION_DATA_KEY: undefined, VAULT_VERIFIER_PEPPER: undefined, DATABASE_URL: undefined, TURNSTILE_SECRET_KEY: undefined, CARRIER_WEBHOOK_SECRET: undefined }, /APPLICATION_DATA_KEY is not set; VAULT_VERIFIER_PEPPER is not set; DATABASE_URL is not set; TURNSTILE_SECRET_KEY is not set; CARRIER_WEBHOOK_SECRET is not set/);
    assert.deepEqual({ ...process.env }, before, 'the check reads only the env it is given');
    // Still fail closed on the existing gates first: unsigned readiness is reported before environment problems.
    assert.throws(() => assertMainnetStartAllowed({ env: { NETWORK: 'mainnet', MAINNET_ENABLED: 'true' } }), /readiness gates are not signed off/);
    // Testnet needs none of it.
    assert.equal(assertMainnetStartAllowed({ env: { NETWORK: 'testnet', DATABASE_SSL: 'false' } }).enforced, false);
  });
  it('Wave 5: Goods Mainnet is ready on the 24 core gates alone, and the care-voucher door stays closed regardless', () => {
    const { MAINNET_GATES } = require('../src/mainnetReadiness');
    const { evaluateMainnetReadiness } = require('../src/mainnetReadiness');
    const { CLOSED } = require('../src/compliance');
    const coreSigned = MAINNET_GATES.map((g) => (g.scope === 'goods' ? { ...g, status: 'verified_testnet' } : g));
    const result = assertMainnetStartAllowed({ env: { ...MAINNET_ENV }, evaluate: () => evaluateMainnetReadiness({ gates: coreSigned }) });
    assert.deepEqual(result, { network: 'mainnet', ready: true, enforced: true });
    assert.equal(CLOSED.mainnet, false);
    assert.equal(CLOSED.careVouchers, false);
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

describe('Mainnet startup gate: dedicated RPC required (Wave 5 pre-QA)', () => {
  it('refuses a Mainnet start without a valid dedicated RPC, or when XRPL_WS_URL points elsewhere', () => {
    const refuse = (patch, pattern) => assert.throws(() => assertMainnetStartAllowed({ env: { ...MAINNET_ENV, ...patch }, evaluate: READY }), (e) => {
      assert.match(e.message, /SECURITY: NETWORK=mainnet needs a complete, safe production environment/);
      assert.match(e.message, pattern);
      assert.ok(!e.message.includes('example-provider'), 'never echoes the RPC host/URL');
      return true;
    });
    refuse({ XRPL_MAINNET_DEDICATED_WSS_URL: undefined }, /XRPL_MAINNET_DEDICATED_WSS_URL is not set/);
    refuse({ XRPL_MAINNET_DEDICATED_WSS_URL: 'ws://mainnet-rpc.example-provider.com' }, /XRPL_MAINNET_DEDICATED_WSS_URL must use wss:/);
    refuse({ XRPL_WS_URL: 'wss://xrplcluster.com' }, /XRPL_WS_URL must be wss:/);
    assert.equal(assertMainnetStartAllowed({ env: { ...MAINNET_ENV, XRPL_WS_URL: MAINNET_ENV.XRPL_MAINNET_DEDICATED_WSS_URL }, evaluate: READY }).enforced, true);
    // Testnet ignores the variable entirely.
    assert.equal(assertMainnetStartAllowed({ env: { NETWORK: 'testnet' } }).enforced, false);
  });
});
