import test from 'node:test';
import assert from 'node:assert/strict';
import { assertTestnetRuntimeConfig, loadRuntimeConfig, RuntimeConfigError, ENABLE_CARE_VOUCHERS, ENABLE_CLINICIAN_FLOW, ENABLE_DONOR_FLOW, SEED_STORAGE_ALLOWED } from '../src/config/runtimeConfig.ts';
import { GOOD_ENV } from './helpers.ts';

const code = (fn: () => unknown) => { try { fn(); } catch (e) { return (e as RuntimeConfigError).code; } return 'no_throw'; };

test('runtime: valid Testnet config loads, frozen, flags off', () => {
  const c = loadRuntimeConfig(GOOD_ENV);
  assert.equal(c.network, 'testnet');
  assert.equal(c.apiBaseUrl, 'https://api.verichar.net');
  assert.ok(Object.isFrozen(c));
  assert.deepEqual([ENABLE_DONOR_FLOW, ENABLE_CLINICIAN_FLOW, ENABLE_CARE_VOUCHERS, SEED_STORAGE_ALLOWED], [false, false, false, false]);
});
test('runtime: Mainnet network throws (fail-closed)', () => {
  for (const n of ['mainnet', 'MAINNET', '', undefined]) assert.equal(code(() => loadRuntimeConfig({ ...GOOD_ENV, EXPO_PUBLIC_NETWORK: n })), 'network_not_testnet');
});
test('runtime: any API URL other than https://api.verichar.net throws', () => {
  for (const u of ['http://api.verichar.net', 'https://api.verichar.net.evil.io', 'https://s1.ripple.com', 'wss://xrplcluster.com', undefined]) {
    assert.equal(code(() => loadRuntimeConfig({ ...GOOD_ENV, EXPO_PUBLIC_API_BASE_URL: u })), 'api_base_url_forbidden');
  }
});
test('runtime: local dev URL only in the development variant', () => {
  assert.doesNotThrow(() => loadRuntimeConfig({ ...GOOD_ENV, APP_VARIANT: 'development', EXPO_PUBLIC_API_BASE_URL: 'http://localhost:3000' }));
  assert.equal(code(() => loadRuntimeConfig({ ...GOOD_ENV, APP_VARIANT: 'preview', EXPO_PUBLIC_API_BASE_URL: 'http://localhost:3000' })), 'api_base_url_forbidden');
  assert.equal(code(() => loadRuntimeConfig({ ...GOOD_ENV, APP_VARIANT: 'production', EXPO_PUBLIC_API_BASE_URL: 'http://localhost:3000' })), 'api_base_url_forbidden');
});
test('runtime: donor / clinician / care-voucher flags and seed storage cannot be turned on', () => {
  for (const f of ['EXPO_PUBLIC_ENABLE_DONOR_FLOW', 'EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW', 'EXPO_PUBLIC_ENABLE_CARE_VOUCHERS']) {
    assert.equal(code(() => loadRuntimeConfig({ ...GOOD_ENV, [f]: 'true' })), 'feature_flag_forbidden');
  }
  const ok = loadRuntimeConfig(GOOD_ENV);
  assert.equal(code(() => assertTestnetRuntimeConfig({ ...ok, features: { ...ok.features, ENABLE_CARE_VOUCHERS: true } })), 'feature_flag_forbidden');
  assert.equal(code(() => assertTestnetRuntimeConfig({ ...ok, seedStorageAllowed: true })), 'seed_storage_forbidden');
});
test('runtime: direct XRPL node access and tampered configs are refused', () => {
  const ok = loadRuntimeConfig(GOOD_ENV);
  assert.equal(code(() => assertTestnetRuntimeConfig({ ...ok, xrplEndpoint: 'wss://s.altnet.rippletest.net:51233' })), 'direct_ledger_access_forbidden');
  assert.equal(code(() => assertTestnetRuntimeConfig({ ...ok, note: 'wss://xrplcluster.com' })), 'mainnet_endpoint_forbidden');
  assert.equal(code(() => assertTestnetRuntimeConfig(null)), 'config_missing');
  assert.equal(code(() => assertTestnetRuntimeConfig({ ...ok, network: 'mainnet' })), 'network_not_testnet');
});
