import test from 'node:test';
import assert from 'node:assert/strict';
import { buildConfig, validateBuildEnv } from '../app.config.ts';
import { GOOD_ENV } from './helpers.ts';

test('build config: accepts Testnet + production API URL', () => {
  const v = validateBuildEnv(GOOD_ENV);
  assert.equal(v.network, 'testnet');
  assert.equal(v.localDevUrl, false);
});
test('build config: Mainnet / missing / odd network throws', () => {
  for (const n of ['mainnet', 'Testnet', 'devnet', '', undefined]) assert.throws(() => validateBuildEnv({ ...GOOD_ENV, EXPO_PUBLIC_NETWORK: n }), /testnet/);
});
test('build config: only https://api.verichar.net is accepted for preview/production', () => {
  for (const u of ['http://api.verichar.net', 'https://api.verichar.net/', 'https://evil.example', 'https://verichar.net', 'http://localhost:3000', undefined]) {
    assert.throws(() => validateBuildEnv({ ...GOOD_ENV, EXPO_PUBLIC_API_BASE_URL: u }), /API_BASE_URL/);
  }
});
test('build config: allowlisted local URL works ONLY in development', () => {
  const dev = validateBuildEnv({ ...GOOD_ENV, APP_VARIANT: 'development', EXPO_PUBLIC_API_BASE_URL: 'http://localhost:3000' });
  assert.equal(dev.localDevUrl, true);
  assert.throws(() => validateBuildEnv({ ...GOOD_ENV, APP_VARIANT: 'development', EXPO_PUBLIC_API_BASE_URL: 'http://localhost:9999' }), /API_BASE_URL/);
});
test('build config: production is blocked until store release is approved, and still Testnet', () => {
  assert.throws(() => validateBuildEnv({ ...GOOD_ENV, APP_VARIANT: 'production' }), /blocked/);
  assert.throws(() => validateBuildEnv({ ...GOOD_ENV, APP_VARIANT: 'production', VERICHAR_STORE_RELEASE_APPROVED: 'false' }), /blocked/);
  assert.throws(() => validateBuildEnv({ ...GOOD_ENV, APP_VARIANT: 'production', VERICHAR_STORE_RELEASE_APPROVED: 'true', EXPO_PUBLIC_NETWORK: 'mainnet' }), /testnet/);
  assert.equal(validateBuildEnv({ ...GOOD_ENV, APP_VARIANT: 'production', VERICHAR_STORE_RELEASE_APPROVED: 'true' }).variant, 'production');
});
test('build config: donor / clinician / care-voucher flags cannot be enabled', () => {
  for (const f of ['EXPO_PUBLIC_ENABLE_DONOR_FLOW', 'EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW', 'EXPO_PUBLIC_ENABLE_CARE_VOUCHERS']) {
    assert.throws(() => validateBuildEnv({ ...GOOD_ENV, [f]: 'true' }), /cannot be enabled/);
  }
});
test('build config: ATS and cleartext are locked down', () => {
  const c = buildConfig(GOOD_ENV);
  assert.equal(c.ios?.infoPlist?.NSAppTransportSecurity?.NSAllowsArbitraryLoads, false);
  assert.equal(c.ios?.infoPlist?.NSAppTransportSecurity?.NSAllowsLocalNetworking, undefined);
  const bp = (c.plugins as unknown[][]).find((p) => Array.isArray(p) && p[0] === 'expo-build-properties')!;
  assert.equal((bp[1] as { android: { usesCleartextTraffic: boolean } }).android.usesCleartextTraffic, false);
  assert.equal(c.android?.allowBackup, false);
  assert.equal(c.scheme, 'verichar');
  assert.deepEqual(c.extra, { network: 'testnet', apiBaseUrl: 'https://api.verichar.net', variant: 'preview', eas: { projectId: 'abe95d1e-854c-486a-82c9-c644d34b9784' } });
  assert.equal(c.android?.adaptiveIcon?.backgroundColor, '#FFFFFF');
});
test('build config: bundle ids are variant-suffixed; camera + foreground location only, no background / mic / gallery', () => {
  assert.equal(buildConfig(GOOD_ENV).ios?.bundleIdentifier, 'net.verichar.companion.preview');
  assert.deepEqual(buildConfig(GOOD_ENV).android?.permissions, ['android.permission.USE_BIOMETRIC', 'android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.ACCESS_COARSE_LOCATION']);
  assert.ok(buildConfig(GOOD_ENV).android?.blockedPermissions?.includes('android.permission.ACCESS_BACKGROUND_LOCATION'));
  const loc = (buildConfig(GOOD_ENV).plugins as unknown[]).find((p) => Array.isArray(p) && p[0] === 'expo-location') as [string, Record<string, unknown>];
  assert.equal(loc[1].isAndroidBackgroundLocationEnabled, false); assert.equal(loc[1].isIosBackgroundLocationEnabled, false);
  const pick = (buildConfig(GOOD_ENV).plugins as unknown[]).find((p) => Array.isArray(p) && p[0] === 'expo-image-picker') as [string, Record<string, unknown>];
  assert.equal(pick[1].photosPermission, false); assert.equal(pick[1].microphonePermission, false);
  assert.equal(buildConfig(GOOD_ENV).scheme, 'verichar');
});
