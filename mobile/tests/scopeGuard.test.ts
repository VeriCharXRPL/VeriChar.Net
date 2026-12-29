import test from 'node:test';
import assert from 'node:assert/strict';
import { assertCompanionRole, assertCompanionRoute, assertSignInBodyRole, isCompanionRole, normalizePath, ScopeError } from '../src/security/scopeGuard.ts';
import { HASH_A, UUID_A } from './helpers.ts';

const code = (fn: () => unknown) => { try { fn(); } catch (e) { return (e as ScopeError).code; } return 'no_throw'; };

test('roles: charity, vendor, and donor', () => {
  assert.ok(isCompanionRole('charity') && isCompanionRole('vendor'));
  for (const r of ['clinician', 'enterprise', 'admin', '', null, undefined, 'Charity']) assert.equal(code(() => assertCompanionRole(r)), 'role_not_supported', String(r));
  assert.equal(code(() => assertSignInBodyRole({ role: 'clinician' })), 'role_not_supported');
  assert.doesNotThrow(() => assertSignInBodyRole({ role: 'vendor' }));
});
test('routes: charity allowlist', () => {
  for (const [m, p] of [['GET', '/v1/charity/deliveries'], ['POST', `/v1/charity/deliveries/${UUID_A}/decision`], ['POST', `/v1/custody/release-kits/A0258020${'B'.repeat(64)}810120/charity-half`], ['POST', '/v1/charity/xaman/start'], ['GET', '/v1/account/security'], ['POST', '/v1/mobile/devices'], ['DELETE', `/v1/mobile/devices/${UUID_A}`]] as const) {
    assert.doesNotThrow(() => assertCompanionRoute('charity', m, p), p);
  }
});
test('routes: vendor allowlist, and roles cannot cross over', () => {
  assert.doesNotThrow(() => assertCompanionRoute('vendor', 'POST', `/v1/deliveries/escrows/${UUID_A}/proofs`));
  assert.doesNotThrow(() => assertCompanionRoute('vendor', 'GET', '/v1/vendor/shipments?x=1'));
  assert.equal(code(() => assertCompanionRoute('vendor', 'POST', `/v1/charity/deliveries/${UUID_A}/decision`)), 'route_not_allowlisted');
  assert.equal(code(() => assertCompanionRoute('charity', 'POST', `/v1/deliveries/escrows/${UUID_A}/proofs`)), 'route_not_allowlisted');
});
test('routes: care-voucher, clinician, donor, enterprise and money-moving paths are denied for every role', () => {
  for (const role of ['charity', 'vendor'] as const) {
    for (const p of ['/v1/care/vouchers', '/v1/care', '/v1/clinician/redeem', '/v1/clinician', '/v1/donor/gifts', '/v1/donors/x', '/v1/enterprise/portal', '/v1/admin/x', '/v1/donations', '/v1/escrows', '/v1/vouchers/1', '/v1/wallets/x']) {
      assert.equal(code(() => assertCompanionRoute(role, 'GET', p)), 'route_forbidden', p);
    }
  }
});
test('routes: clinician and enterprise sessions are refused outright; donor can read its own account', () => {
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'GET', '/v1/account/security'));
  for (const role of ['clinician', 'enterprise']) assert.equal(code(() => assertCompanionRoute(role, 'GET', '/v1/account/security')), 'role_not_supported');
});
test('routes: wrong method, unknown path, traversal and encoded tricks fail closed', () => {
  assert.equal(code(() => assertCompanionRoute('charity', 'DELETE', '/v1/charity/deliveries')), 'route_not_allowlisted');
  assert.equal(code(() => assertCompanionRoute('charity', 'GET', '/v1/unknown')), 'route_not_allowlisted');
  for (const p of ['/v1/charity/../care/x', '/v1//care', '/v1/%2e%2e/care', 'v1/charity/deliveries', '/v1/care\\x']) assert.equal(code(() => assertCompanionRoute('charity', 'GET', p)), 'path_invalid', p);
  assert.equal(normalizePath('/v1/charity/deliveries/?a=b#c'), '/v1/charity/deliveries');
});

test('routes: release-kit paths take the 78-hex condition only (donorApi.js), not a bare 64-hex hash', () => {
  assert.throws(() => assertCompanionRoute('charity', 'POST', `/v1/custody/release-kits/${HASH_A}/charity-half`), { code: 'route_not_allowlisted' });
});
