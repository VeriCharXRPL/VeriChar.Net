import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertCompanionRoute, ScopeError } from '../src/security/scopeGuard.ts';
import { parseXamanReturn } from '../src/auth/xaman.ts';
import { workspaceRouteFor } from '../src/state/identity.ts';

const id = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
const code = (fn: () => void) => { try { fn(); return 'no_throw'; } catch (e) { return e instanceof ScopeError ? e.code : 'other'; } };

test('donor: gift routes are allowed only for the donor role', () => {
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'GET', '/v1/donor/needs'));
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'POST', `/v1/donor/needs/${id}/gifts`));
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'POST', `/v1/donor/gifts/${id}/finish`));
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'GET', '/v1/donor/gifts'));
  for (const role of ['charity', 'vendor'] as const) {
    assert.equal(code(() => assertCompanionRoute(role, 'GET', '/v1/donor/needs')), 'route_forbidden');
    assert.equal(code(() => assertCompanionRoute(role, 'POST', `/v1/donor/needs/${id}/gifts`)), 'route_forbidden');
  }
  assert.equal(code(() => assertCompanionRoute('donor', 'GET', '/v1/charity/needs')), 'route_not_allowlisted');
  assert.equal(code(() => assertCompanionRoute('donor', 'POST', `/v1/donor/gifts/${id}/rollover`)), 'route_not_allowlisted');
});

test('donor: gift return kind parses, and donor home is the needs screen', () => {
  assert.deepEqual(parseXamanReturn(`verichar://xaman/return?k=gift&r=${id}`), { kind: 'gift', requestId: id });
  assert.equal(workspaceRouteFor('donor'), 'donor-needs');
});

test('donor screens ask for no camera or location, and do not mention wallet', () => {
  const src = readFileSync(join(import.meta.dirname, '..', 'src', 'screens', 'donor', 'DonorHome.tsx'), 'utf8');
  assert.doesNotMatch(src, /expo-camera|expo-location|ImagePicker|getCurrentPositionAsync/);
  assert.doesNotMatch(src, /\bwallet\b/i);
  assert.match(src, /AmountText/);
});
