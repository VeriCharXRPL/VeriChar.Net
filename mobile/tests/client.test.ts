import test from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, authFor, createApiClient, NetworkRefusedError, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { assertSafeXamanSignUrl, isSafeXamanSignUrl, parseXamanReturn } from '../src/auth/xaman.ts';
import { FAKE_SEED, GOOD_ENV, LOCATION, TOKEN, UUID_A } from './helpers.ts';
import type { CompanionRole } from '../src/security/scopeGuard.ts';

const ADDR = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const PORTAL = 'vcs_' + 'fedcba9876543210'.repeat(4);
const COND = 'A0258020' + 'B'.repeat(64) + '810120';
type Call = { url: string; init: Parameters<FetchLike>[1] };
function make(role: CompanionRole | null, reply: { status?: number; body?: unknown } = {}, tokens: { account?: string | null; portal?: string | null } = {}) {
  const calls: Call[] = [];
  const fetchImpl: FetchLike = async (url, init) => { calls.push({ url, init }); return { status: reply.status ?? 200, text: async () => JSON.stringify(reply.body ?? { network: 'testnet' }) }; };
  const client = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => (tokens.account === undefined ? TOKEN : tokens.account), getPortalToken: () => (tokens.portal === undefined ? PORTAL : tokens.portal), getRole: () => role });
  return { client, calls };
}
const body = (c: Call) => JSON.parse(c.init.body!);

test('client: refuses to be built on a non-Testnet / wrong-origin config', () => {
  assert.throws(() => createApiClient({ config: { ...loadRuntimeConfig(GOOD_ENV), network: 'mainnet' } as never, getAccountToken: () => null, getPortalToken: () => null, getRole: () => null }));
  assert.throws(() => createApiClient({ config: { ...loadRuntimeConfig(GOOD_ENV), apiBaseUrl: 'https://example.com' } as never, getAccountToken: () => null, getPortalToken: () => null, getRole: () => null }));
});
test('client: dual headers: account Bearer vcas; charity Bearer vcs; decision/finish/charity-half carry BOTH', async () => {
  const a = make('charity');
  await a.client.getSecurity();
  assert.equal(a.calls[0]!.init.headers.authorization, 'Bearer ' + TOKEN);
  assert.equal(a.calls[0]!.init.headers['x-verichar-account-session'], undefined);
  await a.client.listCharityDeliveries();
  assert.equal(a.calls[1]!.init.headers.authorization, 'Bearer ' + PORTAL);
  assert.equal(a.calls[1]!.init.headers['x-verichar-account-session'], undefined);
  await a.client.decideDelivery(UUID_A, { decision: 'dispute', reason: 'damaged' });
  await a.client.finishCharitySignature(UUID_A, 'f'.repeat(64));
  await a.client.postCharityHalf(COND, { v: 3, ciphertext: 'ab' });
  for (const c of a.calls.slice(2)) {
    assert.equal(c.init.headers.authorization, 'Bearer ' + PORTAL);
    assert.equal(c.init.headers['x-verichar-account-session'], TOKEN);
    assert.equal(c.init.redirect, 'error'); assert.equal(c.init.credentials, 'omit');
  }
});
test('client: vendor queue and signature finish are public (no session header at all)', async () => {
  const v = make('vendor', { status: 201, body: { network: 'testnet', requestId: UUID_A, requestSecret: 'a'.repeat(64), xaman: null, expiresAt: 'x' } }, { account: null, portal: null });
  await v.client.releaseQueue('rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh');
  await v.client.finishVendorSignature(UUID_A, 'a'.repeat(64));
  for (const c of v.calls) { assert.equal(c.init.headers.authorization, undefined); assert.equal(c.init.headers['x-verichar-account-session'], undefined); }
  assert.equal(v.calls[0]!.url, 'https://api.verichar.net/v1/custody/release-queue?vendor=rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh');
});
test('client: a vendor proof start carries the account session (single-use step-up), never a Bearer', async () => {
  const proof = { evidence: [{ kind: 'invoice' as const, sha256: 'a'.repeat(64) }, { kind: 'photo' as const, sha256: 'b'.repeat(64) }], deliveredAt: '2026-12-12T20:00:00Z', location: LOCATION as never };
  const v = make('vendor', { status: 201, body: { network: 'testnet', requestId: UUID_A, requestSecret: 'a'.repeat(64), xaman: null, expiresAt: 'x' } });
  await v.client.submitProof(UUID_A, proof);
  assert.equal(v.calls[0]!.init.headers['x-verichar-account-session'], TOKEN);
  assert.equal(v.calls[0]!.init.headers.authorization, undefined);
  // Fail closed on the phone too: no account session, no request.
  const none = make('vendor', { status: 201 }, { account: null, portal: null });
  await assert.rejects(() => none.client.submitProof(UUID_A, proof), (e: unknown) => e instanceof ApiError && e.status === 401 && e.code === 'account_session_required');
  assert.equal(none.calls.length, 0);
});
test('client: every Xaman start sends client:"mobile" and never a URL', async () => {
  const c = make('charity', { status: 201, body: { network: 'testnet', challengeId: UUID_A } }, { account: null, portal: null });
  await c.client.charityXamanStart('123456789');
  await c.client.signInChallenge('charity', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh');
  assert.deepEqual(body(c.calls[0]!), { ein: '123456789', client: 'mobile' });
  assert.deepEqual(body(c.calls[1]!), { role: 'charity', address: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', via: 'xaman', client: 'mobile' });
  const p = make('charity'); await p.client.decideDelivery(UUID_A, { decision: 'confirm', location: LOCATION as never });
  assert.equal(body(p.calls[0]!).client, 'mobile');
  for (const x of [...c.calls, ...p.calls]) assert.ok(!/return_?url|https?:\/\//i.test(x.init.body ?? ''));
  await assert.rejects(() => c.client.signInChallenge('clinician' as never, 'rX'), { code: 'role_not_supported' });
});
test('client: missing or malformed sessions are refused before the network', async () => {
  const a = make('charity', {}, { portal: null });
  await assert.rejects(() => a.client.listCharityDeliveries(), { code: 'portal_session_required' });
  const b = make('charity', {}, { account: 'vcas_bad' });
  await assert.rejects(() => b.client.decideDelivery(UUID_A, { decision: 'dispute', reason: 'damaged' }), { code: 'account_session_required' });
  assert.equal(a.calls.length + b.calls.length, 0);
});
test('client: role scope enforced (vendor cannot call charity routes; no role = refused)', async () => {
  const v = make('vendor');
  await assert.rejects(() => v.client.listCharityDeliveries(), { code: 'route_not_allowlisted' });
  await assert.rejects(() => make(null).client.getSecurity(), { code: 'role_not_supported' });
  assert.equal(v.calls.length, 0);
});
test('client: outbound guard blocks seeds and raw bytes before the network', async () => {
  const a = make('vendor');
  await assert.rejects(() => a.client.verifySecondFactor('totp', FAKE_SEED), { code: 'wallet_seed_detected' });
  await assert.rejects(() => a.client.submitProof(UUID_A, { evidence: [{ kind: 'photo', sha256: new Uint8Array(3) } as never], deliveredAt: '2026-12-12T20:00:00Z', location: LOCATION as never }), { code: 'raw_bytes_forbidden' });
  assert.equal(a.calls.length, 0);
});
test('client: Mainnet responses are refused; errors map with step_up_required', async () => {
  await assert.rejects(() => make('charity', { body: { network: 'mainnet' } }).client.getSecurity(), NetworkRefusedError);
  const a = make('charity', { status: 403, body: { error: 'step_up_required' } });
  await assert.rejects(() => a.client.decideDelivery(UUID_A, { decision: 'confirm', location: LOCATION as never }), (e: unknown) => e instanceof ApiError && e.isStepUpRequired);
});
test('client: finish routes report 202 pending without throwing', async () => {
  const a = make('vendor', { status: 202, body: { state: 'pending' } });
  assert.deepEqual(await a.client.finishVendorSignature(UUID_A, 'a'.repeat(64)), { pending: true });
  const b = make('charity', { status: 202, body: { status: 'pending' } }, { account: null, portal: null });
  assert.deepEqual(await b.client.charityXamanFinalize(UUID_A, 'a'.repeat(64)), { pending: true });
});
test('authFor: the header model per route', () => {
  assert.equal(authFor('POST', '/v1/charity/xaman/start'), 'none');
  assert.equal(authFor('POST', '/v1/account/signin/finish'), 'none');
  assert.equal(authFor('GET', '/v1/account/vault'), 'account');
  assert.equal(authFor('GET', '/v1/charity/deliveries'), 'portal');
  assert.equal(authFor('POST', `/v1/custody/release-kits/${COND}/charity-half`), 'portal+account');
  assert.equal(authFor('GET', `/v1/custody/release-kits/${COND}`), 'none');
  assert.equal(authFor('POST', `/v1/deliveries/escrows/${UUID_A}/proofs`), 'account-session');
  assert.equal(authFor('POST', `/v1/deliveries/signatures/${UUID_A}/finish`), 'none');
});
test('client: M0 device-token stubs hit the spec routes (direct APNs / FCM only)', async () => {
  const a = make('vendor', { status: 200, body: { devices: [] } });
  await a.client.listDevices();
  await a.client.registerDevice({ deviceInstallId: UUID_A, platform: 'ios', provider: 'apns', pushToken: 'a'.repeat(64), appVersion: '0.1.0' });
  await a.client.revokeDevice(UUID_A);
  assert.deepEqual(a.calls.map((c) => c.init.method + ' ' + c.url.replace('https://api.verichar.net', '')), ['GET /v1/mobile/devices', 'POST /v1/mobile/devices', 'DELETE /v1/mobile/devices/' + UUID_A]);
});
test('xaman: only xumm.app / xaman.app sign links are ever opened', () => {
  assert.ok(isSafeXamanSignUrl('https://xumm.app/sign/3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d'));
  assert.ok(isSafeXamanSignUrl('https://xaman.app/sign/3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d'));
  for (const u of ['https://evil.example/sign/3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', 'https://xumm.app.evil.io/sign/3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', 'javascript:alert(1)', 'http://xumm.app/sign/3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', undefined]) {
    assert.throws(() => assertSafeXamanSignUrl(u), /xaman_sign_url_refused/);
  }
});
test('xaman: return links parse strictly (spec T-8 hostile links)', () => {
  assert.deepEqual(parseXamanReturn('verichar://xaman/return?k=proof&r=' + UUID_A), { kind: 'proof', requestId: UUID_A });
  for (const u of ['verichar://xaman/return?k=evil&r=' + UUID_A, 'verichar://xaman/return?k=proof&r=x', 'verichar://xaman/return?k=proof&r=' + UUID_A + '&x=1', 'verichar://xaman/return', 'verichar://other?k=proof&r=' + UUID_A, 'verichar://xaman/return?k=proof&r=' + 'a'.repeat(2048), 'https://xaman/return?k=proof&r=' + UUID_A, undefined]) assert.equal(parseXamanReturn(u), null);
});

test('client: VeriPro variant sends client veripro-mobile on account sign-in and wallet link; default stays mobile', async () => {
  const reply = { status: 201, body: { challengeId: UUID_A, requestSecret: 'a'.repeat(64), xaman: { signUrl: 'https://xaman.app/sign/' + UUID_A }, expiresAt: 'x' } };
  const calls: Call[] = [];
  const fetchImpl: FetchLike = async (url, init) => { calls.push({ url, init }); return { status: reply.status, text: async () => JSON.stringify(reply.body) }; };
  const pro = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'vendor', xamanClient: 'veripro-mobile' });
  await pro.signInChallenge('vendor', ADDR);
  await pro.linkChallenge(ADDR);
  assert.equal(body(calls[0]!).client, 'veripro-mobile');
  assert.equal(body(calls[1]!).client, 'veripro-mobile');
  const base = make('vendor', reply);
  await base.client.signInChallenge('vendor', ADDR);
  await base.client.linkChallenge(ADDR);
  assert.equal(body(base.calls[0]!).client, 'mobile');
  assert.equal(body(base.calls[1]!).client, 'mobile');
});

test('client: donor gift records send the signed-in account session', async () => {
  const d = make('donor');
  await d.client.donorGiftRecords(ADDR);
  assert.equal(d.calls[0]!.init.headers.authorization, 'Bearer ' + TOKEN);
  assert.equal(authFor('GET', '/v1/donor/gifts/records.csv'), 'account');
  await d.client.donorGifts(ADDR);
  assert.equal(d.calls[1]!.init.headers.authorization, undefined);
  const none = make('donor', {}, { account: null });
  await assert.rejects(() => none.client.donorGiftRecords(ADDR), (e: unknown) => e instanceof ApiError && e.status === 401);
  assert.equal(none.calls.length, 0);
});
