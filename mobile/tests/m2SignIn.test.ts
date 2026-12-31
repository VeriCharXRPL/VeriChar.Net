/**
 * M2: email / phone sign-in first (no Xaman on screen 1), passcode + 2-step, deferred Xaman link only when needed.
 * Pure logic, the API client contract, the route allowlist and the link flow (fake signer), plus a static check on
 * the first screen.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ApiError, authFor, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { parseXamanReturn, RETURN_KINDS } from '../src/auth/xaman.ts';
import { linkedAddress, newPasscodeProblem, nextStep, parseContact } from '../src/auth/signInSteps.ts';
import { linkAccount, type SignerLike } from '../src/flows/linkAccount.ts';
import { assertCompanionRoute, ScopeError } from '../src/security/scopeGuard.ts';
import { GOOD_ENV, TOKEN, UUID_A } from './helpers.ts';
import type { CompanionRole } from '../src/security/scopeGuard.ts';

const ADDR = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
type Call = { url: string; init: Parameters<FetchLike>[1] };
function make(role: CompanionRole | null, reply: { status?: number; body?: unknown } = {}, account: string | null = TOKEN) {
  const calls: Call[] = [];
  const fetchImpl: FetchLike = async (url, init) => { calls.push({ url, init }); return { status: reply.status ?? 200, text: async () => JSON.stringify(reply.body ?? {}) }; };
  const client = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => account, getPortalToken: () => null, getRole: () => role });
  return { client, calls };
}
const body = (c: Call) => JSON.parse(c.init.body!);
const status = (o: { set?: boolean; passcodeOk?: boolean; enabled?: boolean; secondOk?: boolean; address?: string | null }) => ({
  session: { passcodeOk: Boolean(o.passcodeOk), secondFactorOk: Boolean(o.secondOk) },
  account: { id: UUID_A, role: 'vendor', address: o.address ?? null },
  passcode: { set: Boolean(o.set), lockedUntil: null },
  secondFactor: { enabled: Boolean(o.enabled) },
});

test('parseContact: email or mobile number, normalised like the server; unclear input is refused', () => {
  assert.deepEqual(parseContact('  Shop.Owner@Example.COM '), { method: 'email', email: 'shop.owner@example.com' });
  assert.deepEqual(parseContact('(312) 555-0142'), { method: 'sms', phone: '+13125550142' });
  assert.deepEqual(parseContact('1 312 555 0142'), { method: 'sms', phone: '+13125550142' });
  assert.deepEqual(parseContact('+44 20 7946 0958'), { method: 'sms', phone: '+442079460958' });
  for (const bad of ['', '   ', 'name@', '@x.org', 'not an email', '555-0142', '+0123456789', 'a@b.c']) assert.equal(parseContact(bad), null, bad);
});

test('nextStep: code -> passcode (create or enter) -> 2-step (turn on or enter) -> done only on a full session', () => {
  assert.equal(nextStep(status({})), 'passcode-new');
  assert.equal(nextStep(status({ set: true })), 'passcode');
  assert.equal(nextStep(status({ set: true, passcodeOk: true })), 'second-new');
  assert.equal(nextStep(status({ set: true, passcodeOk: true, enabled: true })), 'second');
  assert.equal(nextStep(status({ set: true, passcodeOk: true, enabled: true, secondOk: true })), 'done');
  assert.equal(linkedAddress(status({})), null);
  assert.equal(linkedAddress(status({ address: ADDR })), ADDR);
  assert.equal(linkedAddress(status({ address: 'not-an-address' })), null);
  assert.equal(newPasscodeProblem('short', 'short'), 'Use at least 8 characters.');
  assert.equal(newPasscodeProblem('long enough', 'long enougH'), 'The two passcodes do not match.');
  assert.equal(newPasscodeProblem('long enough', 'long enough'), null);
});

test('client: email / phone sign-in carries no session and no Xaman; only companion roles', async () => {
  const c = make('vendor', { status: 202, body: { challengeId: UUID_A, method: 'email', sentTo: 's…@example.com', expiresAt: 'x' } }, null);
  await c.client.contactStart('vendor', { method: 'email', email: 'shop@example.com' });
  await c.client.contactStart('vendor', { method: 'sms', phone: '+13125550142' });
  await c.client.contactFinish(UUID_A, '123456');
  assert.deepEqual(body(c.calls[0]!), { role: 'vendor', method: 'email', email: 'shop@example.com', client: 'mobile' });
  assert.deepEqual(body(c.calls[1]!), { role: 'vendor', method: 'sms', phone: '+13125550142', client: 'mobile' });
  assert.deepEqual(body(c.calls[2]!), { challengeId: UUID_A, code: '123456' });
  for (const x of c.calls) {
    assert.equal(x.init.headers.authorization, undefined);
    assert.ok(!/via|xaman|https?:/i.test(x.init.body ?? ''));
  }
  assert.equal(authFor('POST', '/v1/account/contact/start'), 'none');
  assert.equal(authFor('POST', '/v1/account/wallet/link/challenge'), 'account');
  await assert.rejects(() => c.client.contactStart('clinician' as never, { method: 'email', email: 'a@example.com' }), { code: 'role_not_supported' });
});

test('client: first-time passcode and 2-step set-up send only a verifier and public KDF fields', async () => {
  const c = make('charity', { body: {} });
  const kdf = { alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations: 600000, salt: 'A'.repeat(22) } as const;
  await c.client.setPasscode('B'.repeat(43), kdf);
  await c.client.enrollTotp();
  await c.client.confirmTotp('123456');
  await c.client.enrollCode({ method: 'sms', phone: '+13125550177' });
  await c.client.enrollCode({ method: 'email', email: 'other@example.org' });
  await c.client.confirmCode(UUID_A, '654321');
  assert.deepEqual(c.calls.map((x) => x.url.replace('https://api.verichar.net', '')), ['/v1/account/passcode', '/v1/account/2fa/totp/enroll', '/v1/account/2fa/totp/confirm', '/v1/account/2fa/sms/enroll', '/v1/account/2fa/email/enroll', '/v1/account/2fa/confirm']);
  assert.deepEqual(Object.keys(body(c.calls[0]!)).sort(), ['authVerifier', 'kdf']);
  for (const x of c.calls) assert.equal(x.init.headers.authorization, 'Bearer ' + TOKEN);
  // The outbound guard still refuses a raw passcode anywhere.
  await assert.rejects(() => c.client.setPasscode({ passcode: 'x' } as never, kdf));
});

test('client: deferred link sends client:"mobile" + via xaman and never a URL; finish reports pending', async () => {
  const c = make('vendor', { status: 201, body: { challengeId: UUID_A, requestSecret: 'a'.repeat(64), xaman: { signUrl: 'https://xaman.app/sign/' + UUID_A }, expiresAt: 'x' } });
  await c.client.linkChallenge(ADDR);
  assert.deepEqual(body(c.calls[0]!), { address: ADDR, via: 'xaman', client: 'mobile' });
  assert.ok(!/return_?url/i.test(c.calls[0]!.init.body ?? ''));
  const p = make('vendor', { status: 202, body: { state: 'waiting_for_signature' } });
  assert.deepEqual(await p.client.linkFinish(UUID_A, 'a'.repeat(64)), { pending: true });
  assert.deepEqual(body(p.calls[0]!), { challengeId: UUID_A, requestSecret: 'a'.repeat(64) });
});

test('scope: the new account routes are allowed for both roles; donor / enterprise doors stay shut', () => {
  for (const role of ['charity', 'vendor'] as const) {
    for (const p of ['/v1/account/contact/start', '/v1/account/contact/finish', '/v1/account/passcode', '/v1/account/2fa/totp/enroll', '/v1/account/2fa/totp/confirm', '/v1/account/2fa/email/enroll', '/v1/account/2fa/sms/enroll', '/v1/account/2fa/confirm', '/v1/account/wallet/link/challenge', '/v1/account/wallet/link/finish']) {
      assert.doesNotThrow(() => assertCompanionRoute(role, 'POST', p), p);
    }
    // Vault create, passkey slot, and Recovery Kit slot upload ciphertext only (POST /v1/account/vault).
    assert.doesNotThrow(() => assertCompanionRoute(role, 'POST', '/v1/account/vault'));
    for (const p of ['/v1/account/reset/contact']) {
      assert.throws(() => assertCompanionRoute(role, 'POST', p), (e: unknown) => (e as ScopeError).code === 'route_not_allowlisted', p);
    }
    // In-app passcode change once a vault exists: read the vault, then rotate passcode + re-wrapped vault together.
    assert.doesNotThrow(() => assertCompanionRoute(role, 'GET', '/v1/account/vault'));
    assert.doesNotThrow(() => assertCompanionRoute(role, 'POST', '/v1/account/passcode/rotate'));
    assert.throws(() => assertCompanionRoute(role, 'POST', '/v1/account/reset/contact'), (e: unknown) => (e as ScopeError).code === 'route_not_allowlisted');
  }
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'POST', '/v1/account/contact/start'));
  assert.throws(() => assertCompanionRoute('clinician', 'POST', '/v1/account/contact/start'));
});

test('xaman: the "link" return kind parses strictly, like the server allowlist (mobileReturn.js)', () => {
  assert.deepEqual([...RETURN_KINDS], ['portal', 'account', 'proof', 'decision', 'key', 'link', 'gift']);
  assert.deepEqual(parseXamanReturn('verichar://xaman/return?k=link&r=' + UUID_A), { kind: 'link', requestId: UUID_A });
  for (const bad of ['verichar://xaman/return?k=LINK&r=' + UUID_A, 'verichar://xaman/return?k=link&r=' + UUID_A + '&x=1', 'https://evil.example/?k=link&r=' + UUID_A]) assert.equal(parseXamanReturn(bad), null, bad);
});

function fakeSigner(result: unknown, opts: { stepUp?: boolean } = {}) {
  const seen: { kind: string; started: unknown }[] = [];
  let confirmed = 0;
  const signer: SignerLike = {
    async sign(input) { const started = await input.start(); seen.push({ kind: input.kind, started }); return result as never; },
    async confirmItsYou() { confirmed += 1; return opts.stepUp !== false; },
  };
  return { signer, seen, confirmed: () => confirmed };
}
const challenge = { challengeId: UUID_A, requestSecret: 'c'.repeat(64), xaman: { signUrl: 'https://xaman.app/sign/' + UUID_A }, expiresAt: '2026-12-12T20:05:00Z' };

test('linkAccount: links the typed address with one Xaman signature (kind "link")', async () => {
  const f = fakeSigner({ state: 'done', result: { linked: true, account: { address: ADDR } } });
  const asked: string[] = [];
  const r = await linkAccount({ linkChallenge: async (a: string) => { asked.push(a); return challenge; } } as never, f.signer, ADDR, { screen: 'vendor-orders' });
  assert.deepEqual(r, { state: 'linked', address: ADDR });
  assert.deepEqual(asked, [ADDR]);
  assert.equal(f.seen[0]!.kind, 'link');
  assert.deepEqual(f.seen[0]!.started, { requestId: UUID_A, requestSecret: 'c'.repeat(64), signUrl: challenge.xaman.signUrl, expiresAt: challenge.expiresAt });
});

test('linkAccount: a stale check asks "confirm it is you" once, then retries; refusing stops it', async () => {
  let n = 0;
  const api = { linkChallenge: async () => { n += 1; if (n === 1) throw new ApiError(403, 'step_up_required'); return challenge; } };
  const f = fakeSigner({ state: 'done', result: { account: { address: ADDR } } });
  assert.equal((await linkAccount(api as never, f.signer, ADDR, { screen: 's' })).state, 'linked');
  assert.equal(f.confirmed(), 1);
  const g = fakeSigner({ state: 'done', result: {} }, { stepUp: false });
  const stale = { linkChallenge: async () => { throw new ApiError(403, 'step_up_required'); } };
  assert.deepEqual(await linkAccount(stale as never, g.signer, ADDR, { screen: 's' }), { state: 'failed', code: 'step_up_required' });
});

test('linkAccount: cancelled, refused, taken or mismatched results never count as linked', async () => {
  const api = { linkChallenge: async () => challenge };
  assert.deepEqual(await linkAccount(api as never, fakeSigner({ state: 'cancelled' }).signer, ADDR, { screen: 's' }), { state: 'cancelled' });
  assert.deepEqual(await linkAccount(api as never, fakeSigner({ state: 'rejected', code: 'signature_declined' }).signer, ADDR, { screen: 's' }), { state: 'failed', code: 'signature_declined' });
  assert.deepEqual(await linkAccount(api as never, fakeSigner({ state: 'done', result: { account: { address: 'rOther' } } }).signer, ADDR, { screen: 's' }), { state: 'failed', code: 'network' });
  const taken = { linkChallenge: async () => { throw new ApiError(409, 'address_unavailable'); } };
  assert.deepEqual(await linkAccount(taken as never, fakeSigner({}).signer, ADDR, { screen: 's' }), { state: 'failed', code: 'address_unavailable' });
  assert.deepEqual(await linkAccount(api as never, fakeSigner({}).signer, 'not-an-address', { screen: 's' }), { state: 'failed', code: 'invalid_address' });
});

test('screens: sign-in is email / mobile + code, then passcode and 2-step; Xaman is not a sign-in method', () => {
  const root = fileURLToPath(new URL('..', import.meta.url).href);
  const src = readFileSync(root + 'src/screens/AccountSignIn.tsx', 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
  assert.match(src, /useState<Stage>\('contact'\)/);
  const first = src.slice(src.indexOf("{stage === 'contact' ? ("), src.indexOf(") : stage === 'xaman' ? ("));
  assert.match(first, /Email or mobile number/);
  assert.match(first, /sendSignInCode/);
  assert.ok(!/xamanSignIn|signer\.sign|linkAccount|signInChallenge|already sign in with Xaman|Xaman account address/.test(src), 'Xaman is not the default sign-in method on AccountSignIn');
  // Only legacy accounts with no email or phone sign-in renew an existing sign-in with their linked Xaman account.
  assert.doesNotMatch(first, /walletReverify\.start|signInChallenge/);
  assert.match(first, /\(walletAvailable \?\? rememberedWallet\) \? <Button label="Sign in with Xaman" kind="ghost"/);
  assert.doesNotMatch(src, /useSigner/);
  assert.match(src, /Passcode/);
  assert.match(src, /2-step/);
  const app = readFileSync(root + 'src/App.tsx', 'utf8');
  assert.match(app, /const home = \(_r: CompanionRole\): Route => \(\{ at: 'signin' \}\)/);
  assert.doesNotMatch(app, /CharitySignIn|charity-signin|charityXamanStart/);
  assert.match(app, /setRoute\(workspaceRoute\(effectiveRole\)\)/);
});
