/**
 * M4: self-service account deletion in the app (Apple App Store 5.1.1(v)). The client contract, the route allowlist,
 * the flow (explicit DELETE + passcode, nothing cleared on refusal, everything on this phone cleared after success),
 * and static checks that Settings links to it and App.tsx clears vault / Face ID slot / sessions / install id.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ApiError, authFor, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { assertCompanionRoute, ScopeError } from '../src/security/scopeGuard.ts';
import { deleteAccount, deleteProblem, DELETE_WORD } from '../src/flows/deleteAccount.ts';
import { plain } from '../src/ui/copy.ts';
import { GOOD_ENV, TOKEN } from './helpers.ts';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const src = (p: string) => readFileSync(root + 'src/' + p, 'utf8');
const VERIFIER = 'A'.repeat(43);

test('client: POST /v1/account/delete with confirm DELETE + the verifier only, on the account session', async () => {
  const calls: { url: string; init: Parameters<FetchLike>[1] }[] = [];
  const fetchImpl: FetchLike = async (url, init) => { calls.push({ url, init }); return { status: 200, text: async () => JSON.stringify({ ok: true, deleted: true }) }; };
  const client = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'vendor' });
  assert.deepEqual(await client.deleteAccount(VERIFIER), { ok: true, deleted: true });
  assert.equal(calls[0]!.url, 'https://api.verichar.net/v1/account/delete');
  assert.equal(calls[0]!.init.method, 'POST');
  assert.equal(calls[0]!.init.headers.authorization, 'Bearer ' + TOKEN);
  assert.deepEqual(JSON.parse(calls[0]!.init.body!), { confirm: 'DELETE', authVerifier: VERIFIER });
  assert.equal(authFor('POST', '/v1/account/delete'), 'account');
  assert.doesNotThrow(() => assertCompanionRoute('charity', 'POST', '/v1/account/delete'));
  assert.throws(() => assertCompanionRoute('charity', 'GET', '/v1/account/delete'), ScopeError);
  assert.throws(() => assertCompanionRoute('clinician' as never, 'POST', '/v1/account/delete'), ScopeError);
  assert.doesNotThrow(() => assertCompanionRoute('donor', 'POST', '/v1/account/delete'));
  const signedOut = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => null, getPortalToken: () => null, getRole: () => 'vendor' });
  await assert.rejects(signedOut.deleteAccount(VERIFIER), (e: unknown) => e instanceof ApiError && e.code === 'account_session_required');
});

function fakeDeps(reply: () => Promise<{ ok?: boolean; deleted?: boolean } | null>) {
  const log: string[] = [];
  const deps = {
    api: {
      getKdf: async () => { log.push('kdf'); return { kdf: { salt: 's', iterations: 600000 } }; },
      deleteAccount: async (v: string) => { log.push('delete:' + v); return reply() as never; },
    },
    derive: (async (p: string) => { log.push('derive'); return 'verifier-of-' + p; }) as never,
    clearThisPhone: async () => { log.push('clear'); },
  };
  return { deps, log };
}

test('flow: needs DELETE and the passcode; refusals clear nothing; success clears this phone once', async () => {
  assert.equal(DELETE_WORD, 'DELETE');
  assert.equal(deleteProblem('pass', 'delete'), 'delete_confirmation_required');
  assert.equal(deleteProblem('', 'DELETE'), 'passcode_confirmation_required');
  assert.equal(deleteProblem('pass', ' DELETE '), null);
  const none = fakeDeps(async () => ({ ok: true, deleted: true }));
  assert.deepEqual(await deleteAccount(none.deps, 'pass', 'nope'), { deleted: false, code: 'delete_confirmation_required' });
  assert.deepEqual(none.log, [], 'nothing sent, nothing cleared');

  const wrong = fakeDeps(async () => { throw new ApiError(403, 'passcode_incorrect'); });
  assert.deepEqual(await deleteAccount(wrong.deps, 'pass', 'DELETE'), { deleted: false, code: 'passcode_incorrect' });
  assert.ok(!wrong.log.includes('clear'));

  const odd = fakeDeps(async () => ({ ok: true }));
  assert.deepEqual(await deleteAccount(odd.deps, 'pass', 'DELETE'), { deleted: false, code: 'delete_failed' });
  assert.ok(!odd.log.includes('clear'));

  const ok = fakeDeps(async () => ({ ok: true, deleted: true }));
  assert.deepEqual(await deleteAccount(ok.deps, 'pass', 'DELETE'), { deleted: true });
  assert.deepEqual(ok.log, ['kdf', 'derive', 'delete:verifier-of-pass', 'clear']);
  for (const c of ['delete_confirmation_required', 'passcode_confirmation_required', 'delete_failed', 'passcode_incorrect']) assert.doesNotMatch(plain(c), /Something went wrong/);
});

test('flow: an open escrow explains why deletion is blocked and other failures keep their messages', async () => {
  for (const [status, error, expected] of [
    [409, 'active_escrow_pending', 'You can delete your account once your open jobs are paid out or refunded.'],
    [500, 'delete_failed', 'Your account was not deleted. Try again.'],
] as const) {
    const fetchImpl: FetchLike = async (url) => {
      if (new URL(url).pathname === '/v1/account/passcode/kdf') {
        return { status: 200, text: async () => JSON.stringify({ kdf: { salt: 's', iterations: 600000 } }) };
      }
      return { status, text: async () => JSON.stringify({ error }) };
    };
    const client = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'vendor' });
    let cleared = false;
    const out = await deleteAccount({
      api: client,
      derive: (async () => VERIFIER) as never,
      clearThisPhone: async () => { cleared = true; },
    }, 'pass', 'DELETE');
    assert.deepEqual(out, { deleted: false, code: error });
    if (!out.deleted) assert.equal(plain(out.code), expected);
    assert.equal(cleared, false);
  }
});

test('screens: Settings opens the two-step delete screen; App clears the vault, Face ID slot, sessions and install id', () => {
  const settings = src('screens/SettingsScreen.tsx');
  assert.match(settings, /label="Delete account"/);
  const screen = src('screens/DeleteAccountScreen.tsx');
  assert.match(screen, /Steps labels=\{\['What happens', 'Confirm'\]\}/);
  assert.match(screen, /secureTextEntry/);
  assert.match(screen, /never holds your money/);
  assert.match(screen, /cannot be changed by anyone, including VeriChar/);
  const app = src('App.tsx');
  assert.match(app, /case 'delete-account':/);
  const clear = /const clearThisPhone = async \(\) => \{([\s\S]*?)\n {2}\};/.exec(app)![1]!;
  for (const step of ['lockVault()', 'hardware.disable(accountId)', 'devicePush.forget()', 'sessions.clear()', "deleteItem('vc.deviceInstallId')", "deleteItem('vc.role')", "deleteItem('vc.accountProfile')", "setRoute({ at: 'signin' })"]) assert.ok(clear.includes(step), step);
});
