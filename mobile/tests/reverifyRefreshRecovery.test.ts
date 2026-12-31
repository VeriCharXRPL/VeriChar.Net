import test from 'node:test';
import assert from 'node:assert/strict';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { GOOD_ENV } from './helpers.ts';

const OLD = 'vcas_' + '1'.repeat(64);
const NEW = 'vcas_' + '2'.repeat(64);
const RECOVERED = 'vcas_' + '3'.repeat(64);
const REFRESHED = 'vcas_' + '4'.repeat(64);
const ID = '5d5ea8a4-7e18-4c5b-9f53-5b1f6d4e8c11';
const expiresAt = new Date(Date.now() + 1_800_000).toISOString();

function setup(kind: 'wallet' | 'contact' = 'wallet') {
  const state = {
    token: OLD as string | null, generation: 0,
    verified: false, lose: false, ended: false,
    savedWallet: kind === 'wallet',
    sent: [] as { path: string; token: string | null }[],
    hold: null as null | (() => void),
  };
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    const token = init.headers.authorization?.slice(7) ?? null;
    state.sent.push({ path, token });
    if (path === '/v1/account/signin/finish' || path === '/v1/account/contact/reverify/finish') {
      if (token !== OLD) return reply(410, { error: 'challenge_expired' });
      const first = !state.verified;
      state.verified = true;
      if (state.lose) throw new TypeError('network lost');
      return reply(201, { token: first ? NEW : RECOVERED, expiresAt, account: { id: 'account-1' } });
    }
    if (path === '/v1/account/session/refresh') {
      if (state.hold) { const wait = state.hold; state.hold = null; await new Promise<void>((r) => { state.hold = null; releaseRefresh = r; wait(); }); }
      if (state.ended || !state.token || (state.verified && token === OLD)) return reply(401, { error: 'account_session_required' });
      return reply(200, { signedIn: true, network: 'testnet', account: { id: 'account-1' }, session: { expiresAt }, sessionToken: REFRESHED, sessionExpiresAt: expiresAt });
    }
    if (path === '/v1/account/session') {
      if (state.ended || token === OLD) return reply(401, { error: 'account_session_required' });
      return reply(200, { signedIn: true, network: 'testnet', account: { id: 'account-1' }, session: { expiresAt } });
    }
    return reply(404, { error: 'not_found' });
  };
  let releaseRefresh: (() => void) | null = null;
  const client = () => createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl,
    getAccountToken: () => state.token,
    getAccountGeneration: () => state.generation,
    onAccountTokenRotated: (s) => { state.token = s.token; },
    getPendingWalletReverifications: async () => state.savedWallet ? [{ challengeId: ID, requestSecret: 'a'.repeat(64), accountId: 'account-1' }] : [],
    getPortalToken: () => null, getRole: () => 'charity',
  });
  return { state, api: client(), client, release: () => releaseRefresh?.() };
}

test('normal wallet re-verification unlocks with the replacement session', async () => {
  const { state, api } = setup();
  const finished = await api.signInFinish(ID, 'a'.repeat(64), true);
  assert.equal(finished.pending, false);
  state.token = NEW;
  await api.refreshSession();
  assert.deepEqual(state.sent.filter((s) => s.path.endsWith('/refresh')), [{ path: '/v1/account/session/refresh', token: NEW }]);
  assert.equal(state.token, REFRESHED);
});

test('unlock after a cold start recovers a lost wallet response and gives the signer the same session', async () => {
  const { state, api, client } = setup();
  state.lose = true;
  await assert.rejects(api.signInFinish(ID, 'a'.repeat(64), true));
  state.lose = false;
  const restarted = client();
  const unlocked = await restarted.refreshSession();
  assert.equal(unlocked.signedIn, true);
  assert.equal(state.token, RECOVERED);
  const count = state.sent.filter((s) => s.path.endsWith('/signin/finish')).length;
  const delivered = await restarted.signInFinish(ID, 'a'.repeat(64), true);
  assert.equal((delivered as { token?: string }).token, RECOVERED);
  assert.equal(state.sent.filter((s) => s.path.endsWith('/signin/finish')).length, count);
});

test('unlock recovers a contact re-verification whose responses were lost', async () => {
  const { state, api } = setup('contact');
  state.lose = true;
  await assert.rejects(api.contactReverifyFinish(ID, '123456'));
  state.lose = false;
  await api.refreshSession();
  assert.equal(state.token, RECOVERED);
});

test('a refresh that raced with re-verification continues with the saved replacement', async () => {
  const { state, api, release } = setup();
  let started!: () => void;
  const waiting = new Promise<void>((r) => { started = r; });
  state.hold = started;
  const refresh = api.refreshSession();
  await waiting;
  await api.signInFinish(ID, 'a'.repeat(64), true);
  state.token = NEW;
  release();
  await refresh;
  assert.equal(state.token, NEW);
});

test('refresh before the screen saves a received contact result uses that replacement', async () => {
  const { state, api } = setup('contact');
  await api.contactReverifyFinish(ID, '123456');
  await api.refreshSession();
  assert.equal(state.token, NEW);
  assert.equal(state.sent.some((s) => s.path === '/v1/account/session/refresh' && s.token === OLD), false);
});

test('an ended session without a recoverable verification still returns 401', async () => {
  const { state, api } = setup('contact');
  state.ended = true;
  await assert.rejects(api.refreshSession(), (e: unknown) => (e as { status?: number }).status === 401);
  assert.equal(state.token, OLD);
});
