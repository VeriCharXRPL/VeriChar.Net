import test from 'node:test';
import assert from 'node:assert/strict';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { GOOD_ENV } from './helpers.ts';

const OLD = 'vcas_' + '1'.repeat(64);
const NEW = 'vcas_' + '2'.repeat(64);
const RECOVERED = 'vcas_' + '3'.repeat(64);
const OTHER = 'vcas_' + '9'.repeat(64);
const ID = '5d5ea8a4-7e18-4c5b-9f53-5b1f6d4e8c11';
const expiresAt = new Date(Date.now() + 1_800_000).toISOString();
type Saved = { challengeId: string; code: string; previous: string; at: number };

// The saved record lives outside the client, like SecureStore survives an app restart.
function setup() {
  const disk = { saved: null as Saved | null };
  const state = {
    token: OLD as string | null, generation: 0,
    verified: false, lose: false, ended: false,
    sent: [] as { path: string; token: string | null; code?: string }[],
  };
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    const token = init.headers.authorization?.slice(7) ?? null;
    const body = init.body ? JSON.parse(init.body) as { code?: string } : {};
    state.sent.push({ path, token, ...(body.code ? { code: body.code } : {}) });
    if (path === '/v1/account/contact/reverify/finish') {
      if (token !== OLD) return reply(410, { error: 'challenge_expired' });
      const first = !state.verified;
      state.verified = true;
      if (state.lose) throw new TypeError('network lost');
      return reply(201, { token: first ? NEW : RECOVERED, expiresAt, account: { id: 'account-1' } });
    }
    if (path === '/v1/account/session/refresh') {
      if (state.ended || !state.token || (state.verified && token === OLD)) return reply(401, { error: 'account_session_required' });
      return reply(200, { signedIn: true, network: 'testnet', account: { id: 'account-1' }, session: { expiresAt } });
    }
    if (path === '/v1/account/session') {
      if (state.ended || token === OLD) return reply(401, { error: 'account_session_required' });
      return reply(200, { signedIn: true, network: 'testnet', account: { id: 'account-1' }, session: { expiresAt } });
    }
    if (path === '/v1/account/session/logout') return reply(200, { signedOut: true });
    return reply(404, { error: 'not_found' });
  };
  const client = () => createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl,
    getAccountToken: () => state.token,
    getAccountGeneration: () => state.generation,
    onAccountTokenRotated: (s) => { state.token = s.token; },
    getPendingWalletReverifications: async () => [],
    pendingContactReverification: {
      save: async (rec) => { disk.saved = { ...rec }; },
      load: async () => (disk.saved ? { ...disk.saved } : null),
      clear: async (challengeId) => { if (!challengeId || disk.saved?.challengeId === challengeId) disk.saved = null; },
    },
    getPortalToken: () => null, getRole: () => 'charity',
  });
  return { disk, state, api: client(), client };
}

async function loseContactFinish(api: ReturnType<typeof createApiClient>, state: { lose: boolean }) {
  state.lose = true;
  await assert.rejects(api.contactReverifyFinish(ID, '123456'));
  state.lose = false;
}

test('unlock after a restart recovers a contact re-verification whose finish response was lost', async () => {
  const { disk, state, api, client } = setup();
  await loseContactFinish(api, state);
  assert.equal(disk.saved?.challengeId, ID);
  assert.equal(disk.saved?.previous, OLD);
  const restarted = client();
  const unlocked = await restarted.refreshSession();
  assert.equal(unlocked.signedIn, true);
  assert.equal(state.token, RECOVERED);
  assert.ok(state.sent.some((s) => s.path === '/v1/account/contact/reverify/finish' && s.token === OLD && s.code === '123456'));
  assert.equal(disk.saved, null, 'cleared once the replacement is adopted');
});

test('a saved contact re-verification is not used for a different session', async () => {
  const { disk, state, api, client } = setup();
  await loseContactFinish(api, state);
  state.token = OTHER;
  state.ended = true;
  const restarted = client();
  await assert.rejects(restarted.refreshSession(), (e: unknown) => (e as { status?: number }).status === 401);
  assert.equal(state.token, OTHER);
  assert.equal(state.sent.filter((s) => s.path === '/v1/account/contact/reverify/finish').length, 3, 'no recovery attempt with another session');
  assert.equal(disk.saved, null);
});

test('a saved contact re-verification older than two minutes is dropped', async () => {
  const { disk, state, api, client } = setup();
  await loseContactFinish(api, state);
  disk.saved = { ...disk.saved!, at: Date.now() - 120_001 };
  const restarted = client();
  await assert.rejects(restarted.refreshSession(), (e: unknown) => (e as { status?: number }).status === 401);
  assert.equal(state.token, OLD);
  assert.equal(disk.saved, null);
});

test('signing out forgets the saved contact re-verification', async () => {
  const { disk, state, api } = setup();
  await loseContactFinish(api, state);
  assert.ok(disk.saved);
  await api.logout();
  assert.equal(disk.saved, null);
});

test('a contact re-verification whose result was adopted in the same run leaves nothing saved', async () => {
  const { disk, state, api } = setup();
  await api.contactReverifyFinish(ID, '123456');
  await api.refreshSession();
  assert.equal(state.token, NEW);
  assert.equal(disk.saved, null);
});
