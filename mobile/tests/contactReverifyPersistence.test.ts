import test from 'node:test';
import { createHash } from 'node:crypto';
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
type Saved = { challengeId: string; code: string; previousHash: string; previous?: string; at: number };
const hash = (token: string) => createHash('sha256').update(token).digest('hex');

// The saved record lives outside the client, like SecureStore survives an app restart.
function setup() {
  const disk = { saved: null as Saved | null };
  const state = {
    token: OLD as string | null, generation: 0,
    verified: false, lose: false, ended: false, unauthorized: false,
    error: null as null | { status: number; error: string },
    beforeReply: null as null | (() => Promise<void>),
    beforeClear: null as null | (() => Promise<void>),
    sent: [] as { path: string; token: string | null; code?: string }[],
  };
  const reply = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) });
  const fetchImpl: FetchLike = async (url, init) => {
    const path = new URL(url).pathname;
    const token = init.headers.authorization?.slice(7) ?? null;
    const body = init.body ? JSON.parse(init.body) as { code?: string } : {};
    state.sent.push({ path, token, ...(body.code ? { code: body.code } : {}) });
    if (path === '/v1/account/contact/reverify/finish') {
      if (state.beforeReply) await state.beforeReply();
      if (state.error) return reply(state.error.status, { error: state.error.error });
      if (state.unauthorized) return reply(401, { error: 'account_session_required' });
      if (token !== OLD) return reply(410, { error: 'challenge_expired' });
      const first = !state.verified;
      state.verified = true;
      if (state.lose) throw new TypeError('network lost');
      return reply(201, { token: first ? NEW : RECOVERED, expiresAt, account: { id: 'account-1' } });
    }
    if (path === '/v1/account/contact/finish') return reply(201, { token: NEW, expiresAt, account: { id: 'account-1' } });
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
      clear: async (challengeId) => {
        if (state.beforeClear) await state.beforeClear();
        if (!challengeId || disk.saved?.challengeId === challengeId) disk.saved = null;
      },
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
  assert.equal(disk.saved?.previousHash, hash(OLD));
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
test('a successful contact re-verification keeps its saved record until the new session is saved', async () => {
  const { disk, state, api } = setup();
  let savedDuringFinish: Saved | null = null;
  state.beforeReply = async () => { savedDuringFinish = disk.saved ? { ...disk.saved } : null; };
  const result = await api.contactReverifyFinish(ID, '123456');
  assert.equal((savedDuringFinish as Saved | null)?.challengeId, ID);
  assert.equal(result.token, NEW);
  assert.deepEqual(disk.saved, savedDuringFinish);
  assert.equal((await api.refreshSession()).signedIn, true);
  assert.equal(state.token, NEW);
  assert.equal(disk.saved, null);
});

test('a successful contact re-verification keeps a newer challenge saved while it was finishing', async () => {
  const { disk, state, api, client } = setup();
  const newer: Saved = { challengeId: '6d5ea8a4-7e18-4c5b-9f53-5b1f6d4e8c12', code: '654321', previousHash: hash(OLD), at: Date.now() };
  state.beforeReply = async () => { disk.saved = { ...newer }; };
  const result = await api.contactReverifyFinish(ID, '123456');
  assert.equal(result.token, NEW);
  assert.deepEqual(disk.saved, newer);
  state.beforeReply = null;
  await client().refreshSession();
  assert.equal(state.token, RECOVERED);
  assert.ok(state.sent.some((s) => s.path === '/v1/account/contact/reverify/finish' && s.code === '654321'));
});

test('a refresh during a successful contact re-verification waits for the finish and adopts the result', async () => {
  const { disk, state, api } = setup();
  let release!: () => void;
  let entered!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const started = new Promise<void>((resolve) => { entered = resolve; });
  state.beforeReply = async () => { entered(); await held; };
  let finished = false;
  const finish = api.contactReverifyFinish(ID, '123456').then((r) => { finished = true; return r; });
  await Promise.race([started, finish]);
  const refresh = api.refreshSession();
  await new Promise((resolve) => setTimeout(resolve, 20));
  try {
    assert.equal(finished, false);
    assert.equal(state.sent.length, 1, 'refresh waits for the pending finish');
  } finally {
    state.beforeReply = null;
    release();
  }
  assert.equal((await finish).token, NEW);
  assert.equal((await refresh).signedIn, true);
  assert.equal(state.token, NEW);
  assert.equal(disk.saved, null);
  assert.equal(state.sent.filter((s) => s.path === '/v1/account/contact/reverify/finish').length, 1);
});

test('a successful fallback after the previous session ended clears the saved contact re-verification', async () => {
  const { disk, state, api } = setup();
  state.unauthorized = true;
  const result = await api.contactReverifyFinish(ID, '123456');
  assert.equal(result.token, NEW);
  assert.ok(state.sent.some((s) => s.path === '/v1/account/contact/finish'));
  assert.equal(disk.saved, null);
});

test('a storage failure while clearing does not fail or repeat a successful contact re-verification', async () => {
  const { state, api } = setup();
  state.beforeClear = async () => { throw new Error('storage unavailable'); };
  const result = await api.contactReverifyFinish(ID, '123456');
  assert.equal(result.token, NEW);
  assert.equal(state.sent.length, 1);
});

test('terminal contact re-verification errors clear only their own saved record', async () => {
  for (const failure of [
    { status: 403, error: 'invalid_code' },
    { status: 410, error: 'code_expired' },
    { status: 429, error: 'too_many_attempts' },
  ]) {
    const { disk, state, api } = setup();
    state.error = failure;
    let savedDuringFinish: Saved | null = null;
    state.beforeReply = async () => { savedDuringFinish = disk.saved ? { ...disk.saved } : null; };
    await assert.rejects(api.contactReverifyFinish(ID, '123456'));
    assert.equal((savedDuringFinish as Saved | null)?.challengeId, ID);
    assert.equal(disk.saved, null, failure.error);

    const next = setup();
    const newer: Saved = { challengeId: 'newer-challenge', code: '654321', previousHash: hash(OLD), at: Date.now() };
    next.state.error = failure;
    next.state.beforeReply = async () => { next.disk.saved = { ...newer }; };
    await assert.rejects(next.api.contactReverifyFinish(ID, '123456'));
    assert.deepEqual(next.disk.saved, newer, 'a newer challenge remains saved');
  }
});

test('a terminal error during recovery after restart clears the saved contact re-verification', async () => {
  const { disk, state, api, client } = setup();
  await loseContactFinish(api, state);
  assert.ok(disk.saved);
  state.error = { status: 410, error: 'code_expired' };
  await assert.rejects(client().refreshSession());
  assert.equal(disk.saved, null);
});

test('network and server errors keep the saved contact re-verification for recovery', async () => {
  for (const failure of [null, { status: 503, error: 'account_security_unavailable' }]) {
    const { disk, state, api, client } = setup();
    if (failure) {
      state.error = failure;
      await assert.rejects(api.contactReverifyFinish(ID, '123456'));
    } else {
      await loseContactFinish(api, state);
    }
    assert.equal(disk.saved?.challengeId, ID);
    state.error = null;
    const result = await client().refreshSession();
    if (!failure) {
      assert.equal(result.signedIn, true);
      assert.equal(state.token, RECOVERED);
      assert.equal(disk.saved, null);
    }
  }
});
