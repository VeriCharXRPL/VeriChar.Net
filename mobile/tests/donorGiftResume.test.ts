import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { createXamanSession, type PendingRequest } from '../src/auth/xamanSession.ts';
import { GOOD_ENV, TOKEN, UUID_A, UUID_B } from './helpers.ts';

for (const ending of ['linked', 'expired', 'legacy'] as const) {
  test('donor gift resume keeps a pending gift and ends without retrying: ' + ending, async () => {
    const secret = 'ab'.repeat(32);
    const calls: { url: string; init: Parameters<FetchLike>[1] }[] = [];
    let answer: { status: number; body: unknown } = {
      status: 201,
      body: { network: 'testnet', requestSecret: secret, gift: { id: UUID_A, heldUntil: new Date(Date.now() + 300000).toISOString() }, xaman: { signUrl: 'https://xumm.app/sign/' + UUID_B } },
    };
    const fetchImpl: FetchLike = async (url, init) => {
      calls.push({ url, init });
      return { status: answer.status, text: async () => JSON.stringify(answer.body) };
    };
    const api = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'donor' });
    const started = await api.startDonorGift(UUID_B, { condition: 'A0258020' + 'B'.repeat(64) + '810120', sealedEnvelope: {}, oracleShares: [], account: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh' });
    assert.equal(started.requestSecret, secret);

    let stored: PendingRequest | null = null;
    const makeSession = () => createXamanSession({
      save: async (r) => { stored = JSON.parse(JSON.stringify(r)); },
      load: async () => stored,
      clear: async () => { stored = null; },
      openUrl: async () => {},
      finish: (rec) => api.finishDonorGift(rec.requestId, rec.requestSecret),
    });
    const legacy = ending === 'legacy';
    await makeSession().start({
      kind: 'gift', requestId: started.gift.id, requestSecret: legacy ? '0'.repeat(64) : started.requestSecret!,
      expiresAt: started.gift.heldUntil, ctx: { screen: 'donor-needs', id: UUID_B },
    }, started.xaman!.signUrl);

    answer = { status: 202, body: { network: 'testnet', state: 'waiting_for_signature' } };
    let s = makeSession(); // cold start: a new session reads the saved request
    assert.equal((await s.resolvePending('boot')).state, 'pending');
    assert.ok(stored);

    answer = ending === 'expired'
      ? { status: 202, body: { network: 'testnet', state: 'expired' } }
      : { status: 201, body: { network: 'testnet', state: 'linked' } };
    s = makeSession();
    const url = 'verichar://xaman/return?k=gift&r=' + UUID_A;
    const both = await Promise.all([s.resolvePending('link', url), s.resolvePending('appstate')]);
    const expected = ending === 'expired' ? 'expired' : 'done';
    assert.deepEqual(both.map((o) => o.state), [expected, expected]);
    assert.equal(stored, null);

    const finishes = calls.slice(1);
    assert.equal(finishes.length, 2);
    for (const c of finishes) {
      assert.deepEqual(JSON.parse(c.init.body!), legacy ? {} : { requestSecret: secret });
      assert.equal(c.init.headers['x-verichar-account-session'], legacy ? TOKEN : undefined);
    }
    assert.equal((await s.resolvePending('link', url)).state, 'foreign_link');
    assert.equal((await s.resolvePending('poll')).state, 'none');
    assert.equal(calls.length, 3);

    const signer = readFileSync(join(import.meta.dirname, '..', 'src', 'flows', 'signer.tsx'), 'utf8');
    const home = readFileSync(join(import.meta.dirname, '..', 'src', 'screens', 'donor', 'DonorHome.tsx'), 'utf8');
    assert.ok(signer.includes("case 'gift': return api.finishDonorGift(rec.requestId, rec.requestSecret);"));
    assert.ok(home.includes("requestSecret: started.requestSecret ?? ''"));
  });
}
