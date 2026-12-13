import test from 'node:test';
import assert from 'node:assert/strict';
import { bootGate } from '../src/boot/bootGate.ts';
import type { FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { GOOD_ENV } from './helpers.ts';

const cfg = loadRuntimeConfig(GOOD_ENV);
const server = (health: unknown, ready: unknown, status = 200): FetchLike => async (url) => ({ status, text: async () => JSON.stringify(url.endsWith('/healthz') ? health : ready) });

test('boot gate passes only when the API is healthy AND active_network is testnet', async () => {
  assert.deepEqual(await bootGate(cfg, server({ status: 'ok' }, { active_network: 'testnet' })), { ok: true });
});
test('boot gate fails closed on Mainnet, unknown network, errors, offline and bad config', async () => {
  assert.deepEqual(await bootGate(cfg, server({ status: 'ok' }, { active_network: 'mainnet' })), { ok: false, reason: 'wrong_network' });
  assert.deepEqual(await bootGate(cfg, server({ status: 'ok' }, {})), { ok: false, reason: 'wrong_network' });
  assert.deepEqual(await bootGate(cfg, server({ status: 'ok' }, { active_network: 'testnet', network: 'mainnet' })), { ok: false, reason: 'wrong_network' });
  assert.deepEqual(await bootGate(cfg, server({ status: 'down' }, { active_network: 'testnet' })), { ok: false, reason: 'server_unavailable' });
  assert.deepEqual(await bootGate(cfg, server({ status: 'ok' }, { active_network: 'testnet' }, 503)), { ok: false, reason: 'server_unavailable' });
  assert.deepEqual(await bootGate(cfg, async () => { throw new TypeError('offline'); }), { ok: false, reason: 'offline' });
  assert.deepEqual(await bootGate({ ...cfg, network: 'mainnet' } as never, server({ status: 'ok' }, { active_network: 'testnet' })), { ok: false, reason: 'config' });
});
test('boot gate uses no cookies and refuses redirects', async () => {
  const seen: Parameters<FetchLike>[1][] = [];
  await bootGate(cfg, async (url, init) => { seen.push(init); return { status: 200, text: async () => JSON.stringify(url.endsWith('/healthz') ? { status: 'ok' } : { active_network: 'testnet' }) }; });
  assert.ok(seen.every((i) => i.redirect === 'error' && i.credentials === 'omit'));
});
