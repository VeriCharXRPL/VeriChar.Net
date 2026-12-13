/**
 * A0 boot gate (fail-closed). Before any screen: the build config must be Testnet (runtimeConfig.ts), the API must
 * answer GET /healthz {status:'ok'}, and GET /v1/mainnet/readiness must report active_network === 'testnet'.
 * Anything else (Mainnet, unknown, offline, malformed, redirect) blocks the app with a plain message.
 */
import { assertTestnetRuntimeConfig, type RuntimeConfig } from '../config/runtimeConfig.ts';
import type { FetchLike } from '../api/client.ts';

export type BootResult = { ok: true } | { ok: false; reason: 'wrong_network' | 'offline' | 'server_unavailable' | 'config' };

export const BOOT_COPY: Record<Exclude<BootResult, { ok: true }>['reason'], string> = {
  wrong_network: 'This build works on Testnet only. It has stopped to keep you safe.',
  offline: "You're offline. Nothing was sent. Check your connection and try again.",
  server_unavailable: 'VeriChar is not answering right now. Try again in a minute.',
  config: 'This build is not set up for Testnet. Please reinstall the app.',
};

export async function bootGate(config: RuntimeConfig, fetchImpl: FetchLike, timeoutMs = 10_000): Promise<BootResult> {
  try { assertTestnetRuntimeConfig(config); } catch { return { ok: false, reason: 'config' }; }
  const get = async (path: string): Promise<{ status: number; json: unknown }> => {
    const ctl = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
    const t = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : undefined;
    try {
      const res = await fetchImpl(config.apiBaseUrl + path, { method: 'GET', headers: { accept: 'application/json' }, redirect: 'error', credentials: 'omit', signal: ctl?.signal });
      const text = await res.text();
      let json: unknown = null; try { json = JSON.parse(text); } catch { json = null; }
      return { status: res.status, json };
    } finally { if (t) clearTimeout(t); }
  };
  let health: { status: number; json: unknown }; let ready: { status: number; json: unknown };
  try { [health, ready] = await Promise.all([get('/healthz'), get('/v1/mainnet/readiness')]); } catch { return { ok: false, reason: 'offline' }; }
  if (health.status !== 200 || (health.json as { status?: unknown } | null)?.status !== 'ok' || ready.status !== 200) return { ok: false, reason: 'server_unavailable' };
  const net = (ready.json as { active_network?: unknown; network?: unknown } | null);
  if (!net || net.active_network !== 'testnet' || (net.network !== undefined && net.network !== 'testnet')) return { ok: false, reason: 'wrong_network' };
  return { ok: true };
}
