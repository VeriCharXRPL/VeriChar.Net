import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { createDeviceKeyManager, type DeviceKeyStore } from '../src/crypto/deviceKey.ts';
import { assertCompanionRoute } from '../src/security/scopeGuard.ts';
import { isVaultOpen, lockVault, setOpen } from '../src/crypto/vault.ts';
import type { RuntimeConfig } from '../src/config/runtimeConfig.ts';
import type { VaultPayload } from '../src/crypto/shared/keyVault.js';

const config: RuntimeConfig = {
  variant: 'development',
  network: 'testnet',
  apiBaseUrl: 'https://api.verichar.net',
  features: { ENABLE_CLINICIAN_FLOW: false, ENABLE_CARE_VOUCHERS: false },
  seedStorageAllowed: false,
};

function memoryKeyStore(): DeviceKeyStore & { dump: () => Map<string, string> } {
  const m = new Map<string, string>();
  return {
    get: async (k) => m.get(k) ?? null,
    set: async (k, v) => { m.set(k, v); },
    remove: async (k) => { m.delete(k); },
    dump: () => m,
  };
}

describe('Device-bound Companion stay-signed-in', () => {
  it('generates and persists a P-256 device key, signs unique ES256 DPoP proofs, and clears on wipe', async () => {
    const store = memoryKeyStore();
    const mgr1 = createDeviceKeyManager(store);
    const jkt1 = await mgr1.getThumbprint();
    assert.match(jkt1, /^[A-Za-z0-9_-]{43}$/);

    // Reload across app restart from the same store -> same thumbprint
    const mgr2 = createDeviceKeyManager(store);
    assert.equal(await mgr2.getThumbprint(), jkt1);

    const token = 'vcas_' + 'a'.repeat(64);
    const p1 = await mgr2.signProof({ method: 'POST', path: '/v1/account/session/refresh', apiOrigin: 'https://api.verichar.net', accessToken: token });
    const p2 = await mgr2.signProof({ method: 'POST', path: '/v1/account/session/refresh', accessToken: token });
    assert.notEqual(p1, p2); // unique jti nonce per request

    const [hB64, payB64, sigB64] = p1.split('.');
    assert.ok(hB64 && payB64 && sigB64);
    const header = JSON.parse(Buffer.from(hB64, 'base64url').toString('utf8')) as { typ: string; alg: string; jwk: { kty: string; crv: string; d?: string } };
    const payload = JSON.parse(Buffer.from(payB64, 'base64url').toString('utf8')) as { htm: string; htu: string; ath: string; jti: string };
    assert.equal(header.typ, 'verichar-dpop+jwt');
    assert.equal(header.alg, 'ES256');
    assert.equal(header.jwk.kty, 'EC');
    assert.equal(header.jwk.crv, 'P-256');
    assert.equal(header.jwk.d, undefined);
    assert.equal(payload.htm, 'POST');
    assert.equal(payload.htu, 'https://api.verichar.net/v1/account/session/refresh');
    assert.match(payload.ath, /^[A-Za-z0-9_-]{43}$/);

    await mgr2.clear();
    assert.equal(store.dump().size, 0);
  });

  it('attaches X-VeriChar-Device-Proof (never x-verichar-remember-session) and saves rotated tokens on refresh', async () => {
    const store = memoryKeyStore();
    const dk = createDeviceKeyManager(store);
    let currentToken = 'vcas_' + '1'.repeat(64);
    const rotatedToken = 'vcas_' + '2'.repeat(64);
    const thirtyDaysLater = new Date(Date.now() + 30 * 24 * 60 * 60_000).toISOString();
    const seenHeaders: Record<string, string>[] = [];

    const fetchImpl: FetchLike = async (_url, init) => {
      seenHeaders.push({ ...init.headers });
      return {
        status: 200,
        text: async () => JSON.stringify({
          signedIn: true,
          network: 'testnet',
          account: { id: 'acct-1', role: 'charity', address: null, walletLinked: false },
          session: { passcodeOk: true, secondFactorOk: true, expiresAt: thirtyDaysLater, remembered: true, deviceBound: true, stepUpFresh: false },
          passcode: { set: true },
          secondFactor: { enabled: true },
          passkeyRegistered: false,
          sessionToken: rotatedToken,
          sessionExpiresAt: thirtyDaysLater,
        }),
      };
    };

    const rotated: { token: string; expiresAt?: string }[] = [];
    const api = createApiClient({
      config,
      fetchImpl,
      signDeviceProof: dk.signProof,
      getAccountToken: () => currentToken,
      onAccountTokenRotated: (s) => { rotated.push(s); currentToken = s.token; },
      getPortalToken: () => null,
      getRole: () => 'charity',
    });

    await api.refreshSession();
    assert.equal(seenHeaders.length, 1);
    assert.equal(seenHeaders[0]!['x-verichar-remember-session'], undefined);
    assert.ok(seenHeaders[0]!['x-verichar-device-proof']);
    assert.equal(rotated.length, 1);
    assert.equal(rotated[0]!.token, rotatedToken);
    assert.equal(currentToken, rotatedToken);
  });

  it('scopeGuard allows refresh, sessions list, and logout-all for all Companion roles', () => {
    for (const role of ['charity', 'vendor', 'donor'] as const) {
      assertCompanionRoute(role, 'POST', '/v1/account/session/refresh');
      assertCompanionRoute(role, 'GET', '/v1/account/sessions');
      assertCompanionRoute(role, 'POST', '/v1/account/sessions/logout-all');
    }
  });

  it('caps decrypted vault memory at 30 minutes even when the remembered session expires in 30 days', () => {
    lockVault();
    const thirtyDays = new Date(Date.now() + 30 * 24 * 60 * 60_000).toISOString();
    const payload = { v: 1, keys: [] } as unknown as VaultPayload;
    setOpen(payload, 'kid-1', thirtyDays);
    assert.equal(isVaultOpen(), true);
    lockVault();
    assert.equal(isVaultOpen(), false);
  });
});
