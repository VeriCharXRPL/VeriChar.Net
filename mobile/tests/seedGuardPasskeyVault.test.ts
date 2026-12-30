/**
 * Runtime checks through the REAL createApiClient (the outbound guard runs inside it):
 *  - passkey register/verify and step-up/verify carry the standard WebAuthn response fields to the request;
 *  - those field names stay blocked on every other route and anywhere outside credential.response;
 *  - vault saves with random base64url blobs are never mistaken for a wallet seed;
 *  - real family seeds (secp256k1 and ed25519, alone or inside text) and mnemonics are still blocked.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { ApiError, createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { FAKE_MNEMONIC, FAKE_SEED, FAKE_SEED_SECP, GOOD_ENV, TOKEN, UUID_A } from './helpers.ts';

const require = createRequire(import.meta.url);
const codec = require(require.resolve('ripple-address-codec', { paths: [require.resolve('../../backend/node_modules/xrpl')] }));

type Call = { url: string; init: Parameters<FetchLike>[1] };
function make() {
  const calls: Call[] = [];
  const fetchImpl: FetchLike = async (url, init) => { calls.push({ url, init }); return { status: 200, text: async () => JSON.stringify({ network: 'testnet', credential: {}, steppedUp: true, vaultVersion: 2, keyVersion: 1 }) }; };
  const client = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'charity' });
  return { client, calls };
}
const b64u = (n: number) => randomBytes(n).toString('base64url');

// Shapes taken from a real Android Credential Manager registration / assertion.
const attestation = () => ({ id: b64u(32), rawId: b64u(32), type: 'public-key', response: { clientDataJSON: Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: b64u(32), origin: 'android:apk-key-hash:abc' })).toString('base64url'), attestationObject: b64u(220) }, clientExtensionResults: {} });
const assertion = () => ({ id: b64u(32), rawId: b64u(32), type: 'public-key', response: { clientDataJSON: b64u(120), authenticatorData: b64u(37), signature: b64u(71), userHandle: b64u(16) }, clientExtensionResults: {} });

test('passkey register/verify: a real attestationObject reaches the request', async () => {
  const { client, calls } = make();
  const cred = attestation();
  await client.passkeyRegisterVerify(UUID_A, cred);
  assert.equal(calls.length, 1);
  assert.match(calls[0]!.url, /\/v1\/account\/security\/webauthn\/register\/verify$/);
  assert.equal(JSON.parse(calls[0]!.init.body!).credential.response.attestationObject, cred.response.attestationObject);
});

test('passkey step-up/verify: an assertion with userHandle reaches the request', async () => {
  const { client, calls } = make();
  const cred = assertion();
  await client.passkeyStepUpVerify(UUID_A, cred);
  assert.equal(calls.length, 1);
  assert.equal(JSON.parse(calls[0]!.init.body!).credential.response.userHandle, cred.response.userHandle);
});

test('WebAuthn field names stay blocked outside the passkey verify routes and outside credential.response', async () => {
  const { client, calls } = make();
  await assert.rejects(() => client.saveVault({ slots: [], attestationObject: 'x' }, 1), { code: 'forbidden_field' });
  await assert.rejects(() => client.saveVault({ slots: [{ userHandle: 'x' }] }, 1), { code: 'forbidden_field' });
  await assert.rejects(() => client.passkeyRegisterVerify(UUID_A, { ...attestation(), attestationObject: 'x' }), { code: 'forbidden_field' });
  assert.equal(calls.length, 0);
});

const vaultRecord = (mlKem: string, wrapped: string) => ({
  v: 2, kind: 'verichar/key-vault',
  publicKeys: { keyId: b64u(16), mlKem768: mlKem, x25519: b64u(32) },
  slots: [{ kind: 'webauthn_prf', credentialId: b64u(32), prfSalt: b64u(32), wrappedDek: wrapped }],
});

test('vault save: 12,000 random base64url blobs of realistic lengths never trip the seed guard', async () => {
  const { client, calls } = make();
  let refused = 0;
  const lengths = [32, 43, 48, 60, 86, 128, 256, 1579];
  for (let i = 0; i < 12000; i++) {
    const mlKem = b64u(1184);
    const wrapped = b64u(lengths[i % lengths.length]!);
    try { await client.saveVault(vaultRecord(mlKem, wrapped), 1); } catch (e) {
      if (e instanceof ApiError || (e as { code?: string }).code === 'wallet_seed_detected') refused++;
      else throw e;
    }
  }
  assert.equal(refused, 0, `${refused} vault saves refused`);
  assert.equal(calls.length, 12000);
});

test('real family seeds and mnemonics are still blocked, alone or inside text', async () => {
  const { client, calls } = make();
  const seeds: string[] = [];
  for (let i = 0; i < 50; i++) {
    seeds.push(codec.encodeSeed(randomBytes(16)));
    seeds.push(codec.encodeSeed(randomBytes(16), { algorithm: 'ed25519' }));
  }
  seeds.push(FAKE_SEED, FAKE_SEED_SECP);
  for (const s of seeds) {
    const joined = s === FAKE_SEED || s === FAKE_SEED_SECP ? [] : [`x-${s}`, `${s}_x`, `${s}-${b64u(8)}`];
    for (const v of [s, `my seed is ${s}.`, `seed:${s}`, `(${s})`, `"${s}"`, `a\n${s}\nb`, ...joined]) {
      await assert.rejects(() => client.saveVault({ note: v }, 1), { code: 'wallet_seed_detected' }, v);
    }
  }
  await assert.rejects(() => client.saveVault({ note: FAKE_MNEMONIC }, 1), { code: 'mnemonic_detected' });
  await assert.rejects(() => client.saveVault({ note: `write down: ${FAKE_MNEMONIC}` }, 1), { code: 'mnemonic_detected' });
  assert.equal(calls.length, 0);
});
