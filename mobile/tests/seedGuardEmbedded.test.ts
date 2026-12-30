/** Real wallet seeds bounded by characters outside the XRPL base58 alphabet never leave through the real client. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { createApiClient, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { FAKE_SEED, FAKE_SEED_SECP, GOOD_ENV, TOKEN } from './helpers.ts';

const require = createRequire(import.meta.url);
const codec = require(require.resolve('ripple-address-codec', { paths: [require.resolve('../../backend/node_modules/xrpl')] }));

type Call = { url: string; init: Parameters<FetchLike>[1] };
function make() {
  const calls: Call[] = [];
  const fetchImpl: FetchLike = async (url, init) => { calls.push({ url, init }); return { status: 200, text: async () => JSON.stringify({ network: 'testnet', credential: {}, steppedUp: true, vaultVersion: 2, keyVersion: 1 }) }; };
  const client = createApiClient({ config: loadRuntimeConfig(GOOD_ENV), fetchImpl, getAccountToken: () => TOKEN, getPortalToken: () => null, getRole: () => 'charity' });
  return { client, calls };
}


const B58 = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
// The detector on main before base64url vault data was allowed through.
const MAIN_FAMILY_SEED = new RegExp("(?<![" + B58 + "])s[" + B58 + "]{24,30}(?![" + B58 + "])");

for (const algorithm of ['secp256k1', 'ed25519'] as const) {
  const makeSeed = (): string => algorithm === 'ed25519'
    ? codec.encodeSeed(randomBytes(16), { algorithm: 'ed25519' })
    : codec.encodeSeed(randomBytes(16));

  for (const [position, ch] of [['before', '0'], ['before', 'O'], ['before', 'I'], ['before', 'l'], ['after', '0'], ['after', 'l']] as const) {
    test(algorithm + ' seed with ' + ch + ' directly ' + position + ' it is blocked', async () => {
      const { client, calls } = make();
      for (let i = 0; i < 5; i++) {
        const seed = makeSeed();
        const value = position === 'before' ? ch + seed : seed + ch;
        assert.ok(MAIN_FAMILY_SEED.test(value));
        await assert.rejects(() => client.saveVault({ note: value }, 1), { code: 'wallet_seed_detected' });
        await assert.rejects(() => client.saveVault({ note: 'abcdefgh' + ch + seed + ch + 'ijklmnop' }, 1), { code: 'wallet_seed_detected' });
      }
      assert.equal(calls.length, 0);
    });
  }
}

test('every generated real seed caught by the previous main detector is still blocked', async () => {
  const { client, calls } = make();
  const boundaries = ['', '0', 'O', 'I', 'l', '-', '_', ' ', '.', ',', ':', '"', '(', ')', '\n', '\t', '/', '+', '=', '{', '}', '<', 'é', '💥'];
  const fillers = ['', 'abCD', '12', 'xyzXYZ'];
  let checked = 0;
  let n = 0;
  for (let i = 0; i < 12; i++) {
    for (const seed of [codec.encodeSeed(randomBytes(16)), codec.encodeSeed(randomBytes(16), { algorithm: 'ed25519' })] as string[]) {
      const cases = new Set<string>([seed]);
      for (const left of boundaries) {
        const right = boundaries[(n++ * 7 + i) % boundaries.length]!;
        cases.add(left + seed);
        cases.add(seed + left);
        cases.add(fillers[n % 4]! + left + seed + right + fillers[(n + 1) % 4]!);
      }
      cases.add('abc0' + seed + 'l-def');
      cases.add('abc_' + seed + 'O' + 'def');
      cases.add(JSON.stringify({ note: seed }));
      for (const value of cases) {
        if (!MAIN_FAMILY_SEED.test(value) || !value.includes(seed)) continue;
        await assert.rejects(() => client.saveVault({ note: value }, 1), { code: 'wallet_seed_detected' });
        checked++;
      }
    }
  }
  assert.ok(checked > 1000, 'checked ' + checked);
  assert.equal(calls.length, 0);
});

test('seed-shaped pieces with an invalid checksum inside base64url data still pass', async () => {
  const { client, calls } = make();
  for (const ch of ['0', 'O', 'I', 'l', '-', '_']) {
    for (const fake of [FAKE_SEED, FAKE_SEED_SECP]) {
      await client.saveVault({ note: 'abc' + ch + fake + ch + 'xyz' }, 1);
    }
  }
  assert.equal(calls.length, 12);
});
