/**
 * Web parity for the phone vault (M0 crypto spec 1.4). Runs the byte-identical shared files against the Node
 * reference vectors (tests/fixtures/kat-node-vectors.json: TEST-ONLY key material, never production).
 * Device runs (Hermes + react-native-quick-crypto on physical iOS / Android) remain an M0 exit criterion.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Vault from '../src/crypto/shared/keyVault.js';
import Kit from '../src/crypto/shared/releaseKit.js';
import { deriveAuthVerifier, isVaultOpen, lockVault, openVaultWithPasscode, relockForVendor, vaultReleaseKey } from '../src/crypto/vault.ts';
import { createHardwareSlot, type SecureSlotStore } from '../src/crypto/hardwareSlot.ts';

const here = new URL('.', import.meta.url);
const at = (rel: string) => fileURLToPath(new URL(rel, here).href);
const V = JSON.parse(readFileSync(at('./fixtures/kat-node-vectors.json'), 'utf8'));
const sha = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const later = () => new Date(Date.now() + 30 * 60_000).toISOString();

test('shared crypto files are byte-identical to backend/src (no fork of the protocol)', () => {
  for (const [copy, src] of [['keyVault.js', 'keyVault.js'], ['releaseKit.js', 'releaseKit.js'], ['vendor/verichar-pq.js', 'vendor/verichar-pq.js']]) {
    assert.equal(sha(at('../src/crypto/shared/' + copy)), sha(at('../../backend/src/' + src)), copy);
  }
});

test('K1 ML-KEM-768 keygen(seed 00..3f) matches the Node reference', async () => {
  const pq = (await import('../src/crypto/shared/vendor/verichar-pq.js')).default as { ml_kem768: { keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } } };
  const k = pq.ml_kem768.keygen(Uint8Array.from(Buffer.from(V.mlkem.seedHex, 'hex')));
  assert.equal(createHash('sha256').update(k.publicKey).digest('hex'), V.mlkem.pkSha256);
  assert.equal(createHash('sha256').update(k.secretKey).digest('hex'), V.mlkem.skSha256);
});

test('K3/K4 PBKDF2-600k + HKDF authVerifier equals the reference', async () => {
  assert.equal(Vault.PBKDF2_ITERATIONS, 600_000);
  assert.equal(await deriveAuthVerifier(V.vault.passcode, V.vault.record.kdf), V.vault.authVerifier);
});

test('K5 AES-256-GCM ct||tag layout parity', async () => {
  const key = await webcrypto.subtle.importKey('raw', new Uint8Array(32).fill(0x42), 'AES-GCM', false, ['encrypt']);
  const out = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12).fill(7), additionalData: new TextEncoder().encode('{"purpose":"kat"}'), tagLength: 128 }, key, new TextEncoder().encode('verichar kat')));
  assert.equal(hex(out), V.aesgcm.ctAndTagHex);
});

test('K7 the phone opens a web-created vault; wrong passcode fails; lock clears it', async () => {
  lockVault();
  const verifier = await openVaultWithPasscode(V.vault.record, V.vault.passcode, { accountId: V.vault.accountId, sessionExpiresAt: later() });
  assert.equal(verifier, V.vault.authVerifier);
  assert.ok(isVaultOpen());
  assert.equal(vaultReleaseKey(V.vault.expectedKeyId)?.keyId, V.vault.expectedKeyId);
  lockVault();
  assert.equal(isVaultOpen(), false);
  assert.equal(vaultReleaseKey(V.vault.expectedKeyId), null);
  await assert.rejects(() => openVaultWithPasscode(V.vault.record, 'wrong horse battery', { accountId: V.vault.accountId, sessionExpiresAt: later() }), { code: 'vault_unlock_failed' });
  await assert.rejects(() => openVaultWithPasscode(V.vault.record, V.vault.passcode, { accountId: 'someone-else', sessionExpiresAt: later() }), { code: 'vault_unlock_failed' });
});

test('K8 relockCharityHalf (shared copy) re-locks to the vendor and opens to the same share', async () => {
  const hk = V.hybridKeys; const kit = V.hybrid.kit;
  const half = await Kit.relockCharityHalf({ kit, charityPrivateKeyJwk: hk.charityPriv, vendorKey: { publicKeyJwk: hk.vendorPub, mlKemPublicKey: hk.vendorMlKem } });
  assert.equal(half.recipient, 'vendor'); assert.equal(half.v, V.hybrid.relockedHalf.v); assert.equal(half.alg, V.hybrid.relockedHalf.alg);
  const plain = await Kit.openShare(half, hk.vendorPriv, { recipient: 'vendor', condition: kit.condition });
  assert.equal(plain.y, V.hybrid.charitySharePlain.y);
  const ref = await Kit.openShare(V.hybrid.relockedHalf, hk.vendorPriv, { recipient: 'vendor', condition: kit.condition });
  assert.equal(ref.y, V.hybrid.charitySharePlain.y);
});

test('K11 tampered shares / wrong keys are rejected', async () => {
  const hk = V.hybridKeys; const kit = V.hybrid.kit;
  const bad = { ...V.hybrid.relockedHalf, kemCt: V.hybrid.relockedHalf.kemCt.replace(/^./, (c: string) => (c === 'A' ? 'B' : 'A')) };
  await assert.rejects(() => Kit.openShare(bad, hk.vendorPriv, { recipient: 'vendor', condition: kit.condition }));
  await assert.rejects(() => Kit.openShare(V.hybrid.relockedHalf, hk.charityPriv, { recipient: 'vendor', condition: kit.condition }));
});

test('relockForVendor: verifyPartyKeys runs BEFORE re-lock and fails closed', async () => {
  const hk = V.hybridKeys; const kit = V.hybrid.kit; const need = { id: V.hybrid.need.id, vendorAddress: V.hybrid.need.vendorAddress };
  const unsigned = { vendor: { publicKeyJwk: hk.vendorPub, mlKemPublicKey: hk.vendorMlKem, keyId: hk.vendorKeyId }, charity: { keyId: hk.charityKeyId } };
  await assert.rejects(() => relockForVendor({ kit, keys: unsigned, need, network: 'testnet' }), { code: 'vendor_key_unverified' });
  await assert.rejects(() => relockForVendor({ kit, keys: unsigned, need, network: 'mainnet' as never }), { code: 'network_not_testnet' });

  // Ordering + success path with the verifier stubbed (signed-record verification itself is covered by backend releaseKit tests).
  const real = Kit.verifyPartyKeys; const calls: string[] = [];
  const realRelock = Kit.relockCharityHalf;
  (Kit as { verifyPartyKeys: unknown }).verifyPartyKeys = async () => { calls.push('verify'); return { vendor: { keyId: hk.vendorKeyId, address: need.vendorAddress }, charity: { keyId: hk.charityKeyId, address: 'rCharity' }, postQuantum: true }; };
  (Kit as { relockCharityHalf: unknown }).relockCharityHalf = async (x: Parameters<typeof realRelock>[0]) => { calls.push('relock'); return realRelock(x); };
  try {
    lockVault();
    await assert.rejects(() => relockForVendor({ kit, keys: unsigned, need, network: 'testnet' }), { code: 'vault_locked' });
    // open a vault whose key IS the charity key from the vectors: build it with keyVault.createVault-equivalent payload injection
    const { setOpen } = await import('../src/crypto/vault.ts');
    setOpen({ keys: [{ keyId: hk.charityKeyId, keyVersion: 1, p256: { x: hk.charityPriv.x, y: hk.charityPriv.y, d: hk.charityPriv.d }, mlKemSeed: hk.charityPriv.mlkem768Seed }] }, 'x', later());
    const half = await relockForVendor({ kit, keys: unsigned, need, network: 'testnet' });
    assert.deepEqual(calls.slice(-2), ['verify', 'relock']);
    assert.equal((await Kit.openShare(half, hk.vendorPriv, { recipient: 'vendor', condition: kit.condition })).y, V.hybrid.charitySharePlain.y);
    (Kit as { verifyPartyKeys: unknown }).verifyPartyKeys = async () => ({ vendor: { keyId: hk.vendorKeyId, address: need.vendorAddress }, charity: { keyId: 'f'.repeat(64), address: 'rCharity' }, postQuantum: true });
    const before = calls.length;
    await assert.rejects(() => relockForVendor({ kit, keys: unsigned, need, network: 'testnet' }), { code: 'vendor_key_unverified' });
    assert.equal(calls.length, before, 'no re-lock after a failed verification');
  } finally { (Kit as { verifyPartyKeys: unknown }).verifyPartyKeys = real; (Kit as { relockCharityHalf: unknown }).relockCharityHalf = realRelock; lockVault(); }
});

test('phone-only Face ID slot: wraps the same DEK with keyVault, opens the server record, never touches it', async () => {
  const mem = new Map<string, string>(); let available = true;
  const store: SecureSlotStore = { isAvailable: async () => available, set: async (k, v) => { mem.set(k, v); }, get: async (k) => mem.get(k) ?? null, remove: async (k) => { mem.delete(k); } };
  const sha256Hex = async (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
  const hw = createHardwareSlot(store, sha256Hex);
  const { record } = await Vault.createVault({ passcode: 'correct horse 42', accountId: 'acct-1' });
  const before = JSON.stringify(record);
  const opened = await Vault.unlockWithPasscode(record, 'correct horse 42', { accountId: 'acct-1' });
  await hw.enable(record, 'acct-1', opened.dek, opened.payload);
  assert.equal(JSON.stringify(record), before, 'server record unchanged (slot is device-local only)');
  const [key, value] = [...mem.entries()][0]!;
  assert.match(key, /^vc\.hw\.[0-9a-f]{32}$/); assert.ok(!key.includes('acct-1'));
  assert.ok(!value.includes(hex(opened.dek)), 'the raw DEK is never stored');
  const r = await hw.unlock(record, 'acct-1');
  assert.ok(r); assert.equal(hex(r!.dek), hex(opened.dek));
  assert.equal(Vault.currentKey(r!.payload).keyId, record.publicKeys.keyId);
  assert.equal(await hw.unlock(record, 'acct-2'), null);
  mem.set(key, value.replace('"v":1', '"v":2'));
  assert.equal(await hw.unlock(record, 'acct-1'), null); assert.equal(mem.size, 0, 'tampered slot removed (fall back to passcode)');
  available = false;
  await assert.rejects(() => hw.enable(record, 'acct-1', opened.dek, opened.payload), /hardware_unlock_unavailable/);
});
