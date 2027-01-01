'use strict';

/**
 * Frontend wire-up (feature/pq-ux-wireup): the charity and vendor release screens use the
 * account-bound zero-knowledge key vault (verichar-key-vault.js, /v1/account/*) instead of the
 * legacy device-only key, register HYBRID post-quantum keys (P-256 + ML-KEM-768), keep the
 * opened vault in page memory only for the 30-minute account session, and never put a key in
 * storage. The crypto path the pages run is exercised end to end here, offline.
 */

const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const Vault = require('../src/keyVault');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const { validateFulfillment } = require('../src/condition');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
const inlineScript = (html, id) => {
  const m = html.match(new RegExp('<script id="' + id + '">([\\s\\S]*?)</script>'));
  assert.ok(m, id);
  return m[1];
};
const NEED = { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', destinationTag: 4021, totalDrops: '1200000', vendorAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe' };

describe('vault-held hybrid release keys work end to end (what charity.html and vendor.html run)', () => {
  let charity; let vendor; let kit;
  const pub = (made) => ({ publicKeyJwk: made.record.publicKeys.p256, mlKemPublicKey: made.record.publicKeys.mlKem768 });
  before(async () => {
    charity = await Vault.createVault({ passcode: 'charity pass 42', accountId: '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a91' });
    vendor = await Vault.createVault({ passcode: 'vendor pass 42!', accountId: '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a92' });
    kit = await kitLib.createReleaseKit({ need: NEED, keys: { vendor: pub(vendor), charity: pub(charity) }, requirePostQuantum: true });
  });

  it('the registered public key (vault publicKeys) is hybrid and matches the server keyId', () => {
    for (const made of [charity, vendor]) {
      const p = pub(made);
      assert.ok(kitLib.isHybridKey(p), 'ML-KEM-768 + P-256');
      assert.equal(partyKeys.keyIdFor(p.publicKeyJwk, p.mlKemPublicKey), made.record.publicKeys.keyId);
    }
  });

  it('charity: unlock with the passcode, re-lock its half to the vendor key (with ML-KEM), vendor recovers the fulfillment', async () => {
    const accountId = '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a91';
    const opened = await Vault.unlockWithPasscode(charity.record, 'charity pass 42', { accountId });
    Vault.wipe(opened.dek);
    const ck = Vault.releaseKeyFor(opened.payload, charity.record.publicKeys.keyId);
    const vendorKey = pub(vendor);
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: ck.privateKeyJwk, vendorKey });
    assert.equal(half.v, kitLib.HYBRID_SHARE_VERSION, 'the hand-off stays post-quantum');
    assert.equal(await kitLib.checkCharityHalfShape(half, kit.condition, vendorKey), null);
    const vOpened = await Vault.unlockWithPasscode(vendor.record, 'vendor pass 42!', { accountId: '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a92' });
    Vault.wipe(vOpened.dek);
    const vk = Vault.releaseKeyFor(vOpened.payload, vendor.record.publicKeys.keyId);
    const fulfillment = await kitLib.recoverFulfillmentAsVendor({ kit, charityHalf: half, vendorPrivateKeyJwk: vk.privateKeyJwk,
      expectedBinding: { condition: kit.condition, needId: NEED.id, destination: NEED.vendorAddress, destinationTag: NEED.destinationTag, amountDrops: NEED.totalDrops } });
    assert.ok(validateFulfillment(fulfillment, kit.condition));
  });

  it('a wrong passcode does not open the vault', async () => {
    await assert.rejects(Vault.unlockWithPasscode(charity.record, 'wrong pass 4242', { accountId: '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a91' }), /vault_unlock_failed/);
  });
});

for (const [file, id, role] of [['charity.html', 'vc-charity', 'charity'], ['vendor.html', 'vc-vendor', 'vendor']]) {
  describe(file + ': account-bound key vault wiring', () => {
    const html = read(file);
    const script = inlineScript(html, id);
    it('pins the key vault with SRI before the page script', () => {
      const m = html.match(/<script src="\/assets\/verichar-key-vault\.js" integrity="(sha384-[A-Za-z0-9+/=]+)"><\/script>/);
      assert.ok(m);
      assert.equal(m[1], 'sha384-' + require('node:crypto').createHash('sha384').update(fs.readFileSync(path.join(ROOT, 'backend/src/keyVault.js'))).digest('base64'));
      assert.ok(html.indexOf('verichar-key-vault.js') < html.indexOf('<script id="' + id + '">'));
      assert.match(html, /<div id="vaultBar" aria-live="polite"><\/div>/);
    });
    it('registers the HYBRID public key from the vault (zk_vault + mlKemPublicKey, Xaman-signed)', () => {
      assert.match(script, new RegExp("body: \\{ role: '" + role + "', publicKeyJwk: pub\\.publicKeyJwk, mlKemPublicKey: pub\\.mlKemPublicKey, keyProtection: 'zk_vault', via: 'xaman' \\}"));
      assert.doesNotMatch(script, /keyProtection: 'device_webauthn'/, 'no new device-only (classical) keys');
      assert.doesNotMatch(script, /(charity|vendor)Device\.setup\(/);
      assert.doesNotMatch(script, /indexedDB|\.setup\(/i, 'no key is ever kept only on the device');
      assert.match(script, /acctGet\(\('\/v1\/account\/vault\?action='/);
      assert.match(script, /acctGet\('\/v1\/account\/session'\)/);
    });
    it('unlocks with passcode or passkey, keeps it in memory only, and locks at the 30-minute session end', () => {
      assert.match(script, /Vault\.unlockWithPasscode\(/);
      assert.match(script, /Vault\.unlockWithPasskey\(/);
      assert.match(script, /Vault\.wipe\(opened\.dek\)/);
      assert.match(script, /until: s\.expiresAt/);
      assert.match(script, /setTimeout\(\(\) => lockVault\(VAULT_ENDED\)/);
      assert.match(script, /id="vaultLockNow">Lock now</);
      assert.match(script, /addEventListener\('pagehide'/);
      assert.doesNotMatch(script, /(localStorage|sessionStorage)\.setItem\([^)]*(vault|payload|privateKey)/i, 'the opened vault is never stored');
      assert.match(script, /credentials: 'include'/);
    });
    it('opens release keys from the vault by registered keyId and keeps older device-bound gifts releasable', () => {
      assert.match(script, /Vault\.releaseKeyFor\(vaultOpen\.payload, keyId\)/);
      assert.match(script, /keyProtection === 'zk_vault'/);
      assert.match(script, role === 'charity' ? /Kit\.charityDevice\.unlock\(\)/ : /Kit\.vendorDevice\.unlock\(\)/);
    });
  });
}

describe('charity.html: no crypto jargon or raw keys shown to charities', () => {
  const script = inlineScript(read('charity.html'), 'vc-charity');
  it('hands off with the vendor key INCLUDING its ML-KEM-768 part', () => {
    assert.match(script, /const vendorKey = \{ publicKeyJwk: keys\.body\.vendor\.publicKeyJwk, mlKemPublicKey: keys\.body\.vendor\.mlKemPublicKey \}/);
  });
  it('never offers to paste, download or display a key', () => {
    assert.doesNotMatch(script, /private-key\.jwk|PARTY_SEED|oracle:keys|textContent = [^;]*privateKeyJwk|JSON\.stringify\([^)]*privateKeyJwk/);
  });
});
