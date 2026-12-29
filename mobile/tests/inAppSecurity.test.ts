/**
 * In-app Account & Security: biometric unlock of the security controls, live status lines,
 * passcode set / change (including vault re-wrap), and no browser trip to verichar.net/account.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SECURITY_UNLOCK_OPTIONS, unlockAccountSecurity } from '../src/auth/securityUnlock.ts';
import { UNLOCK_OPTIONS } from '../src/auth/appLock.ts';
import { saveAccountPasscode, securitySummary } from '../src/flows/accountSecurity.ts';
import { newPasscodeVerifier } from '../src/crypto/vault.ts';
import Vault from '../src/crypto/shared/keyVault.js';
import type { ApiClient } from '../src/api/client.ts';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const src = (p: string) => readFileSync(root + 'src/' + p, 'utf8');

test('security unlock uses Face ID / fingerprint with the device passcode fallback, and never a browser', async () => {
  assert.equal(SECURITY_UNLOCK_OPTIONS.disableDeviceFallback, false);
  assert.equal(SECURITY_UNLOCK_OPTIONS.fallbackLabel, UNLOCK_OPTIONS.fallbackLabel);
  assert.match(SECURITY_UNLOCK_OPTIONS.promptMessage, /Account & Security/);
  let seen: unknown;
  const ok = await unlockAccountSecurity(async (options) => { seen = options; return { success: true }; });
  assert.deepEqual(ok, { ok: true });
  assert.equal((seen as { disableDeviceFallback: boolean }).disableDeviceFallback, false);
  const cancelled = await unlockAccountSecurity(async () => ({ success: false, error: 'user_cancel' }));
  assert.equal(cancelled.ok, false);
  if (!cancelled.ok) assert.equal(cancelled.cancelled, true);
  const missing = await unlockAccountSecurity(async () => ({ success: false, error: 'not_enrolled' }));
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.match(missing.message, /Face ID, fingerprint, or a passcode/);
});

test('status lines are plain English from the account security status', () => {
  const summary = securitySummary({
    account: { id: 'a', role: 'charity', address: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', signInContact: { method: 'email', sentTo: 'b***@example.org' } },
    passcode: { set: true, lockedUntil: null },
    secondFactor: { enabled: true, totp: true, email: false, sms: false },
  }, 'charity');
  assert.equal(summary.signedInAs, 'b***@example.org');
  assert.equal(summary.accountType, 'Charity');
  assert.equal(summary.passcode, 'Set');
  assert.match(summary.twoStep, /^On: authenticator app$/);
  assert.equal(summary.signingLinked, true);
  assert.match(summary.signing, /^Connected/);
  assert.match(summary.appUnlock, /Face ID, fingerprint, or your phone passcode/);

  const fresh = securitySummary({
    account: { id: 'b', role: 'vendor', address: null, signInContact: { method: 'sms', sentTo: '***0142' } },
    passcode: { set: false, lockedUntil: null },
    secondFactor: { enabled: false },
  }, 'vendor');
  assert.equal(fresh.accountType, 'Vendor');
  assert.equal(fresh.passcode, 'Not set yet');
  assert.equal(fresh.twoStep, 'Off');
  assert.equal(fresh.signing, 'Not connected yet');
});

test('passcode: first set sends only the verifier; a change with no vault sends the current verifier', async () => {
  const calls: { name: string; args: unknown[] }[] = [];
  const api = {
    getSecurity: async () => ({ account: { id: 'acct', role: 'vendor', address: null }, passcode: { set: true, lockedUntil: null }, vault: { present: false } }),
    getKdf: async () => ({ kdf: (await newPasscodeVerifier('current-passcode')).kdf }),
    setPasscode: async (...args: unknown[]) => { calls.push({ name: 'set', args }); return {}; },
    getVault: async () => { throw new Error('vault should not be read'); },
    rotatePasscode: async () => { throw new Error('rotate should not run'); },
  } as unknown as Pick<ApiClient, 'getSecurity' | 'getKdf' | 'setPasscode' | 'getVault' | 'rotatePasscode'>;

  const set = await saveAccountPasscode(api, { current: '', next: 'a-new-passcode', again: 'a-new-passcode', alreadySet: false });
  assert.deepEqual(set, { ok: true });
  assert.equal(calls[0]!.args.length, 2);
  assert.equal(typeof calls[0]!.args[0], 'string');
  assert.notEqual(calls[0]!.args[0], 'a-new-passcode');

  const changed = await saveAccountPasscode(api, { current: 'current-passcode', next: 'a-newer-passcode', again: 'a-newer-passcode', alreadySet: true });
  assert.deepEqual(changed, { ok: true });
  assert.equal(calls[1]!.args.length, 3);
  assert.equal(typeof calls[1]!.args[2], 'string');
});

test('passcode: a legacy vault with a passcode slot must be updated before the sign-in passcode changes', async () => {
  const accountId = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
  const created = await Vault.createVault({ passcode: 'current-passcode', accountId });
  const api = {
    getSecurity: async () => ({ account: { id: accountId, role: 'charity', address: null }, passcode: { set: true, lockedUntil: null }, vault: { present: true } }),
    getKdf: async () => { throw new Error('kdf not used'); },
    setPasscode: async () => { throw new Error('must not change the passcode while a legacy vault still uses it'); },
    getVault: async () => ({ vault: created.record, vaultVersion: 1 }),
    rotatePasscode: async () => { throw new Error('must not re-wrap a legacy vault under a new passcode'); },
  } as unknown as Pick<ApiClient, 'getSecurity' | 'getKdf' | 'setPasscode' | 'getVault' | 'rotatePasscode'>;
  const out = await saveAccountPasscode(api, { current: 'current-passcode', next: 'a-newer-passcode', again: 'a-newer-passcode', alreadySet: true });
  assert.equal(out.ok, false);
  assert.equal((out as { code: string }).code, 'vault_update_required');
});

test('passcode: changing the sign-in passcode does not touch a vault that has no passcode slot', async () => {
  const accountId = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
  const created = await Vault.createVault({ passcode: 'current-passcode', accountId });
  const withPrf = await Vault.addPrfSlot(created.record, {
    dek: created.dek, payload: created.payload, prfOutput: new Uint8Array(32).fill(1),
    credentialId: Buffer.alloc(16, 2).toString('base64url'), prfSalt: Buffer.alloc(32, 3).toString('base64url'),
    rpId: 'verichar.net', accountId,
  });
  const kit = await Vault.addRecoverySlot(withPrf, { dek: created.dek, payload: created.payload, accountId });
  const migrated = await Vault.removePasscodeSlot(kit.record, { dek: created.dek, payload: created.payload, accountId });
  const record = await Vault.sealAsNewVault(migrated, { dek: created.dek, payload: created.payload, accountId });
  const kdf = Vault.newKdf();
  const calls: string[] = [];
  const api = {
    getSecurity: async () => ({ account: { id: accountId, role: 'charity', address: null }, passcode: { set: true, lockedUntil: null }, vault: { present: true } }),
    getKdf: async () => ({ kdf }),
    setPasscode: async () => { calls.push('set'); return { ok: true }; },
    getVault: async () => ({ vault: record, vaultVersion: 1 }),
    rotatePasscode: async () => { throw new Error('a migrated vault is not re-wrapped by the passcode'); },
  } as unknown as Pick<ApiClient, 'getSecurity' | 'getKdf' | 'setPasscode' | 'getVault' | 'rotatePasscode'>;
  const out = await saveAccountPasscode(api, { current: 'current-passcode', next: 'a-newer-passcode', again: 'a-newer-passcode', alreadySet: true });
  assert.deepEqual(out, { ok: true });
  assert.deepEqual(calls, ['set']);
});

test('Settings keeps Account & Security in the app: biometric gate, no verichar.net/account redirect', () => {
  const settings = src('screens/SettingsScreen.tsx');
  assert.doesNotMatch(settings, /verichar\.net\/account/);
  assert.doesNotMatch(settings, /Manage passcode and 2-step on verichar\.net/);
  assert.match(settings, /unlockAccountSecurity/);
  assert.match(settings, /Unlock with Face ID or fingerprint/);
  assert.match(settings, /getSecurity/);
  assert.match(settings, /saveAccountPasscode/);
  assert.match(settings, /enrollTotp/);
  assert.match(settings, /linkAccount/);
  assert.match(settings, /label="Delete account"/);
  assert.match(settings, /App unlock/);
  const app = src('App.tsx');
  assert.match(app, /authenticate=\{\(options\) => LocalAuthentication\.authenticateAsync\(options\)\}/);
  assert.doesNotMatch(app, /verichar\.net\/account/);
  for (const f of ['ui/copy.ts', 'screens/charity/CharityNeeds.tsx', 'screens/vendor/VendorEarnings.tsx']) {
    assert.doesNotMatch(src(f), /verichar\.net\/account/, f);
  }
  assert.doesNotMatch(src('screens/vendor/VendorEarnings.tsx'), /verichar\.net/);
});
