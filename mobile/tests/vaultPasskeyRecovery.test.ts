/**
 * App vault matches the website: account passkey (WebAuthn PRF) opens the vault with the same slot format,
 * "Add a passkey" adds a vault PRF slot, the vault can be created and opened with the Recovery Kit on the phone,
 * and a refused vault fetch never counts as "no vault".
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Vault from '../src/crypto/shared/keyVault.js';
import { lockVault, openVaultDek, openVaultPayload, openVaultWithPasscode, setOpen } from '../src/crypto/vault.ts';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const src = (f: string) => readFileSync(root + '/src/' + f, 'utf8');
const later = () => new Date(Date.now() + 600_000).toISOString();
const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

test('a vault made on the phone opens with a passkey PRF slot in the website format, and with its Recovery Kit', async () => {
  const accountId = 'acct-mobile-vault';
  const made = await Vault.createVault({ passcode: 'correct horse 42', accountId });
  const prfOutput = crypto.getRandomValues(new Uint8Array(32));
  const prfSalt = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const credentialId = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const withPasskey = await Vault.addPrfSlot(made.record, { dek: made.dek, payload: made.payload, prfOutput, credentialId, prfSalt, rpId: 'verichar.net', accountId });
  const slots = (withPasskey.slots as { kind: string; credentialId?: string; prfSalt?: string; rpId?: string }[]).filter((x) => x.kind === 'webauthn_prf' && x.rpId === 'verichar.net');
  assert.equal(slots.length, 1);
  assert.deepEqual([slots[0]!.credentialId, slots[0]!.prfSalt, slots[0]!.rpId], [credentialId, prfSalt, 'verichar.net']);
  const byPrf = await Vault.unlockWithPrf(withPasskey, { prfOutput, credentialId, accountId });
  assert.equal(byPrf.payload.keys.length, 1);

  const kit = await Vault.addRecoverySlot(withPasskey, { dek: made.dek, payload: made.payload, accountId });
  const byKit = await Vault.unlockWithRecoveryKey(kit.record, kit.recoveryKey, { accountId });
  assert.equal(byKit.payload.keys[0]!.keyId, made.record.publicKeys.keyId);
  assert.match(kit.recoveryKey, /^VC-RK1-/);
  // Only wrapped slots are stored: no PRF output, no Recovery Key.
  const stored = JSON.stringify(kit.record);
  assert.ok(!stored.includes(b64u(prfOutput)));
  assert.ok(!stored.includes(kit.recoveryKey));
});

test('the open vault keeps its DEK in memory only until it locks', async () => {
  const accountId = 'acct-dek';
  const made = await Vault.createVault({ passcode: 'correct horse 42', accountId });
  assert.equal(openVaultDek(), null);
  await openVaultWithPasscode(made.record, 'correct horse 42', { accountId, sessionExpiresAt: later() });
  assert.ok(openVaultDek() instanceof Uint8Array);
  assert.ok(openVaultPayload());
  const held = openVaultDek()!;
  lockVault();
  assert.equal(openVaultDek(), null);
  assert.ok(held.every((b) => b === 0), 'DEK wiped on lock');
  // Opened without its DEK (older callers): slot changes are refused rather than guessed.
  setOpen(made.payload, made.record.publicKeys.keyId, later());
  assert.equal(openVaultDek(), null);
  lockVault();
});

test('passkey PRF stays on the phone and uses base64url PRF inputs', () => {
  const pk = src('auth/passkeys.ts');
  assert.match(pk, /extensions: \{ prf: \{ evalByCredential \} \}/);
  assert.match(pk, /extensions: \{ prf: \{ eval: \{ first: prfSalt \} \} \}/);
  assert.match(pk, /Vault\.unlockWithPrf\(/);
  assert.match(pk, /clientExtensionResults: \{\}/, 'extension results are never sent to the server');
  assert.doesNotMatch(pk, /prfOutput[^\n]*api\./);
});

test('a refused vault fetch stops the confirmation instead of counting as no vault', () => {
  const sheet = src('sheets/StepUpSheet.tsx');
  assert.doesNotMatch(sheet, /getVault\(\)\.catch\(\(\) => null\)/);
  assert.match(sheet, /e\.status === 404 && e\.code === 'vault_not_found'/);
  assert.match(sheet, /unlockVaultWithAccountPasskey/);
  const settings = src('screens/SettingsScreen.tsx');
  assert.match(settings, /Create my vault/);
  assert.match(settings, /Create Vault Recovery Kit/);
  assert.match(settings, /Unlock with Recovery Kit/);
  assert.match(settings, /sign-in recovery codes/);
});

test('legacy vault migration bumps vaultVersion once when targetVersion is supplied (Issue 1 / B)', async () => {
  const accountId = 'acct-legacy-mig';
  const legacy = await Vault.createVault({ passcode: 'correct horse 42', accountId });
  assert.equal(legacy.record.vaultVersion, 1);
  const prfOutput = crypto.getRandomValues(new Uint8Array(32));
  const prfSalt = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const credentialId = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const withPrf = await Vault.addPrfSlot(legacy.record, { dek: legacy.dek, payload: legacy.payload, prfOutput, credentialId, prfSalt, rpId: 'verichar.net', accountId });
  const withKit = await Vault.addRecoverySlot(withPrf, { dek: legacy.dek, payload: legacy.payload, accountId });
  const migrated = await Vault.removePasscodeSlot(withKit.record, { dek: legacy.dek, payload: legacy.payload, accountId, targetVersion: 2 });
  assert.equal(migrated.vaultVersion, 2);
  assert.equal(Vault.hasPasscodeSlot(migrated), false);
  const byPrf = await Vault.unlockWithPrf(migrated, { prfOutput, credentialId, accountId });
  assert.equal(byPrf.payload.keys[0]!.keyId, legacy.record.publicKeys.keyId);
  const byKit = await Vault.unlockWithRecoveryKey(migrated, withKit.recoveryKey, { accountId });
  assert.equal(byKit.payload.keys[0]!.keyId, legacy.record.publicKeys.keyId);
});

test('mobile StepUpSheet runs server passkey step-up after 5 min, iOS falls back cleanly, and AASA has no TODO placeholder (Issues 4 & 5 / C & D)', () => {
  const pk = src('auth/passkeys.ts');
  assert.match(pk, /export async function passkeyStepUpAndUnlockVault/);
  assert.ok(pk.includes('api.passkeyStepUpOptions()'));
  assert.ok(pk.includes('api.passkeyStepUpVerify('));
  assert.ok(pk.includes('IOS_PASSKEYS_ASSOCIATED = false'));
  const sheet = src('sheets/StepUpSheet.tsx');
  assert.ok(sheet.includes('passkeyStepUpAndUnlockVault'));
  assert.ok(sheet.includes('stepUpWithPasskey'));
  assert.ok(!sheet.includes("throw Object.assign(new Error(), { code: 'step_up_required' })"));
  const settings = src('screens/SettingsScreen.tsx');
  assert.ok(settings.includes('targetVersion: v.vaultVersion + 1'));
  assert.match(settings, /mergeMigrationSlots/);
  assert.match(settings, /role !== 'donor'/);
  const aasa = readFileSync(root + '/../.well-known/apple-app-site-association', 'utf8');
  assert.doesNotMatch(aasa, /TODO/);
  const parsed = JSON.parse(aasa);
  assert.deepEqual(parsed.webcredentials.apps, []);
});

test('iOS hides Unlock with passkey on a locked vault until passkeys are associated; Recovery Kit stays available', () => {
  const settings = src('screens/SettingsScreen.tsx');
  const button = '<Button label="Unlock with passkey" busy={busy} onPress={() => { void unlockVaultPasskey(); }} />';
  assert.ok(settings.includes('{isIosPasskeysUnavailable() ? null : ' + button + '}'));
  assert.equal(settings.split('label="Unlock with passkey"').length - 1, 1);
  const at = settings.indexOf(button);
  assert.ok(settings.slice(at, at + 500).includes('Unlock with Recovery Kit'));
});
