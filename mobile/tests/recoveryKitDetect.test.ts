/** An existing Vault Recovery Kit is detected from the server record and never silently replaced. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const settings = readFileSync(root + '/src/screens/SettingsScreen.tsx', 'utf8');

test('Create Vault Recovery Kit is offered only when the server record has no recovery slot', () => {
  assert.match(settings, /setKitOnServer\(v \? \(hasRecoverySlot\(v\.vault\) \? 'yes' : 'no'\) : 'unknown'\)/);
  assert.match(settings, /kitOnServer === 'no' && !hasRecoverySlot\(pendingRecord\) && !migrateKit \? <Button label="Create Vault Recovery Kit"/);
  assert.match(settings, /!legacy && kitOnServer === 'no' \? <Button label="Create Vault Recovery Kit"/);
  assert.doesNotMatch(settings, /\) : !legacy \? <Button label="Create Vault Recovery Kit"/);
});

test('creating a Recovery Kit refuses when the server record, the pending record, or a kit just made already has one', () => {
  const start = settings.indexOf('const createRecoveryKit = () => run(async () => {');
  const body = settings.slice(start, settings.indexOf('Vault.addRecoverySlot(base', start));
  assert.ok(start > 0);
  assert.match(body, /if \(hasRecoverySlot\(v\.vault\) \|\| hasRecoverySlot\(pendingRecord\) \|\| migrateKit\) \{/);
});

test('starting a new vault checks the server for an existing vault first', () => {
  const start = settings.indexOf('const createVault = () => run(async () => {');
  const body = settings.slice(start, settings.indexOf('Vault.createVaultForPasskey', start));
  assert.match(body, /const existing = await fetchVaultOrNone\(\);\s*if \(existing\)/);
});
