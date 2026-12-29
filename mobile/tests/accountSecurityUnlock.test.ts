/**
 * Account & Security gate: a registered passkey never leaves the person on the generic error,
 * and a session the server already accepts for settings opens without another passkey prompt.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL('..', import.meta.url).pathname;
const settings = readFileSync(root + 'src/screens/SettingsScreen.tsx', 'utf8');
const passkeys = readFileSync(root + 'src/auth/passkeys.ts', 'utf8');
const copy = readFileSync(root + 'src/ui/copy.ts', 'utf8');
const kit = readFileSync(root + 'src/ui/kit.tsx', 'utf8');

test('Android passkey prompt rejection maps to an existing passkey sentence, not the generic error', () => {
  assert.doesNotMatch(copy, /Passkey Get/);
  const fn = passkeys.slice(passkeys.indexOf('export function passkeyPromptFailureMessage'), passkeys.indexOf('export async function registerPasskey'));
  assert.match(fn, /The passkey prompt was cancelled\. Account & Security is still locked\./);
  assert.match(fn, /Could not confirm with your passkey\./);
  assert.match(fn, /cancel/i);
});

test('gate asks the server first, catches a thrown passkey prompt, and opens the passcode + 2-step fallback', () => {
  const open = settings.slice(settings.indexOf('const openSecurity'), settings.indexOf('useEffect('));
  assert.match(open, /api\.getSecurity\(\)/);
  assert.match(open, /passkey_step_up_required/);
  assert.match(open, /passkeyPromptFailureMessage/);
  const caught = open.slice(open.indexOf('A failed or closed passkey prompt'));
  assert.ok(open.indexOf('stepUpWithPasskey(api)') < open.indexOf('A failed or closed passkey prompt'));
  assert.match(caught, /ok: false/);
  assert.match(open, /if \(!stepped\.ok\) \{ setLockMsg\(stepped\.message\); setFallback\(true\); return; \}/);
  // No passkey: the device check stays as it was.
  assert.match(open, /unlockAccountSecurity\(authenticate\)/);
});

test('Account & Security header subtitle can wrap, and the gate is not a framed card', () => {
  assert.match(kit, /style=\{s\.brandSmall\} numberOfLines=\{2\}/);
  assert.match(settings, /<Workspace\s+plain\s+subtitle="Account & security"/);
  assert.match(kit, /plain \? s\.plain : s\.card/);
});
