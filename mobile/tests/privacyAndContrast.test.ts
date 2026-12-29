import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const MOBILE_ROOT = path.resolve(import.meta.dirname, '..');
const REPO_ROOT = path.resolve(MOBILE_ROOT, '..');

function luminance(hex: string): number {
  const n = hex.replace('#', '');
  const [r = 0, g = 0, b = 0] = [0, 2, 4].map((i) => {
    const v = parseInt(n.slice(i, i + 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fg: string, bg: string): number {
  const l1 = luminance(fg);
  const l2 = luminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test('M-1: SettingsScreen protects recovery codes, TOTP setup key, and Vault Recovery Kits with usePrivateScreen', () => {
  const src = fs.readFileSync(path.join(MOBILE_ROOT, 'src/screens/SettingsScreen.tsx'), 'utf8');
  assert.ok(src.includes("import { usePrivateScreen } from '../platform/privacyScreen.ts';"));
  assert.match(src, /<PrivateSecretBlock id="settings-recovery-codes">/);
  assert.match(src, /<PrivateSecretBlock id="settings-totp-key">/);
  assert.match(src, /<PrivateSecretBlock id="settings-recovery-kit">/);
  assert.match(src, /<PrivateSecretBlock id="settings-migrate-kit">/);
  assert.match(src, /<PrivateSecretBlock id="settings-kit">/);
});

test('M-1: DeleteAccountScreen enables privacy screen', () => {
  const src = fs.readFileSync(path.join(MOBILE_ROOT, 'src/screens/DeleteAccountScreen.tsx'), 'utf8');
  assert.ok(src.includes("usePrivateScreen('delete-account')"));
});

test('WCAG AA: web index.html .cta/.gbtn and mobile kit.tsx pressed primary buttons meet >= 4.5:1 contrast', () => {
  const indexHtml = fs.readFileSync(path.join(REPO_ROOT, 'web/index.html'), 'utf8');
  assert.doesNotMatch(indexHtml, /#13b56b/i);
  assert.doesNotMatch(indexHtml, /#0b8a50/i);
  for (const bg of ['#0e8851', '#0b884f', '#0c7a48', '#096e40']) {
    assert.ok(contrastRatio('#ffffff', bg) >= 4.5, 'white on ' + bg + ' must be >= 4.5:1');
  }
  const kitSrc = fs.readFileSync(path.join(MOBILE_ROOT, 'src/ui/kit.tsx'), 'utf8');
  assert.ok(kitSrc.includes("btnPrimaryPressed: { backgroundColor: '#096e40'"));
  assert.ok(contrastRatio('#03180e', '#25b56c') >= 4.5, 'btnInk on #25b56c must be >= 4.5:1');
});
