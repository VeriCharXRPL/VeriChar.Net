import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { GOOD_ENV } from './helpers.ts';

const mobile = join(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);

test('Expo resolves the full preview configuration, including every config plugin', () => {
  // Use the installed CLI so this check never downloads Expo.
  const expo = dirname(require.resolve('expo/package.json'));
  const result = spawnSync(process.execPath, [join(expo, 'bin', 'cli'), 'config', '--type', 'public', '--json'], {
    cwd: mobile,
    env: { ...process.env, ...GOOD_ENV, APP_VARIANT: 'preview', EXPO_NO_TELEMETRY: '1', EXPO_OFFLINE: '1' },
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  const config = JSON.parse(result.stdout) as { plugins?: unknown[] };
  assert.ok(Array.isArray(config.plugins) && config.plugins.length > 0);
});
