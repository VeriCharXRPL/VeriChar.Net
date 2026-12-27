import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

describe('One-tap Take drop-off photo capture (mobile)', () => {
  it('merges photo and foreground GPS into one single "Take drop-off photo" button on ProofWorkspace and ConfirmWorkspace', () => {
    const proof = readFileSync(join(ROOT, 'src/screens/vendor/ProofWorkspace.tsx'), 'utf8');
    const confirm = readFileSync(join(ROOT, 'src/screens/charity/ConfirmWorkspace.tsx'), 'utf8');

    const screens: ReadonlyArray<readonly [string, string]> = [['ProofWorkspace.tsx', proof], ['ConfirmWorkspace.tsx', confirm]];
    for (const [name, src] of screens) {
      assert.match(src, /Take drop-off photo/, name + ' must render the one-tap Take drop-off photo button');
      assert.match(src, /captureDropOff/, name + ' must combine photo and foreground GPS in one handler');
      assert.doesNotMatch(src, /Get my location|Check my location/, name + ' must not render a separate GPS capture button');
      assert.doesNotMatch(src, /startLocationUpdatesAsync|requestBackgroundPermissionsAsync|watchPositionAsync/i, name + ' must never use background GPS tracking');
    }
  });
});
