import test from 'node:test';
import assert from 'node:assert/strict';
import { createAppLock } from '../src/auth/appLock.ts';

const TOKEN_A = 'vcas_' + 'a'.repeat(64);
const TOKEN_B = 'vcas_' + 'b'.repeat(64);

/** A remembered device-bound session: the refresh during unlock rotates the token but does not end the sign-in. */
function rotatingLock(options: { rotate?: boolean; clearDuringVerify?: boolean; backgroundDuringVerify?: boolean } = {}) {
  let token: string | null = TOKEN_A;
  let sessionGeneration = 1;
  const counts = { expired: 0 };
  const lock = createAppLock({
    authenticate: async () => ({ success: true }),
    currentSession: () => token,
    currentSessionGeneration: () => sessionGeneration,
    verifySession: async () => {
      if (options.clearDuringVerify) { token = null; sessionGeneration += 1; return; }
      if (options.rotate !== false) token = TOKEN_B;
      if (options.backgroundDuringVerify) lock.appState('background');
    },
    onExpired: () => { counts.expired += 1; token = null; sessionGeneration += 1; lock.cleared(); },
    onSignOut: async () => { token = null; sessionGeneration += 1; lock.cleared(); },
  });
  return { lock, counts, token: () => token, clear: () => { token = null; sessionGeneration += 1; } };
}

test('unlock: a token rotated by the refresh check keeps the remembered session unlocked', async () => {
  const f = rotatingLock();
  f.lock.restored();
  assert.equal(f.lock.getState().phase, 'locked');
  assert.equal(await f.lock.unlock(), true);
  assert.equal(f.lock.getState().phase, 'unlocked');
  assert.equal(f.counts.expired, 0);
  assert.equal(f.token(), TOKEN_B);
});

test('unlock: rotation while the device-passcode screen backgrounds the app still unlocks on return', async () => {
  const f = rotatingLock({ backgroundDuringVerify: true });
  f.lock.restored();
  assert.equal(await f.lock.unlock(), false);
  f.lock.appState('active');
  assert.equal(f.lock.getState().phase, 'unlocked');
  assert.equal(f.counts.expired, 0);
});

test('unlock: a session cleared during the refresh check still ends the sign-in', async () => {
  const f = rotatingLock({ clearDuringVerify: true });
  f.lock.restored();
  assert.equal(await f.lock.unlock(), false);
  assert.equal(f.counts.expired, 1);
  assert.equal(f.lock.getState().phase, 'signedOut');
});

test('unlock: without a generation, a changed token is still treated as a different session', async () => {
  let token: string | null = TOKEN_A;
  let expired = 0;
  const lock = createAppLock({
    authenticate: async () => ({ success: true }),
    currentSession: () => token,
    verifySession: async () => { token = TOKEN_B; },
    onExpired: () => { expired += 1; token = null; lock.cleared(); },
    onSignOut: async () => undefined,
  });
  lock.restored();
  assert.equal(await lock.unlock(), false);
  assert.equal(expired, 1);
});
