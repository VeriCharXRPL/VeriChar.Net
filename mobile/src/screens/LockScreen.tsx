import { createContext, useEffect, useRef } from 'react';
import { usePrivateScreen } from '../platform/privacyScreen.ts';
import { Body, Button, Note, Title, Workspace } from '../ui/kit.tsx';
import type { AppLock, LockState } from '../auth/appLock.ts';

export const AppLockedContext = createContext(false);

export function LockScreen({ lock, state }: { lock: AppLock; state: LockState }) {
  usePrivateScreen('app-lock');
  const prompted = useRef(false);
  useEffect(() => {
    if (!state.foreground) { prompted.current = false; return; }
    if (state.phase === 'locked' && !state.authenticating && !state.signingOut && !prompted.current) {
      prompted.current = true;
      void lock.unlock();
    }
  }, [lock, state.foreground, state.phase, state.authenticating, state.signingOut]);

  return (
    <Workspace entry subtitle="Locked">
      <Title>VeriChar is locked</Title>
      <Body>Use Face ID, your fingerprint, or your phone’s passcode to continue.</Body>
      {state.message ? <Note kind="warn">{state.message}</Note> : null}
      <Button label="Unlock" busy={state.authenticating} disabled={state.signingOut} onPress={() => { void lock.unlock(); }} />
      <Button label="Sign out and sign in again" kind="ghost" busy={state.signingOut} onPress={() => { void lock.signOut(); }} />
    </Workspace>
  );
}
