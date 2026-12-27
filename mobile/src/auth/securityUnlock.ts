/**
 * Account & Security unlock: the same device check as the app lock (Face ID / fingerprint, with the phone's
 * own passcode as the fallback). It only reveals the in-app security controls for the session already on this
 * phone. It never opens a browser, never asks the person to sign in again, and never replaces the server's
 * own checks (current passcode, 2-step code, fresh step-up) for changing security.
 */
import { UNLOCK_OPTIONS, type UnlockOptions } from './appLock.ts';

export const SECURITY_UNLOCK_OPTIONS: UnlockOptions = Object.freeze({
  ...UNLOCK_OPTIONS,
  promptMessage: 'Open Account & Security',
});

export type SecurityUnlock =
  | { ok: true }
  | { ok: false; cancelled: boolean; message: string };

export async function unlockAccountSecurity(
  authenticate: (options: UnlockOptions) => Promise<{ success: boolean; error?: string }>,
): Promise<SecurityUnlock> {
  try {
    const result = await authenticate({ ...SECURITY_UNLOCK_OPTIONS });
    if (result && result.success === true) return { ok: true };
    const code = result?.error;
    if (code === 'user_cancel' || code === 'app_cancel' || code === 'system_cancel') {
      return { ok: false, cancelled: true, message: 'Account & Security is still locked.' };
    }
    if (code === 'not_available' || code === 'passcode_not_set' || code === 'not_enrolled') {
      return { ok: false, cancelled: false, message: 'Set up Face ID, fingerprint, or a passcode on your phone to open Account & Security.' };
    }
    return { ok: false, cancelled: false, message: 'Could not unlock. Try again.' };
  } catch {
    return { ok: false, cancelled: false, message: 'Could not unlock. Try again.' };
  }
}
