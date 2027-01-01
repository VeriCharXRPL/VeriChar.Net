/**
 * In-app Account & Security (signed-in companion). Plain status lines from GET /v1/account/security, and
 * passcode set / change using the routes the server already has:
 *   - not set yet: POST /v1/account/passcode { authVerifier, kdf }
 *   - set, no vault: POST /v1/account/passcode { authVerifier, kdf, currentAuthVerifier }
 *   - set, vault present: POST /v1/account/passcode/rotate with the vault re-wrapped by keyVault.changePasscode
 *     (the server refuses a plain change once a vault exists: 409 vault_rewrap_required)
 * The passcode is derived on this phone. Only the one-way verifier (and, for a vault, the re-wrapped ciphertext) is sent.
 */
import type { ApiClient, SecurityStatus } from '../api/client.ts';
import Vault, { type VaultRecord } from '../crypto/shared/keyVault.js';
import { deriveAuthVerifier, MIN_PASSCODE_LENGTH, newPasscodeVerifier } from '../crypto/vault.ts';
import { linkedAddress, newPasscodeProblem } from '../auth/signInSteps.ts';
import { codeOf } from '../ui/copy.ts';
import { ApiError } from '../api/client.ts';

export type SecuritySnapshot = SecurityStatus & {
  session?: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string };
  vault?: { present: boolean };
};

export interface SecuritySummary {
  signedInAs: string;
  accountType: string;
  passcode: string;
  twoStep: string;
  signing: string;
  signingLinked: boolean;
  appUnlock: string;
}

const short = (a: string) => a.slice(0, 6) + '…' + a.slice(-4);

export function twoStepMethods(sec: SecuritySnapshot): string[] {
  const sf = sec.secondFactor;
  const out: string[] = [];
  if (sf?.totp) out.push('authenticator app');
  if (sf?.email) out.push(typeof sf.email === 'string' ? 'email ' + sf.email : 'email');
  if (sf?.sms) out.push(typeof sf.sms === 'string' ? 'text ' + sf.sms : 'text message');
  return out;
}

export function securitySummary(sec: SecuritySnapshot, role: 'charity' | 'vendor' | 'donor'): SecuritySummary {
  const contact = sec.account.signInContact;
  const signedInAs = contact?.sentTo
    ? contact.sentTo
    : 'Your VeriChar account';
  const accountRole = sec.account.role === 'vendor' || sec.account.role === 'charity' || sec.account.role === 'donor' ? sec.account.role : role;
  const methods = twoStepMethods(sec);
  const on = sec.secondFactor?.enabled === true || methods.length > 0;
  const linked = linkedAddress(sec);
  return {
    signedInAs,
    accountType: accountRole === 'vendor' ? 'Vendor' : accountRole === 'donor' ? 'Donor' : 'Charity',
    passcode: sec.passcode.set ? 'Set' : 'Not set yet',
    twoStep: on ? (methods.length ? 'On: ' + methods.join(', ') : 'On') : 'Off',
    signing: linked ? 'Connected (' + short(linked) + ')' : 'Not connected yet',
    signingLinked: !!linked,
    appUnlock: 'Face ID, fingerprint, or your phone passcode',
  };
}

export type PasscodeSave =
  | { ok: true }
  | { ok: false; code: string; message?: string; reverifySignIn?: boolean };

type PasscodeApi = Pick<ApiClient, 'getSecurity' | 'getKdf' | 'setPasscode' | 'getVault' | 'rotatePasscode'> & Partial<Pick<ApiClient, 'getVaultMetadata'>>;

async function rotateWithVault(api: PasscodeApi, accountId: string, current: string, next: string): Promise<PasscodeSave> {
  const v = await api.getVault();
  let changed: { record: VaultRecord; authVerifier: string; currentAuthVerifier: string; kdf: unknown };
  try {
    changed = await (Vault as unknown as {
      changePasscode(record: VaultRecord, opts: { oldPasscode: string; newPasscode: string; accountId: string }): Promise<{ record: VaultRecord; authVerifier: string; currentAuthVerifier: string; kdf: unknown }>;
    }).changePasscode(v.vault, { oldPasscode: current, newPasscode: next, accountId });
  } catch {
    return { ok: false, code: 'passcode_incorrect' };
  }
  await api.rotatePasscode({
    currentAuthVerifier: changed.currentAuthVerifier,
    authVerifier: changed.authVerifier,
    kdf: changed.kdf,
    record: changed.record,
    expectedVersion: v.vaultVersion,
  });
  return { ok: true };
}

/** Set a first passcode, or change the current one. Never sends the passcode itself. */
export async function saveAccountPasscode(
  api: PasscodeApi,
  input: { current: string; next: string; again: string; alreadySet: boolean },
): Promise<PasscodeSave> {
  const problem = newPasscodeProblem(input.next, input.again, MIN_PASSCODE_LENGTH);
  if (problem) return { ok: false, code: 'passcode_problem', message: problem };
  if (input.alreadySet && !input.current) return { ok: false, code: 'passcode_confirmation_required' };
  if (input.alreadySet && input.current === input.next) return { ok: false, code: 'passcode_unchanged', message: 'Choose a new passcode that is different from your current one.' };
  try {
    if (!input.alreadySet) {
      const fresh = await newPasscodeVerifier(input.next);
      await api.setPasscode(fresh.authVerifier, fresh.kdf);
      return { ok: true };
    }
    const sec = await api.getSecurity() as SecuritySnapshot;
    if (sec.vault?.present) {
      const v = await (api.getVaultMetadata ? api.getVaultMetadata() : api.getVault());
      // Only a legacy vault still wrapped by the passcode must change together with it.
      // A vault opened by a passkey or the Recovery Kit is not tied to the sign-in passcode.
      if (Vault.hasPasscodeSlot(v.vault)) return { ok: false, code: 'vault_update_required', message: 'Update your vault first in Key vault: add a passkey and your Vault Recovery Kit. Then you can change your passcode.' };
    }
    const currentAuthVerifier = await deriveAuthVerifier(input.current, (await api.getKdf()).kdf);
    const fresh = await newPasscodeVerifier(input.next);
    try {
      await api.setPasscode(fresh.authVerifier, fresh.kdf, currentAuthVerifier);
      return { ok: true };
    } catch (e) {
      if (codeOf(e) !== 'vault_rewrap_required') throw e;
      return await rotateWithVault(api, sec.account.id, input.current, input.next);
    }
  } catch (e) {
    const body = e instanceof ApiError ? e.body as { error?: string; reverifySignIn?: unknown } | null : null;
    if (body && body.error === 'step_up_required' && body.reverifySignIn === true) {
      return { ok: false, code: codeOf(e), reverifySignIn: true };
    }
    return { ok: false, code: codeOf(e) };
  }
}
