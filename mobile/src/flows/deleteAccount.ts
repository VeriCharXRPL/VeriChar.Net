/**
 * Delete my VeriChar account from this phone (Apple App Store 5.1.1(v); Google Play's web URL is verichar.net/account).
 * Explicit confirmation (type DELETE) + the current passcode, derived on this phone: only its one-way verifier is sent
 * to POST /v1/account/delete. The server revokes every session and phone notification, erases the sign-in contact,
 * 2-step details, passcode check, recovery codes and vault, and blocks sign-in for good. Only after it answers
 * { deleted: true } does this phone forget everything it kept (unlock, saved Face ID / fingerprint slot, sessions,
 * notification install id, role). Nothing is cleared on a refusal, so a failed try never strands the user.
 */
import type { ApiClient } from '../api/client.ts';
import { deriveAuthVerifier } from '../crypto/vault.ts';
import { codeOf } from '../ui/copy.ts';

export const DELETE_WORD = 'DELETE';
export type DeleteResult = { deleted: true } | { deleted: false; code: string };
export interface DeleteDeps {
  api: Pick<ApiClient, 'getKdf' | 'deleteAccount'>;
  /** Clears everything this phone kept for the account. Runs only after the server confirmed the deletion. */
  clearThisPhone: () => Promise<void>;
  derive?: typeof deriveAuthVerifier;
}

/** Why the form cannot be sent yet, or null. */
export function deleteProblem(passcode: string, typed: string): string | null {
  if (typed.trim() !== DELETE_WORD) return 'delete_confirmation_required';
  if (!passcode) return 'passcode_confirmation_required';
  return null;
}

export async function deleteAccount(deps: DeleteDeps, passcode: string, typed: string): Promise<DeleteResult> {
  const problem = deleteProblem(passcode, typed);
  if (problem) return { deleted: false, code: problem };
  let out: { ok?: boolean; deleted?: boolean } | null;
  try {
    const { kdf } = await deps.api.getKdf();
    const authVerifier = await (deps.derive ?? deriveAuthVerifier)(passcode, kdf);
    out = await deps.api.deleteAccount(authVerifier);
  } catch (e) {
    return { deleted: false, code: codeOf(e) };
  }
  if (!out || out.deleted !== true) return { deleted: false, code: 'delete_failed' };
  try { await deps.clearThisPhone(); } catch { /* the account is already gone on the server; never block returning to the start */ }
  return { deleted: true };
}
