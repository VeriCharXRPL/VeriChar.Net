/**
 * Every server code -> one plain sentence (UI spec 3.1: never show raw codes). Everyday words only:
 * no "wallet", "custody" or "pool" anywhere the user can see (tests/copy.test.ts scans all UI files).
 */
const COPY: Record<string, string> = {
  invalid_ein: 'Enter your 9-digit EIN.',
  wallet_not_linked: 'That Xaman account is not the one linked to this charity. Use the account you signed up with.',
  wallet_signature_required: 'Please sign in with Xaman to confirm deliveries.',
  wrong_wallet: 'Please sign with the Xaman account linked to this order.',
  xaman_busy: 'Signing is busy. Try again in a minute.',
  xaman_unavailable: 'Xaman is not answering right now. Try again in a minute.',
  rate_limited: 'Too many tries. Wait a minute, then try again.',
  passcode_incorrect: 'That passcode is not right. Check it and try again.',
  passcode_locked: 'Too many tries. Your passcode is paused for a little while.',
  passcode_not_set: 'Set up your passcode on verichar.net/account first.',
  vault_not_found: 'Set up your VeriChar vault on verichar.net/account first.',
  vault_unlock_failed: 'That passcode did not unlock your vault. Check it and try again.',
  code_incorrect: 'That code is not right. Check it and try again.',
  invalid_code: 'That code is not right. Check it and try again.',
  step_up_required: "Confirm it's you to finish.",
  account_security_required: 'Finish your passcode and 2-step code first.',
  second_factor_required: 'Enter your 2-step code first.',
  account_mismatch: 'This VeriChar account does not match this charity. Sign in again.',
  account_session_required: 'Your VeriChar sign-in ended (30-minute limit). Sign in again.',
  portal_session_required: 'Your charity sign-in ended (2-hour limit). Sign in again.',
  session_expired_or_invalid: 'Your sign-in ended. Sign in again.',
  unauthorized: 'Your sign-in ended. Sign in again.',
  missing_evidence: 'Add the invoice and one delivery record.',
  invoice_required: 'Add the invoice (required).',
  delivery_evidence_required: 'Add one delivery record (receipt, photo, tracking or signed note).',
  too_much_evidence: 'Up to 16 files.',
  location_consent_required: 'Please tick “I agree” to share your location and photo details.',
  gps_required: 'We need your current location. Tap “Check my location”.',
  photo_metadata_required: 'Take the photo first.',
  location_invalid: 'Your location could not be read. Try again outside or near a window.',
  escrow_not_found: 'We could not find that order.',
  need_not_found: 'We could not find that order.',
  gift_closed: 'This gift is already finished.',
  charity_under_review: 'This charity is being re-checked. Proof can be sent once that is done.',
  gift_has_live_proof: 'Proof for this gift was already sent.',
  gift_disputed: 'The charity reported a problem with this gift.',
  refund_window_too_close: 'This gift is too close to its refund date for a new proof.',
  proof_not_found: 'We could not find that delivery.',
  proof_not_pending: 'This delivery was already handled.',
  release_gate_refused: 'The release check did not pass. Nothing was sent. Please contact VeriChar support.',
  charity_half_already_set: 'Already handed to the vendor.',
  gift_not_confirmed: 'Confirm the delivery first.',
  release_keys_not_registered: 'This order has no release unlock set up yet.',
  vendor_key_unverified: 'The vendor’s release unlock could not be verified. Nothing was sent. Please contact VeriChar support.',
  different_account: 'This gift was set up with a different VeriChar account.',
  vault_locked: 'Unlock first, then try again.',
  ledger_busy: 'Busy right now. Try again in a minute.',
  testnet_unavailable: 'Testnet is not answering right now. Try again in a minute.',
  delivery_unavailable: 'VeriChar is not answering right now. Try again in a minute.',
  network: "You're offline. Nothing was sent.",
};
export function plain(code: string | undefined | null): string {
  return (code && COPY[code]) || 'Something went wrong. Nothing was sent. Try again.';
}
export function codeOf(e: unknown): string {
  if (e && typeof e === 'object' && 'code' in e && typeof (e as { code: unknown }).code === 'string') return (e as { code: string }).code;
  return 'network';
}
export const say = (e: unknown) => plain(codeOf(e));
