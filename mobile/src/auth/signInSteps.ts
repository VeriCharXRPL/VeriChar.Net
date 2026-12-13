/**
 * M2 sign-in logic, pure (no React): read what the person typed as an email or a phone number, and pick the next
 * step from the server's account status. Order is fixed by the server: code -> passcode -> 2-step -> full session.
 */
import type { ContactInput, SecurityStatus } from '../api/client.ts';

// Same shape the server accepts (backend/src/accountSecurity.js normalizeEmailAddress / normalizePhone).
const EMAIL = /^[^\s@<>()",;:]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const E164 = /^\+[1-9]\d{7,14}$/;
const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;

/** An email (anything with "@") or a mobile number; a 10-digit number is read as US (+1). Null when unclear. */
export function parseContact(raw: string): ContactInput | null {
  const t = (raw ?? '').trim();
  if (!t) return null;
  if (t.includes('@')) {
    const email = t.toLowerCase();
    return email.length >= 6 && email.length <= 254 && EMAIL.test(email) ? { method: 'email', email } : null;
  }
  const d = t.replace(/[\s().-]/g, '');
  const phone = /^\d{10}$/.test(d) ? '+1' + d : /^1\d{10}$/.test(d) ? '+' + d : d;
  return E164.test(phone) ? { method: 'sms', phone } : null;
}

export type SignInStep = 'passcode-new' | 'passcode' | 'second-new' | 'second' | 'done';
export type StatusWithSession = SecurityStatus & { session: { passcodeOk: boolean; secondFactorOk: boolean } };

/** The next thing to ask for. 'done' only for a full session (passcode AND 2-step proved). */
export function nextStep(s: StatusWithSession): SignInStep {
  if (!s.passcode.set) return 'passcode-new';
  if (!s.session.passcodeOk) return 'passcode';
  if (!s.secondFactor?.enabled) return 'second-new';
  if (!s.session.secondFactorOk) return 'second';
  return 'done';
}

/** The account's linked Xaman address, or null while it is not linked yet (deferred link). */
export function linkedAddress(s: SecurityStatus): string | null {
  const a = s.account.address;
  return typeof a === 'string' && CLASSIC.test(a) ? a : null;
}

/** A plain reason a new passcode cannot be used, or null. */
export function newPasscodeProblem(a: string, b: string, min = 8): string | null {
  if (a.length < min) return 'Use at least ' + min + ' characters.';
  if (a !== b) return 'The two passcodes do not match.';
  return null;
}
