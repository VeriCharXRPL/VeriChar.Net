/**
 * Remembered companion identity (non-secret profile metadata only: role, masked/entered contact,
 * account id, and linked Xaman r-address). Persisted through injected sessionStore (SecureStore, this device only,
 * seed-guarded) so reopening the app remembers who you are and never asks "Who are you here as?" every time.
 */
import type { SecurityStatus } from '../api/client.ts';
import { linkedAddress } from '../auth/signInSteps.ts';
import { isCompanionRole, type CompanionRole } from '../security/scopeGuard.ts';
import type { AllowedStorageKey } from '../security/seedGuard.ts';

export interface RememberedProfile {
  role: CompanionRole;
  contact: string | null;
  accountId: string | null;
  signingAddress: string | null;
}

export interface ProfileStorage {
  load: (key: AllowedStorageKey) => Promise<string | null>;
  save: (key: AllowedStorageKey, value: string) => Promise<void>;
  del: (key: AllowedStorageKey) => Promise<void>;
}

/** Resolve the authoritative companion role from backend security status, falling back to current selection. */
export function resolveAccountRole(sec: SecurityStatus | null | undefined, fallback: CompanionRole = 'charity'): CompanionRole {
  const serverRole = sec?.account?.role;
  return isCompanionRole(serverRole) ? serverRole : fallback;
}

/** Build a clean, non-secret profile snapshot from backend security status and any existing remembered fields. */
export function profileFromSecurity(
  sec: SecurityStatus,
  prev: RememberedProfile | null,
  fallbackRole: CompanionRole = 'charity',
): RememberedProfile {
  const role = resolveAccountRole(sec, prev?.role ?? fallbackRole);
  const same = prev && prev.role === role && (!prev.accountId || prev.accountId === sec.account.id) ? prev : null;
  const contact = sec.account.signInContact?.sentTo ?? same?.contact ?? null;
  return {
    role,
    contact,
    accountId: sec.account.id || same?.accountId || null,
    signingAddress: linkedAddress(sec),
  };
}

export async function loadRememberedProfile(store: ProfileStorage): Promise<RememberedProfile | null> {
  try {
    const raw = await store.load('vc.accountProfile');
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<RememberedProfile>;
      if (isCompanionRole(parsed.role)) {
        return {
          role: parsed.role,
          contact: typeof parsed.contact === 'string' && parsed.contact.trim() ? parsed.contact.trim() : null,
          accountId: typeof parsed.accountId === 'string' && parsed.accountId.trim() ? parsed.accountId.trim() : null,
          signingAddress: typeof parsed.signingAddress === 'string' && parsed.signingAddress.trim() ? parsed.signingAddress.trim() : null,
        };
      }
    }
  } catch {
    // Fall through to legacy vc.role check.
  }
  try {
    const legacyRole = await store.load('vc.role');
    if (isCompanionRole(legacyRole)) {
      return { role: legacyRole, contact: null, accountId: null, signingAddress: null };
    }
  } catch {
    // Ignore unreadable storage.
  }
  return null;
}

export async function saveRememberedProfile(profile: RememberedProfile, store: ProfileStorage): Promise<void> {
  await Promise.all([
    store.save('vc.role', profile.role),
    store.save('vc.accountProfile', JSON.stringify(profile)),
  ]);
}

export async function clearRememberedProfile(store: ProfileStorage): Promise<void> {
  await Promise.allSettled([
    store.del('vc.role'),
    store.del('vc.accountProfile'),
  ]);
}

/** Decide where a signed-in user should land once VeriChar account sign-in is complete. */
export function workspaceRouteFor(role: CompanionRole): 'charity-queue' | 'vendor-orders' | 'donor-needs' {
  if (role === 'vendor') return 'vendor-orders';
  if (role === 'donor') return 'donor-needs';
  return 'charity-queue';
}
