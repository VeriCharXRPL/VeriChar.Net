/**
 * Persistent app state: ONLY allowlisted keys, values scanned for seeds (security/seedGuard.ts).
 * Uses the iOS Keychain / Android Keystore through expo-secure-store, this-device-only, never backed up.
 * No wallet, seed, passcode, vault key or biometric template is ever written; there is no API here that could.
 */
import * as SecureStore from 'expo-secure-store';
import { assertStorable, type AllowedStorageKey } from '../security/seedGuard.ts';
import { sha256Hex } from '../security/proofHash.ts';
import { minimalActive, minimalDeferred, ownerKey, ownerOfRecord } from '../auth/xamanRecords.ts';

const OPTIONS: SecureStore.SecureStoreOptions = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };

type DeferredRequest = import('../auth/xamanSession.ts').DeferredRequest;
type QuietOwner = 'signer' | 'veripro';
const resetListeners = new Set<() => void>();
let laterWrites: Promise<void> = Promise.resolve();
let laterEpoch = 0;
function serializeLater<T>(fn: () => Promise<T>): Promise<T> {
  const p = laterWrites.catch(() => undefined).then(fn);
  laterWrites = p.then(() => undefined, () => undefined);
  return p;
}
// VeriPro sign-in and the shared signer coexist, so each owns its part of the same SecureStore list.
const ownerOf = (item: DeferredRequest): QuietOwner => item?.request?.ctx?.screen === 'veripro-signin' ? 'veripro' : 'signer';

let activeWrites: Promise<unknown> = Promise.resolve();
function serializeActive<T>(fn: () => Promise<T>): Promise<T> {
  const p = activeWrites.catch(() => undefined).then(fn);
  activeWrites = p.catch(() => undefined);
  return p;
}

export async function saveItem(key: AllowedStorageKey, value: string): Promise<void> {
  assertStorable(key, value);
  if (key === 'vc.xamanPending') {
    const next = JSON.stringify(minimalActive(JSON.parse(value) as import('../auth/xamanSession.ts').PendingRequest));
    return serializeActive(() => SecureStore.setItemAsync(key, next, OPTIONS));
  }
  await SecureStore.setItemAsync(key, value, OPTIONS);
}
export const loadItem = (key: AllowedStorageKey): Promise<string | null> =>
  key === 'vc.xamanPending' ? serializeActive(() => SecureStore.getItemAsync(key, OPTIONS)) : SecureStore.getItemAsync(key, OPTIONS);

/** Delete the active Xaman request only if it is still the specified request; no write can interleave. */
export function clearXamanPending(id: string): Promise<void> {
  return serializeActive(async () => {
    const value = await SecureStore.getItemAsync('vc.xamanPending', OPTIONS);
    if (!value) return;
    const current = JSON.parse(value) as { requestId?: string };
    if (current?.requestId === id) await SecureStore.deleteItemAsync('vc.xamanPending', OPTIONS);
  });
}

export function migrateXamanPending(rec: import('../auth/xamanSession.ts').PendingRequest): Promise<void> {
  return serializeActive(async () => {
    const value = await SecureStore.getItemAsync('vc.xamanPending', OPTIONS);
    if (!value) return;
    const current = JSON.parse(value) as import('../auth/xamanSession.ts').PendingRequest;
    if (current.requestId !== rec.requestId || current.owner) return;
    const next = JSON.stringify(minimalActive({ ...current, owner: rec.owner, savedAt: current.savedAt ?? rec.savedAt }));
    assertStorable('vc.xamanPending', next);
    await SecureStore.setItemAsync('vc.xamanPending', next, OPTIONS);
  });
}

export const deleteItem = (key: AllowedStorageKey): Promise<void> => {
  if (key === 'vc.xamanPending') return serializeActive(() => SecureStore.deleteItemAsync(key, OPTIONS));
  if (key !== 'vc.xamanCheckLater') return SecureStore.deleteItemAsync(key, OPTIONS);
  // Sign-out and account deletion forget both in-memory and stored copies.
  laterEpoch++;
  for (const fn of resetListeners) fn();
  return serializeLater(() => SecureStore.deleteItemAsync(key, OPTIONS));
};

export async function clearAllXamanRequests(): Promise<void> {
  // The check-later reset runs synchronously before either deletion completes.
  const results = await Promise.allSettled([deleteItem('vc.xamanCheckLater'), deleteItem('vc.xamanPending')]);
  const failed = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
  if (failed) throw failed.reason;
}

async function readAllLater(): Promise<DeferredRequest[]> {
  const value = await loadItem('vc.xamanCheckLater');
  if (!value) return [];
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed)) throw new Error('bad_check_later_record');
  return parsed as DeferredRequest[];
}

const cleanDeferred = (items: DeferredRequest[]): DeferredRequest[] =>
  items.map((item) => item?.request?.requestId ? minimalDeferred(item) : item);

export async function loadXamanCheckLater(owner: QuietOwner = 'signer'): Promise<DeferredRequest[]> {
  const epoch = laterEpoch;
  return serializeLater(async () => {
    const original = await readAllLater();
    const clean = cleanDeferred(original);
    // Remove credentials and profile data saved by earlier builds, including for signed-out accounts.
    if (epoch === laterEpoch && JSON.stringify(original) !== JSON.stringify(clean)) {
      try { await SecureStore.setItemAsync('vc.xamanCheckLater', JSON.stringify(clean), OPTIONS); } catch { /* the next saved change retries migration */ }
    }
    return clean.filter((item) => ownerOf(item) === owner);
  });
}

export async function loadOtherXamanCheckLater(owner: QuietOwner = 'signer'): Promise<DeferredRequest[]> {
  await laterWrites;
  return cleanDeferred(await readAllLater()).filter((item) => ownerOf(item) !== owner);
}
export async function saveXamanCheckLater(items: DeferredRequest[], owner: QuietOwner = 'signer'): Promise<void> {
  const epoch = laterEpoch;
  return serializeLater(async () => {
    if (epoch !== laterEpoch) return;
    const original = await readAllLater();
    const others = original.filter((item) => ownerOf(item) !== owner);
    const all = cleanDeferred([...others, ...items]).sort((a, b) => (a.savedAt ?? 0) - (b.savedAt ?? 0));
    // Live requests are never removed to satisfy capacity. Remove oldest records past the hard age limit.
    if (all.length > 20) {
      for (let i = 0; i < all.length && all.length > 20;) {
        const item = all[i]!;
        const savedAt = item.savedAt ?? item.request?.savedAt;
        if (typeof savedAt === 'number' && Date.now() - savedAt >= 7 * 24 * 60 * 60_000
            && ownerOf(item) !== owner) all.splice(i, 1);
        else i++;
      }
    }
    // Both deferred requests and unacknowledged results count toward each account and role's limit.
    // Existing records from earlier builds may still transition or be removed; adding another is refused.
    const counts = new Map<string, number>();
    const existing = new Set(original.filter(Boolean).map((item) => item.request?.requestId));
    for (const item of all) {
      if (!item?.request?.requestId) continue;
      const key = ownerKey(ownerOfRecord(item));
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    for (const item of all) {
      if (!item?.request?.requestId || existing.has(item.request.requestId)) continue;
      if ((counts.get(ownerKey(ownerOfRecord(item))) ?? 0) > 20) throw new Error('xaman_busy');
    }
    if (all.length === 0) await SecureStore.deleteItemAsync('vc.xamanCheckLater', OPTIONS);
    else await saveItem('vc.xamanCheckLater', JSON.stringify(all));
  });
}
/** Read saved wallet re-verifications without changing the signer's pending requests. */
export async function loadPendingWalletReverifications(): Promise<Array<{ challengeId: string; requestSecret: string; accountId?: string }>> {
  const [active, later] = await Promise.all([
    loadItem('vc.xamanPending').then((v) => v ? JSON.parse(v) as import('../auth/xamanSession.ts').PendingRequest : null).catch(() => null),
    serializeLater(readAllLater).catch(() => [] as DeferredRequest[]),
  ]);
  const requests = [
    ...(active ? [active] : []),
    ...later.filter((item) => item && !item.recovered && item.request).reverse().map((item) => item.request),
  ];
  const out: Array<{ challengeId: string; requestSecret: string; accountId?: string }> = [];
  for (const r of requests) {
    if (r.kind !== 'account' || r.ctx?.bound !== true
        || (r.ctx.screen !== 'xaman-reverify-signin' && r.ctx.screen !== 'xaman-reverify-settings')
        || !r.requestId || !r.requestSecret || out.some((o) => o.challengeId === r.requestId)) continue;
    out.push({ challengeId: r.requestId, requestSecret: r.requestSecret, ...(r.ctx.id ? { accountId: r.ctx.id } : {}) });
  }
  return out;
}

export function onXamanCheckLaterReset(fn: () => void): () => void {
  resetListeners.add(fn);
  return () => { resetListeners.delete(fn); };
}

/**
 * A contact re-verification that may need recovery after a lost response. Only a SHA-256 hash of the
 * previous session token is stored; recovery uses the current session to match it.
 */
export type PendingContactReverification = { challengeId: string; code: string; previousHash: string; at: number };
const CONTACT_REVERIFY_KEY = 'vc.contactReverify';
const CONTACT_REVERIFY_MS = 120_000;
let contactWrites: Promise<unknown> = Promise.resolve();
function serializeContact<T>(fn: () => Promise<T>): Promise<T> {
  const p = contactWrites.catch(() => undefined).then(fn);
  contactWrites = p.catch(() => undefined);
  return p;
}

const hashSession = (token: string) => sha256Hex(new TextEncoder().encode(token));

async function readContact(): Promise<PendingContactReverification | null> {
  const raw = await loadItem(CONTACT_REVERIFY_KEY);
  if (!raw) return null;
  let rec: Partial<PendingContactReverification> & { previous?: unknown };
  try { rec = JSON.parse(raw); } catch {
    await SecureStore.deleteItemAsync(CONTACT_REVERIFY_KEY, OPTIONS).catch(() => undefined);
    return null;
  }
  const legacy = rec && typeof rec.previous === 'string' && rec.previousHash === undefined;
  if (rec && typeof rec.challengeId === 'string' && typeof rec.code === 'string' && /^\d{6}$/.test(rec.code)
      && (legacy || (typeof rec.previousHash === 'string' && /^[0-9a-f]{64}$/.test(rec.previousHash) && rec.previous === undefined))
      && typeof rec.at === 'number' && Number.isFinite(rec.at)) {
    if (legacy) {
      // Earlier builds saved the previous token itself. Replace that record with its hash.
      try {
        const migrated = { challengeId: rec.challengeId, code: rec.code, previousHash: await hashSession(rec.previous as string), at: rec.at };
        await saveItem(CONTACT_REVERIFY_KEY, JSON.stringify(migrated));
        return migrated;
      } catch {
        await SecureStore.deleteItemAsync(CONTACT_REVERIFY_KEY, OPTIONS);
        return null;
      }
    }
    return { challengeId: rec.challengeId, code: rec.code, previousHash: rec.previousHash as string, at: rec.at };
  }
  await SecureStore.deleteItemAsync(CONTACT_REVERIFY_KEY, OPTIONS).catch(() => undefined);
  return null;
}

export function savePendingContactReverification(rec: PendingContactReverification): Promise<void> {
  const value = JSON.stringify({ challengeId: rec.challengeId, code: rec.code, previousHash: rec.previousHash, at: rec.at });
  return serializeContact(() => saveItem(CONTACT_REVERIFY_KEY, value));
}

export function loadPendingContactReverification(): Promise<PendingContactReverification | null> {
  return serializeContact(async () => {
    try { return await readContact(); } catch { return null; }
  });
}

/** Remove expired records and records that do not belong to the durably saved session. Null means no session. */
export function prunePendingContactReverification(session?: { token: string } | null): Promise<void> {
  return serializeContact(async () => {
    const rec = await readContact();
    if (!rec) return;
    const now = Date.now();
    let drop = now - rec.at >= CONTACT_REVERIFY_MS || rec.at > now;
    if (!drop && session === null) {
      drop = true;
    } else if (!drop && session) {
      try { drop = rec.previousHash !== await hashSession(session.token); }
      catch { drop = true; }
    }
    if (drop) await SecureStore.deleteItemAsync(CONTACT_REVERIFY_KEY, OPTIONS);
  });
}

/** Forget the saved contact re-verification, unless it belongs to a newer challenge than the one named. */
export function clearPendingContactReverification(challengeId?: string): Promise<void> {
  return serializeContact(async () => {
    if (challengeId) {
      const raw = await loadItem(CONTACT_REVERIFY_KEY).catch(() => null);
      if (raw) {
        try {
          const rec = JSON.parse(raw) as { challengeId?: unknown };
          if (rec.challengeId !== challengeId) return;
        } catch { /* Unreadable record: remove it. */ }
      }
    }
    await SecureStore.deleteItemAsync(CONTACT_REVERIFY_KEY, OPTIONS);
  });
}
