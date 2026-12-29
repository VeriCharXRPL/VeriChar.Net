/**
 * Persistent app state: ONLY allowlisted keys, values scanned for seeds (security/seedGuard.ts).
 * Uses the iOS Keychain / Android Keystore through expo-secure-store, this-device-only, never backed up.
 * No wallet, seed, passcode, vault key or biometric template is ever written; there is no API here that could.
 */
import * as SecureStore from 'expo-secure-store';
import { assertStorable, type AllowedStorageKey } from '../security/seedGuard.ts';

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
  if (key === 'vc.xamanPending') return serializeActive(() => SecureStore.setItemAsync(key, value, OPTIONS));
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
    const next = JSON.stringify({ ...current, owner: rec.owner, savedAt: current.savedAt ?? rec.savedAt });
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

export async function loadXamanCheckLater(owner: QuietOwner = 'signer'): Promise<DeferredRequest[]> {
  await laterWrites;
  return (await readAllLater()).filter((item) => ownerOf(item) === owner);
}
export async function saveXamanCheckLater(items: DeferredRequest[], owner: QuietOwner = 'signer'): Promise<void> {
  const epoch = laterEpoch;
  return serializeLater(async () => {
    if (epoch !== laterEpoch) return;
    const others = (await readAllLater()).filter((item) => ownerOf(item) !== owner);
    const all = [...others, ...items].sort((a, b) => (a.savedAt ?? 0) - (b.savedAt ?? 0));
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
    if (all.length === 0) await SecureStore.deleteItemAsync('vc.xamanCheckLater', OPTIONS);
    else await saveItem('vc.xamanCheckLater', JSON.stringify(all));
  });
}
export function onXamanCheckLaterReset(fn: () => void): () => void {
  resetListeners.add(fn);
  return () => { resetListeners.delete(fn); };
}
