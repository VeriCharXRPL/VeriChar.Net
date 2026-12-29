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

export async function saveItem(key: AllowedStorageKey, value: string): Promise<void> {
  assertStorable(key, value);
  await SecureStore.setItemAsync(key, value, OPTIONS);
}
export const loadItem = (key: AllowedStorageKey): Promise<string | null> => SecureStore.getItemAsync(key, OPTIONS);
export const deleteItem = (key: AllowedStorageKey): Promise<void> => {
  if (key !== 'vc.xamanCheckLater') return SecureStore.deleteItemAsync(key, OPTIONS);
  // Sign-out and account deletion forget both in-memory and stored copies.
  laterEpoch++;
  for (const fn of resetListeners) fn();
  return serializeLater(() => SecureStore.deleteItemAsync(key, OPTIONS));
};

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
    const all = [...others, ...items];
    if (all.length === 0) await SecureStore.deleteItemAsync('vc.xamanCheckLater', OPTIONS);
    else await saveItem('vc.xamanCheckLater', JSON.stringify(all));
  });
}
export function onXamanCheckLaterReset(fn: () => void): () => void {
  resetListeners.add(fn);
  return () => { resetListeners.delete(fn); };
}
