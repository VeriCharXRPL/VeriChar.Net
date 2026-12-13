/**
 * Persistent app state: ONLY allowlisted keys, values scanned for seeds (security/seedGuard.ts).
 * Uses the iOS Keychain / Android Keystore through expo-secure-store, this-device-only, never backed up.
 * No wallet, seed, passcode, vault key or biometric template is ever written; there is no API here that could.
 */
import * as SecureStore from 'expo-secure-store';
import { assertStorable, type AllowedStorageKey } from '../security/seedGuard.ts';

const OPTIONS: SecureStore.SecureStoreOptions = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };

export async function saveItem(key: AllowedStorageKey, value: string): Promise<void> {
  assertStorable(key, value);
  await SecureStore.setItemAsync(key, value, OPTIONS);
}
export const loadItem = (key: AllowedStorageKey): Promise<string | null> => SecureStore.getItemAsync(key, OPTIONS);
export const deleteItem = (key: AllowedStorageKey): Promise<void> => SecureStore.deleteItemAsync(key, OPTIONS);
