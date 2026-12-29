import * as SecureStore from 'expo-secure-store';
import { createDeviceKeyManager, type DeviceKeyStore } from './deviceKey.ts';

/**
 * Hardware-backed device-only SecureStore adapter (Android Keystore / iOS Keychain,
 * WHEN_UNLOCKED_THIS_DEVICE_ONLY, never synced or backed up).
 */
const OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

export const expoDeviceKeyStore: DeviceKeyStore = {
  get: (key) => SecureStore.getItemAsync(key, OPTIONS),
  set: (key, value) => SecureStore.setItemAsync(key, value, OPTIONS),
  remove: (key) => SecureStore.deleteItemAsync(key, OPTIONS),
};

export const deviceKey = createDeviceKeyManager(expoDeviceKeyStore);
