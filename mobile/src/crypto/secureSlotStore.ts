import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import type { SecureSlotStore } from './hardwareSlot.ts';

/** expo-secure-store adapter: biometric-gated Keychain / Keystore item, this device only, no backup. */
const opts = (prompt: string): SecureStore.SecureStoreOptions => ({
  requireAuthentication: true,
  authenticationPrompt: prompt,
  keychainAccessible: SecureStore.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
});
export const expoSecureSlotStore: SecureSlotStore = {
  async isAvailable() {
    const [hw, enrolled] = await Promise.all([LocalAuthentication.hasHardwareAsync(), LocalAuthentication.isEnrolledAsync()]);
    return hw && enrolled && SecureStore.canUseBiometricAuthentication();
  },
  set: (key, value, prompt) => SecureStore.setItemAsync(key, value, opts(prompt)),
  get: (key, prompt) => SecureStore.getItemAsync(key, opts(prompt)),
  remove: (key) => SecureStore.deleteItemAsync(key, opts('')),
};
