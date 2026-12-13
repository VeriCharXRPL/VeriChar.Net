/**
 * The native APNs / FCM device token for this phone. Direct Apple / Google push only (no relay token).
 * M3 ships the server side, the contract and the registration flow; the native token read itself (expo-notifications
 * getDevicePushTokenAsync, with the iOS aps-environment entitlement and the Android Firebase config) is linked in M4.
 * Until then this returns null, so registration is skipped (fail closed) and nothing is ever faked.
 */
import { Platform } from 'react-native';
import type { PushTokenSource } from './devicePush.ts';

export const nativePushTokenSource: PushTokenSource | null = Platform.OS === 'ios' || Platform.OS === 'android'
  ? { platform: Platform.OS, getDeviceToken: async () => null }
  : null;
