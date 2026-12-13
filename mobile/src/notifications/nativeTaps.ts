/**
 * Notification taps from the operating system (Mobile Companion M5). Direct APNs / FCM only, like nativeToken.ts.
 * The native listener (expo-notifications addNotificationResponseReceivedListener + getLastNotificationResponseAsync
 * for a cold start) is linked together with the native token read in the device build; until that module is in the
 * app this source is null, so no tap is ever invented. App.tsx hands every tap to notificationIntent.ts, which
 * defers it until sign-in is complete.
 */
import type { NotificationContent } from './notificationIntent.ts';

export interface PushTapSource {
  /** The tap that launched the app from a closed state, if any (read once). */
  initialTap(): Promise<NotificationContent | null>;
  /** Later taps while the app runs; returns the unsubscribe function. */
  onTap(handler: (content: NotificationContent) => void): () => void;
}

export const nativePushTapSource: PushTapSource | null = null;
