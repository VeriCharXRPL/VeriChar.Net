/**
 * Screenshot / screen-recording / app-switcher protection for screens that show a capture or a confirmation
 * (M0 crypto spec 4: Android FLAG_SECURE; iOS blocks capture and blurs the app-switcher snapshot).
 * Thin adapter: components call usePrivateScreen(); nothing here touches the network or storage.
 */
import { useEffect } from 'react';
import { Platform } from 'react-native';
import * as ScreenCapture from 'expo-screen-capture';

export function usePrivateScreen(key: string): void {
  useEffect(() => {
    const ios = Platform.OS === 'ios';
    void ScreenCapture.preventScreenCaptureAsync(key).catch(() => undefined);
    if (ios) void ScreenCapture.enableAppSwitcherProtectionAsync(0.8).catch(() => undefined);
    return () => {
      void ScreenCapture.allowScreenCaptureAsync(key).catch(() => undefined);
      if (ios) void ScreenCapture.disableAppSwitcherProtectionAsync().catch(() => undefined);
    };
  }, [key]);
}
