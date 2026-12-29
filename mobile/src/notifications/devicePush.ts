/**
 * Device push registration + notification tap routing (Mobile Companion M3; backend/src/mobilePushApi.js).
 *
 * Direct Apple APNs / Google FCM only: the token registered here is the NATIVE device token (APNs on iOS, FCM on
 * Android), never a third-party relay token. The server seals it (AES-256-GCM) and never sends it back.
 *  - registerAfterSignIn(): only with a FULL account session (passcode + 2-step), register / refresh this phone.
 *    Push is optional: any failure is swallowed and reported as a reason code, it never blocks sign-in.
 *  - revokeOnSignOut(): stop pushes to this phone before the session ends (the server also revokes on logout).
 *  - routeForNotification(): a tapped notification -> the in-app screen. Only { event_type, resource_id, network }
 *    is read, through the strict generic contract (pushContract.ts); the resource is resolved AFTER sign-in by the
 *    screen's own authenticated call, so a notification can never carry or reveal anything by itself.
 */
import type { ApiClient, DeviceView } from '../api/client.ts';
import type { CompanionRole } from '../security/scopeGuard.ts';
import { parsePushPayload, PushContractError, type PushScreen } from './pushContract.ts';

/** Where the native token comes from (M4: expo-notifications getDevicePushTokenAsync, native APNs / FCM token). */
export interface PushTokenSource { readonly platform: 'ios' | 'android'; getDeviceToken(): Promise<string | null> }
/** The random per-install id (SecureStore 'vc.deviceInstallId'); never derived from the phone or the person. */
export interface InstallIdStore { load(): Promise<string | null>; save(id: string): Promise<void> }

type Api = Pick<ApiClient, 'getSecurity' | 'registerDevice' | 'listDevices' | 'revokeDevice'>;
export type RegisterResult = { registered: DeviceView } | { skipped: 'push_unavailable' | 'session_not_full' | 'registration_failed' };

/** Must equal app.config.ts version and package.json version (tests/devicePush.test.ts). */
export const COMPANION_APP_VERSION = '0.1.0';

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PROVIDER = { ios: 'apns', android: 'fcm' } as const;

export function createDevicePush(opts: { api: Api; source: PushTokenSource | null; installIds: InstallIdStore; appVersion: string; newUuid: () => string }) {
  let deviceId: string | null = null;

  async function installId(): Promise<string> {
    const saved = await opts.installIds.load();
    if (saved && UUID_V4.test(saved)) return saved.toLowerCase();
    const fresh = opts.newUuid().toLowerCase();
    if (!UUID_V4.test(fresh)) throw new Error('install_id_invalid');
    await opts.installIds.save(fresh);
    return fresh;
  }

  return {
    async registerAfterSignIn(): Promise<RegisterResult> {
      try {
        const sec = await opts.api.getSecurity();
        if (!sec.session.passcodeOk || !sec.session.secondFactorOk) return { skipped: 'session_not_full' };
        if (!opts.source) return { skipped: 'push_unavailable' };
        const pushToken = await opts.source.getDeviceToken();
        if (!pushToken) return { skipped: 'push_unavailable' };
        const platform = opts.source.platform;
        const out = await opts.api.registerDevice({ deviceInstallId: await installId(), platform, provider: PROVIDER[platform], pushToken, appVersion: opts.appVersion });
        deviceId = out.device.deviceId;
        return { registered: out.device };
      } catch {
        return { skipped: 'registration_failed' };
      }
    },
    /** After account deletion: the server already revoked every phone; just forget this one. */
    forget(): void { deviceId = null; },
    /** Best effort; never throws (sign-out must always complete). */
    async revokeOnSignOut(): Promise<boolean> {
      try {
        let id = deviceId;
        if (!id) {
          const mine = await opts.installIds.load();
          if (!mine) return false;
          id = (await opts.api.listDevices()).devices.find((d) => d.deviceInstallId === mine.toLowerCase())?.deviceId ?? null;
        }
        if (!id) return false;
        await opts.api.revokeDevice(id);
        deviceId = null;
        return true;
      } catch {
        return false;
      }
    },
  };
}

/** In-app destinations (App.tsx routes). Detail screens are opened from these lists after sign-in. */
export type PushTarget = { at: 'charity-queue' | 'vendor-orders' | 'donor-needs' | 'settings'; resourceId: string };
const TARGET: Record<CompanionRole, Record<PushScreen, PushTarget['at']>> = {
  charity: { CharityConfirmations: 'charity-queue', ReleaseStatus: 'charity-queue', AccountSecurity: 'settings', VendorAssignments: 'charity-queue' },
  vendor: { VendorAssignments: 'vendor-orders', ReleaseStatus: 'vendor-orders', AccountSecurity: 'settings', CharityConfirmations: 'vendor-orders' },
  donor: { VendorAssignments: 'donor-needs', ReleaseStatus: 'donor-needs', AccountSecurity: 'settings', CharityConfirmations: 'donor-needs' },
};
// Keys the operating system itself adds around a remote notification's data (never ours, never read).
const ENVELOPE = (k: string) => k === 'aps' || k === 'from' || k === 'collapse_key' || k.startsWith('google.') || k.startsWith('gcm.');

/**
 * A tapped notification's { title, body, data } -> where to go, or null (dropped fail-closed) when it is not an
 * exact generic VeriChar push for this role. parsePushPayload refuses wrong roles (a vendor event never routes a
 * charity), so the fallback columns in TARGET are unreachable by construction.
 */
export function routeForNotification(content: { title?: unknown; body?: unknown; data?: unknown }, role: CompanionRole | null): PushTarget | null {
  if (!role || !content || typeof content !== 'object') return null;
  const raw = content.data && typeof content.data === 'object' && !Array.isArray(content.data) ? (content.data as Record<string, unknown>) : null;
  if (!raw) return null;
  const data = Object.fromEntries(Object.entries(raw).filter(([k]) => !ENVELOPE(k)));
  try {
    const r = parsePushPayload({ title: content.title, body: content.body, data }, role);
    return { at: TARGET[role][r.screen], resourceId: r.resourceId };
  } catch (e) {
    if (e instanceof PushContractError) return null;
    throw e;
  }
}
