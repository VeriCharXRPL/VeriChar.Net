/**
 * VeriChar Companion: Expo app config (evaluated at build / prebuild / start time).
 *
 * FAIL-CLOSED: validateBuildEnv() THROWS (so no binary is produced and no dev server starts) unless
 *   - EXPO_PUBLIC_NETWORK is exactly "testnet" (there is no Mainnet build of this app),
 *   - EXPO_PUBLIC_API_BASE_URL is exactly https://api.verichar.net
 *     (or, ONLY when APP_VARIANT=development, one allowlisted local dev URL),
 *   - APP_VARIANT is development | preview | production, and
 *   - the production variant additionally has VERICHAR_STORE_RELEASE_APPROVED=true, which eas.json
 *     pins to "false" until Brianne approves the store release (Mainnet is NOT part of that approval).
 * Zero custody: no wallet, no seed, no key to funds is configured here. Donations stay in the browser.
 */
import type { ConfigContext, ExpoConfig } from 'expo/config';

export const REQUIRED_NETWORK = 'testnet';
export const PRODUCTION_API_BASE_URL = 'https://api.verichar.net';
export const DEV_LOCAL_API_URLS: readonly string[] = ['http://localhost:3000', 'http://10.0.2.2:3000'];
export const VARIANTS = ['development', 'preview', 'production'] as const;
export type Variant = (typeof VARIANTS)[number];

// PROPOSED identifiers (Open Decision for Brianne): reverse-DNS of verichar.net. Confirm before the first store build.
export const BASE_BUNDLE_ID = 'net.verichar.companion';
export const URL_SCHEME = 'verichar';

type Env = Record<string, string | undefined>;

export interface ValidatedBuildEnv {
  network: 'testnet';
  apiBaseUrl: string;
  variant: Variant;
  localDevUrl: boolean;
}

export function validateBuildEnv(env: Env): ValidatedBuildEnv {
  const variant = env.APP_VARIANT ?? 'development';
  if (!(VARIANTS as readonly string[]).includes(variant)) throw new Error(`[verichar] APP_VARIANT must be one of ${VARIANTS.join(', ')}; got "${variant}".`);
  const v = variant as Variant;
  if (env.EXPO_PUBLIC_NETWORK !== REQUIRED_NETWORK) {
    throw new Error(`[verichar] EXPO_PUBLIC_NETWORK must be exactly "testnet"; got "${String(env.EXPO_PUBLIC_NETWORK)}". This app has no Mainnet build; Mainnet stays fail-closed.`);
  }
  const api = env.EXPO_PUBLIC_API_BASE_URL;
  const isLocal = typeof api === 'string' && DEV_LOCAL_API_URLS.includes(api);
  if (api !== PRODUCTION_API_BASE_URL && !(v === 'development' && isLocal)) {
    throw new Error(`[verichar] EXPO_PUBLIC_API_BASE_URL must be exactly ${PRODUCTION_API_BASE_URL} (an allowlisted local URL is accepted only with APP_VARIANT=development); got "${String(api)}".`);
  }
  if (v === 'production' && env.VERICHAR_STORE_RELEASE_APPROVED !== 'true') {
    throw new Error('[verichar] The production profile is blocked until Brianne approves the store release (VERICHAR_STORE_RELEASE_APPROVED=true). Mainnet is not part of that approval.');
  }
  for (const flag of ['EXPO_PUBLIC_ENABLE_DONOR_FLOW', 'EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW', 'EXPO_PUBLIC_ENABLE_CARE_VOUCHERS']) {
    if (env[flag] !== undefined && env[flag] !== 'false') throw new Error(`[verichar] ${flag} cannot be enabled: this app is charity + vendor only.`);
  }
  return { network: REQUIRED_NETWORK, apiBaseUrl: api as string, variant: v, localDevUrl: isLocal };
}

const SUFFIX: Record<Variant, string> = { development: '.dev', preview: '.preview', production: '' };
const NAME: Record<Variant, string> = { development: 'VeriChar Dev', preview: 'VeriChar Preview', production: 'VeriChar Companion' };

export function buildConfig(env: Env, base: Partial<ExpoConfig> = {}): ExpoConfig {
  const { variant, apiBaseUrl, network, localDevUrl } = validateBuildEnv(env);
  const id = BASE_BUNDLE_ID + SUFFIX[variant];
  return {
    ...base,
    name: NAME[variant],
    slug: 'verichar-companion',
    scheme: URL_SCHEME,
    version: '0.1.0',
    orientation: 'portrait',
    userInterfaceStyle: 'automatic',
    ios: {
      bundleIdentifier: id,
      supportsTablet: false,
      infoPlist: {
        NSAppTransportSecurity: {
          NSAllowsArbitraryLoads: false,
          ...(localDevUrl ? { NSAllowsLocalNetworking: true } : {}),
        },
      },
    },
    android: {
      package: id,
      allowBackup: false, // no cloud backup of app data (brief 3.5: no iCloud / Google backup of key material)
      // camera + foreground location only, for hash-only delivery proofs (consented, never stored or shown)
      permissions: ['android.permission.USE_BIOMETRIC', 'android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.ACCESS_COARSE_LOCATION'],
      blockedPermissions: ['android.permission.ACCESS_BACKGROUND_LOCATION', 'android.permission.RECORD_AUDIO', 'android.permission.READ_MEDIA_IMAGES', 'android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE'],
    },
    plugins: [
      'expo-dev-client',
      'expo-secure-store',
      ['expo-local-authentication', { faceIDPermission: 'VeriChar uses Face ID only to unlock this device. VeriChar never receives biometric data.' }],
      ['expo-image-picker', { cameraPermission: 'VeriChar uses the camera to check a delivery. Only a fingerprint (hash) of the photo is sent; the photo is deleted right away.', photosPermission: false, microphonePermission: false }],
      ['expo-location', { locationWhenInUsePermission: 'VeriChar checks your location once, only when you confirm a delivery. It is sealed on the server and never shown.', isIosBackgroundLocationEnabled: false, isAndroidBackgroundLocationEnabled: false }],
      'expo-font',
      ['expo-build-properties', { android: { usesCleartextTraffic: localDevUrl }, ios: {} }],
    ],
    extra: { network, apiBaseUrl, variant },
    experiments: { typedRoutes: false },
  };
}

export default ({ config }: ConfigContext): ExpoConfig => buildConfig(process.env, config);
