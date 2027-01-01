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
export const VERICHAR_EAS_PROJECT_ID = 'abe95d1e-854c-486a-82c9-c644d34b9784';

type Env = Record<string, string | undefined>;

export interface ValidatedBuildEnv {
  network: 'testnet';
  apiBaseUrl: string;
  variant: Variant;
  localDevUrl: boolean;
}

// Product switch. APP_VARIANT keeps its build-profile meaning (development | preview | production).
// APP_VARIANT=verichar or APP_VARIANT=veripro selects the product; the build profile then comes from
// APP_BUILD_PROFILE (default development). Unset APP_VARIANT stays the VeriChar Companion.
export const PRODUCTS = ['verichar', 'veripro'] as const;
export type Product = (typeof PRODUCTS)[number];
export const VERIPRO_BUNDLE_ID = 'net.veripro.app';
export const VERIPRO_SCHEME = 'veripro';
export const VERIPRO_SLUG = 'veripro';
export const VERIPRO_EAS_PROJECT_ID = '2a06d4f2-74ab-4ebe-91a2-271360f341f7';

export function resolveProduct(env: Env): Product {
  const explicit = env.APP_PRODUCT;
  const fromVariant = env.APP_VARIANT === 'verichar' || env.APP_VARIANT === 'veripro' ? env.APP_VARIANT : undefined;
  if (explicit !== undefined && explicit !== '' && !(PRODUCTS as readonly string[]).includes(explicit)) {
    throw new Error(`[verichar] APP_PRODUCT must be verichar or veripro; got "${explicit}".`);
  }
  if (explicit && fromVariant && explicit !== fromVariant) {
    throw new Error(`[verichar] APP_PRODUCT "${explicit}" does not match APP_VARIANT "${fromVariant}".`);
  }
  const raw = (explicit ? explicit : undefined) ?? fromVariant ?? 'verichar';
  return raw as Product;
}

function buildProfileOf(env: Env): string {
  const raw = env.APP_VARIANT ?? 'development';
  if (raw === 'verichar' || raw === 'veripro') return env.APP_BUILD_PROFILE ?? 'development';
  return raw;
}

export function validateBuildEnv(env: Env): ValidatedBuildEnv {
  resolveProduct(env);
  const variant = buildProfileOf(env);
  if (!(VARIANTS as readonly string[]).includes(variant)) throw new Error(`[verichar] APP_VARIANT must be one of ${VARIANTS.join(', ')}, verichar, or veripro; got "${variant}".`);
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
  for (const flag of ['EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW', 'EXPO_PUBLIC_ENABLE_CARE_VOUCHERS']) {
    if (env[flag] !== undefined && env[flag] !== 'false') throw new Error(`[verichar] ${flag} cannot be enabled: this app is charity + vendor + donor only.`);
  }
  return { network: REQUIRED_NETWORK, apiBaseUrl: api as string, variant: v, localDevUrl: isLocal };
}

const SUFFIX: Record<Variant, string> = { development: '.dev', preview: '.preview', production: '' };
const NAME: Record<Variant, string> = { development: 'VeriChar Dev', preview: 'VeriChar Preview', production: 'VeriChar Companion' };

// Navy of the approved icon and splash screen.
export const BRAND_NAVY = '#08182e';

const VERIPRO_NAME: Record<Variant, string> = { development: 'VeriPro Dev', preview: 'VeriPro Preview', production: 'VeriPro' };

export function buildConfig(env: Env, base: Partial<ExpoConfig> = {}): ExpoConfig {
  const { variant, apiBaseUrl, network, localDevUrl } = validateBuildEnv(env);
  const product = resolveProduct(env);
  const id = (product === 'veripro' ? VERIPRO_BUNDLE_ID : BASE_BUNDLE_ID) + SUFFIX[variant];
  const brand = product === 'veripro' ? 'VeriPro' : 'VeriChar';
  return {
    ...base,
    name: product === 'veripro' ? VERIPRO_NAME[variant] : NAME[variant],
    slug: product === 'veripro' ? VERIPRO_SLUG : 'verichar-companion',
    scheme: product === 'veripro' ? VERIPRO_SCHEME : URL_SCHEME,
    version: '0.1.0',
    orientation: 'portrait',
    // Approved VeriChar icon (Brianne, Dec 26 2026): 1024x1024, no alpha (iOS requirement).
    icon: './assets/icon.png',
    userInterfaceStyle: 'automatic',
    ios: {
      bundleIdentifier: id,
      supportsTablet: false,
      associatedDomains: ['webcredentials:verichar.net'],
      infoPlist: {
        NSAppTransportSecurity: {
          NSAllowsArbitraryLoads: false,
          ...(localDevUrl ? { NSAllowsLocalNetworking: true } : {}),
        },
      },
    },
    android: {
      package: id,
      // Approved Android adaptive icon: transparent foreground over crisp white background.
      adaptiveIcon: { foregroundImage: './assets/adaptive-icon.png', backgroundColor: '#FFFFFF' },
      allowBackup: false, // no cloud backup of app data (brief 3.5: no iCloud / Google backup of key material)
      // camera + foreground location only, for hash-only delivery proofs (consented, never stored or shown)
      permissions: ['android.permission.USE_BIOMETRIC', 'android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.ACCESS_COARSE_LOCATION'],
      blockedPermissions: ['android.permission.ACCESS_BACKGROUND_LOCATION', 'android.permission.RECORD_AUDIO', 'android.permission.READ_MEDIA_IMAGES', 'android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE'],
    },
    plugins: [
      ...(variant === 'development' ? ['expo-dev-client'] : []),
      // Splash: navy background on both platforms. iOS shows the approved full-screen splash image
      // (legacy full-screen mode). Android 12+ only draws a centered icon on the background color, so
      // Android uses splash-icon.png: the same mark and wordmark from the approved splash, on transparency,
      // padded to the Android splash icon safe circle.
      ['expo-splash-screen', {
        backgroundColor: BRAND_NAVY,
        ios: { image: './assets/splash.png', resizeMode: 'cover', enableFullScreenImage_legacy: true, backgroundColor: BRAND_NAVY },
        android: { image: './assets/splash-icon.png', imageWidth: 200, resizeMode: 'contain', backgroundColor: BRAND_NAVY },
      }],
      'expo-secure-store',
      './plugins/withXamanQueries.js',
      ['expo-local-authentication', { faceIDPermission: `${brand} uses Face ID only to unlock this device. ${brand} never receives biometric data.` }],
      ['expo-image-picker', { cameraPermission: `${brand} uses the camera to check a delivery. Only a fingerprint (hash) of the photo is sent; the photo is deleted right away.`, photosPermission: false, microphonePermission: false }],
      ['expo-location', { locationWhenInUsePermission: `${brand} checks your location once, only when you confirm a delivery. It is sealed on the server and never shown.`, isIosBackgroundLocationEnabled: false, isAndroidBackgroundLocationEnabled: false }],
      'expo-font',
      ['expo-build-properties', { android: { usesCleartextTraffic: localDevUrl }, ios: { deploymentTarget: '16.4' } }],
    ],
    extra: product === 'veripro' ? { network, apiBaseUrl, variant, product, eas: { projectId: VERIPRO_EAS_PROJECT_ID } } : { network, apiBaseUrl, variant, eas: { projectId: VERICHAR_EAS_PROJECT_ID } },
    experiments: { typedRoutes: false },
  };
}

export default ({ config }: ConfigContext): ExpoConfig => buildConfig(process.env, config);
