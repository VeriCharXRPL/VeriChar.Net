/**
 * Runtime fail-closed guard. The same rules app.config.ts enforces at build time are re-checked at app start,
 * so a tampered or mis-built binary refuses to run instead of talking to the wrong network.
 *
 * Invariants: Testnet only; the ONLY API origin is https://api.verichar.net (an allowlisted local URL is
 * accepted in the development variant only); the app never talks to an XRPL node directly; donor, clinician
 * and care-voucher flows are compiled out (constants, not settings); no seed / key to funds is ever stored.
 */
export const REQUIRED_NETWORK = 'testnet' as const;
export const API_BASE_URL = 'https://api.verichar.net' as const;
export const DEV_LOCAL_API_URLS: readonly string[] = ['http://localhost:3000', 'http://10.0.2.2:3000'];

export const ENABLE_DONOR_FLOW = false as const;
export const ENABLE_CLINICIAN_FLOW = false as const;
export const ENABLE_CARE_VOUCHERS = false as const;
export const SEED_STORAGE_ALLOWED = false as const;

export type AppVariant = 'development' | 'preview' | 'production';

export interface RuntimeConfig {
  readonly network: typeof REQUIRED_NETWORK;
  readonly apiBaseUrl: string;
  readonly variant: AppVariant;
  readonly features: { readonly ENABLE_DONOR_FLOW: false; readonly ENABLE_CLINICIAN_FLOW: false; readonly ENABLE_CARE_VOUCHERS: false };
  readonly seedStorageAllowed: false;
}

export class RuntimeConfigError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'RuntimeConfigError';
    this.code = code;
  }
}

const fail = (code: string, message: string): never => { throw new RuntimeConfigError(code, message); };

// Anything that looks like a Mainnet XRPL / Ripple endpoint, or a non-Testnet ledger, anywhere in the config.
const MAINNET_HOSTS = /(^|[\s/@.])(s1\.ripple\.com|s2\.ripple\.com|xrplcluster\.com|xrpl\.ws|xrpscan\.com|mainnet)(?=[\s/:.]|$)/i;

export function assertTestnetRuntimeConfig(cfg: unknown): asserts cfg is RuntimeConfig {
  if (cfg === null || typeof cfg !== 'object') return fail('config_missing', 'Runtime config is missing.');
  const c = cfg as Record<string, unknown>;
  if (c.network !== REQUIRED_NETWORK) fail('network_not_testnet', `Refusing to run: network must be "testnet", got "${String(c.network)}". Mainnet stays fail-closed.`);
  if (c.variant !== 'development' && c.variant !== 'preview' && c.variant !== 'production') fail('variant_invalid', 'Unknown app variant.');
  const api = c.apiBaseUrl;
  const localOk = c.variant === 'development' && typeof api === 'string' && DEV_LOCAL_API_URLS.includes(api);
  if (api !== API_BASE_URL && !localOk) fail('api_base_url_forbidden', `Refusing to run: apiBaseUrl must be exactly ${API_BASE_URL}.`);
  if (c.xrplEndpoint !== undefined || c.xrplUrl !== undefined || c.rpcUrl !== undefined) fail('direct_ledger_access_forbidden', 'The app talks only to the VeriChar API, never to an XRPL node.');
  for (const v of Object.values(c)) if (typeof v === 'string' && MAINNET_HOSTS.test(v)) fail('mainnet_endpoint_forbidden', 'A Mainnet endpoint is configured; refusing to run.');
  const feats = c.features as Record<string, unknown> | undefined;
  if (!feats || feats.ENABLE_DONOR_FLOW !== false || feats.ENABLE_CLINICIAN_FLOW !== false || feats.ENABLE_CARE_VOUCHERS !== false) {
    fail('feature_flag_forbidden', 'Donor, clinician and care-voucher flows must stay disabled (charity + vendor companion only).');
  }
  if (c.seedStorageAllowed !== false) fail('seed_storage_forbidden', 'Zero custody: the app must never store a wallet seed or key to funds.');
}

type Env = Record<string, string | undefined>;

/** Build a validated config from env-style strings. Throws RuntimeConfigError on anything unexpected. */
export function loadRuntimeConfig(env: Env): RuntimeConfig {
  for (const flag of ['EXPO_PUBLIC_ENABLE_DONOR_FLOW', 'EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW', 'EXPO_PUBLIC_ENABLE_CARE_VOUCHERS']) {
    const v = env[flag];
    if (v !== undefined && v !== 'false') fail('feature_flag_forbidden', `${flag} cannot be enabled in this app.`);
  }
  const cfg = {
    network: env.EXPO_PUBLIC_NETWORK,
    apiBaseUrl: env.EXPO_PUBLIC_API_BASE_URL,
    variant: env.APP_VARIANT ?? env.EXPO_PUBLIC_APP_VARIANT ?? 'development',
    features: { ENABLE_DONOR_FLOW, ENABLE_CLINICIAN_FLOW, ENABLE_CARE_VOUCHERS },
    seedStorageAllowed: SEED_STORAGE_ALLOWED,
  };
  assertTestnetRuntimeConfig(cfg);
  return Object.freeze(cfg);
}

let cached: RuntimeConfig | undefined;
/** App entry point. Metro inlines the literal process.env.EXPO_PUBLIC_* reads below at bundle time. */
export function getRuntimeConfig(): RuntimeConfig {
  cached ??= loadRuntimeConfig({
    EXPO_PUBLIC_NETWORK: process.env.EXPO_PUBLIC_NETWORK,
    EXPO_PUBLIC_API_BASE_URL: process.env.EXPO_PUBLIC_API_BASE_URL,
    EXPO_PUBLIC_APP_VARIANT: process.env.EXPO_PUBLIC_APP_VARIANT,
    EXPO_PUBLIC_ENABLE_DONOR_FLOW: process.env.EXPO_PUBLIC_ENABLE_DONOR_FLOW,
    EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW: process.env.EXPO_PUBLIC_ENABLE_CLINICIAN_FLOW,
    EXPO_PUBLIC_ENABLE_CARE_VOUCHERS: process.env.EXPO_PUBLIC_ENABLE_CARE_VOUCHERS,
  });
  return cached;
}
