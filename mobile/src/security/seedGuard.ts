/**
 * Zero custody: detect anything that looks like a wallet seed, mnemonic, or private key, by key NAME and by VALUE,
 * so it can never be stored (storage wrapper) or sent (outbound guard). Detection is deliberately over-eager:
 * a false positive costs one refused request; a false negative could cost a donor's funds.
 */
const RIPPLE_B58 = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
// XRPL family seed: starts with "s" (secp256k1) or "sEd" (ed25519), 25 to 31 base58 characters in total.
const FAMILY_SEED = new RegExp(`(?<![${RIPPLE_B58}])s[${RIPPLE_B58}]{24,30}(?![${RIPPLE_B58}])`);
// Hex-encoded 32-byte private key (optionally with ED / 00 prefix) next to a key-like name is caught by the key-name rule;
// a bare 64/66-hex value is a normal SHA-256 hash and is allowed.
const MNEMONIC_RUN = /(?:\b[a-z]{3,8}\b[ \t]+){11}\b[a-z]{3,8}\b/;
// Same spirit as backend accountSecurity.js FORBIDDEN_FIELD, plus wallet-specific names.
const FORBIDDEN_KEY = /^(passcode|password|passphrase|pin|privatekey|private_key|privatekeyjwk|secretkey|secret_key|secret|seed|familyseed|family_seed|mnemonic|recoveryphrase|recovery_phrase|d|dek|vaultkey|kek|wrappingkey|prfoutput|prfresult|prfsecret|plaintext|mlkemseed|biometric.*|.*biometric|fingerprinttemplate|faceid|facetemplate|template|attestationobject|userhandle)$/i;

export class SeedGuardError extends Error {
  readonly code: string;
  readonly path: string;
  constructor(code: string, path: string) {
    super(`${code} at ${path || '(root)'}`);
    this.name = 'SeedGuardError';
    this.code = code;
    this.path = path;
  }
}

export const looksLikeFamilySeed = (s: string): boolean => FAMILY_SEED.test(s);
export const looksLikeMnemonic = (s: string): boolean => MNEMONIC_RUN.test(s.toLowerCase());
export const isForbiddenKeyName = (k: string): boolean => FORBIDDEN_KEY.test(k.replace(/[-\s]/g, ''));

/** Throws SeedGuardError if the string is, or contains, seed-like material. */
export function assertNoSeedString(s: string, path = ''): void {
  if (looksLikeFamilySeed(s)) throw new SeedGuardError('wallet_seed_detected', path);
  if (looksLikeMnemonic(s)) throw new SeedGuardError('mnemonic_detected', path);
}

/** Storage allowlist: the ONLY things the app may persist. A seed has no key here, and values are scanned anyway. */
export const ALLOWED_STORAGE_KEYS = Object.freeze(['vc.session', 'vc.portalSession', 'vc.deviceInstallId', 'vc.role', 'vc.lastNetworkBanner', 'vc.xamanPending', 'vc.xamanCheckLater', 'vc.vendorAddress', 'vc.accountProfile'] as const);
export type AllowedStorageKey = (typeof ALLOWED_STORAGE_KEYS)[number];

export function assertStorable(key: string, value: string): void {
  if (!(ALLOWED_STORAGE_KEYS as readonly string[]).includes(key)) throw new SeedGuardError('storage_key_not_allowlisted', key);
  assertNoSeedString(value, key);
}
