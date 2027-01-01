/**
 * Zero custody: detect anything that looks like a wallet seed, mnemonic, or private key, by key NAME and by VALUE,
 * so it can never be stored (storage wrapper) or sent (outbound guard). Detection is deliberately over-eager:
 * a false positive costs one refused request; a false negative could cost a donor's funds.
 */
const RIPPLE_B58 = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
// XRPL family seed: starts with "s" (secp256k1) or "sEd" (ed25519), 25 to 31 base58 characters in total.
// A seed is the whole value, or a token bounded by whitespace or punctuation. Base64url / ciphertext blobs
// use 0 O I l - _ (not in the XRPL alphabet) inside one long token. Inside such a token, each piece bounded by
// those characters counts only when it is a real seed (valid XRPL base58check). A whole seed-shaped token is
// always refused.
const TOKEN_SPLIT = new RegExp(`[^${RIPPLE_B58}0OIl_-]+`);
const NON_B58 = /[0OIl_-]+/;
const NON_B58_TEST = /[0OIl_-]/;
const SEED_SHAPE = new RegExp(`^s[${RIPPLE_B58}]{24,30}$`);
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

const B58_INDEX = new Map([...RIPPLE_B58].map((c, i) => [c, i]));
/** XRPL base58check: the decoded bytes end with the first 4 bytes of SHA-256(SHA-256(payload)). Synchronous, pure JS. */
function seedChecksumValid(token: string): boolean {
  let n = 0n;
  for (const c of token) { const d = B58_INDEX.get(c); if (d === undefined) return false; n = n * 58n + BigInt(d); }
  const bytes: number[] = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  // Family seed: version 0x21 (secp256k1) or 01 E1 4B (ed25519) + 16-byte seed + 4-byte checksum.
  if (bytes.length !== 21 && bytes.length !== 23) return false;
  if (bytes.length === 21 ? bytes[0] !== 0x21 : !(bytes[0] === 0x01 && bytes[1] === 0xe1 && bytes[2] === 0x4b)) return false;
  const h = sha256(sha256(Uint8Array.from(bytes.slice(0, -4))));
  return bytes.slice(-4).every((b, i) => b === h[i]);
}
const K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
function sha256(msg: Uint8Array): Uint8Array {
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const len = msg.length;
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(msg); padded[len] = 0x80;
  const bits = len * 8;
  const pv = new DataView(padded.buffer);
  pv.setUint32(padded.length - 4, bits >>> 0);
  pv.setUint32(padded.length - 8, Math.floor(bits / 0x100000000));
  const w = new Uint32Array(64);
  const rotr = (x: number, k: number) => ((x >>> k) | (x << (32 - k))) >>> 0;
  for (let off = 0; off < padded.length; off += 64) {
    const dv = new DataView(padded.buffer, off, 64);
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15]!; const y = w[i - 2]!;
      const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
      const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = H[0]!, b = H[1]!, c = H[2]!, d = H[3]!, e = H[4]!, f = H[5]!, g = H[6]!, h = H[7]!;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    const v = [a, b, c, d, e, f, g, h];
    for (let i = 0; i < 8; i++) H[i] = (H[i]! + v[i]!) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  H.forEach((x, i) => ov.setUint32(i * 4, x));
  return out;
}

export const looksLikeFamilySeed = (s: string): boolean => {
  for (const token of s.split(TOKEN_SPLIT)) {
    if (!token) continue;
    if (SEED_SHAPE.test(token)) return true;
    if (NON_B58_TEST.test(token)) {
      for (const piece of token.split(NON_B58)) if (SEED_SHAPE.test(piece) && seedChecksumValid(piece)) return true;
    }
  }
  return false;
};

export const looksLikeMnemonic = (s: string): boolean => MNEMONIC_RUN.test(s.toLowerCase());
export const isForbiddenKeyName = (k: string): boolean => FORBIDDEN_KEY.test(k.replace(/[-\s]/g, ''));

/** Throws SeedGuardError if the string is, or contains, seed-like material. */
export function assertNoSeedString(s: string, path = ''): void {
  if (looksLikeFamilySeed(s)) throw new SeedGuardError('wallet_seed_detected', path);
  if (looksLikeMnemonic(s)) throw new SeedGuardError('mnemonic_detected', path);
}

/** Storage allowlist: the ONLY things the app may persist. A seed has no key here, and values are scanned anyway. */
export const ALLOWED_STORAGE_KEYS = Object.freeze(['vc.session', 'vc.portalSession', 'vc.deviceInstallId', 'vc.role', 'vc.lastNetworkBanner', 'vc.xamanPending', 'vc.xamanCheckLater', 'vc.vendorAddress', 'vc.veriproWalletProof', 'vc.accountProfile', 'vc.contactReverify'] as const);
export type AllowedStorageKey = (typeof ALLOWED_STORAGE_KEYS)[number];

export function assertStorable(key: string, value: string): void {
  if (!(ALLOWED_STORAGE_KEYS as readonly string[]).includes(key)) throw new SeedGuardError('storage_key_not_allowlisted', key);
  assertNoSeedString(value, key);
}
