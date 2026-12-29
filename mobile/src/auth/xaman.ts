/**
 * Xaman hand-off. The app never holds a signing key: it opens the sign request the backend created in the user's own Xaman.
 * Only https://xumm.app|xaman.app/sign/<uuid> (and the xumm:// scheme) are ever opened (same host allowlist as xamanSignIn.js).
 */
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const XAMAN_HTTPS = new RegExp('^https://(xumm|xaman)\\.app/sign/' + UUID + '$', 'i');
const XAMAN_SCHEME = new RegExp('^xumm://xumm\\.app/sign/' + UUID + '$', 'i');

export function isSafeXamanSignUrl(url: unknown): url is string {
  return typeof url === 'string' && (XAMAN_HTTPS.test(url) || XAMAN_SCHEME.test(url));
}
export function assertSafeXamanSignUrl(url: unknown): string {
  if (!isSafeXamanSignUrl(url)) throw new Error('xaman_sign_url_refused');
  return url;
}

/**
 * Convert an allowlisted https://xumm.app|xaman.app/sign/<uuid> URL into Xaman's native
 * app deeplink (xumm://xumm.app/sign/<uuid>) so Android/iOS opens Xaman directly without
 * bouncing through a browser tab. Always validates against the allowlist before and after.
 */
export function toNativeXamanSignUrl(url: unknown): string {
  const safe = assertSafeXamanSignUrl(url);
  if (XAMAN_SCHEME.test(safe)) return safe;
  const uuid = safe.slice(safe.lastIndexOf('/') + 1);
  return assertSafeXamanSignUrl('xumm://xumm.app/sign/' + uuid);
}

/** The 6 return kinds the server may put in verichar://xaman/return (or veripro://xaman/return for the VeriPro app) (backend/src/mobileReturn.js; 'link' = deferred account link, M2). */
export const RETURN_KINDS = ['portal', 'account', 'proof', 'decision', 'key', 'link', 'gift'] as const;
export type XamanKind = (typeof RETURN_KINDS)[number];
const RETURN_RE = new RegExp('^(?:verichar|veripro)://xaman/return\\?k=(portal|account|proof|decision|key|link|gift)&r=(' + UUID + ')$');

/** Strict parse of an incoming link. Anything else (extra params, other paths, long input) is null. Never a navigation target. */
export function parseXamanReturn(url: unknown): { kind: XamanKind; requestId: string } | null {
  if (typeof url !== 'string' || url.length > 200) return null;
  const m = RETURN_RE.exec(url);
  return m ? { kind: m[1] as XamanKind, requestId: m[2]! } : null;
}
