/**
 * VeriChar: redirect paths that end in encoded trailing whitespace to the canonical path.
 *
 * STATUS: DEPLOYED on Cloudflare (Dec 17, 2026) on the routes in wrangler.toml. Changing it is a
 * Cloudflare change and needs Brianne's explicit approval. See docs/security/encoded-path-csp-gap.md.
 *
 * Why: Render serves e.g. /charity.html%20 with the charity.html body, but matches its header
 * rules against the path as written, so the response has no Content-Security-Policy and no
 * Permissions-Policy. Render redirect rules cannot fix this, because Render never applies a
 * redirect to a path where a resource exists. This Worker runs at the Cloudflare edge in front
 * of Render. It answers such requests with a 308 to the same path without the trailing
 * whitespace, keeping the query string. The follow-up request is for the canonical URL, so
 * Render's existing per-page headers apply unchanged (including camera=(self) and
 * geolocation=(self) on /charity and /vendor). Every other request is passed to the origin
 * unchanged.
 *
 * Matching works on the raw, still percent-encoded path. Only whole percent-encoded whitespace
 * sequences at the very end are removed, so encoded slashes (%2F), "%2B", "+" and double
 * encodings (%2520) are left exactly as sent.
 */

// Percent-encoded Unicode White_Space characters, uppercase hex. Raw invalid UTF-8 bytes such
// as %1F or %85 are deliberately not listed: live, they return an empty 200 with no body, so
// no page (and no script) is served there.
export const TRAILING_WHITESPACE = Object.freeze([
  '%09', '%0A', '%0B', '%0C', '%0D', // tab, LF, VT, FF, CR
  '%20',                           // space
  '%C2%85',                        // U+0085 NEXT LINE
  '%C2%A0',                        // U+00A0 NO-BREAK SPACE
  '%E1%9A%80',                     // U+1680 OGHAM SPACE MARK
  '%E2%80%80', '%E2%80%81', '%E2%80%82', '%E2%80%83', '%E2%80%84', '%E2%80%85',
  '%E2%80%86', '%E2%80%87', '%E2%80%88', '%E2%80%89', '%E2%80%8A', // U+2000..U+200A
  '%E2%80%A8',                     // U+2028 LINE SEPARATOR
  '%E2%80%A9',                     // U+2029 PARAGRAPH SEPARATOR
  '%E2%80%AF',                     // U+202F NARROW NO-BREAK SPACE
  '%E2%81%9F',                     // U+205F MEDIUM MATHEMATICAL SPACE
  '%E3%80%80',                     // U+3000 IDEOGRAPHIC SPACE
]);

const REDIRECT_METHODS = new Set(['GET', 'HEAD']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Returns the canonical raw path if pathname ends in encoded whitespace, otherwise null.
 * Leading slashes are collapsed to one, and the result never ends in encoded whitespace, so
 * the redirect target can never match again (no loop).
 */
export function canonicalPathFor(pathname) {
  if (typeof pathname !== 'string' || !pathname.startsWith('/')) return null;
  let end = pathname.length;
  let removed = false;
  for (;;) {
    const token = TRAILING_WHITESPACE.find((t) => end - t.length >= 0 &&
      pathname.slice(end - t.length, end).toUpperCase() === t);
    if (!token) break;
    end -= token.length;
    removed = true;
  }
  if (!removed) return null;
  let target = pathname.slice(0, end);
  // Never produce a protocol-relative Location ("//host/...").
  target = target.replace(/^\/{2,}/, '/');
  if (target === '') target = '/';
  return target;
}

/**
 * Returns a 308 Response when the request should be redirected, otherwise null (pass through).
 */
export function trailingWhitespaceRedirect(request) {
  if (!REDIRECT_METHODS.has(request.method)) return null;
  const url = new URL(request.url);
  const target = canonicalPathFor(url.pathname);
  if (target === null || target === url.pathname) return null;
  // Absolute URL on the request's own origin. The path is copied verbatim (no decoding or
  // re-encoding) and the query string is preserved byte for byte.
  const location = url.origin + target + url.search;
  // HSTS is only meaningful on HTTPS responses; over plain HTTP it is ignored by browsers
  // and hstspreload.org warns about it ("Unnecessary HSTS header over HTTP").
  const baseline = url.protocol === 'https:'
    ? BASELINE_SECURITY_HEADERS
    : Object.fromEntries(Object.entries(BASELINE_SECURITY_HEADERS).filter(([name]) => name !== 'Strict-Transport-Security'));
  return new Response(null, {
    status: 308,
    headers: {
      Location: location,
      'Cache-Control': 'no-store',
      ...baseline,
      'Content-Security-Policy': BASIC_CSP,
      'Permissions-Policy': RESTRICTED_PERMISSIONS,
    },
  });
}

// Policies copied from the live responses of /index, /verichar-whitepaper and /404.html.
const INDEX_CSP = "default-src 'self'; script-src 'self' 'sha256-D5IZ2+Z1iNybkPfs6NjPBtEhYSStBx5PNjLUaK9azfA=' https://challenges.cloudflare.com; script-src-attr 'none'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; media-src 'self'; connect-src 'self' https://api.verichar.net https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com https://www.youtube.com https://www.youtube-nocookie.com; worker-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests";
const BASIC_CSP = "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; media-src 'self'; connect-src 'self'; frame-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests";
const RESTRICTED_PERMISSIONS = "camera=(), geolocation=(), microphone=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), browsing-topics=()";
const BASELINE_SECURITY_HEADERS = Object.freeze({
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
});

/**
 * Adds missing security headers to responses that Render returned without them:
 * - /index/, /verichar-whitepaper/, and any 404 response (including HEAD 404s where Render
 *   returns text/plain without CSP, Permissions-Policy, HSTS, XFO, or Referrer-Policy).
 * - Backfills baseline headers (HSTS, nosniff, XFO, Referrer-Policy, COOP) on responses when
 *   absent, without overwriting any header Render already set (preserving camera=(self) and
 *   geolocation=(self) on /charity and /vendor).
 * - Sets Strict-Transport-Security to the HSTS preload policy on every HTTPS response except 304,
 *   replacing Render's value, so exactly one HSTS header is sent. Plain HTTP responses never
 *   carry it.
 */
export function withMissingSecurityHeaders(request, response) {
  const type = (response.headers.get('Content-Type') || '').toLowerCase();
  const isHtml = type.includes('text/html');
  const is404 = response.status === 404;
  const isRedirect = REDIRECT_STATUSES.has(response.status);
  // 304 Not Modified responses stay unchanged.
  if (response.status === 304) return response;
  const pathname = new URL(request.url).pathname;
  let decodedPath = pathname;
  try { decodedPath = decodeURIComponent(pathname); } catch { /* malformed escape; keep raw */ }
  // Render also serves /index/ and /verichar-whitepaper/ for encoded slashes/letters
  // (e.g. /%69ndex/, /index%2F, /%2Findex/). Match on the decoded path with repeated slashes collapsed.
  decodedPath = decodedPath.replace(/\/{2,}/g, '/');
  let csp = null;
  if (is404 || isRedirect) csp = BASIC_CSP;
  else if (decodedPath === '/index/') csp = INDEX_CSP;
  else if (decodedPath === '/verichar-whitepaper/') csp = BASIC_CSP;
  // Non-HTML files such as /robots.txt, /llms.txt, /sitemap.xml, and /favicon.ico.
  else if (!isHtml) csp = BASIC_CSP;

  const headers = new Headers(response.headers);
  let changed = false;
  if (csp !== null) {
    if (!headers.has('Content-Security-Policy')) { headers.set('Content-Security-Policy', csp); changed = true; }
    if (!headers.has('Permissions-Policy')) { headers.set('Permissions-Policy', RESTRICTED_PERMISSIONS); changed = true; }
  }
  const https = new URL(request.url).protocol === 'https:';
  for (const [name, value] of Object.entries(BASELINE_SECURITY_HEADERS)) {
    if (name === 'Strict-Transport-Security' && !https) continue;
    if (!headers.has(name)) { headers.set(name, value); changed = true; }
  }
  if (!https) {
    // Plain HTTP (normally Cloudflare's own redirect to HTTPS): never send HSTS here.
    if (headers.has('Strict-Transport-Security')) { headers.delete('Strict-Transport-Security'); changed = true; }
  } else if (headers.get('Strict-Transport-Security') !== BASELINE_SECURITY_HEADERS['Strict-Transport-Security']) {
    // HSTS preload (hstspreload.org): every HTTPS response leaves with exactly one
    // Strict-Transport-Security header carrying the preload policy, replacing the
    // value Render sends so the two never disagree or appear twice.
    headers.set('Strict-Transport-Security', BASELINE_SECURITY_HEADERS['Strict-Transport-Security']);
    changed = true;
  }
  if (!changed) return response;
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request) {
    const redirect = trailingWhitespaceRedirect(request);
    if (redirect) return redirect;
    const response = await fetch(request);
    return withMissingSecurityHeaders(request, response);
  },
};
