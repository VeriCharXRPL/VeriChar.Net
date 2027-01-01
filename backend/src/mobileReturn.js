'use strict';

/**
 * Mobile Companion Xaman return link (additive, opt-in).
 *
 * The phone app NEVER sends a URL. It may send the flag `client: 'mobile'` on the six Xaman
 * start routes below; the server then builds the return link from a pinned scheme, a fixed kind
 * allowlist and the server-generated request UUID. Anything else (no flag, any other value, a
 * client-supplied returnUrl / return_url) keeps the existing https web return URL byte-for-byte.
 * No open redirect: no client string is ever reflected into Xaman's return_url.
 *
 *   portal   POST /v1/charity/xaman/start                 (charityPortalApi.js)
 *   account  POST /v1/account/signin/challenge (sign-in)   (accountSecurityApi.js; reset stays web-only)
 *   link     POST /v1/account/wallet/link/challenge        (accountSecurityApi.js; deferred linking, M2)
 *   proof    POST /v1/deliveries/escrows/:id/proofs        (deliveryApi.js)
 *   decision POST /v1/charity/deliveries/:proofId/decision (deliveryApi.js)
 *   key      POST /v1/custody/needs/:id/release-keys (via Xaman) (donorApi.js)
 *   gift     POST /v1/donor/needs/:needId/gifts (via Xaman, client: 'mobile') (donorApi.js)
 *   portal   POST /v1/veripro/auth/xaman/start (veriproApi.js; web returns to /veripro)
 *
 * The link carries only a kind and a non-secret request id. The request secret stays on the
 * phone and is what the matching finish route checks. Xaman's Return is a button the user taps;
 * the app treats the link as a hint and always re-checks its own stored request.
 */

const APP_SCHEME = 'verichar'; // pinned constant, never from a request (bundle net.verichar.companion)
const VERIPRO_SCHEME = 'veripro'; // pinned constant, never from a request (standalone VeriPro app)
const KINDS = Object.freeze(['portal', 'account', 'proof', 'decision', 'key', 'link', 'gift']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function mobileReturnUrl(kind, requestId, scheme = APP_SCHEME) {
  if (!KINDS.includes(kind) || typeof requestId !== 'string' || !UUID_RE.test(requestId)) throw new Error('invalid_return');
  if (scheme !== APP_SCHEME && scheme !== VERIPRO_SCHEME) throw new Error('invalid_return');
  return scheme + '://xaman/return?k=' + kind + '&r=' + requestId.toLowerCase();
}

/** True only for exactly the string 'mobile'. */
const wantsMobile = (body) => Boolean(body) && typeof body === 'object' && body.client === 'mobile';

/** True only for exactly the string 'veripro-mobile' (standalone VeriPro app). */
const wantsVeriProMobile = (body) => Boolean(body) && typeof body === 'object' && body.client === 'veripro-mobile';

/** The return URL for a Xaman payload: a pinned app link when asked for, else the unchanged web URL. */
function xamanReturnUrl(body, kind, requestId, webUrl) {
  if (wantsVeriProMobile(body)) return mobileReturnUrl(kind, requestId, VERIPRO_SCHEME);
  return wantsMobile(body) ? mobileReturnUrl(kind, requestId) : webUrl;
}

/**
 * Shape Xaman's options.return_url per https://docs.xaman.dev/concepts/payloads-sign-requests/payload-return-url:
 * - Native app custom-scheme return URLs (verichar://, veripro://) MUST set return_url.app ONLY
 *   (no return_url.web), so Xaman returns straight to the native app without bouncing through a browser tab.
 * - Web https:// return URLs set both app and web so mobile browsers and desktop browsers both return cleanly.
 */
function formatXamanReturnUrl(returnUrl) {
  if (!returnUrl || typeof returnUrl !== 'string') return undefined;
  if (returnUrl.startsWith(APP_SCHEME + '://') || returnUrl.startsWith(VERIPRO_SCHEME + '://')) {
    return { app: returnUrl };
  }
  return { app: returnUrl, web: returnUrl };
}

/** Validates the optional flag on routes with a strict field allowlist. */
const validClientField = (body) => !body || body.client === undefined || body.client === 'mobile' || body.client === 'veripro-mobile';

module.exports = { APP_SCHEME, VERIPRO_SCHEME, KINDS, mobileReturnUrl, wantsMobile, wantsVeriProMobile, xamanReturnUrl, formatXamanReturnUrl, validClientField };
