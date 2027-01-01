'use strict';

/**
 * Account & Privacy Settings API (every role: vendor, charity, enterprise, donor), December
 * 2026 hardening pass. Mounted by api.js under /v1/account/. Zero custody, zero knowledge:
 * see accountSecurity.js. Every body is checked for forbidden fields (passcode, private keys,
 * seeds, vault keys, PRF outputs, biometric / attestation data) and refused with
 * 400 forbidden_field before anything else happens.
 *
 *   POST /v1/account/signin/challenge  { role, address, via? }   statement to sign with the account's XRPL wallet
 *   POST /v1/account/signin/finish     { challengeId, publicKey, signature } | { challengeId, requestSecret } (Xaman)
 *   GET  /v1/account/security          enrollment status (passcode, 2FA methods, vault metadata)
 *   GET  /v1/account/passcode/kdf      the PUBLIC KDF parameters (salt, iterations) to derive locally
 *   POST /v1/account/passcode          { authVerifier, kdf, currentAuthVerifier? } set, or change while no vault exists
 *   POST /v1/account/passcode/rotate   { currentAuthVerifier, authVerifier, kdf, record, expectedVersion }
 *        change the passcode AND store the vault re-wrapped under it in ONE atomic step
 *        (keyVault.changePasscode output); required once a vault exists, so the verifier and
 *        the vault's passcode slot can never disagree. Signs out the account's other sessions.
 *   POST /v1/account/passcode/verify   { authVerifier }
 *   POST /v1/account/2fa/totp/enroll   -> { secret, otpauthUri }
 *   POST /v1/account/2fa/totp/confirm  { code } -> { recoveryCodes? }
 *   POST /v1/account/2fa/email/enroll  { email } -> { challengeId }
 *   POST /v1/account/2fa/sms/enroll    { phone } -> { challengeId }
 *   POST /v1/account/2fa/confirm       { challengeId, code } -> { recoveryCodes? }
 *   POST /v1/account/2fa/send          { method: 'email' | 'sms' } -> { challengeId }
 *   POST /v1/account/2fa/verify        { method: 'totp' | 'email' | 'sms' | 'recovery', code, challengeId? }
 *   GET  /v1/account/vault             the client-encrypted vault record (passcode + 2FA verified)
 *   POST /v1/account/vault             { record, expectedVersion } create / update
 *   POST /v1/account/vault/rotate      { record, expectedVersion } keyVersion must go up by exactly 1
 *   POST /v1/account/2fa/recovery-codes  (full session) replace all recovery codes with 10 fresh ones
 *   POST /v1/account/reset/challenge   { role, address, via? }   wallet-signed recovery statement
 *   POST /v1/account/reset/finish      { challengeId, confirm: 'ERASE', publicKey, signature } | { ..., requestSecret }
 *        erases the vault, passcode, 2FA and recovery codes and revokes every session, so losing
 *        both the passcode and the second factor never locks a wallet out of its account. The
 *        wallet stays the root of trust; keys in the erased vault are gone (VeriChar never had
 *        them), so gifts locked to them can only be refunded after their refund window.
 *   POST /v1/account/session/logout
 *
 * Email / phone-first accounts (Mobile Companion M2; vendor, charity, enterprise, donor):
 *   POST /v1/account/contact/start     { role, method: 'email' | 'sms', email? | phone? } -> 202 { challengeId, sentTo }
 *        one flow for sign-up AND sign-in: the answer is the same whether or not an account
 *        exists (no enumeration), at most 3 codes per contact per 10 minutes. The contact is kept
 *        only as a keyed hash (lookup) and sealed (to send codes); never in a log or a response.
 *   POST /v1/account/contact/finish    { challengeId, code } -> 201 { token, ... }  (5 tries per code)
 *        a session at the first level (like a wallet sign-in); the passcode and 2-step
 *        verification are still required for a full session. No wallet is needed for any of it.
 *   POST /v1/account/wallet/link/challenge { address, via?, client? }  (full + fresh session)
 *   POST /v1/account/wallet/link/finish    { challengeId, publicKey, signature } | { challengeId, requestSecret }
 *        deferred linking: the account's XRPL address is linked only when a gift, delivery or
 *        release needs it, by a signed statement bound to this account id. Once per account; an
 *        address that already has an account of this role is refused (address_unavailable).
 *        client: 'mobile' returns to the app with the pinned verichar:// link (kind 'link').
 *   POST /v1/account/reset/contact     { confirm: 'ERASE', recoveryCode? }  (contact session)
 *        recovery for an account with no linked address: a recovery code is required once 2-step
 *        verification is on. A linked account recovers with its wallet (reset/challenge) only.
 *   POST /v1/account/contact/attach/start  { method: 'email' | 'sms', email? | phone? }  (full + fresh session) -> 202 { challengeId, sentTo }
 *   POST /v1/account/contact/attach/finish { challengeId, code }  (full session) -> 200 { attached: true, ... }
 *        Mobile Companion M4: add an email / phone sign-in to an existing (wallet-first) account that has none,
 *        so it never becomes a second account. The start answer is the same whether or not the contact is free
 *        (no enumeration); a contact held by another account, or the one used for 2-step verification
 *        (409 second_factor_must_differ), is refused. Codes for contact sign-in and attach are kept in the
 *        store (migration 021: keyed hashes + sealed contact only), so they survive restarts and multi-instance deploys.
 *   POST /v1/account/delete            { confirm: 'DELETE', authVerifier }  (full session) -> 200 { ok: true, deleted: true }
 *        self-service account deletion (in the app and at https://verichar.net/account): the current passcode
 *        (as its verifier) is re-checked, then in one step every session and push device is revoked, the vault,
 *        sign-in contact, 2-step email / phone, passcode, authenticator, recovery codes, linked address and
 *        pending codes are erased, and the account is marked deleted so it can never sign in again. VeriChar
 *        never holds funds; public XRPL transaction records cannot be changed and are not affected.
 * Every route that moves or releases funds (requireFullSession / requireRoleSession) refuses an
 * account with no linked address (403 wallet_link_required), so nothing changes for them.
 *
 * Session levels: wallet (signed the sign-in statement) -> passcode verified -> second factor
 * verified ("full"). The vault and every sensitive key / release step need a full session.
 * Step-up ("fresh"): the charity's release confirmation (delivery confirm and the charity-half
 * step) also needs the session to have proved the passcode or a second factor within the last
 * STEP_UP_TTL_MS (the page asks for slide-to-confirm, then a device unlock and a passcode /
 * code re-check: POST /v1/account/passcode/verify or /v1/account/2fa/verify on a full
 * session). Anything older is refused with 403 step_up_required.
 * Browser sessions travel in a host-only HttpOnly cookie (__Host-vc_account_session on HTTPS;
 * sessionStorage keeps only non-secret expiry metadata); API/mobile keep the Bearer token. 30-minute lifetime by
 * default; device-bound Companion sessions (DPoP-style P-256 proof) stay signed in with bounded idle (30d) and absolute (90d) caps. Only
 * their SHA-256 is stored. Other routes (charity portal key registration and charity half,
 * Xaman key registration) take the same token in the X-VeriChar-Account-Session header when
 * ACCOUNT_SECURITY_ENFORCED=true (requireFullSession below).
 *
 * Passkeys, verified on the server (webauthn.js, migration 024). Full session required; the raw WebAuthn
 * response fields (clientDataJSON, authenticatorData, attestationObject, userHandle) are accepted ONLY at
 * credential.response.* on these routes; every other forbidden field is still refused:
 *   POST /v1/account/security/webauthn/register/options   (fresh step-up) -> { challengeId, publicKey }
 *   POST /v1/account/security/webauthn/register/verify    { challengeId, credential, label? } -> 201 { credential }
 *   GET  /v1/account/security/webauthn/credentials        -> { credentials } (public metadata only)
 *   POST /v1/account/security/webauthn/credentials/revoke { credentialId } (fresh step-up)
 *   POST /v1/account/security/webauthn/step-up/options    -> { challengeId, publicKey } (allowCredentials)
 *   POST /v1/account/security/webauthn/step-up/verify     { challengeId, credential } -> { steppedUp: true }
 *        One fingerprint / Face ID tap records the same step-up (account_sessions.stepped_up_at) as a passcode or
 *        2-step re-check, so it satisfies the charity confirmation and the vendor's single-use delivery proof.
 *        Challenges: 32 random bytes, 2 minutes, bound to account + session + purpose, deleted by the first attempt.
 */

const { createHash, randomBytes, randomUUID, timingSafeEqual } = require('node:crypto');
const { NETWORK } = require('./config');
const { xamanReturnUrl, validClientField, wantsMobile, wantsVeriProMobile } = require('./mobileReturn');
const sec = require('./accountSecurity');
const { getPreviousApplicationDataKey, decryptPrivateData } = require('./applicationData');
const { createVerifiedWalletResolver } = require('./verifiedWalletResolver');
const partyKeys = require('./partyKeys');
const { canonicalize } = require('./releaseKit');
const { clientIp, createSlidingWindow } = require('./securityHeaders');
const { verifySignedSignIn, verifySignedMemoBlob } = require('./xamanSignIn');
const wa = require('./webauthn');
const resumeCookies = require('./xamanResumeCookie');
const { DPOP_HEADER, DPOP_NONCE_TTL_MS, DEFAULT_PUBLIC_API_ORIGIN, verifyDeviceProof } = require('./deviceProof');

const DAY_MS = 24 * 60 * 60_000;
const SESSION_TTL_MS = 30 * 60_000;
// Device-bound Companion sessions have bounded idle (30d) and absolute (90d) lifetimes by default,
// configurable via ACCOUNT_REMEMBERED_IDLE_DAYS / ACCOUNT_REMEMBERED_ABSOLUTE_DAYS (or *_TTL_MS).
const DEFAULT_REMEMBERED_IDLE_TTL_MS = 30 * DAY_MS;
const DEFAULT_REMEMBERED_ABSOLUTE_TTL_MS = 90 * DAY_MS;
const STEP_UP_TTL_MS = 5 * 60_000;

function resolveDurationMs(overrideMs, msEnvName, daysEnvName, fallbackMs) {
  if (typeof overrideMs === 'number' && Number.isFinite(overrideMs) && overrideMs > 0) return Math.floor(overrideMs);
  const rawMs = process.env[msEnvName];
  if (rawMs !== undefined && rawMs !== '') {
    const parsed = Number(rawMs);
    if (Number.isFinite(parsed) && parsed > 0) return Math.floor(parsed);
  }
  const rawDays = process.env[daysEnvName];
  if (rawDays !== undefined && rawDays !== '') {
    const parsed = Number(rawDays);
    if (Number.isFinite(parsed) && parsed > 0) return Math.floor(parsed * DAY_MS);
  }
  return fallbackMs;
}
const CHALLENGE_TTL_MS = 5 * 60_000;
const WEBAUTHN_CHALLENGE_TTL_MS = 2 * 60_000;
const MAX_PASSKEYS = 10;
// The only places a raw WebAuthn response may appear (passkey routes only).
const WEBAUTHN_RESPONSE_PATHS = new Set(['credential.response.clientDataJSON', 'credential.response.authenticatorData', 'credential.response.attestationObject', 'credential.response.userHandle']);
const OTP_SENDS_PER_WINDOW = 3;
const OTP_WINDOW_MS = 10 * 60_000;
const SIGNIN_MEMO_TYPE = 'verichar/account-signin';
const RESET_MEMO_TYPE = 'verichar/account-reset';
const LINK_MEMO_TYPE = 'verichar/account-link';
  const DISCOVER_LINK_ROLES = new Set(['enterprise', 'donor', 'charity', 'vendor']);
const LINK_EFFECT = 'Link this XRPL address to this VeriChar account so it can receive and release gifts. This sends nothing and costs nothing.';
// Email / phone-first accounts: every gated role except Phase 2 clinicians (care stays wallet-first and dark).
const CONTACT_ROLES = Object.freeze(['vendor', 'charity', 'enterprise', 'donor']);
const CONTACT_METHODS = Object.freeze(['email', 'sms']);
const RESET_EFFECT = 'Erase this VeriChar account security: encrypted key vault, passcode, 2-step verification and recovery codes; sign out every session.';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const sha256 = (v) => createHash('sha256').update(v).digest('hex');

function createAccountSecurityRoutes({
  sendJson,
  readBody,
  store,
  charityPortalStore = null,
  applicationDataKey = null,
  previousApplicationDataKey,
  emailSender = null,
  smsSender = null,
  xamanClient = null,
  verifyContactChallenge = null,
  now = Date.now,
  domain = 'verichar.net',
  production = false,
  publicApiOrigin = null,
  rememberedIdleTtlMs = null,
  rememberedAbsoluteTtlMs = null,
  // Mobile push devices (mobilePushStore.js, M3): stopped with the session / account security that registered them.
  pushDevices = null,
  // WebAuthn relying party: { rpId, origins, allowLocalhost }. Default: rpId = domain, origins https://domain and
  // https://www.domain. localhost only when allowLocalhost and neither production nor Mainnet. Invalid: 503.
  webauthn = null,
  corsOrigins = [],
  // Verified charity / vendor applications: an email-first account gets the wallet already stored
  // on its verified application once its session is full (verifiedWalletResolver.js).
  applicationStore = null,
  deliveryStore = null,
  resolveApplication = null,
  controlledAddresses = new Set(),
}) {
  const limiter = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  const absTtlMs = resolveDurationMs(rememberedAbsoluteTtlMs, 'ACCOUNT_REMEMBERED_ABSOLUTE_TTL_MS', 'ACCOUNT_REMEMBERED_ABSOLUTE_DAYS', DEFAULT_REMEMBERED_ABSOLUTE_TTL_MS);
  const idleTtlMs = Math.min(
    resolveDurationMs(rememberedIdleTtlMs, 'ACCOUNT_REMEMBERED_IDLE_TTL_MS', 'ACCOUNT_REMEMBERED_IDLE_DAYS', DEFAULT_REMEMBERED_IDLE_TTL_MS),
    absTtlMs,
  );
  // Memoize verified DPoP proofs per HTTP request so double-checked gates (e.g. bridge + step-up)
  // on the same request do not self-trigger replay detection.
  const verifiedRequestProofs = new WeakMap();
  const originalRequestOf = (req) => (req && req._vericharOriginalRequest) || req;

  // Public origin the Companion calls; device proofs carry it in htu (RFC 9449 section 4.2).
  const deviceProofOrigin = publicApiOrigin || process.env.PUBLIC_API_ORIGIN || DEFAULT_PUBLIC_API_ORIGIN;

  async function verifyRequestDeviceProof(request, { accessTokenSha256Hex = null, expectedJkt = null, required = false, allowMissingAth = false } = {}) {
    const raw = request && request.headers && request.headers[DPOP_HEADER];
    if (!raw || typeof raw !== 'string') {
      return required ? { ok: false, error: 'device_proof_required', status: 401 } : { ok: true, present: false, proof: null };
    }
    const keyReq = originalRequestOf(request);
    const cached = keyReq && typeof keyReq === 'object' ? verifiedRequestProofs.get(keyReq) : null;
    if (cached && cached.raw === raw && (!accessTokenSha256Hex || cached.accessTokenSha256Hex === accessTokenSha256Hex)) {
      if (expectedJkt && cached.proof.jkt !== expectedJkt) {
        return { ok: false, error: 'device_proof_invalid', reason: 'device_key_mismatch', status: 401 };
      }
      return { ok: true, present: true, proof: cached.proof };
    }
    const nowMs = now();
    const v = verifyDeviceProof(raw, {
      method: request.method,
      url: request.url,
      publicApiOrigin: deviceProofOrigin,
      accessTokenSha256Hex,
      allowMissingAth,
      expectedJkt,
      nowMs,
    });
    if (!v.ok) return { ok: false, error: 'device_proof_invalid', reason: v.reason, status: 401 };
    const fresh = await store.consumeDeviceProofNonce(v.jkt, v.jti, nowMs + DPOP_NONCE_TTL_MS, nowMs);
    if (!fresh) return { ok: false, error: 'device_proof_replayed', status: 401 };
    if (keyReq && typeof keyReq === 'object') {
      verifiedRequestProofs.set(keyReq, { raw, accessTokenSha256Hex: accessTokenSha256Hex || null, proof: v });
    }
    return { ok: true, present: true, proof: v };
  }
  const secretKey = () => sec.deriveAccountSecurityKey(applicationDataKey);
  // Key rotation (APPLICATION_DATA_KEY_PREVIOUS, read-only): writes use secretKey(); opening a
  // sealed secret and checking a keyed hash also accept the previous key's derivation. A malformed
  // previous key fails closed (account_security_key_missing, 503).
  const previousSecretKey = () => {
    let previous;
    try { previous = getPreviousApplicationDataKey(previousApplicationDataKey, applicationDataKey); } catch { throw new sec.AccountSecurityError('account_security_key_missing', 503); }
    return previous ? sec.deriveAccountSecurityKey(previous) : null;
  };
  const openKeys = () => { const k = secretKey(); const p = previousSecretKey(); return p ? [k, p] : k; };
  const hashKeys = () => { const k = secretKey(); const p = previousSecretKey(); return p ? [k, p] : [k]; };
  const credentialErrorSessions = new WeakMap();
  const err = (response, code, status = 400, extra = {}) => sendJson(response, status, {
    error: code,
    ...((response && typeof response === 'object' && credentialErrorSessions.get(response)) || {}),
    ...extra,
  });

  // Wallet-signed challenges (sign-in, reset, link) live in the store (migration 022), never in process memory,
  // so a restart or a second instance cannot lose one. Only the SHA-256 of the Xaman request secret is kept.
  async function saveChallenge(id, rec, nowMs) {
    await store.pruneWalletChallenges(nowMs);
    await store.createWalletChallenge({
      id, purpose: rec.purpose, accountId: rec.accountId || null, statement: rec.statement, message: rec.message,
      ...(rec.reverify ? { reverify: rec.reverify } : {}),
      payloadUuid: rec.payloadUuid || null, secretHash: rec.secretHash ? rec.secretHash.toString('hex') : null,
      createdAt: nowMs, expiresAt: rec.expiresAtMs,
    });
  }
  /** The unexpired challenge for this purpose (and account, for link), or null. Never consumes it. */
  async function loadChallenge(challengeId, purpose, accountId = null) {
    if (typeof challengeId !== 'string' || !UUID_RE.test(challengeId)) return null;
    const c = await store.getWalletChallenge(challengeId.toLowerCase());
    if (!c || c.purpose !== purpose || (c.accountId || null) !== (accountId || null) || Date.parse(c.expiresAt) <= now()) return null;
    return { ...c, secretHash: c.secretHash ? Buffer.from(c.secretHash, 'hex') : null };
  }
  /** Single use, even across instances: only the first caller deletes the row. */
  const consumeChallenge = async (challengeId, purpose, accountId = null) => Boolean(await store.consumeWalletChallenge(challengeId.toLowerCase(), { purpose, accountId }, now()));

  async function readSafeBody(request, response) {
    const body = await readBody(request);
    if (request && request.bodyTooLarge) { err(response, 'payload_too_large', 413); return null; }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) { err(response, 'invalid_json'); return null; }
    try { sec.assertZeroKnowledgeBody(body); } catch (e) { err(response, 'forbidden_field', 400, { fields: e.fields, note: 'VeriChar never receives passcodes, private keys, seeds, vault keys or biometric data.' }); return null; }
    return body;
  }
  const onlyFields = (body, allowed) => Object.keys(body).every((k) => allowed.includes(k));
  // Stop pushes to this account's phones. Never blocks the security action itself: the push worker also
  // refuses any phone whose registering session is revoked, so a failed write here still cannot leak a push.
  async function stopPush(scope, key, reason) {
    if (!pushDevices) return;
    try {
      if (scope === 'session') await pushDevices.revokeSessionDevices(key, reason, now());
      else await pushDevices.revokeAccountDevices(key, reason, now());
    } catch { console.error('Mobile push device revocation failed.'); }
  }

  // ---------- sessions (HttpOnly cookie + Bearer / X-VeriChar-Account-Session fallback) ----------
  const HOST_SESSION_COOKIE_NAME = '__Host-vc_account_session';
  const DEV_SESSION_COOKIE_NAME = 'vc_account_session';
  // Short-lived HttpOnly resume cookies for a Xaman wallet sign-in / reset started on the web.
  // They hold the challenge id and an HMAC proof, so the browser can finish the
  // sign-in after Android Chrome reloads /account (or opens it in a new tab) on return from Xaman.
  const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

  function isSecureRequest(request) {
    if (production) return true;
    const proto = String((request && request.headers && request.headers['x-forwarded-proto']) || '').split(',')[0].trim().toLowerCase();
    if (proto === 'https') return true;
    return Boolean(request && request.socket && request.socket.encrypted);
  }
  function appendSetCookie(response, cookieStr) {
    if (!response || typeof response.setHeader !== 'function') return;
    const existing = typeof response.getHeader === 'function' ? response.getHeader('set-cookie') : undefined;
    if (!existing) response.setHeader('set-cookie', [cookieStr]);
    else if (Array.isArray(existing)) response.setHeader('set-cookie', existing.concat(cookieStr));
    else response.setHeader('set-cookie', [String(existing), cookieStr]);
  }
  function setSessionCookie(request, response, token) {
    const secure = isSecureRequest(request);
    const name = secure ? HOST_SESSION_COOKIE_NAME : DEV_SESSION_COOKIE_NAME;
    // Host-only cookie (no Domain attribute): only api.verichar.net receives it; same-site
    // verichar.net -> api.verichar.net fetches send it with credentials: 'include'.
    const parts = [
      name + '=' + token,
      'HttpOnly',
      'Path=/',
      'SameSite=Lax',
      'Max-Age=' + Math.floor(SESSION_TTL_MS / 1000),
    ];
    if (secure) parts.push('Secure');
    appendSetCookie(response, parts.join('; '));
  }
  const ACCOUNT_RESUME_KIND = { signin: 'accountSignIn', reset: 'accountReset' };
  function setXamanResumeCookie(request, response, purpose, challengeId, secretHash, expiresAtMs) {
    resumeCookies.setXamanResumeCookie(request, response, ACCOUNT_RESUME_KIND[purpose], challengeId, secretHash, expiresAtMs, { secure: isSecureRequest(request), nowMs: now() });
  }
  function clearXamanResumeCookie(request, response, purpose, challengeId) {
    resumeCookies.clearXamanResumeCookie(request, response, ACCOUNT_RESUME_KIND[purpose], challengeId);
  }
  function verifyAccountResumeCookie(request, purpose, challengeId, secretHash) {
    if (!Object.hasOwn(ACCOUNT_RESUME_KIND, purpose)) return false;
    return resumeCookies.verifyXamanResumeCookie(request, ACCOUNT_RESUME_KIND[purpose], challengeId, secretHash, { secure: isSecureRequest(request) });
  }

  function clearSessionCookie(request, response) {
    const secure = isSecureRequest(request);
    const clearOne = (name, withSecure) => {
      const parts = [name + '=', 'HttpOnly', 'Path=/', 'SameSite=Lax', 'Max-Age=0'];
      if (withSecure) parts.push('Secure');
      appendSetCookie(response, parts.join('; '));
    };
    if (secure) {
      clearOne(HOST_SESSION_COOKIE_NAME, true);
      clearOne(DEV_SESSION_COOKIE_NAME, true); // also drop any stale plain cookie from an earlier build
    } else {
      clearOne(DEV_SESSION_COOKIE_NAME, false);
    }
  }
  // Browser isolation on sign-out, account reset and account deletion: ask the browser to drop
  // this origin's cookies and storage. Set with setHeader before sendJson, so writeHead keeps it
  // alongside the Set-Cookie clearing headers and the CORS headers set earlier in api.js.
  const CLEAR_SITE_DATA_VALUE = '"cookies", "storage"';
  function clearSiteData(response) {
    if (response && typeof response.setHeader === 'function') response.setHeader('Clear-Site-Data', CLEAR_SITE_DATA_VALUE);
  }
  function readSessionCookie(request) {
    const raw = String((request && request.headers && request.headers.cookie) || '');
    if (!raw) return null;
    // HTTPS / production: ONLY the __Host- cookie is accepted. The plain name is ignored there, so
    // a sibling-subdomain or plain-HTTP "cookie tossing" of vc_account_session can never sign in.
    // The plain name is honoured ONLY on non-HTTPS local HTTP development requests.
    // The __Host- name is accepted on every request (it cannot be tossed by a sibling subdomain);
    // the plain dev name is accepted ONLY on non-HTTPS local HTTP requests, never over HTTPS/production.
    const accepted = isSecureRequest(request) ? [HOST_SESSION_COOKIE_NAME] : [DEV_SESSION_COOKIE_NAME, HOST_SESSION_COOKIE_NAME];
    for (const part of raw.split(';')) {
      const idx = part.indexOf('=');
      if (idx < 0) continue;
      if (!accepted.includes(part.slice(0, idx).trim())) continue;
      const m = /^(vcas_[0-9a-f]{64})$/.exec(part.slice(idx + 1).trim());
      if (m) return m[1];
    }
    return null;
  }
  function cookieCsrfAllowed(request) {
    const method = String((request && request.method) || 'GET').toUpperCase();
    if (SAFE_METHODS.has(method)) return true;
    const csrf = String((request && request.headers && request.headers['x-verichar-csrf']) || '').trim();
    if (csrf !== '1') return false;
    const origin = request && request.headers ? request.headers.origin : undefined;
    if (origin) {
      if (Array.isArray(corsOrigins) && corsOrigins.length > 0 && !corsOrigins.includes(origin)) return false;
    } else if (request && request.headers && request.headers.referer && Array.isArray(corsOrigins) && corsOrigins.length > 0) {
      try {
        const refOrigin = new URL(request.headers.referer).origin;
        if (!corsOrigins.includes(refOrigin)) return false;
      } catch { return false; }
    } else if (Array.isArray(corsOrigins) && corsOrigins.length > 0) {
      // Fail closed: a cookie-authenticated write with neither Origin nor Referer cannot be
      // attributed to an allowed site, so it is refused whenever an origin allowlist is configured.
      return false;
    }
    return true;
  }
  function bearer(request, header = 'authorization') {
    const raw = String(request.headers[header] || '');
    const m = header === 'authorization' ? /^Bearer\s+(vcas_[0-9a-f]{64})$/.exec(raw) : /^(vcas_[0-9a-f]{64})$/.exec(raw.trim());
    return m ? m[1] : null;
  }
  function extractToken(request, header = 'authorization') {
    const fromHeader = bearer(request, header);
    if (fromHeader) return { token: fromHeader, viaCookie: false, csrfFailed: false };
    const fromCookie = readSessionCookie(request);
    if (!fromCookie) return { token: null, viaCookie: false, csrfFailed: false };
    if (!cookieCsrfAllowed(request)) return { token: null, viaCookie: true, csrfFailed: true };
    return { token: fromCookie, viaCookie: true, csrfFailed: false };
  }
  const verifiedWallets = createVerifiedWalletResolver({
    applicationStore,
    resolveApplication,
    controlledAddresses,
    dataKey: () => {
      if (!applicationDataKey) throw new sec.AccountSecurityError('account_security_key_missing', 503);
      return Buffer.isBuffer(applicationDataKey) ? applicationDataKey : Buffer.from(applicationDataKey, 'hex');
    },
    openPrivate: (record, key) => decryptPrivateData(record, key),
    openContact: (account) => {
      if (!applicationDataKey) return null;
      return sec.openSecret(openKeys(), account.contactEnc, account.id + ':contact');
    },
    linkAddress: (id, address, nowMs) => store.linkAddress(id, address, nowMs),
    now,
  });
  async function loadSession(token, request = null, { viaCookie = false } = {}) {
    if (!token) return null;
    const nowMs = now();
    const tokenHash = sha256(token);
    const s = await store.getSession(tokenHash);
    if (!s) return null;
    if (s.handoff && Date.parse(s.handoff.expiresAt) <= nowMs) {
      await store.expireSessionHandoff(tokenHash, nowMs);
      return null;
    }
    // Reuse detection: presenting an already-rotated remembered/device-bound token revokes the entire session family.
    if (s.revokedAt && s.replacedByHash && (s.remembered || s.deviceJkt)) {
      await store.revokeSessionFamily(s.familyId, nowMs);
      console.warn(JSON.stringify({ event: 'session_token_reuse_detected', accountId: s.accountId, familyId: s.familyId }));
      return null;
    }
    if (s.revokedAt || Date.parse(s.expiresAt) <= nowMs) return null;
    if (s.absoluteExpiresAt && Date.parse(s.absoluteExpiresAt) <= nowMs) return null;
    let deviceProof = null;
    if (s.deviceJkt) {
      if (viaCookie || !request) return { authError: { error: 'device_proof_required', status: 401 } };
      const dp = await verifyRequestDeviceProof(request, { accessTokenSha256Hex: tokenHash, expectedJkt: s.deviceJkt, required: true });
      if (!dp.ok) return { authError: dp };
      deviceProof = dp.proof;
    }
    const account = await store.getAccountById(s.accountId);
    // A deleted account (POST /v1/account/delete) can never use a session again, even one not yet revoked.
    if (!account || account.deletedAt) return null;
    if (s.handoffFrom) {
      // The replacement has reached the client: end the previous session now.
      if (!(await store.confirmSessionHandoff(tokenHash, nowMs))) return null;
      delete s.handoffFrom;
    }
    if (viaCookie && !s.webOrigin) {
      await store.touchSession(tokenHash, { lastSeenAt: nowMs, webOrigin: true }, nowMs);
      s.webOrigin = true;
      s.lastSeenAt = new Date(nowMs).toISOString();
    } else if (s.remembered && s.absoluteExpiresAt) {
      const nextExpMs = Math.min(nowMs + idleTtlMs, Date.parse(s.absoluteExpiresAt));
      await store.touchSession(tokenHash, { lastSeenAt: nowMs, expiresAt: nextExpMs }, nowMs);
      s.expiresAt = new Date(nextExpMs).toISOString();
      s.lastSeenAt = new Date(nowMs).toISOString();
    } else {
      await store.touchSession(tokenHash, { lastSeenAt: nowMs }, nowMs);
      s.lastSeenAt = new Date(nowMs).toISOString();
    }
    const ctx = { session: s, account, tokenHash, viaCookie, deviceProof };
    // Full email-first charity / vendor sessions with no wallet: bind the wallet on the verified
    // application, so this very request already sees it. Never throws; leaves the account unlinked.
    if (account.address == null && (account.role === 'charity' || account.role === 'vendor')) {
      const linked = await verifiedWallets.bindVerifiedWallet(ctx);
      if (linked) ctx.account = { ...account, address: linked };
    }
    return ctx;
  }
  async function requireSession(request, response, level = 'wallet') {
    const ext = extractToken(request, 'authorization');
    if (ext.csrfFailed) { err(response, 'csrf_check_failed', 403); return null; }
    const ctx = await loadSession(ext.token, request, { viaCookie: ext.viaCookie });
    if (!ctx) { err(response, 'account_session_required', 401); return null; }
    if (ctx.authError) { err(response, ctx.authError.error, ctx.authError.status || 401, ctx.authError.reason ? { reason: ctx.authError.reason } : {}); return null; }
    if ((level === 'passcode' || level === 'full') && !ctx.session.passcodeOk) { err(response, 'passcode_verification_required', 403); return null; }
    if (level === 'full' && !ctx.session.secondFactorOk) { err(response, 'second_factor_required', 403); return null; }
    return ctx;
  }
  /**
   * Donor wallet linking only. Donor 2-step verification is optional, so a donor who has not
   * turned it on is signed in once the passcode is checked. A donor who did turn it on still
   * needs the second factor. Every other role keeps the full-session rule.
   */
  function donorLinkSessionOk(ctx) {
    if (!ctx || !ctx.session.passcodeOk) return false;
    if (ctx.session.secondFactorOk) return true;
    return ctx.account.role === 'donor' && !secondFactorEnabled(ctx.account);
  }
  async function requireLinkSession(request, response) {
    const ext = extractToken(request, 'authorization');
    if (ext.csrfFailed) { err(response, 'csrf_check_failed', 403); return null; }
    const ctx = await loadSession(ext.token, request, { viaCookie: ext.viaCookie });
    if (!ctx) { err(response, 'account_session_required', 401); return null; }
    if (ctx.authError) { err(response, ctx.authError.error, ctx.authError.status || 401, ctx.authError.reason ? { reason: ctx.authError.reason } : {}); return null; }
    if (!ctx.session.passcodeOk) { err(response, 'passcode_verification_required', 403); return null; }
    if (!donorLinkSessionOk(ctx)) { err(response, 'second_factor_required', 403); return null; }
    return ctx;
  }
  function linkStepUpFresh(ctx) {
    if (ctx.session.passkeySignIn) return actionStepUpFresh(ctx.session);
    if (stepUpFresh(ctx.session)) return true;
    if (!donorLinkSessionOk(ctx) || ctx.account.role !== 'donor' || secondFactorEnabled(ctx.account)) return false;
    const at = ctx.session.steppedUpAt ? Date.parse(ctx.session.steppedUpAt) : NaN;
    const nowMs = now();
    return Number.isFinite(at) && at <= nowMs + 1000 && nowMs - at <= STEP_UP_TTL_MS;
  }
  /**
   * For other route modules: a FULL session (passcode + second factor) for exactly this role
   * and address, from X-VeriChar-Account-Session header or HttpOnly session cookie. Returns ctx, or null after answering.
   */
  function parseGrant(body, ctx) {
    if (body.grant === undefined) return { ok: true, grant: null };
    const g = body.grant;
    if (!g || typeof g !== 'object' || Array.isArray(g) || !onlyFields(g, ['action', 'resourceId'])) return { ok: false };
    const accountId = String(ctx.account.id).toLowerCase();
    if (g.action === 'vault_open') {
      if (g.resourceId != null && (typeof g.resourceId !== 'string' || g.resourceId.toLowerCase() !== accountId)) return { ok: false };
      return { ok: true, grant: { action: 'vault_open', resourceId: accountId } };
    }
    if (!['delivery_confirm', 'proof_submit', 'release_handoff'].includes(g.action)
        || typeof g.resourceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(g.resourceId)) return { ok: false };
    return { ok: true, grant: { action: g.action, resourceId: g.resourceId.toLowerCase() } };
  }
  async function grantOwnedByAccount(grant, ctx, response) {
    if (!grant || grant.action === 'vault_open') return true;
    if (!deliveryStore || typeof deliveryStore.getProof !== 'function' || typeof deliveryStore.getEscrow !== 'function') {
      err(response, 'account_security_unavailable', 503);
      return false;
    }
    const { role, address } = ctx.account;
    let owner = null;
    let expectedRole = null;
    if (UUID_RE.test(grant.resourceId)) {
      if (grant.action === 'proof_submit') {
        const escrow = await deliveryStore.getEscrow(grant.resourceId);
        owner = escrow && escrow.destination;
        expectedRole = 'vendor';
      } else {
        const proof = await deliveryStore.getProof(grant.resourceId);
        owner = proof && proof.receiverAddress;
        expectedRole = 'charity';
      }
    }
    if (!address || !owner || role !== expectedRole || owner !== address) {
      err(response, 'account_mismatch', 403);
      return false;
    }
    return true;
  }
  // Passcode and 2-step checks never mint or rebind a grant on a passkey sign-in session.
  function fallbackGrant(ctx, bound) {
    return ctx.session.passkeySignIn ? (ctx.session.stepUpGrant || null) : bound.grant;
  }
  function grantMatches(session, wanted) {
    const g = session.stepUpGrant;
    if (!g || !wanted || g.resourceId !== String(wanted.resourceId).toLowerCase()) return false;
    if (wanted.action === 'release_handoff') return g.action === 'release_handoff' || (g.action === 'delivery_confirm' && g.phase === 'release');
    return g.action === wanted.action && g.phase !== 'release';
  }

  async function requireFullSession(request, response, { role, address, fresh = false, grant = null }) {
    const ext = extractToken(request, 'x-verichar-account-session');
    if (ext.csrfFailed) { err(response, 'csrf_check_failed', 403); return null; }
    const ctx = await loadSession(ext.token, request, { viaCookie: ext.viaCookie });
    if (ctx && ctx.authError) { err(response, ctx.authError.error, ctx.authError.status || 401, ctx.authError.reason ? { reason: ctx.authError.reason } : {}); return null; }
    if (!ctx) { err(response, 'account_security_required', 403, { note: 'Open Account & Privacy Settings: set your passcode, turn on 2-step verification, and unlock.' }); return null; }
    if (!ctx.session.passcodeOk || !ctx.session.secondFactorOk) { err(response, 'second_factor_required', 403); return null; }
    if (!ctx.account.address) { err(response, 'wallet_link_required', 403, { note: 'Link your account first (Account & Privacy Settings).' }); return null; }
    if (ctx.account.role !== role || ctx.account.address !== address) { err(response, 'account_mismatch', 403, { expectedRole: role }); return null; }
    if (fresh && grant) {
      if (!actionStepUpFresh(ctx.session) || !grantMatches(ctx.session, grant)) {
        err(response, 'step_up_required', 403, {
          maxAgeSeconds: STEP_UP_TTL_MS / 1000,
          grant: { action: grant.action, resourceId: String(grant.resourceId).toLowerCase() },
          note: 'Slide to confirm, unlock this device, and re-check your passcode or 2-step code, then try again.',
        });
        return null;
      }
      ctx.requiredGrant = { action: grant.action, resourceId: String(grant.resourceId).toLowerCase() };
      return ctx;
    }
    if (fresh && (!actionStepUpFresh(ctx.session) || ctx.session.stepUpGrant)) {
      err(response, 'step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, note: 'Slide to confirm, unlock this device, and re-check your passcode or 2-step code, then try again.' });
      return null;
    }
    return ctx;
  }
  /**
   * Same gate where the route has no wallet of its own to match (enterprise portal actions):
   * a FULL session for this role, whichever wallet signed in.
   */
  async function requireRoleSession(request, response, { role }) {
    const ext = extractToken(request, 'x-verichar-account-session');
    if (ext.csrfFailed) { err(response, 'csrf_check_failed', 403); return null; }
    const ctx = await loadSession(ext.token, request, { viaCookie: ext.viaCookie });
    if (ctx && ctx.authError) { err(response, ctx.authError.error, ctx.authError.status || 401, ctx.authError.reason ? { reason: ctx.authError.reason } : {}); return null; }
    if (!ctx) { err(response, 'account_security_required', 403, { note: 'Open Account & Privacy Settings: set your passcode, turn on 2-step verification, and unlock.' }); return null; }
    if (!ctx.session.passcodeOk || !ctx.session.secondFactorOk) { err(response, 'second_factor_required', 403); return null; }
    if (ctx.account.role !== role) { err(response, 'account_mismatch', 403, { expectedRole: role }); return null; }
    if (!ctx.account.address) { err(response, 'wallet_link_required', 403, { note: 'Link your account first (Account & Privacy Settings).' }); return null; }
    return ctx;
  }
  /**
   * Single-use step-up (vendor delivery proofs, Brianne's "every time" rule): after
   * requireFullSession({ fresh: true }) passed, spend this session's fresh check atomically so
   * one passcode / second-factor re-check authorizes exactly ONE action. Only the first caller
   * wins (compare-and-clear on steppedUpAt); a replay, a parallel request, or a check older than
   * STEP_UP_TTL_MS gets 403 step_up_required. Returns true, or false after answering.
   */
  async function consumeStepUp(response, ctx, { retainForRelease = false } = {}) {
    const at = ctx && ctx.session ? ctx.session.steppedUpAt : null;
    const g = ctx && ctx.session ? ctx.session.stepUpGrant || null : null;
    const next = retainForRelease && g && g.action === 'delivery_confirm' ? { ...g, phase: 'release' } : null;
    if (!at || !actionStepUpFresh(ctx.session)
        || (ctx.requiredGrant && !grantMatches(ctx.session, ctx.requiredGrant))
        || !(await store.consumeStepUp(ctx.tokenHash, at, g, next))) {
      err(response, 'step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, singleUse: true, note: 'Each delivery proof needs its own check: unlock with Face ID / fingerprint or your passcode, re-check your passcode or 2-step code, then try again.' });
      return false;
    }
    return true;
  }
  function passkeyStepUpFresh(session) {
    const at = session && session.passkeySteppedUpAt ? Date.parse(session.passkeySteppedUpAt) : NaN;
    const nowMs = now();
    return Number.isFinite(at) && at <= nowMs + 1000 && nowMs - at <= STEP_UP_TTL_MS;
  }
  function recentStamp(value) {
    const at = value ? Date.parse(value) : NaN;
    const nowMs = now();
    return Number.isFinite(at) && at <= nowMs + 1000 && nowMs - at <= STEP_UP_TTL_MS;
  }
  /** Fallback: a fresh passcode check AND a fresh 2-step check. A passcode alone is not enough. */
  function settingsFallbackFresh(session) {
    return Boolean(session && session.passcodeOk && session.secondFactorOk)
      && recentStamp(session.settingsPasscodeAt) && recentStamp(session.settingsSecondAt);
  }
  /**
   * Accounts with a server passkey need a fresh passkey step-up, or the passcode + 2-step fallback.
   * Accounts without a passkey need the same fresh passcode + 2-step check (5 minutes). An account that
   * has no 2-step factor yet cannot pass that check, so it keeps the earlier behavior (otherwise it could
   * never enroll its first 2-step factor or open settings).
   */
  async function requirePasskeySettingsStepUp(ctx, response) {
    const creds = await store.listWebauthnCredentials(ctx.account.id);
    if (!creds.length) {
      if (!secondFactorEnabled(ctx.account) || settingsFallbackFresh(ctx.session)) return true;
    } else if (passkeyStepUpFresh(ctx.session) || settingsFallbackFresh(ctx.session)) return true;
    err(response, 'passkey_step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, note: 'Confirm with your passkey, or with your passcode and a 2-step code, to open account settings.' });
    return false;
  }

  // A session created by passkey sign-in needs a separate user-verified passkey assertion.
  function actionStepUpFresh(session) {
    return stepUpFresh(session) && (!session.passkeySignIn || passkeyStepUpFresh(session));
  }

  /** A full session that proved the passcode or a second factor within STEP_UP_TTL_MS. */
  function stepUpFresh(session) {
    const at = session && session.steppedUpAt ? Date.parse(session.steppedUpAt) : NaN;
    const nowMs = now();
    return Boolean(session && session.passcodeOk && session.secondFactorOk) && Number.isFinite(at) && at <= nowMs + 1000 && nowMs - at <= STEP_UP_TTL_MS;
  }

  const secondFactorEnabled = (a) => Boolean(a.totpEnabledAt || a.emailVerifiedAt || a.phoneVerifiedAt);
  async function statusView(account) {
    const vault = await store.getVault(account.id);
    const k = applicationDataKey ? openKeys() : null;
    let email = null; let phone = null;
    try { if (k && account.emailEnc) email = sec.maskEmail(sec.openSecret(k, account.emailEnc, account.id + ':email')); } catch { email = null; }
    try { if (k && account.phoneEnc) phone = sec.maskPhone(sec.openSecret(k, account.phoneEnc, account.id + ':phone')); } catch { phone = null; }
    let signInContact = null;
    try {
      if (k && account.contactEnc) {
        const c = sec.openSecret(k, account.contactEnc, account.id + ':contact');
        signInContact = { method: account.contactMethod, sentTo: account.contactMethod === 'email' ? sec.maskEmail(c) : sec.maskPhone(c) };
      }
    } catch { signInContact = account.contactMethod ? { method: account.contactMethod, sentTo: null } : null; }
    return {
      network: NETWORK,
      account: { id: account.id, role: account.role, address: account.address || null, walletLinked: Boolean(account.address), signInContact },
      passcode: { set: Boolean(account.passcodeVerifier), setAt: account.passcodeSetAt, lockedUntil: account.lockedUntil },
      secondFactor: {
        required: sec.secondFactorRequired(account.role),
        enabled: secondFactorEnabled(account),
        totp: Boolean(account.totpEnabledAt),
        email: account.emailVerifiedAt ? email || true : false,
        sms: account.phoneVerifiedAt ? phone || true : false,
        smsAvailable: Boolean(smsSender),
        emailAvailable: Boolean(emailSender),
        recoveryCodesLeft: (account.recoveryCodeHashes || []).length,
      },
      vault: vault ? { present: true, vaultVersion: vault.vaultVersion, keyVersion: vault.keyVersion, updatedAt: vault.updatedAt,
        keyId: vault.record.publicKeys.keyId, passkeys: vault.record.slots.filter((s) => s.kind === 'webauthn_prf').length,
        hasRecoveryKit: vault.record.slots.some((s) => s.kind === 'recovery') } : { present: false },
      // Server-verified passkeys (one-tap step-up): public metadata only. available=false: the server's WebAuthn config is unusable.
      webauthn: { available: Boolean(webauthnConfig(null)), credentials: (await store.listWebauthnCredentials(account.id)).map((c) => ({ credentialId: c.credentialId, label: c.label || null })) },
      zeroKnowledge: 'VeriChar stores only ciphertext, a scrypt hash of a passcode-derived verifier, and public key metadata. It never receives your passcode, your keys, or biometric data.',
    };
  }

  // ---------- sign-in with the account's XRPL wallet ----------
  async function handleChallenge(request, response, purpose = 'signin') {
    const body = await readSafeBody(request, response); if (!body) return;
    const reverifying = purpose === 'signin' && body.reverify !== undefined;
    if (reverifying && body.reverify !== true) return err(response, 'invalid_request');
    // A re-verification challenge is built only from the signed-in account's own linked wallet.
    if (!onlyFields(body, reverifying ? ['reverify', 'via', 'client'] : ['role', 'address', 'via', 'client'])) return err(response, 'unknown_field');
    if (!validClientField(body) || (purpose === 'reset' && body.client !== undefined)) return err(response, 'invalid_client');
    let bound = null;
    if (reverifying) {
      bound = await requireSession(request, response); if (!bound) return;
      if (!bound.account.address) return err(response, 'wallet_link_required', 409);
    }
    let role; let address;
    try {
      role = sec.normalizeRole(bound ? bound.account.role : body.role);
      address = sec.normalizeAddress(bound ? bound.account.address : body.address);
    } catch (e) { return err(response, e.code); }
    if (!limiter.hit(purpose + ':' + address, purpose === 'reset' ? 5 : 10).allowed) return err(response, 'rate_limited', 429);
    const nowMs = now();
    const statement = {
      address, domain, expiresAt: new Date(nowMs + CHALLENGE_TTL_MS).toISOString(), issuedAt: new Date(nowMs).toISOString(),
      kind: purpose === 'reset' ? RESET_MEMO_TYPE : SIGNIN_MEMO_TYPE, network: NETWORK, nonce: randomBytes(16).toString('hex'), role, v: 1,
      ...(purpose === 'reset' ? { effect: RESET_EFFECT } : {}),
    };
    const id = randomUUID();
    const rec = { purpose, statement, message: canonicalize(statement), expiresAtMs: nowMs + CHALLENGE_TTL_MS,
      ...(bound ? { reverify: { accountId: bound.account.id, sessionHash: bound.tokenHash } } : {}) };
    const out = { network: NETWORK, challengeId: id, statement, message: rec.message, messageHex: partyKeys.messageHex(statement), expiresAt: statement.expiresAt };
    const instruction = purpose === 'reset' ? 'Erase your VeriChar account security (vault, passcode, 2-step verification). This sends nothing and costs nothing.' : 'Sign in to VeriChar Account & Privacy Settings. This sends nothing and costs nothing.';
    if (!(await attachXaman(request, response, body, rec, out, { instruction, returnUrl: xamanReturnUrl(body, 'account', id, 'https://' + domain + '/account?xaman=' + purpose + '&challenge=' + id), resume: { purpose, id } }))) return;
    await saveChallenge(id, rec, nowMs);
    return sendJson(response, 201, out);
  }

  /**
   * Optional Xaman request for a wallet-signed statement (sign-in, reset, link). The return link is
   * the pinned web URL, or the pinned verichar:// link for client: 'mobile' (never a client URL).
   * Returns true, or false after answering.
   */
  async function attachXaman(request, response, body, rec, out, { instruction, returnUrl, resume }) {
    if (body.via === undefined) return true;
    if (body.via !== 'xaman') { err(response, 'invalid_via'); return false; }
    if (!xamanClient) { err(response, 'xaman_not_configured', 503); return false; }
    let created;
    try {
      created = await xamanClient.createSignIn({ message: rec.message, memoType: rec.statement.kind, instruction, returnUrl });
    } catch { err(response, 'xaman_unavailable', 503); return false; }
    const secret = randomBytes(32).toString('hex');
    rec.payloadUuid = String(created.uuid || '').toLowerCase();
    rec.secretHash = createHash('sha256').update(secret).digest();
    if (resume && !wantsMobile(body) && !wantsVeriProMobile(body)) setXamanResumeCookie(request, response, resume.purpose, resume.id, rec.secretHash, rec.expiresAtMs);
    Object.assign(out, { requestSecret: secret, xaman: { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl } });
    return true;
  }

  function endUnavailableAccountCookie(request, response, purpose, challengeId) {
    resumeCookies.clearGoneXamanResumeCookie(request, response, ACCOUNT_RESUME_KIND[purpose], challengeId);
  }

  /** Check the wallet signature over a challenge. Returns true, or false after answering. */
  async function walletSigned(body, rec, response, request, purpose) {
    let resumedByCookie = false;
    if (body.requestSecret === undefined && body.publicKey === undefined && body.signature === undefined && rec.payloadUuid) {
      // Came back from Xaman after the page lost its in-memory state: no request secret was sent.
      if (purpose === 'link') {
        // The link challenge is bound to the signed-in account and the caller holds that account's
        // full session (checked by the route), so the Xaman result can be checked directly.
        let payload;
        try { payload = await xamanClient.getPayload(rec.payloadUuid); } catch { err(response, 'xaman_unavailable', 503); return false; }
        const result = verifySignedSignIn(payload, { payloadUuid: rec.payloadUuid, message: rec.message });
        if (result.state === 'pending') { sendJson(response, 202, { state: 'waiting_for_signature', payloadResolved: result.payloadResolved === true }); return false; }
        if (result.state === 'expired') { err(response, 'challenge_expired', 410); return false; }
        if (result.state === 'invalid') { err(response, 'signin_statement_invalid', 400, { reason: result.reason }); return false; }
        if (result.state !== 'signed') { err(response, 'signature_declined', 409); return false; }
        const blob = verifySignedMemoBlob(payload.response.hex, { message: rec.message, address: rec.statement.address, payloadUuid: rec.payloadUuid });
        if (!blob.valid) { err(response, 'signin_statement_invalid', 400, { reason: blob.reason }); return false; }
        return true;
      }
      // Sign-in / reset: the proof must come from the HttpOnly resume cookie set when this
      // challenge started in this browser. Knowing the challenge id alone is never enough.
      resumedByCookie = verifyAccountResumeCookie(request, purpose, body.challengeId, rec.secretHash);
      // A cookie for this request that does not verify cannot resume it.
      if (!resumedByCookie) { endUnavailableAccountCookie(request, response, purpose, body.challengeId); err(response, 'invalid_request'); return false; }
    }
    if (body.requestSecret !== undefined || resumedByCookie) {
      const requestSecret = body.requestSecret;
      if (!rec.payloadUuid || !xamanClient) { err(response, 'invalid_request'); return false; }
      if (!resumedByCookie) {
        const given = typeof requestSecret === 'string' && /^[0-9a-f]{64}$/.test(requestSecret) ? createHash('sha256').update(requestSecret).digest() : null;
        if (!given || !timingSafeEqual(given, rec.secretHash)) { err(response, 'invalid_request_secret', 403); return false; }
      }
      const endResume = () => {
        if (resumedByCookie || verifyAccountResumeCookie(request, purpose, body.challengeId, rec.secretHash)) {
          clearXamanResumeCookie(request, response, purpose, body.challengeId);
        }
      };
      let payload;
      try { payload = await xamanClient.getPayload(rec.payloadUuid); } catch { err(response, 'xaman_unavailable', 503); return false; }
      const result = verifySignedSignIn(payload, { payloadUuid: rec.payloadUuid, message: rec.message });
      if (result.state === 'pending') { sendJson(response, 202, { state: 'waiting_for_signature', payloadResolved: result.payloadResolved === true }); return false; }
      if (result.state === 'expired') { endResume(); err(response, 'challenge_expired', 410); return false; }
      if (result.state === 'invalid') { endResume(); err(response, 'signin_statement_invalid', 400, { reason: result.reason }); return false; }
      if (result.state !== 'signed') { endResume(); err(response, 'signature_declined', 409); return false; }
      const blob = verifySignedMemoBlob(payload.response.hex, { message: rec.message, address: rec.statement.address, payloadUuid: rec.payloadUuid });
      if (!blob.valid) { endResume(); err(response, 'signin_statement_invalid', 400, { reason: blob.reason }); return false; }
      return true;
    }
    const bad = partyKeys.verifyStatement(rec.statement, { publicKey: body.publicKey, signature: body.signature });
    if (bad) { err(response, 'signin_statement_invalid', 400, { reason: bad }); return false; }
    return true;
  }
  async function newSession(account, nowMs, request, response, previousTokenHash = null) {
    let deviceJkt = null;
    let devicePublicJwk = null;
    const fromBrowser = Boolean(request && request.headers && request.headers.origin);
    if (!fromBrowser && request && request.headers && request.headers[DPOP_HEADER]) {
      const keyReq = originalRequestOf(request);
      const cached = keyReq && typeof keyReq === 'object' ? verifiedRequestProofs.get(keyReq) : null;
      if (cached && cached.raw === request.headers[DPOP_HEADER]) {
        deviceJkt = cached.proof.jkt;
        devicePublicJwk = cached.proof.jwk;
      } else {
        const dp = await verifyRequestDeviceProof(request, { accessTokenSha256Hex: previousTokenHash, required: true });
        if (!dp.ok) throw new sec.AccountSecurityError(dp.error, dp.status || 401);
        deviceJkt = dp.proof.jkt;
        devicePublicJwk = dp.proof.jwk;
      }
    }
    // A browser request (Origin header) is never device-bound, even if it also carries a device proof.
    const webOrigin = Boolean(request && request.headers && request.headers.origin);
    if (webOrigin) {
      deviceJkt = null;
      devicePublicJwk = null;
    }
    const token = 'vcas_' + randomBytes(32).toString('hex');
    const expiresAtMs = nowMs + SESSION_TTL_MS;
    await store.createSession({
      tokenHash: sha256(token),
      familyId: randomUUID(),
      accountId: account.id,
      passcodeOk: false,
      secondFactorOk: false,
      deviceJkt,
      devicePublicJwk,
      remembered: false,
      webOrigin,
      createdAt: nowMs,
      signedInAt: nowMs,
      refreshRotated: false,
      lastSeenAt: nowMs,
      absoluteExpiresAt: null,
      expiresAt: expiresAtMs,
    });
    if (response && !deviceJkt) setSessionCookie(request, response, token);
    return { token, expiresAt: new Date(expiresAtMs).toISOString() };
  }
  function canRememberDeviceBound(ctx, session, deviceProof) {
    if (!deviceProof || !deviceProof.jkt) return false;
    // The key must be the one bound when this session was created; a later proof never binds a key.
    if (!ctx.session.deviceJkt || ctx.session.deviceJkt !== deviceProof.jkt) return false;
    if (ctx.viaCookie || ctx.session.webOrigin) return false;
    if (ctx.session.deviceJkt && ctx.session.deviceJkt !== deviceProof.jkt) return false;
    if (!['charity', 'vendor', 'donor'].includes(ctx.account.role)) return false;
    if (!session.passcodeOk) return false;
    return Boolean(session.secondFactorOk || (ctx.account.role === 'donor' && !secondFactorEnabled(ctx.account)));
  }

  const replacementTokens = new WeakMap();
  const deferredCredentialLifetimes = new WeakMap();
  const HANDOFF_MS = 2 * 60_000;
  async function expireSessionHandoffs() {
    if (!store.getExpiredSessionHandoffs) return;
    const at = now();
    for (const previousHash of await store.getExpiredSessionHandoffs(at)) await store.expireSessionHandoff(previousHash, at);
  }
  function scheduleHandoffExpiry() {
    // Reading an expired handoff also revokes the previous session.
    const timer = setTimeout(() => { void expireSessionHandoffs().catch(() => undefined); }, HANDOFF_MS);
    if (timer.unref) timer.unref();
  }

  async function rotateSession(ctx, patch, nowMs, request, response, { deviceProof = null, refresh = false, reverified = false, handoff = null, handoffRetry = null, deferPrivileges = false } = {}) {
    if (refresh && ctx.session.handoff) throw new sec.AccountSecurityError('account_session_required', 401);
    let proof = deviceProof || ctx.deviceProof || null;
    if (!proof && request && request.headers && request.headers[DPOP_HEADER] && !ctx.viaCookie) {
      const dp = await verifyRequestDeviceProof(request, {
        accessTokenSha256Hex: ctx.tokenHash || null,
        expectedJkt: ctx.session.deviceJkt || null,
        required: true,
      });
      if (!dp.ok) throw new sec.AccountSecurityError(dp.error, dp.status || 401);
      proof = dp.proof;
    }
    const token = 'vcas_' + randomBytes(32).toString('hex');
    const tokenHash = sha256(token);
    const merged = {
      passcodeOk: patch.passcodeOk !== undefined ? patch.passcodeOk : ctx.session.passcodeOk,
      secondFactorOk: patch.secondFactorOk !== undefined ? patch.secondFactorOk : ctx.session.secondFactorOk,
      steppedUpAt: patch.steppedUpAt !== undefined ? patch.steppedUpAt : ctx.session.steppedUpAt,
      passkeySteppedUpAt: patch.passkeySteppedUpAt !== undefined ? patch.passkeySteppedUpAt : ctx.session.passkeySteppedUpAt,
      stepUpGrant: patch.stepUpGrant !== undefined ? patch.stepUpGrant : patch.steppedUpAt !== undefined ? null : (ctx.session.stepUpGrant || null),
      settingsPasscodeAt: patch.settingsPasscodeAt !== undefined ? patch.settingsPasscodeAt : ctx.session.settingsPasscodeAt,
      settingsSecondAt: patch.settingsSecondAt !== undefined ? patch.settingsSecondAt : ctx.session.settingsSecondAt,
    };
    // Claim the session under the rotation lock before writing credentials, but grant the new
    // privileges only after those writes succeed.
    const initial = deferPrivileges ? Object.fromEntries(Object.keys(merged).map((k) => [k, ctx.session[k]])) : merged;
    const boundAtCreation = Boolean(ctx.session.deviceJkt);
    const stillLive = Date.parse(ctx.session.expiresAt) > nowMs
      && (!ctx.session.absoluteExpiresAt || Date.parse(ctx.session.absoluteExpiresAt) > nowMs);
    // Only a session already bound to this device at creation can be (or stay) remembered.
    // Re-verification gives the person at least the full first-time-setup window, within the absolute limit.
    const remembered = stillLive && Boolean(boundAtCreation) && canRememberDeviceBound(ctx, merged, proof)
      && (!reverified || Boolean(ctx.session.absoluteExpiresAt));
    let absMs = null;
    let expMs;
    if (remembered) {
      absMs = ctx.session.absoluteExpiresAt ? Date.parse(ctx.session.absoluteExpiresAt) : (nowMs + absTtlMs);
      if (!Number.isFinite(absMs) || absMs <= nowMs) {
        throw new sec.AccountSecurityError('account_session_required', 401);
      }
      expMs = Math.min(nowMs + idleTtlMs, absMs);
    } else {
      expMs = Math.min(Date.parse(ctx.session.expiresAt), nowMs + SESSION_TTL_MS);
    }
    if (reverified) {
      expMs = Math.max(expMs, nowMs + 10 * 60_000);
      if (ctx.session.absoluteExpiresAt) expMs = Math.min(expMs, Date.parse(ctx.session.absoluteExpiresAt));
    }
    // Until the credential write succeeds, retain the previous session's remembered state and lifetime.
    const initialRemembered = deferPrivileges ? Boolean(ctx.session.remembered) : remembered;
    const initialAbsMs = deferPrivileges
      ? (ctx.session.absoluteExpiresAt ? Date.parse(ctx.session.absoluteExpiresAt) : null)
      : absMs;
    const initialExpMs = deferPrivileges ? Date.parse(ctx.session.expiresAt) : expMs;
    const signedInAt = reverified ? nowMs : (ctx.session.signedInAt || ctx.session.createdAt || nowMs);
    const refreshRotated = !reverified && (Boolean(ctx.session.refreshRotated) || refresh);
    const familyId = ctx.session.familyId || randomUUID();
    // Device binding happens only when the session is created (newSession, from the proof on the
    // sign-in finishing request). A rotation never attaches a key to a session created without one,
    // so a bearer token for an unbound session cannot be turned into a device-bound one later.
    const boundJkt = ctx.session.deviceJkt || null;
    const boundJwk = boundJkt ? (ctx.session.devicePublicJwk || null) : null;
    const reverifiedFamily = reverified ? randomUUID() : null;
    await store.createSession({
      tokenHash,
      familyId: reverifiedFamily || familyId,
      accountId: ctx.account.id,
      passkeySignIn: !reverified && Boolean(ctx.session.passkeySignIn),
      passcodeOk: initial.passcodeOk,
      secondFactorOk: initial.secondFactorOk,
      deviceJkt: boundJkt,
      devicePublicJwk: boundJwk,
      remembered: initialRemembered,
      webOrigin: Boolean(ctx.session.webOrigin || ctx.viaCookie),
      createdAt: nowMs,
      // The sign-in event stays the one that started this session family; a refresh is remembered.
      signedInAt,
      refreshRotated,
      lastSeenAt: nowMs,
      absoluteExpiresAt: initialAbsMs,
      expiresAt: initialExpMs,
    });
    await store.updateSession(tokenHash, initial);
    if (handoff) {
      const ok = await store.beginSessionHandoff({ previousHash: ctx.tokenHash, nextHash: tokenHash, expiresAt: nowMs + HANDOFF_MS, proof: handoff }, nowMs);
      if (!ok) {
        await store.revokeSession(tokenHash, nowMs);
        throw new sec.AccountSecurityError('account_session_required', 401);
      }
      scheduleHandoffExpiry();
    } else if (handoffRetry) {
      const ok = await store.retrySessionHandoff({ previousHash: handoffRetry.previousHash, expectedHash: ctx.tokenHash, nextHash: tokenHash }, nowMs);
      if (!ok) {
        await store.revokeSession(tokenHash, nowMs);
        throw new sec.AccountSecurityError('challenge_expired', 410);
      }
    } else {
      // Every ordinary rotation (refresh, passcode or second-factor change) replaces the previous session
      // under the same lock as the handoff, so a verification that lands in between cannot be stranded.
      if (store.rotateSessionWithoutHandoff) {
        const ok = await store.rotateSessionWithoutHandoff({ previousHash: ctx.tokenHash, nextHash: tokenHash }, nowMs);
        if (!ok) {
          await store.revokeSession(tokenHash, nowMs);
          throw new sec.AccountSecurityError('account_session_required', 401);
        }
      } else {
        await store.revokeSession(ctx.tokenHash, nowMs, { replacedByHash: tokenHash });
      }
    }
    if (response && !boundJkt) setSessionCookie(request, response, token);
    const expiresAt = new Date(initialExpMs).toISOString();
    const absoluteExpiresAt = initialAbsMs != null ? new Date(initialAbsMs).toISOString() : null;
    if (deferPrivileges) {
      deferredCredentialLifetimes.set(ctx, {
        tokenHash,
        lifetime: {
          remembered,
          expiresAt: new Date(expMs).toISOString(),
          absoluteExpiresAt: absMs != null ? new Date(absMs).toISOString() : null,
        },
      });
    }
    replacementTokens.set(ctx, token);
    ctx.tokenHash = tokenHash;
    ctx.deviceProof = proof;
    ctx.session = {
      ...ctx.session,
      ...initial,
      familyId: reverifiedFamily || familyId,
      deviceJkt: boundJkt,
      devicePublicJwk: boundJwk,
      remembered: initialRemembered,
      signedInAt: new Date(typeof signedInAt === 'number' ? signedInAt : Date.parse(signedInAt)).toISOString(),
      refreshRotated,
      expiresAt,
      absoluteExpiresAt,
      lastSeenAt: new Date(nowMs).toISOString(),
      tokenHash,
    };
    return ctx.viaCookie ? {} : { sessionToken: token, sessionExpiresAt: ctx.session.expiresAt };
  }
  // The locked rotation decides whether this session may still change credentials. If a
  // re-verification won, it throws before anything is written.
  async function beginCredentialChange(ctx, patch, nowMs, request, response) {
    const rotated = await rotateSession(ctx, patch, nowMs, request, response, { deferPrivileges: true });
    deferredCredentialLifetimes.get(ctx).rotated = rotated;
    if (response && typeof response === 'object') credentialErrorSessions.set(response, rotated);
    return rotated;
  }
  async function finishCredentialChange(ctx, patch) {
    const deferred = deferredCredentialLifetimes.get(ctx);
    deferredCredentialLifetimes.delete(ctx);
    if (!deferred || deferred.tokenHash !== ctx.tokenHash) throw new sec.AccountSecurityError('account_session_required', 401);
    const grant = { ...patch, ...deferred.lifetime };
    // One write grants the privileges and applies the lifetime together, only to a live session.
    const updated = await store.updateSession(ctx.tokenHash, grant, { onlyLiveAt: now() });
    const current = await store.getSession(ctx.tokenHash);
    if (!updated || !current || current.revokedAt || current.replacedByHash) {
      throw new sec.AccountSecurityError('account_session_required', 401);
    }
    ctx.session = { ...ctx.session, ...grant };
    if (deferred.rotated && deferred.rotated.sessionToken) deferred.rotated.sessionExpiresAt = grant.expiresAt;
  }
  async function checkPasscodeWithLockout(response, account, candidateVerifier, nowMs, limitKey) {
    if (limitKey && !limiter.hit(limitKey, 10).allowed) {
      err(response, 'rate_limited', 429);
      return false;
    }
    const slot = await store.reservePasscodeAttempt(account.id, sec.PASSCODE_LOCKOUT_POLICY, nowMs);
    if (!slot.allowed) {
      await store.revokeRememberedSessions(account.id, {}, nowMs);
      err(response, 'passcode_locked', 429, { lockedUntil: slot.lockedUntil, ...(slot.requiresStepUp ? { requiresStepUp: true } : {}) });
      return false;
    }
    if (!(await sec.verifierMatches(candidateVerifier, account.passcodeVerifier))) {
      if (slot.requiresStepUp || slot.lockedUntil) {
        console.warn(JSON.stringify({ event: 'passcode_locked', accountId: account.id, attempt: slot.attempt, requiresStepUp: Boolean(slot.requiresStepUp), lockedUntil: slot.lockedUntil || null }));
        await store.revokeRememberedSessions(account.id, {}, nowMs);
        await stopPush('account', account.id, 'account_locked');
        err(response, 'passcode_locked', 429, { lockedUntil: slot.lockedUntil, ...(slot.requiresStepUp ? { requiresStepUp: true } : {}) });
        return false;
      }
      err(response, 'passcode_incorrect', 403);
      return false;
    }
    await store.clearPasscodeFailures(account.id, nowMs);
    return true;
  }

  /** Follow refreshes of the session that asked for this wallet re-verification. */
  async function walletReverifyChain(rec) {
    const bound = rec.reverify;
    const chain = [];
    const seen = new Set();
    let s = await store.getSession(bound.sessionHash);
    while (s && chain.length <= 64 && !seen.has(s.tokenHash) && s.accountId === bound.accountId) {
      if (chain.length && s.familyId !== chain[0].familyId) break;
      chain.push(s);
      seen.add(s.tokenHash);
      s = s.replacedByHash ? await store.getSession(s.replacedByHash) : null;
    }
    return chain;
  }

  async function walletReverifyContext(rec, request, response) {
    const bound = rec.reverify;
    const chain = await walletReverifyChain(rec);
    const last = chain[chain.length - 1];
    const nowMs = now();
    const ext = extractToken(request, 'authorization');
    const expired = Boolean(last && !last.revokedAt && !last.replacedByHash
      && (Date.parse(last.expiresAt) <= nowMs || (last.absoluteExpiresAt && Date.parse(last.absoluteExpiresAt) <= nowMs)));
    // The session may run out while the person is in Xaman. The same wallet can still sign in,
    // as a new sign-in; a session that was signed out or replaced cannot.
    if (expired && !ext.csrfFailed && (!ext.token || chain.some((s) => s.tokenHash === sha256(ext.token)))) {
      const account = await store.getAccountById(bound.accountId);
      if (!account || account.deletedAt) { err(response, 'account_session_required', 401); return null; }
      return { expired: true, account, last, presentedTokenHash: ext.token ? sha256(ext.token) : null };
    }
    const ctx = await requireSession(request, response);
    if (!ctx) return null;
    if (ctx.account.id !== bound.accountId || !chain.some((s) => s.tokenHash === ctx.tokenHash)) {
      err(response, 'account_mismatch', 403);
      return null;
    }
    return ctx;
  }

  async function walletReverifyAccount(rec, boundAccount) {
    const signed = await store.getAccount(rec.statement.role, rec.statement.address);
    if (!signed || signed.deletedAt || signed.id !== rec.reverify.accountId || signed.id !== boundAccount.id
        || boundAccount.role !== rec.statement.role || boundAccount.address !== rec.statement.address) return null;
    return signed;
  }

  function walletHandoffProof(rec) {
    return {
      kind: 'wallet',
      challenge: {
        id: rec.id, purpose: 'signin', statement: rec.statement, message: rec.message,
        payloadUuid: rec.payloadUuid || null,
        secretHash: rec.secretHash ? Buffer.from(rec.secretHash).toString('hex') : null,
        reverify: rec.reverify,
      },
    };
  }

  // The successful response may have been lost. Only the original session, within the short
  // handover window, can replace a session that has never been used. The old token is never returned.
  async function recoverReverification(kind, body, request, response) {
    const ext = extractToken(request, 'authorization');
    if (!ext.token || typeof body.challengeId !== 'string' || !UUID_RE.test(body.challengeId)) return false;
    const previousHash = sha256(ext.token);
    const previous = await store.getSession(previousHash);
    const h = previous && previous.handoff;
    if (!h || !h.proof || h.proof.kind !== kind || previous.revokedAt) return false;
    const id = body.challengeId.toLowerCase();
    const expectedId = kind === 'wallet' ? h.proof.challenge.id : h.proof.challengeId;
    if (expectedId !== id) return false;
    if (Date.parse(h.expiresAt) <= now()) {
      await store.expireSessionHandoff(previousHash, now());
      return false;
    }
    if (ext.csrfFailed) { err(response, 'csrf_check_failed', 403); return true; }

    let account;
    let deviceProof = null;
    if (Date.parse(previous.expiresAt) > now()
        && (!previous.absoluteExpiresAt || Date.parse(previous.absoluteExpiresAt) > now())) {
      const loaded = await loadSession(ext.token, request, { viaCookie: ext.viaCookie });
      if (!loaded) { err(response, 'account_session_required', 401); return true; }
      if (loaded.authError) { err(response, loaded.authError.error, loaded.authError.status || 401); return true; }
      account = loaded.account;
      deviceProof = loaded.deviceProof;
    } else {
      // Natural expiry of the previous session does not cancel recovery during this short window.
      // This authentication is available only to this retry, never to ordinary account requests.
      if (previous.deviceJkt) {
        if (ext.viaCookie) { err(response, 'device_proof_required', 401); return true; }
        const dp = await verifyRequestDeviceProof(request, { accessTokenSha256Hex: previousHash, expectedJkt: previous.deviceJkt, required: true });
        if (!dp.ok) { err(response, dp.error, dp.status || 401); return true; }
        deviceProof = dp.proof;
      } else if (!ext.viaCookie && request.headers[DPOP_HEADER]) {
        const dp = await verifyRequestDeviceProof(request, { accessTokenSha256Hex: previousHash, required: true });
        if (!dp.ok) { err(response, dp.error, dp.status || 401); return true; }
        deviceProof = dp.proof;
      }
      account = await store.getAccountById(previous.accountId);
      if (!account || account.deletedAt) { err(response, 'account_session_required', 401); return true; }
    }

    if (kind === 'wallet') {
      const c = h.proof.challenge;
      const rec = { ...c, secretHash: c.secretHash ? Buffer.from(c.secretHash, 'hex') : null };
      if (!(await walletSigned(body, rec, response, request, 'signin'))) return true;
      account = await walletReverifyAccount(rec, account);
      if (!account) { err(response, 'account_mismatch', 403); return true; }
    } else {
      if (!limiter.hit('handoff-contact:' + previousHash, 5).allowed) { err(response, 'too_many_attempts', 429); return true; }
      let keys; try { keys = hashKeys(); } catch (e) { err(response, e.code, e.status); return true; }
      const ok = typeof body.code === 'string' && /^\d{6}$/.test(body.code)
        && keys.some((k) => sec.safeEqualHex(sec.keyedHash(k, contactCodeLabel('signin', id), body.code), h.proof.codeHash));
      if (!ok) { err(response, 'invalid_code', 403); return true; }
    }

    const next = await store.getSession(h.nextHash);
    const at = now();
    if (!next || next.revokedAt || next.accountId !== account.id || Date.parse(next.expiresAt) <= at
        || (next.absoluteExpiresAt && Date.parse(next.absoluteExpiresAt) <= at)) {
      err(response, kind === 'wallet' ? 'challenge_expired' : 'code_expired', 410);
      return true;
    }
    const ctx = { session: next, account, tokenHash: next.tokenHash, viaCookie: ext.viaCookie, deviceProof };
    try {
      await rotateSession(ctx, {}, at, request, response, {
        deviceProof, reverified: true, handoffRetry: { previousHash },
      });
    } catch (e) {
      if (e instanceof sec.AccountSecurityError) {
        err(response, e.status === 410 && kind === 'contact' ? 'code_expired' : e.code, e.status);
        return true;
      }
      throw e;
    }
    if (kind === 'wallet') clearXamanResumeCookie(request, response, 'signin', body.challengeId);
    sendJson(response, 201, {
      token: replacementTokens.get(ctx),
      setupNeedsReverify: setupNeedsReverify(ctx),
      expiresAt: new Date(Date.parse(ctx.session.expiresAt)).toISOString(),
      ...(await statusView(account)),
    });
    return true;
  }

  async function handleFinish(request, response) {
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'publicKey', 'signature', 'requestSecret'])) return err(response, 'unknown_field');
    const rec = await loadChallenge(body.challengeId, 'signin');
    if (!rec) {
      if (await recoverReverification('wallet', body, request, response)) return;
      endUnavailableAccountCookie(request, response, 'signin', body.challengeId);
      return err(response, 'challenge_expired', 410);
    }
    if (!(await walletSigned(body, rec, response, request, 'signin'))) return;
    if (rec.reverify) {
      const ctx = await walletReverifyContext(rec, request, response); if (!ctx) return;
      const account = await walletReverifyAccount(rec, ctx.account);
      if (!account) return err(response, 'account_mismatch', 403);
      if (!(await consumeChallenge(body.challengeId, 'signin'))) {
        if (await recoverReverification('wallet', body, request, response)) return;
        endUnavailableAccountCookie(request, response, 'signin', body.challengeId);
        return err(response, 'challenge_expired', 410);
      }
      clearXamanResumeCookie(request, response, 'signin', body.challengeId);
      const nowMs = now();
      if (ctx.expired) {
        const latest = await store.getSession(ctx.last.tokenHash);
        if (!latest || latest.revokedAt || latest.replacedByHash) return err(response, 'account_session_required', 401);
        const created = await newSession(account, nowMs, request, null, ctx.presentedTokenHash);
        const ok = await store.beginSessionHandoff({
          previousHash: ctx.last.tokenHash, nextHash: sha256(created.token), expiresAt: nowMs + HANDOFF_MS,
          proof: walletHandoffProof(rec), allowExpired: true,
        }, nowMs);
        if (!ok) {
          await store.revokeSession(sha256(created.token), nowMs);
          return err(response, 'account_session_required', 401);
        }
        scheduleHandoffExpiry();
        const stored = await store.getSession(sha256(created.token));
        if (stored && !stored.deviceJkt) setSessionCookie(request, response, created.token);
        return sendJson(response, 201, { ...created, ...(await statusView(account)) });
      }
      const previousHash = ctx.tokenHash;
      const previous = await store.getSession(previousHash);
      if (!previous || previous.revokedAt || (previous.replacedByHash && !previous.handoff) || Date.parse(previous.expiresAt) <= nowMs
          || (previous.absoluteExpiresAt && Date.parse(previous.absoluteExpiresAt) <= nowMs)) {
        return err(response, 'account_session_required', 401);
      }
      ctx.account = account;
      ctx.session = previous;
      await rotateSession(ctx, {}, nowMs, request, response, { deviceProof: ctx.deviceProof || null, reverified: true, handoff: walletHandoffProof(rec) });
      return sendJson(response, 201, {
        token: replacementTokens.get(ctx),
        setupNeedsReverify: setupNeedsReverify(ctx),
        expiresAt: new Date(Date.parse(ctx.session.expiresAt)).toISOString(),
        ...(await statusView(account)),
      });
    }
    if (!(await consumeChallenge(body.challengeId, 'signin'))) {
      endUnavailableAccountCookie(request, response, 'signin', body.challengeId);
      return err(response, 'challenge_expired', 410); // single use, even under concurrency
    }
    clearXamanResumeCookie(request, response, 'signin', body.challengeId);
    const nowMs = now();
    const account = await store.createAccount({ id: randomUUID(), role: rec.statement.role, address: rec.statement.address }, nowMs);
    return sendJson(response, 201, { ...(await newSession(account, nowMs, request, response)), ...(await statusView(account)) });
  }

  // ---------- email / phone-first sign-up and sign-in (no wallet needed) ----------
  const contactLabel = (method) => 'contact:' + method;
  /** The one message text for every emailed / texted code (2-step and contact sign-in alike). */
  async function deliverCode(method, destination, code) {
    const sender = method === 'email' ? emailSender : smsSender;
    const text = 'Your VeriChar verification code is ' + code + '. It expires in 10 minutes. VeriChar will never ask you for this code.';
    if (method === 'email') await sender.send({ to: destination, subject: 'VeriChar verification code: ' + code, text });
    else await sender.send({ to: destination, text });
  }
  const unavailableNote = (method) => (method === 'sms' ? 'Text-message codes are not configured on this deployment; use email.' : 'Email codes are not configured on this deployment; use a phone number.');

  /**
   * One-time contact code (sign-in or attach), kept in the store (migration 021) so it survives a restart
   * and works across instances. Only the keyed hashes and the sealed contact are stored. Returns the 202
   * body, or null after answering.
   */
  async function issueContactCode(response, { purpose, role, method, destination, keys, hashes, accountId = null }) {
    const nowMs = now();
    await store.pruneContactCodes(nowMs - OTP_WINDOW_MS);
    // Send cap per contact (current-key hash), shared by every instance.
    if ((await store.countContactCodesSince(hashes[0], nowMs - OTP_WINDOW_MS)) >= OTP_SENDS_PER_WINDOW) { err(response, 'too_many_codes', 429); return null; }
    const id = randomUUID();
    const newAccountId = purpose === 'signin' ? randomUUID() : null;
    const code = sec.generateOtp();
    try { await deliverCode(method, destination, code); } catch { err(response, method + '_send_failed', 503); return null; }
    await store.createContactCode({
      id, purpose, role, method, accountId, newAccountId, contactHashes: hashes,
      codeHash: sec.keyedHash(keys[0], contactCodeLabel(purpose, id), code),
      contactEnc: sec.sealSecret(keys[0], destination, (accountId || newAccountId) + ':contact'),
      createdAt: nowMs, expiresAt: nowMs + sec.OTP_TTL_MS,
    });
    return { challengeId: id, method, sentTo: method === 'email' ? sec.maskEmail(destination) : sec.maskPhone(destination), expiresAt: new Date(nowMs + sec.OTP_TTL_MS).toISOString() };
  }
  const contactCodeLabel = (purpose, id) => (purpose === 'attach' ? 'contact-attach-otp:' : 'contact-otp:') + id;
  /** Check and consume a stored contact code: 5 tries, single use. Returns the code record, or null after answering. */
  async function checkContactCode(response, body, { purpose, accountId = null }) {
    const id = typeof body.challengeId === 'string' && UUID_RE.test(body.challengeId) ? body.challengeId.toLowerCase() : null;
    if (!id) { err(response, 'code_expired', 410); return null; }
    // Counted atomically BEFORE the check: parallel guesses share the 5-try cap.
    const rec = await store.reserveContactCodeAttempt(id, { purpose, accountId, maxAttempts: sec.OTP_MAX_ATTEMPTS }, now());
    if (!rec) {
      const cur = await store.getContactCode(id);
      const usable = cur && cur.purpose === purpose && (cur.accountId || null) === (accountId || null) && !cur.consumedAt && Date.parse(cur.expiresAt) > now();
      // Out of tries: the code is burned (the next answer is code_expired), like a used code.
      if (usable) { await store.consumeContactCode(id, now()); err(response, 'too_many_attempts', 429); } else err(response, 'code_expired', 410);
      return null;
    }
    let keys; try { keys = hashKeys(); } catch (e) { err(response, e.code, e.status); return null; }
    const ok = typeof body.code === 'string' && /^\d{6}$/.test(body.code)
      && keys.some((k) => sec.safeEqualHex(sec.keyedHash(k, contactCodeLabel(purpose, id), body.code), rec.codeHash));
    if (!ok) { err(response, 'invalid_code', 403); return null; }
    const used = await store.consumeContactCode(id, now()); // single use, even under concurrency
    if (!used) { err(response, 'code_expired', 410); return null; }
    return used;
  }
  /** Normalize { method, email | phone }. Returns { method, destination }, or null after answering. */
  function readContact(body, response) {
    if (!CONTACT_METHODS.includes(body.method)) { err(response, 'invalid_method'); return null; }
    if ((body.method === 'email' && body.phone !== undefined) || (body.method === 'sms' && body.email !== undefined)) { err(response, 'unknown_field'); return null; }
    let destination;
    try { destination = body.method === 'email' ? sec.normalizeEmailAddress(body.email) : sec.normalizePhone(body.phone); } catch (e) { err(response, e.code); return null; }
    if (!(body.method === 'email' ? emailSender : smsSender)) { err(response, body.method + '_unavailable', 503, { note: unavailableNote(body.method) }); return null; }
    return { method: body.method, destination };
  }

  async function handleContactStart(request, response) {
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['role', 'method', 'email', 'phone', 'challengeToken', 'client'])) return err(response, 'unknown_field');
    if (!CONTACT_ROLES.includes(body.role)) return err(response, 'invalid_role');
    if (body.client !== undefined && body.client !== 'web' && body.client !== 'mobile') return err(response, 'invalid_client');
    // Donors sign in with email only. No phone number is collected for a donor account.
    if (body.role === 'donor' && body.method !== 'email') return err(response, 'donor_email_required');
    const isNativeMobile = body.client === 'mobile' && !(request && request.headers && request.headers.origin);
    const ipKey = clientIp(request);
    if (isNativeMobile) {
      // Native mobile cannot render a web Turnstile widget; enforce tighter per-IP + per-contact caps.
      if (!limiter.hit('contact:mobile:ip:' + ipKey, 5).allowed) return err(response, 'rate_limited', 429);
    } else if (typeof verifyContactChallenge === 'function') {
      let human;
      try {
        human = await verifyContactChallenge(body.challengeToken);
      } catch {
        return err(response, 'security_check_unavailable', 503);
      }
      if (!human) return err(response, 'security_check_failed', 403);
    }
    if (!limiter.hit('contact:ip:' + ipKey, 15).allowed) return err(response, 'rate_limited', 429);
    const c = readContact(body, response); if (!c) return;
    const { method, destination } = c;
    let keys; try { keys = hashKeys(); } catch (e) { return err(response, e.code, e.status); }
    if (!limiter.hit('contact:all', 600).allowed) return err(response, 'rate_limited', 429);
    const hashes = keys.map((k) => sec.keyedHash(k, contactLabel(method), destination));
    // Only hashes and the sealed contact are held; the raw contact is never kept or logged.
    const out = await issueContactCode(response, { purpose: 'signin', role: body.role, method, destination, keys, hashes }); if (!out) return;
    // Same answer for a new and an existing account: nothing here says whether one exists.
    return sendJson(response, 202, { ...out, note: 'Enter the 6-digit code we sent. The same code signs you up or signs you in.' });
  }
  async function handleContactFinish(request, response) {
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'code'])) return err(response, 'unknown_field');
    const rec = await checkContactCode(response, body, { purpose: 'signin' }); if (!rec) return;
    const nowMs = now();
    let account = null;
    for (const h of rec.contactHashes) { account = await store.getAccountByContact(rec.role, rec.method, h); if (account) break; }
    if (!account) {
      account = await store.createContactAccount({ id: rec.newAccountId, role: rec.role, contactMethod: rec.method, contactHash: rec.contactHashes[0], contactEnc: rec.contactEnc }, nowMs);
    } else if (rec.method === 'email' && account.failedPasscodeAttempts > 0) {
      await store.clearPasscodeFailures(account.id, nowMs);
      console.info(JSON.stringify({ event: 'passcode_unlocked_by_stepup', accountId: account.id, method: 'email_otp' }));
    }
    return sendJson(response, 201, { ...(await newSession(account, nowMs, request, response)), ...(await statusView(account)) });
  }

  /**
   * Re-verify the sign-in contact of the signed-in account before first-time setup on a session
   * that is not fresh. Sends the existing sign-in code to the stored contact (the caller never
   * supplies or sees it). The client finishes with POST /v1/account/contact/finish, which issues a
   * new session from that sign-in, so the setup that follows is fresh.
   */
  async function handleContactReverify(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['client'])) return err(response, 'unknown_field');
    const a = ctx.account;
    if (!a.contactEnc || !a.contactMethod) {
      // Installed mobile apps need the caller's own wallet to renew a wallet-only sign-in.
      // requireSession has already verified this session and any device proof.
      const mobile = body.client === 'mobile' && !ctx.viaCookie && !ctx.session.webOrigin
        && !request.headers.origin && a.address;
      return err(response, 'contact_unavailable', 409,
        mobile ? { wallet: { id: a.id, role: a.role, address: a.address } } : {});
    }
    if (!limiter.hit('reverify:' + a.id, 5).allowed) return err(response, 'rate_limited', 429);
    if (!limiter.hit('contact:all', 600).allowed) return err(response, 'rate_limited', 429);
    let keys; try { keys = hashKeys(); } catch (e) { return err(response, e.code, e.status); }
    let destination;
    try { destination = sec.openSecret(openKeys(), a.contactEnc, a.id + ':contact'); } catch (e) { return err(response, 'account_security_key_missing', 503); }
    const method = a.contactMethod;
    if (!(method === 'email' ? emailSender : smsSender)) return err(response, method + '_unavailable', 503, { note: unavailableNote(method) });
    const hashes = keys.map((k) => sec.keyedHash(k, contactLabel(method), destination));
    const out = await issueContactCode(response, { purpose: 'signin', role: a.role, method, destination, keys, hashes }); if (!out) return;
    return sendJson(response, 202, out);
  }

  // Finish re-verifying the sign-in contact. The replacement session is a new sign-in, and keeps
  // only the unlock checks this same session already passed, so setup can continue where it stopped.
  async function handleContactReverifyFinish(request, response) {
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'code'])) return err(response, 'unknown_field');
    if (await recoverReverification('contact', body, request, response)) return;
    const ctx = await requireSession(request, response); if (!ctx) return;
    // An ended session must not use up the code; the client can still sign in with that code.
    const live = (session, at) => Boolean(session && !session.revokedAt && Date.parse(session.expiresAt) > at
      && (!session.absoluteExpiresAt || Date.parse(session.absoluteExpiresAt) > at));
    if (!live(await store.getSession(ctx.tokenHash), now())) return err(response, 'account_session_required', 401);
    const rec = await checkContactCode(response, body, { purpose: 'signin' }); if (!rec) return;
    let account = null;
    for (const h of rec.contactHashes) { account = await store.getAccountByContact(rec.role, rec.method, h); if (account) break; }
    if (!account || account.id !== ctx.account.id || account.deletedAt) return err(response, 'invalid_code', 403);
    const previous = await store.getSession(ctx.tokenHash);
    const nowMs = now();
    if (!live(previous, nowMs)) return err(response, 'account_session_required', 401);
    ctx.account = account;
    ctx.session = previous;
    if (rec.method === 'email' && account.failedPasscodeAttempts > 0) {
      await store.clearPasscodeFailures(account.id, nowMs);
      console.info(JSON.stringify({ event: 'passcode_unlocked_by_stepup', accountId: account.id, method: 'email_otp' }));
      account = await store.getAccountById(account.id);
      ctx.account = account;
    }
    const previousHash = ctx.tokenHash;
    await rotateSession(ctx, {}, nowMs, request, response, {
      deviceProof: ctx.deviceProof || null, reverified: true,
      handoff: { kind: 'contact', challengeId: body.challengeId.toLowerCase(), codeHash: rec.codeHash },
    });
    return sendJson(response, 201, {
      token: replacementTokens.get(ctx),
      setupNeedsReverify: setupNeedsReverify(ctx),
      expiresAt: new Date(Date.parse(ctx.session.expiresAt)).toISOString(),
      ...(await statusView(account)),
    });
  }

  // ---------- add an email / phone sign-in to an existing (wallet-first) account ----------
  async function handleAttachStart(request, response) {
    const ctx = await requireSession(request, response, 'full'); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['method', 'email', 'phone'])) return err(response, 'unknown_field');
    const a = ctx.account;
    if (!CONTACT_ROLES.includes(a.role)) return err(response, 'invalid_role');
    if (a.contactHash) return err(response, 'contact_already_attached', 409);
    if (!stepUpFresh(ctx.session) || ctx.session.stepUpGrant) return err(response, 'step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, note: 'Re-check your passcode or 2-step code, then try again.' });
    const c = readContact(body, response); if (!c) return;
    const { method, destination } = c;
    let keys; try { keys = hashKeys(); } catch (e) { return err(response, e.code, e.status); }
    // Sign-in and 2-step verification must stay independent: not the email / phone used for 2-step codes.
    const twoStepHash = method === 'email' ? (a.emailVerifiedAt && a.emailHash) : (a.phoneVerifiedAt && a.phoneHash);
    if (twoStepHash && keys.some((k) => sec.safeEqualHex(sec.keyedHash(k, method, destination), twoStepHash))) {
      return err(response, 'second_factor_must_differ', 409, { note: 'Use a different email or phone than the one you use for 2-step verification.' });
    }
    if (!limiter.hit('attach:' + a.id, 5).allowed) return err(response, 'rate_limited', 429);
    const hashes = keys.map((k) => sec.keyedHash(k, contactLabel(method), destination));
    // Same answer whether or not another account already uses this contact (no enumeration).
    const out = await issueContactCode(response, { purpose: 'attach', role: a.role, method, destination, keys, hashes, accountId: a.id }); if (!out) return;
    return sendJson(response, 202, { ...out, note: 'Enter the 6-digit code we sent to add this sign-in to your account.' });
  }
  async function handleAttachFinish(request, response) {
    const ctx = await requireSession(request, response, 'full'); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'code'])) return err(response, 'unknown_field');
    const a = ctx.account;
    if (a.contactHash) return err(response, 'contact_already_attached', 409);
    const rec = await checkContactCode(response, body, { purpose: 'attach', accountId: a.id }); if (!rec) return;
    const unavailable = () => err(response, 'contact_unavailable', 409, { note: 'This email or phone cannot be added to this account. Use a different one.' });
    for (const h of rec.contactHashes) { const other = await store.getAccountByContact(rec.role, rec.method, h); if (other && other.id !== a.id) return unavailable(); }
    const out = await store.attachContact(a.id, { contactMethod: rec.method, contactHash: rec.contactHashes[0], contactEnc: rec.contactEnc }, now());
    if (out.conflict === 'contact_unavailable') return unavailable();
    if (out.conflict) return err(response, out.conflict, out.conflict === 'account_not_found' ? 404 : 409);
    return sendJson(response, 200, { attached: true, ...(await statusView(out.account)) });
  }

  // ---------- self-service account deletion (app and https://verichar.net/account) ----------
  async function handleAccountDelete(request, response) {
    const ctx = await requireSession(request, response, 'full'); if (!ctx) return;
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['confirm', 'authVerifier'])) return err(response, 'unknown_field');
    if (body.confirm !== 'DELETE') return err(response, 'confirmation_required', 400, { note: 'Send confirm: "DELETE" with your current passcode check. Deleting your account cannot be undone.' });
    const a = ctx.account;
    // Fail closed: deletion always needs a fresh check of the current passcode.
    if (!a.passcodeVerifier) return err(response, 'passcode_verification_required', 403);
    if (body.authVerifier === undefined) return err(response, 'passcode_confirmation_required', 403);
    try { sec.validateAuthVerifier(body.authVerifier); } catch (e) { return err(response, e.code); }
    if (!limiter.hit('delete:' + a.id, 5).allowed) return err(response, 'rate_limited', 429);
    const nowMs = now();
    if (!(await checkPasscodeWithLockout(response, a, body.authVerifier, nowMs, null))) return;
    let out;
    try {
      out = await store.deleteAccount(a.id, { reason: 'user_request' }, nowMs);
    } catch (error) {
      if (error && error.code === 'active_escrow_pending') return err(response, 'active_escrow_pending', 409);
      throw error;
    }
    if (!out) return err(response, 'account_session_required', 401);
    await revokeBridgedCharitySessions({ accountId: a.id, deleted: true }, nowMs);
    // Postgres revokes the push devices in the same transaction; this also covers a separate push store.
    await stopPush('account', a.id, 'account_deleted');
    clearSessionCookie(request, response);
    clearSiteData(response);
    return sendJson(response, 200, { ok: true, deleted: true });
  }

  // ---------- deferred wallet linking (only when funds move or a release needs a signature) ----------
  async function handleLinkChallenge(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['address', 'via', 'client', 'returnPortal'])) return err(response, 'unknown_field');
    if (!validClientField(body)) return err(response, 'invalid_client');
    // Enterprise portal and signed-in donors (December 2026): link the wallet from Xaman alone. No address
    // is typed: the statement names no address, and the wallet that signs it in Xaman is the one linked.
    // Only an enterprise or donor account, only with via 'xaman'. Every other request keeps the address rule.
    const discover = body.address === undefined;
    if (body.returnPortal !== undefined && body.returnPortal !== 'enterprise' && body.returnPortal !== 'donate') return err(response, 'invalid_return_portal');
    let address = null;
    if (!discover) { try { address = sec.normalizeAddress(body.address); } catch (e) { return err(response, e.code); } }
    const a = ctx.account;
    if (discover && (!DISCOVER_LINK_ROLES.has(a.role) || body.via !== 'xaman')) return err(response, 'invalid_address');
    if (body.returnPortal === 'enterprise' && a.role !== 'enterprise') return err(response, 'invalid_return_portal');
    if (body.returnPortal === 'donate' && a.role !== 'donor') return err(response, 'invalid_return_portal');
    if (a.address) return err(response, 'already_linked', 409);
    if (!linkStepUpFresh(ctx) || ctx.session.stepUpGrant) return err(response, 'step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, note: 'Re-check your passcode or 2-step code, then try again.' });
    if (!limiter.hit('link:' + a.id, 5).allowed) return err(response, 'rate_limited', 429);
    if (!discover && await store.getAccount(a.role, address)) return err(response, 'address_unavailable', 409);
    const nowMs = now();
    const statement = {
      account: a.id, ...(discover ? {} : { address }), domain, effect: LINK_EFFECT, expiresAt: new Date(nowMs + CHALLENGE_TTL_MS).toISOString(), issuedAt: new Date(nowMs).toISOString(),
      kind: LINK_MEMO_TYPE, network: NETWORK, nonce: randomBytes(16).toString('hex'), role: a.role, v: 1,
    };
    const id = randomUUID();
    const rec = { purpose: 'link', accountId: a.id, statement, message: canonicalize(statement), expiresAtMs: nowMs + CHALLENGE_TTL_MS };
    const out = { network: NETWORK, challengeId: id, statement, message: rec.message, messageHex: partyKeys.messageHex(statement), expiresAt: statement.expiresAt };
    const instruction = 'Link this account to VeriChar. This sends nothing and costs nothing.';
    if (!(await attachXaman(request, response, body, rec, out, { instruction, returnUrl: xamanReturnUrl(body, 'link', id, 'https://' + domain + (body.returnPortal === 'enterprise' ? '/enterprise' : body.returnPortal === 'donate' ? '/donate' : '/account') + '?xaman=link&challenge=' + id) }))) return;
    await saveChallenge(id, rec, nowMs);
    return sendJson(response, 201, out);
  }
  async function handleLinkFinish(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'publicKey', 'signature', 'requestSecret'])) return err(response, 'unknown_field');
    const rec = await loadChallenge(body.challengeId, 'link', ctx.account.id);
    if (!rec) return err(response, 'challenge_expired', 410);
    if (!(await walletSigned(body, rec, response, request, 'link'))) return;
    let linkTo = rec.statement.address;
    if (linkTo === undefined) {
      // Discover link (enterprise, Xaman only): the linked wallet is the one that signed the statement.
      if (!rec.payloadUuid || !xamanClient || !DISCOVER_LINK_ROLES.has(ctx.account.role)) return err(response, 'invalid_request');
      let payload;
      try { payload = await xamanClient.getPayload(rec.payloadUuid); } catch { return err(response, 'xaman_unavailable', 503); }
      const signed = verifySignedSignIn(payload, { payloadUuid: rec.payloadUuid, message: rec.message });
      if (signed.state !== 'signed' || typeof signed.address !== 'string') return err(response, 'signin_statement_invalid', 400, { reason: signed.reason || signed.state });
      linkTo = signed.address;
      if (await store.getAccount(ctx.account.role, linkTo)) return err(response, 'address_unavailable', 409);
    }
    if (!(await consumeChallenge(body.challengeId, 'link', ctx.account.id))) return err(response, 'challenge_expired', 410);
    const out = await store.linkAddress(ctx.account.id, linkTo, now());
    if (out.conflict) return err(response, out.conflict, out.conflict === 'account_not_found' ? 404 : 409);
    return sendJson(response, 200, { linked: true, ...(await statusView(out.account)) });
  }

  // Verify the device proof before a reset consumes a recovery code or challenge, or erases anything.
  // newSession reuses the verified proof for this request. Browser requests ignore device proofs.
  async function verifyResetDeviceProof(request, sessionTokenHash = null) {
    const headers = request.headers || {};
    if (headers.origin || !headers[DPOP_HEADER]) return;
    const presented = bearer(request, 'authorization') || bearer(request, 'x-verichar-account-session');
    const tokenHash = sessionTokenHash || (presented ? sha256(presented) : null);
    // Wallet resets are authorized by the wallet signature, so a previously presented token may be
    // expired; only the match between that token and the proof matters here. As before, a proof that
    // creates a new session may omit ath. A bound contact session already required ath in loadSession.
    const dp = await verifyRequestDeviceProof(request, { accessTokenSha256Hex: tokenHash, required: true, allowMissingAth: true });
    if (!dp.ok) throw new sec.AccountSecurityError(dp.error, dp.status || 401);
  }

  // ---------- recovery for an account with no linked address ----------
  async function handleContactReset(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['confirm', 'recoveryCode'])) return err(response, 'unknown_field');
    if (body.confirm !== 'ERASE') return err(response, 'confirmation_required', 400, { note: 'Send confirm: "ERASE". This erases your encrypted key vault, passcode and 2-step verification.' });
    const a = ctx.account;
    if (!a.contactHash || a.address) return err(response, 'use_wallet_reset', 409, { note: 'A linked account recovers with a signed statement: POST /v1/account/reset/challenge.' });
    if (!limiter.hit('reset-contact:' + a.id, 5).allowed) return err(response, 'rate_limited', 429);
    await verifyResetDeviceProof(request, ctx.tokenHash);
    const nowMs = now();
    if (secondFactorEnabled(a)) {
      if (typeof body.recoveryCode !== 'string') return err(response, 'recovery_code_required', 403);
      let consumed = null;
      try {
        const normalized = sec.normalizeRecoveryCode(body.recoveryCode);
        for (const k of hashKeys()) { consumed = await store.consumeRecoveryCode(a.id, sec.keyedHash(k, 'recovery:' + a.id, normalized), nowMs); if (consumed) break; }
      } catch (e) { return e && e.status === 503 ? err(response, e.code, 503) : err(response, 'invalid_code', 403); }
      if (!consumed) return err(response, 'invalid_code', 403);
    }
    const account = await store.resetAccount(a.id, nowMs);
    await stopPush('account', a.id, 'account_reset');
    // Intentionally NO Clear-Site-Data here: this response issues a fresh session cookie, and the
    // browser processes Clear-Site-Data "cookies" AFTER Set-Cookie, which would wipe that new cookie.
    return sendJson(response, 200, { reset: true, ...(await newSession(account, nowMs, request, response)), ...(await statusView(account)) });
  }

  // ---------- wallet-signed recovery reset (lost passcode AND second factor) ----------
  async function handleResetFinish(request, response) {
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'confirm', 'publicKey', 'signature', 'requestSecret'])) return err(response, 'unknown_field');
    if (body.confirm !== 'ERASE') return err(response, 'confirmation_required', 400, { note: 'Send confirm: "ERASE". This erases your encrypted key vault, passcode and 2-step verification.' });
    const rec = await loadChallenge(body.challengeId, 'reset');
    if (!rec) {
      endUnavailableAccountCookie(request, response, 'reset', body.challengeId);
      return err(response, 'challenge_expired', 410);
    }
    if (!(await walletSigned(body, rec, response, request, 'reset'))) return;
    await verifyResetDeviceProof(request);
    if (!(await consumeChallenge(body.challengeId, 'reset'))) {
      endUnavailableAccountCookie(request, response, 'reset', body.challengeId);
      return err(response, 'challenge_expired', 410);
    }
    clearXamanResumeCookie(request, response, 'reset', body.challengeId);
    const nowMs = now();
    const existing = await store.getAccount(rec.statement.role, rec.statement.address);
    const account = existing
      ? await store.resetAccount(existing.id, nowMs)
      : await store.createAccount({ id: randomUUID(), role: rec.statement.role, address: rec.statement.address }, nowMs);
    if (existing) await stopPush('account', existing.id, 'account_reset');
    // Intentionally NO Clear-Site-Data here: this response issues a fresh session cookie, and the
    // browser processes Clear-Site-Data "cookies" AFTER Set-Cookie, which would wipe that new cookie.
    return sendJson(response, 200, { reset: true, ...(await newSession(account, nowMs, request, response)), ...(await statusView(account)) });
  }

  // ---------- passcode (only the HKDF authVerifier ever arrives) ----------
  const SIGN_IN_FRESH_MS = 10 * 60_000;
  /**
   * First-time setup (the first passcode, the first 2-step factor) is allowed only from a session
   * freshly issued by the original sign-in: within 10 minutes of it, and never rotated by a refresh.
   * A remembered / stolen session that is older, or was refreshed, must re-verify the sign-in
   * contact first (POST /v1/account/contact/start + /finish issues a new, fresh session).
   * An account with no email / phone sign-in signs in again with its wallet.
   */
  function signInFresh(session) {
    if (!session || session.refreshRotated) return false;
    const at = session.signedInAt ? Date.parse(session.signedInAt) : NaN;
    const nowMs = now();
    return Number.isFinite(at) && at <= nowMs + 1000 && nowMs - at <= SIGN_IN_FRESH_MS;
  }
  function firstSetupAllowed(ctx) {
    return signInFresh(ctx.session);
  }
  function setupNeedsReverify(ctx) {
    const a = ctx.account;
    if (a.passcodeVerifier && secondFactorEnabled(a)) return false;
    return !firstSetupAllowed(ctx);
  }
  async function handlePasscodeSet(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['authVerifier', 'kdf', 'currentAuthVerifier'])) return err(response, 'unknown_field');
    let kdf;
    try { sec.validateAuthVerifier(body.authVerifier); kdf = sec.validateKdf(body.kdf); } catch (e) { return err(response, e.code); }
    const a = ctx.account;
    const changing = Boolean(a.passcodeVerifier);
    if (!changing && !firstSetupAllowed(ctx)) return err(response, 'step_up_required', 403, { reverifySignIn: true });
    if (changing) {
      // Changing it: a full session (or donor without 2-step), settings step-up for passkey accounts, AND the current passcode.
      if (!donorLinkSessionOk(ctx)) return err(response, 'second_factor_required', 403);
      if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
      // With a vault, the passcode slot must be re-wrapped in the same step (no split-brain).
      // Only a legacy vault that still has a passcode slot is tied to the passcode. Vaults that open
      // with a passkey or the Recovery Kit do not change when the sign-in passcode changes.
      const existingVault = await store.getVault(a.id);
      if (existingVault && existingVault.record.slots.some((slot) => slot && slot.kind === 'passcode')) return err(response, 'vault_rewrap_required', 409, { note: 'Change the passcode with POST /v1/account/passcode/rotate, together with the re-wrapped vault.' });
      if (a.passcodeKdf && a.passcodeKdf.alg === 'Argon2id' && kdf.alg !== 'Argon2id') return err(response, 'kdf_downgrade_refused', 400);
      if (!(await checkPasscodeWithLockout(response, a, body.currentAuthVerifier, now(), 'passcode-change:' + a.id))) return;
    } else if (body.currentAuthVerifier !== undefined) return err(response, 'unknown_field');
    const passcodeVerifier = await sec.hashVerifier(body.authVerifier);
    if (!changing) {
      const latest = await store.getSession(ctx.tokenHash);
      const current = await store.getAccountById(a.id);
      if (!latest || latest.revokedAt || !current || current.deletedAt) return err(response, 'account_session_required', 401);
      if (current.passcodeVerifier) return err(response, 'passcode_confirmation_required', 409);
      if (!firstSetupAllowed({ ...ctx, session: latest, account: current })) return err(response, 'step_up_required', 403, { reverifySignIn: true });
    }
    const nowMs = now();
    const donorPasscodeStepUp = a.role === 'donor' && !secondFactorEnabled(a);
    const patch = { passcodeOk: true, settingsPasscodeAt: nowMs, ...(ctx.session.secondFactorOk || donorPasscodeStepUp ? { steppedUpAt: nowMs } : {}) };
    const rotated = await beginCredentialChange(ctx, patch, nowMs, request, response);
    let revokedSessions = 0;
    try {
      await store.updateAccount(a.id, { passcodeVerifier, passcodeKdf: kdf, passcodeSetAt: nowMs, failedPasscodeAttempts: 0, lockedUntil: null }, nowMs);
    } finally {
      // A changed passcode signs out every other session of this account.
      if (changing) {
        revokedSessions = await store.revokeAccountSessions(a.id, { exceptTokenHash: ctx.tokenHash }, nowMs);
        await stopPush('account', a.id, 'passcode_rotated');
      }
    }
    await finishCredentialChange(ctx, patch);
    return sendJson(response, 200, { ...(await statusView(await store.getAccountById(a.id))), revokedSessions, ...rotated });
  }
  /**
   * Atomic passcode + vault rotation. The browser runs keyVault.changePasscode (the SAME vault
   * key and release keys, the DEK re-wrapped under the new passcode, a fresh KDF salt) and sends
   * the new verifier, the new public KDF parameters, the re-wrapped vault and the version it
   * read. Nothing is written unless everything checks out, and then both are written together.
   */
  async function handlePasscodeRotate(request, response) {
    const ctx = await requireSession(request, response, 'full'); if (!ctx) return;
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['currentAuthVerifier', 'authVerifier', 'kdf', 'record', 'expectedVersion'])) return err(response, 'unknown_field');
    let kdf; let record;
    try {
      sec.validateAuthVerifier(body.currentAuthVerifier);
      sec.validateAuthVerifier(body.authVerifier);
      kdf = sec.validateKdf(body.kdf);
    } catch (e) { return err(response, e.code); }
    try { record = sec.validateVaultRecord(body.record); } catch (e) { return err(response, e.code === 'forbidden_field' ? 'forbidden_field' : e.code); }
    if (!Number.isInteger(body.expectedVersion)) return err(response, 'invalid_expected_version');
    if (canonicalize(record.kdf) !== canonicalize(kdf)) return err(response, 'vault_kdf_mismatch', 409, { note: 'The vault must be re-wrapped with the new passcode parameters.' });
    const a = ctx.account;
    if (!a.passcodeVerifier || !a.passcodeKdf) return err(response, 'passcode_not_set', 409);
    // Never let a rotation weaken an Argon2id passcode/vault back to PBKDF2 (mirrors the client's kdf_downgrade_refused).
    if (a.passcodeKdf.alg === 'Argon2id' && kdf.alg !== 'Argon2id') return err(response, 'kdf_downgrade_refused', 400);
    if (kdf.salt === a.passcodeKdf.salt) return err(response, 'kdf_salt_must_change');
    const nowMs = now();
    if (!(await checkPasscodeWithLockout(response, a, body.currentAuthVerifier, nowMs, 'rotate:' + a.id))) return;
    if (body.authVerifier === body.currentAuthVerifier) return err(response, 'passcode_unchanged');
    const out = await store.rotatePasscodeAndVault(a.id, {
      expectedPasscodeVerifier: a.passcodeVerifier,
      passcodeVerifier: await sec.hashVerifier(body.authVerifier),
      passcodeKdf: kdf,
      record,
      expectedVersion: body.expectedVersion,
      keepSessionTokenHash: ctx.tokenHash,
    }, nowMs);
    if (!out.conflict) { await store.updateSession(ctx.tokenHash, { steppedUpAt: nowMs, settingsPasscodeAt: nowMs }); await stopPush('account', a.id, 'passcode_rotated'); }
    if (out.conflict) {
      const status = out.conflict === 'vault_not_found' || out.conflict === 'account_not_found' ? 404 : 409;
      return err(response, out.conflict, status, out.currentVersion !== undefined ? { currentVersion: out.currentVersion } : {});
    }
    return sendJson(response, 200, {
      passcodeRotated: true, vaultVersion: out.vault.vaultVersion, keyVersion: out.vault.keyVersion, updatedAt: out.vault.updatedAt,
      keyId: out.vault.record.publicKeys.keyId, otherSessionsSignedOut: out.revokedSessions,
    });
  }
  async function handleKdf(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    if (!ctx.account.passcodeKdf) return err(response, 'passcode_not_set', 404);
    return sendJson(response, 200, { kdf: ctx.account.passcodeKdf });
  }
  async function handlePasscodeVerify(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['authVerifier', 'grant'])) return err(response, 'unknown_field');
    const bound = parseGrant(body, ctx); if (!bound.ok) return err(response, 'invalid_request');
    if (!ctx.session.passkeySignIn && !(await grantOwnedByAccount(bound.grant, ctx, response))) return;
    const a = ctx.account;
    if (!a.passcodeVerifier) return err(response, 'passcode_not_set', 409);
    const nowMs = now();
    if (!(await checkPasscodeWithLockout(response, a, body.authVerifier, nowMs, null))) return;
    const upgradedVerifier = sec.verifierNeedsPepperUpgrade(a.passcodeVerifier) ? await sec.hashVerifier(body.authVerifier) : null;
    // On a full session, re-checking the passcode is a step-up.
    const donorPasscodeStepUp = a.role === 'donor' && !secondFactorEnabled(a);
    const patch = { passcodeOk: true, settingsPasscodeAt: nowMs, stepUpGrant: fallbackGrant(ctx, bound), ...(ctx.session.secondFactorOk || donorPasscodeStepUp ? { steppedUpAt: nowMs } : {}) };
    let rotated;
    if (upgradedVerifier) {
      rotated = await beginCredentialChange(ctx, patch, nowMs, request, response);
      await store.updateAccount(a.id, { passcodeVerifier: upgradedVerifier }, nowMs);
      await finishCredentialChange(ctx, patch);
    } else {
      rotated = await rotateSession(ctx, patch, nowMs, request, response);
    }
    return sendJson(response, 200, { passcodeOk: true, secondFactorRequired: true, secondFactorEnabled: secondFactorEnabled(a), steppedUp: Boolean(ctx.session.secondFactorOk || donorPasscodeStepUp), ...rotated });
  }

  // ---------- second factor ----------
  async function issueRecoveryCodesIfFirst(account, nowMs) {
    if (secondFactorEnabled(account)) return null;
    const codes = sec.generateRecoveryCodes();
    const k = secretKey();
    await store.updateAccount(account.id, { recoveryCodeHashes: codes.map((c) => sec.keyedHash(k, 'recovery:' + account.id, sec.normalizeRecoveryCode(c))) }, nowMs);
    return codes;
  }
  async function enrollmentAllowed(ctx, response) {
    // First factor: a passcode-verified session. Adding more later: a full session.
    if (secondFactorEnabled(ctx.account) && !ctx.session.secondFactorOk) { err(response, 'second_factor_required', 403); return false; }
    // Passkey accounts must pass the settings gate before enrolling or replacing a 2-step factor.
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return false;
    if (!secondFactorEnabled(ctx.account) && !firstSetupAllowed(ctx)) { err(response, 'step_up_required', 403, { reverifySignIn: true }); return false; }
    return true;
  }
  async function handleTotpEnroll(request, response) {
    const ctx = await requireSession(request, response, 'passcode'); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (Object.keys(body).length) return err(response, 'unknown_field');
    if (!(await enrollmentAllowed(ctx, response))) return;
    let k; try { k = secretKey(); } catch (e) { return err(response, e.code, e.status); }
    const secret = sec.generateTotpSecret();
    await store.updateAccount(ctx.account.id, { totpPendingEnc: sec.sealSecret(k, secret, ctx.account.id + ':totp') }, now());
    return sendJson(response, 201, { secret, otpauthUri: sec.otpauthUri({ secret, role: ctx.account.role, address: ctx.account.address }), digits: 6, period: 30, algorithm: 'SHA1' });
  }
  async function handleTotpConfirm(request, response) {
    const ctx = await requireSession(request, response, 'passcode'); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['code'])) return err(response, 'unknown_field');
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    const a = ctx.account;
    if (!secondFactorEnabled(a) && !firstSetupAllowed(ctx)) return err(response, 'step_up_required', 403, { reverifySignIn: true });
    if (!a.totpPendingEnc) return err(response, 'totp_not_started', 409);
    if (!limiter.hit('verify:' + a.id, 10).allowed) return err(response, 'rate_limited', 429);
    const secret = sec.openSecret(openKeys(), a.totpPendingEnc, a.id + ':totp');
    const check = sec.verifyTotp(secret, body.code, { nowMs: now(), lastStep: null });
    if (!check.ok) return err(response, check.reason, 403);
    const nowMs = now();
    const patch = { secondFactorOk: true, steppedUpAt: nowMs, settingsSecondAt: nowMs };
    if (!secondFactorEnabled(a)) {
      try { secretKey(); } catch (e) { return err(response, e.code, e.status); }
    }
    const rotated = await beginCredentialChange(ctx, patch, nowMs, request, response);
    const recoveryCodes = await issueRecoveryCodesIfFirst(a, nowMs);
    await store.updateAccount(a.id, { totpSecretEnc: a.totpPendingEnc, totpPendingEnc: null, totpLastStep: check.step, totpEnabledAt: nowMs }, nowMs);
    await finishCredentialChange(ctx, patch);
    return sendJson(response, 200, { enabled: 'totp', ...(recoveryCodes ? { recoveryCodes } : {}), ...rotated });
  }

  async function sendOtp(response, account, method, purpose, destination) {
    const nowMs = now();
    const sender = method === 'email' ? emailSender : smsSender;
    if (!sender) return err(response, method + '_unavailable', 503, { note: method === 'sms' ? 'SMS codes are not configured on this deployment; use an authenticator app or email.' : 'Email codes are not configured on this deployment; use an authenticator app.' });
    if ((await store.countOtpsSince(account.id, method, nowMs - OTP_WINDOW_MS)) >= OTP_SENDS_PER_WINDOW) return err(response, 'too_many_codes', 429);
    let k; try { k = secretKey(); } catch (e) { return err(response, e.code, e.status); }
    const id = randomUUID();
    const code = sec.generateOtp();
    try { await deliverCode(method, destination, code); } catch { return err(response, method + '_send_failed', 503); }
    await store.createOtp({
      id, accountId: account.id, method, purpose, codeHash: sec.keyedHash(k, 'otp:' + id, code), createdAt: nowMs, expiresAt: nowMs + sec.OTP_TTL_MS,
      destinationEnc: purpose === 'enroll' ? sec.sealSecret(k, destination, account.id + ':' + (method === 'email' ? 'email' : 'phone')) : null,
      destinationHash: sec.keyedHash(k, method, destination),
    });
    return sendJson(response, 201, { challengeId: id, method, sentTo: method === 'email' ? sec.maskEmail(destination) : sec.maskPhone(destination), expiresAt: new Date(nowMs + sec.OTP_TTL_MS).toISOString() });
  }
  async function checkOtp(response, account, challengeId, code, purpose, beforeConsume = null) {
    if (typeof challengeId !== 'string' || !UUID_RE.test(challengeId)) { err(response, 'code_not_found', 404); return null; }
    // Atomic: the attempt is counted only while unconsumed, unexpired and under the cap.
    const otp = await store.reserveOtpAttempt(challengeId, { accountId: account.id, purpose, maxAttempts: sec.OTP_MAX_ATTEMPTS }, now());
    if (!otp) {
      const cur = await store.getOtp(challengeId);
      if (!cur || cur.accountId !== account.id || cur.purpose !== purpose) err(response, 'code_not_found', 404);
      else if (cur.consumedAt) err(response, 'code_already_used', 409);
      else if (Date.parse(cur.expiresAt) <= now()) err(response, 'code_expired', 410);
      else err(response, 'too_many_attempts', 429);
      return null;
    }
    const ok = typeof code === 'string' && /^\d{6}$/.test(code)
      && hashKeys().some((k) => sec.safeEqualHex(sec.keyedHash(k, 'otp:' + otp.id, code), otp.codeHash));
    if (!ok) { err(response, 'invalid_code', 403); return null; }
    if (beforeConsume && !(await beforeConsume(otp))) return null;
    const used = await store.consumeOtp(otp.id, now()); // only the first of two parallel correct submissions wins
    if (!used) { err(response, 'code_already_used', 409); return null; }
    return used;
  }
  async function handleOtpEnroll(request, response, method) {
    const ctx = await requireSession(request, response, 'passcode'); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    const field = method === 'email' ? 'email' : 'phone';
    if (!onlyFields(body, [field])) return err(response, 'unknown_field');
    if (!(await enrollmentAllowed(ctx, response))) return;
    let destination;
    try { destination = method === 'email' ? sec.normalizeEmailAddress(body.email) : sec.normalizePhone(body.phone); } catch (e) { return err(response, e.code); }
    // 2-step verification must be a second, independent factor: not the contact used to sign in.
    const a = ctx.account;
    if (a.contactHash && a.contactMethod === method && hashKeys().some((k) => sec.safeEqualHex(sec.keyedHash(k, contactLabel(method), destination), a.contactHash))) {
      return err(response, 'second_factor_must_differ', 409, { note: 'Use an authenticator app, or a different email or phone than the one you sign in with.' });
    }
    return sendOtp(response, ctx.account, method, 'enroll', destination);
  }
  async function handleOtpConfirm(request, response) {
    const ctx = await requireSession(request, response, 'passcode'); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['challengeId', 'code'])) return err(response, 'unknown_field');
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    if (!secondFactorEnabled(ctx.account) && !firstSetupAllowed(ctx)) return err(response, 'step_up_required', 403, { reverifySignIn: true });
    const nowMs = now();
    const sessionPatch = { secondFactorOk: true, steppedUpAt: nowMs, settingsSecondAt: nowMs };
    let rotated;
    const otp = await checkOtp(response, ctx.account, body.challengeId, body.code, 'enroll', async () => {
      if (!secondFactorEnabled(ctx.account)) {
        try { secretKey(); } catch (e) { err(response, e.code, e.status); return false; }
      }
      rotated = await beginCredentialChange(ctx, sessionPatch, nowMs, request, response);
      return true;
    });
    if (!otp) return;
    const recoveryCodes = await issueRecoveryCodesIfFirst(ctx.account, nowMs);
    const patch = otp.method === 'email'
      ? { emailEnc: otp.destinationEnc, emailHash: otp.destinationHash, emailVerifiedAt: nowMs }
      : { phoneEnc: otp.destinationEnc, phoneHash: otp.destinationHash, phoneVerifiedAt: nowMs };
    await store.updateAccount(ctx.account.id, patch, nowMs);
    await finishCredentialChange(ctx, sessionPatch);
    return sendJson(response, 200, { enabled: otp.method, ...(recoveryCodes ? { recoveryCodes } : {}), ...rotated });
  }
  async function handleSend(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['method']) || !['email', 'sms'].includes(body.method)) return err(response, 'invalid_method');
    const unlockingByEmail = body.method === 'email' && ctx.account.failedPasscodeAttempts >= sec.PASSCODE_HARD_LOCK_FAILURES;
    if (!ctx.session.passcodeOk && !unlockingByEmail) return err(response, 'passcode_verification_required', 403);
    const a = ctx.account;
    const enc = body.method === 'email' ? a.emailEnc : a.phoneEnc;
    if (!(body.method === 'email' ? a.emailVerifiedAt : a.phoneVerifiedAt) || !enc) return err(response, 'method_not_enrolled', 409);
    let destination; try { destination = sec.openSecret(openKeys(), enc, a.id + ':' + (body.method === 'email' ? 'email' : 'phone')); } catch (e) { return err(response, 'account_security_key_missing', 503); }
    return sendOtp(response, a, body.method, 'signin', destination);
  }
  async function handleVerify(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['method', 'code', 'challengeId', 'grant'])) return err(response, 'unknown_field');
    const bound = parseGrant(body, ctx); if (!bound.ok) return err(response, 'invalid_request');
    if (!ctx.session.passkeySignIn && !(await grantOwnedByAccount(bound.grant, ctx, response))) return;
    const unlockingByEmail = body.method === 'email' && ctx.account.failedPasscodeAttempts >= sec.PASSCODE_HARD_LOCK_FAILURES;
    if (!ctx.session.passcodeOk && !unlockingByEmail) return err(response, 'passcode_verification_required', 403);
    const a = ctx.account;
    if (!secondFactorEnabled(a)) return err(response, 'second_factor_not_enrolled', 409);
    if (!limiter.hit('verify:' + a.id, 10).allowed) return err(response, 'rate_limited', 429);
    const nowMs = now();
    const sessionPatch = { stepUpGrant: fallbackGrant(ctx, bound), secondFactorOk: true, steppedUpAt: nowMs, settingsSecondAt: nowMs };
    let rotated;
    if (body.method === 'totp') {
      if (!a.totpSecretEnc) return err(response, 'method_not_enrolled', 409);
      const check = sec.verifyTotp(sec.openSecret(openKeys(), a.totpSecretEnc, a.id + ':totp'), body.code, { nowMs, lastStep: a.totpLastStep });
      if (!check.ok) return err(response, check.reason, 403);
      rotated = await beginCredentialChange(ctx, sessionPatch, nowMs, request, response);
      // Atomic replay guard: only one request can claim this 30-second step.
      if (!(await store.advanceTotpStep(a.id, check.step, nowMs))) return err(response, 'code_already_used', 403);
    } else if (body.method === 'email' || body.method === 'sms') {
      const otp = await checkOtp(response, a, body.challengeId, body.code, 'signin', async (candidate) => {
        if (candidate.method !== body.method) { err(response, 'code_not_found', 404); return false; }
        rotated = await beginCredentialChange(ctx, sessionPatch, nowMs, request, response);
        return true;
      });
      if (!otp) return;
      if (otp.method !== body.method) return err(response, 'code_not_found', 404);
    } else if (body.method === 'recovery') {
      let hashes;
      let normalized;
      try { hashes = hashKeys(); normalized = sec.normalizeRecoveryCode(body.code); } catch (e) { return e && e.status === 503 ? err(response, e.code, 503) : err(response, 'invalid_code', 403); }
      const codes = hashes.map((k) => sec.keyedHash(k, 'recovery:' + a.id, normalized));
      if (!codes.some((code) => (a.recoveryCodeHashes || []).some((stored) => sec.safeEqualHex(code, stored)))) {
        return err(response, 'invalid_code', 403);
      }
      rotated = await beginCredentialChange(ctx, sessionPatch, nowMs, request, response);
      // Atomic single use: the hash is removed only if still present (HMAC, so no timing oracle).
      // During a key rotation, codes issued under the previous key are accepted once as well.
      let consumed = null;
      try {
        for (const code of codes) {
          consumed = await store.consumeRecoveryCode(a.id, code, nowMs);
          if (consumed) break;
        }
      } catch (e) {
        await store.revokeAccountSessions(a.id, { exceptTokenHash: ctx.tokenHash }, nowMs);
        throw e;
      }
      if (!consumed) return err(response, 'invalid_code', 403);
    } else return err(response, 'invalid_method');
    if (body.method === 'email' && a.failedPasscodeAttempts > 0) {
      await store.clearPasscodeFailures(a.id, nowMs);
      console.info(JSON.stringify({ event: 'passcode_unlocked_by_stepup', accountId: a.id, method: 'email_otp' }));
    }
    if (body.method === 'recovery') {
      await store.revokeAccountSessions(a.id, { exceptTokenHash: ctx.tokenHash }, nowMs);
    }
    await finishCredentialChange(ctx, sessionPatch);
    return sendJson(response, 200, { verified: true, method: body.method, ...rotated });
  }

  async function handleRecoveryRegenerate(request, response) {
    const ctx = await requireSession(request, response, 'full'); if (!ctx) return;
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (Object.keys(body).length) return err(response, 'unknown_field');
    if (!secondFactorEnabled(ctx.account)) return err(response, 'second_factor_not_enrolled', 409);
    let k; try { k = secretKey(); } catch (e) { return err(response, e.code, e.status); }
    const codes = sec.generateRecoveryCodes();
    await store.updateAccount(ctx.account.id, { recoveryCodeHashes: codes.map((c) => sec.keyedHash(k, 'recovery:' + ctx.account.id, sec.normalizeRecoveryCode(c))) }, now());
    return sendJson(response, 200, { recoveryCodes: codes, note: 'Your old recovery codes no longer work.' });
  }

  // ---------- zero-knowledge vault ----------
  // Public unlock metadata only: no encrypted key or vault contents.
  function vaultUnlockMetadata(record) {
    return {
      publicKeys: record.publicKeys,
      slots: record.slots.map((s) => s.kind === 'webauthn_prf'
        ? { kind: s.kind, credentialId: s.credentialId, prfSalt: s.prfSalt, rpId: s.rpId }
        : { kind: s.kind }),
    };
  }

  async function handleVaultGet(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    const vault = await store.getVault(ctx.account.id);
    if (!vault) return err(response, 'vault_not_found', 404);
    const metadata = new URL(request.url || '/', 'http://localhost').searchParams.get('metadata') === '1';
    if (metadata) {
      return sendJson(response, 200, { vault: vaultUnlockMetadata(vault.record), vaultVersion: vault.vaultVersion, keyVersion: vault.keyVersion, updatedAt: vault.updatedAt });
    }
    if (ctx.session.passkeySignIn) {
      const query = new URL(request.url || '/', 'http://localhost').searchParams;
      const vaultGrant = { action: 'vault_open', resourceId: String(ctx.account.id).toLowerCase() };
      let wanted = vaultGrant;
      if (query.has('action') || query.has('resourceId')) {
        const bound = parseGrant({ grant: { action: query.get('action'), ...(query.has('resourceId') ? { resourceId: query.get('resourceId') } : {}) } }, ctx);
        if (!bound.ok) return err(response, 'invalid_request');
        wanted = bound.grant;
      }
      const allowed = wanted.action === 'vault_open' && actionStepUpFresh(ctx.session) && grantMatches(ctx.session, vaultGrant)
        && await store.consumeStepUp(ctx.tokenHash, ctx.session.steppedUpAt, ctx.session.stepUpGrant);
      if (!allowed) {
        return err(response, 'step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, grant: wanted, vaultUnlock: vaultUnlockMetadata(vault.record) });
      }
    }
    return sendJson(response, 200, { vault: vault.record, vaultVersion: vault.vaultVersion, keyVersion: vault.keyVersion, updatedAt: vault.updatedAt });
  }
  async function handleVaultPut(request, response, { rotate = false } = {}) {
    const ctx = await requireSession(request, response, 'full'); if (!ctx) return;
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['record', 'expectedVersion'])) return err(response, 'unknown_field');
    let record;
    try { record = sec.validateVaultRecord(body.record); } catch (e) { return err(response, e.code === 'forbidden_field' ? 'forbidden_field' : e.code); }
    if (!ctx.account.passcodeKdf) return err(response, 'vault_kdf_mismatch', 409, { note: 'Set your passcode first.' });
    // A legacy record's passcode slot is wrapped with the account passcode parameters, so they must match.
    // Records without a passcode slot are not wrapped by the passcode, so their kdf is metadata only.
    if (record.slots.some((slot) => slot && slot.kind === 'passcode') && canonicalize(record.kdf) !== canonicalize(ctx.account.passcodeKdf)) return err(response, 'vault_kdf_mismatch', 409, { note: 'Set or change the passcode first; the vault must use the same passcode parameters.' });
    const expectedVersion = body.expectedVersion === undefined ? null : body.expectedVersion;
    if (expectedVersion !== null && !Number.isInteger(expectedVersion)) return err(response, 'invalid_expected_version');
    const current = await store.getVault(ctx.account.id);
    if (rotate) {
      if (!current) return err(response, 'vault_not_found', 404);
      if (record.keyVersion !== current.keyVersion + 1 || record.publicKeys.keyId === current.record.publicKeys.keyId) return err(response, 'rotation_requires_new_key', 409);
    } else if (current && (record.keyVersion !== current.keyVersion || canonicalize(record.publicKeys) !== canonicalize(current.record.publicKeys))) return err(response, 'use_rotate_for_new_key', 409);
    if (!current && record.vaultVersion !== 1) return err(response, 'vault_version_must_start_at_1', 409);
    // A stored Vault Recovery Kit is never replaced or removed. The store applies one shared guard on every
    // vault write (this save, vault/rotate and passcode/rotate): a stored recovery slot must come back unchanged.
    const out = await store.putVault(ctx.account.id, record, { expectedVersion }, now());
    if (out.conflict) return err(response, out.conflict, 409, { currentVersion: out.currentVersion });
    return sendJson(response, current ? 200 : 201, { vaultVersion: out.vault.vaultVersion, keyVersion: out.vault.keyVersion, updatedAt: out.vault.updatedAt, keyId: record.publicKeys.keyId });
  }

  // ---------- passkeys: server-side WebAuthn step-up ----------
  let webauthnConfigCache = null;
  /** The validated relying-party config, or null after answering 503 webauthn_unavailable (fail closed). */
  function webauthnConfig(response) {
    if (webauthnConfigCache) return webauthnConfigCache;
    try {
      const w = webauthn || {};
      webauthnConfigCache = wa.normalizeConfig({
        rpId: w.rpId || domain,
        origins: w.origins || ['https://' + domain, 'https://www.' + domain],
        androidOrigins: w.androidOrigins || [],
        allowLocalhost: Boolean(w.allowLocalhost) && !production && NETWORK !== 'mainnet',
      });
      return webauthnConfigCache;
    } catch {
      if (response) err(response, 'webauthn_unavailable', 503);
      return null;
    }
  }
  /** Like readSafeBody, but the raw WebAuthn response fields are allowed at credential.response.* only. */
  async function readWebauthnBody(request, response, allowed) {
    const body = await readBody(request);
    if (body === null || typeof body !== 'object' || Array.isArray(body)) { err(response, 'invalid_json'); return null; }
    const found = sec.findForbiddenFields(body).filter((f) => !WEBAUTHN_RESPONSE_PATHS.has(f));
    if (found.length) { err(response, 'forbidden_field', 400, { fields: found, note: 'VeriChar never receives passcodes, private keys, seeds, vault keys, PRF outputs or biometric data.' }); return null; }
    if (!onlyFields(body, allowed)) { err(response, 'unknown_field'); return null; }
    if (body.credential !== undefined && (!body.credential || typeof body.credential !== 'object' || Array.isArray(body.credential)
      || !onlyFields(body.credential, ['id', 'rawId', 'type', 'response', 'authenticatorAttachment', 'clientExtensionResults'])
      || (body.credential.clientExtensionResults !== undefined && (typeof body.credential.clientExtensionResults !== 'object' || body.credential.clientExtensionResults === null || Object.keys(body.credential.clientExtensionResults).length > 0)))) {
      // clientExtensionResults must be empty: a PRF result never leaves the device.
      err(response, 'unknown_field'); return null;
    }
    return body;
  }
  const webauthnUserId = (accountId) => createHash('sha256').update('verichar/webauthn-user/v1:' + accountId).digest().subarray(0, 16).toString('base64url');
  const presentPasskey = (c) => ({ credentialId: c.credentialId, algorithm: c.algorithm === wa.ALG_ES256 ? 'ES256' : 'RS256', label: c.label || null,
    transports: c.transports || [], backedUp: Boolean(c.backedUp), createdAt: c.createdAt, lastUsedAt: c.lastUsedAt || null });
  async function issueWebauthnChallenge(ctx, purpose, stepUpGrant = null) {
    const nowMs = now();
    await store.pruneWebauthnChallenges(nowMs);
    const challenge = randomBytes(32);
    const challengeId = randomUUID();
    await store.createWebauthnChallenge({ id: challengeId, stepUpGrant, accountId: ctx.account.id, tokenHash: ctx.tokenHash, purpose, challengeHash: sha256(challenge), createdAt: nowMs, expiresAt: nowMs + WEBAUTHN_CHALLENGE_TTL_MS });
    return { challengeId, challenge: challenge.toString('base64url') };
  }
  /** Single use: the first verification attempt deletes the challenge, valid or not. Returns its hash (Buffer) or null. */
  async function consumeWebauthnStepChallenge(ctx, challengeId, purpose) {
    if (typeof challengeId !== 'string' || !UUID_RE.test(challengeId)) return null;
    return store.consumeWebauthnChallenge(challengeId.toLowerCase(), { accountId: ctx.account.id, tokenHash: ctx.tokenHash, purpose }, now());
  }
  async function takeWebauthnChallenge(ctx, challengeId, purpose) {
    const c = await consumeWebauthnStepChallenge(ctx, challengeId, purpose);
    return c ? Buffer.from(c.challengeHash, 'hex') : null;
  }
  const stepUpNeeded = (response) => err(response, 'step_up_required', 403, { maxAgeSeconds: STEP_UP_TTL_MS / 1000, note: 'Re-check your passcode or 2-step code, then try again.' });

  async function handlePasskeyRegisterOptions(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, [])) return err(response, 'unknown_field');
    // Adding a factor that can step up needs a fresh check, so a stolen session token alone cannot add one.
    const existing = await store.listWebauthnCredentials(ctx.account.id);
    if (ctx.session.passkeySignIn && existing.length && !(await requirePasskeySettingsStepUp(ctx, response))) return;
    if (!linkStepUpFresh(ctx)) return stepUpNeeded(response);
    const cfg = webauthnConfig(response); if (!cfg) return;
    if (!limiter.hit('wa-register:' + ctx.account.id, 10).allowed) return err(response, 'rate_limited', 429);
    if (existing.length && !(await requirePasskeySettingsStepUp(ctx, response))) return;
    if (existing.length >= MAX_PASSKEYS) return err(response, 'too_many_passkeys', 409, { max: MAX_PASSKEYS });
    const { challengeId, challenge } = await issueWebauthnChallenge(ctx, 'register');
    const name = 'VeriChar ' + ctx.account.role;
    return sendJson(response, 200, { challengeId, publicKey: {
      challenge, rp: { id: cfg.rpId, name: cfg.rpName }, user: { id: webauthnUserId(ctx.account.id), name, displayName: name },
      pubKeyCredParams: wa.SUPPORTED_ALGS.map((alg) => ({ type: 'public-key', alg })), timeout: WEBAUTHN_CHALLENGE_TTL_MS, attestation: 'none',
      authenticatorSelection: { userVerification: 'required', residentKey: 'required', requireResidentKey: true },
      excludeCredentials: existing.map((c) => ({ type: 'public-key', id: c.credentialId, transports: c.transports || [] })),
    } });
  }
  async function handlePasskeyRegisterVerify(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    const body = await readWebauthnBody(request, response, ['challengeId', 'credential', 'label']); if (!body) return;
    if ((await store.listWebauthnCredentials(ctx.account.id)).length && !(await requirePasskeySettingsStepUp(ctx, response))) return;
    const cfg = webauthnConfig(response); if (!cfg) return;
    if (!limiter.hit('wa-register-verify:' + ctx.account.id, 10).allowed) return err(response, 'rate_limited', 429);
    const challengeHash = await takeWebauthnChallenge(ctx, body.challengeId, 'register');
    if (!challengeHash) return err(response, 'webauthn_challenge_invalid', 400, { note: 'That passkey request expired or was already used. Start again.' });
    let label = null;
    if (body.label !== undefined && body.label !== null) {
      if (typeof body.label !== 'string') return err(response, 'invalid_label');
      label = body.label.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 64) || null;
    }
    let rec;
    try { rec = wa.verifyRegistration(body.credential, { challengeHash, config: cfg }); } catch (e) {
      if (e instanceof wa.WebAuthnError) return err(response, 'passkey_registration_failed', 400, { reason: e.reason });
      throw e;
    }
    const nowMs = now();
    if (await store.getWebauthnCredential(rec.credentialId)) return err(response, 'credential_exists', 409);
    if ((await store.listWebauthnCredentials(ctx.account.id)).length >= MAX_PASSKEYS) return err(response, 'too_many_passkeys', 409);
    // UV passkey registration proves user verification and satisfies the strong factor + settings step-up.
    const patch = { secondFactorOk: true, steppedUpAt: nowMs, passkeySteppedUpAt: nowMs };
    const rotated = await beginCredentialChange(ctx, patch, nowMs, request, response);
    const out = await store.addWebauthnCredential({ ...rec, accountId: ctx.account.id, label }, { maxPerAccount: MAX_PASSKEYS }, nowMs);
    if (out.conflict) return err(response, out.conflict, 409);
    await finishCredentialChange(ctx, patch);
    return sendJson(response, 201, { credential: presentPasskey(out.credential), ...rotated });
  }
  // A passkey sign-in lets the person view their account for the same short window.
  // Every change still requires its own check in requirePasskeySettingsStepUp.
  function passkeySignInViewFresh(session) {
    return Boolean(session && session.passkeySignIn && recentStamp(session.signedInAt));
  }

  async function handlePasskeyList(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    if (!passkeySignInViewFresh(ctx.session) && !(await requirePasskeySettingsStepUp(ctx, response))) return;
    return sendJson(response, 200, { credentials: (await store.listWebauthnCredentials(ctx.account.id)).map(presentPasskey) });
  }
  async function handlePasskeyRevoke(request, response) {
    const ctx = await requireLinkSession(request, response); if (!ctx) return;
    if (!(await requirePasskeySettingsStepUp(ctx, response))) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['credentialId']) || typeof body.credentialId !== 'string') return err(response, 'unknown_field');
    if (!linkStepUpFresh(ctx)) return stepUpNeeded(response);
    const nowMs = now();
    if (!(await store.revokeWebauthnCredential(ctx.account.id, body.credentialId, nowMs))) return err(response, 'passkey_not_found', 404);
    const revokedSessions = await store.revokeRememberedSessions(ctx.account.id, {}, nowMs);
    if (revokedSessions > 0) await stopPush('account', ctx.account.id, 'passkey_revoked');
    return sendJson(response, 200, { revoked: true, revokedSessions });
  }
  async function handlePasskeyStepUpOptions(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, ['grant'])) return err(response, 'unknown_field');
    const bound = parseGrant(body, ctx); if (!bound.ok) return err(response, 'invalid_request');
    const cfg = webauthnConfig(response); if (!cfg) return;
    if (!limiter.hit('wa-step-up:' + ctx.account.id, 20).allowed) return err(response, 'rate_limited', 429);
    const creds = await store.listWebauthnCredentials(ctx.account.id);
    if (!creds.length) return err(response, 'no_passkey_registered', 409, { note: 'Add a passkey in Account & Privacy Settings, or confirm with your passcode or a 2-step code.' });
    if (!(await grantOwnedByAccount(bound.grant, ctx, response))) return;
    const { challengeId, challenge } = await issueWebauthnChallenge(ctx, 'step_up', bound.grant);
    return sendJson(response, 200, { challengeId, publicKey: {
      challenge, rpId: cfg.rpId, timeout: WEBAUTHN_CHALLENGE_TTL_MS, userVerification: 'required',
      allowCredentials: creds.map((c) => ({ type: 'public-key', id: c.credentialId, transports: c.transports || [] })),
    } });
  }
  async function handlePasskeyStepUpVerify(request, response) {
    const ctx = await requireSession(request, response); if (!ctx) return;
    const body = await readWebauthnBody(request, response, ['challengeId', 'credential', 'includeVault', 'grant']); if (!body) return;
    if (body.includeVault !== undefined && typeof body.includeVault !== 'boolean') return err(response, 'invalid_request');
    const bound = parseGrant(body, ctx); if (!bound.ok) return err(response, 'invalid_request');
    const cfg = webauthnConfig(response); if (!cfg) return;
    if (!limiter.hit('wa-step-up-verify:' + ctx.account.id, 10).allowed) return err(response, 'rate_limited', 429);
    const challenge = await consumeWebauthnStepChallenge(ctx, body.challengeId, 'step_up');
    const challengeHash = challenge ? Buffer.from(challenge.challengeHash, 'hex') : null;
    if (!challengeHash) return err(response, 'webauthn_challenge_invalid', 400, { note: 'That passkey request expired or was already used. Try again.' });
    const failed = (reason) => err(response, 'passkey_verification_failed', 403, { reason });
    const issued = challenge.stepUpGrant || null;
    const requested = bound.grant;
    if ((issued === null) !== (requested === null)
        || (issued && (issued.action !== requested.action || issued.resourceId !== requested.resourceId))) {
      return err(response, 'webauthn_challenge_invalid', 400, { note: 'That passkey request expired or was already used. Try again.' });
    }
    if (!(await grantOwnedByAccount(requested, ctx, response))) return;
    const credId = body.credential && typeof body.credential.id === 'string' && /^[A-Za-z0-9_-]{22,1364}$/.test(body.credential.id) ? body.credential.id : null;
    const stored = credId ? await store.getWebauthnCredential(credId) : null;
    // Another account's passkey, a revoked one, or an unknown id: the same answer.
    if (!stored || stored.accountId !== ctx.account.id || stored.revokedAt) return failed('unknown_credential');
    let out;
    try { out = wa.verifyAssertion(body.credential, { challengeHash, config: cfg, stored }); } catch (e) {
      if (e instanceof wa.WebAuthnError) return failed(e.reason);
      throw e;
    }
    // Compare-and-set: two parallel assertions with the same counter cannot both pass.
    const nowMs = now();
    const patch = { secondFactorOk: true, steppedUpAt: nowMs, passkeySteppedUpAt: nowMs, stepUpGrant: bound.grant };
    const rotated = await beginCredentialChange(ctx, patch, nowMs, request, response);
    if (!(await store.updateWebauthnCounter(stored.credentialId, { accountId: ctx.account.id, expected: stored.signCount, next: out.signCount, backedUp: out.backedUp }, nowMs))) return failed('counter_conflict');
    // A server-verified UV passkey assertion counts as the strong factor for all roles and unlocks any passcode lockout.
    if (ctx.account.failedPasscodeAttempts > 0) {
      await store.clearPasscodeFailures(ctx.account.id, nowMs);
      console.info(JSON.stringify({ event: 'passcode_unlocked_by_stepup', accountId: ctx.account.id, method: 'passkey' }));
    }
    await finishCredentialChange(ctx, patch);
    let unlockedVault = {};
    if (body.includeVault === true && ctx.session.passcodeOk) {
      const vault = await store.getVault(ctx.account.id);
      if (vault) {
        if (bound.grant && bound.grant.action === 'vault_open'
            && !(await store.consumeStepUp(ctx.tokenHash, patch.steppedUpAt, bound.grant))) return stepUpNeeded(response);
        unlockedVault = { vault: vault.record, vaultVersion: vault.vaultVersion, keyVersion: vault.keyVersion, updatedAt: vault.updatedAt };
      }
    }
    return sendJson(response, 200, { steppedUp: true, method: 'passkey', maxAgeSeconds: STEP_UP_TTL_MS / 1000, ...rotated, ...unlockedVault });
  }

  async function handlePasskeySignInOptions(request, response) {
    const body = await readSafeBody(request, response); if (!body) return;
    if (!onlyFields(body, [])) return err(response, 'unknown_field');
    const cfg = webauthnConfig(response); if (!cfg) return;
    const ipKey = clientIp(request);
    if (!limiter.hit('wa-signin-opt:' + ipKey, 30).allowed) return err(response, 'rate_limited', 429);
    const nowMs = now();
    await store.pruneWebauthnChallenges(nowMs);
    const challenge = randomBytes(32);
    const challengeId = randomUUID();
    await store.createWebauthnChallenge({
      id: challengeId,
      accountId: null,
      tokenHash: null,
      purpose: 'sign_in',
      challengeHash: sha256(challenge),
      createdAt: nowMs,
      expiresAt: nowMs + WEBAUTHN_CHALLENGE_TTL_MS,
    });
    return sendJson(response, 200, {
      challengeId,
      publicKey: {
        challenge: challenge.toString('base64url'),
        rpId: cfg.rpId,
        timeout: WEBAUTHN_CHALLENGE_TTL_MS,
        userVerification: 'required',
      },
    });
  }

  async function handlePasskeySignInVerify(request, response) {
    const body = await readWebauthnBody(request, response, ['challengeId', 'credential']); if (!body) return;
    const cfg = webauthnConfig(response); if (!cfg) return;
    const ipKey = clientIp(request);
    if (!limiter.hit('wa-signin-verify:' + ipKey, 20).allowed) return err(response, 'rate_limited', 429);
    if (typeof body.challengeId !== 'string' || !UUID_RE.test(body.challengeId)) {
      return err(response, 'webauthn_challenge_invalid', 400, { note: 'That passkey request expired or was already used. Try again.' });
    }
    const nowMs = now();
    const consumed = await store.consumeWebauthnChallenge(body.challengeId.toLowerCase(), { accountId: null, tokenHash: null, purpose: 'sign_in' }, nowMs);
    if (!consumed) {
      return err(response, 'webauthn_challenge_invalid', 400, { note: 'That passkey request expired or was already used. Try again.' });
    }
    const challengeHash = Buffer.from(consumed.challengeHash, 'hex');
    // Uniform answer for unknown, revoked, rate-limited, or invalid credentials so callers cannot enumerate accounts.
    const failed = () => err(response, 'passkey_signin_failed', 403);
    const givenId = body.credential && typeof body.credential.id === 'string' ? body.credential.id : '';
    // Applied before the lookup, with the same threshold whether or not the credential exists.
    if (!limiter.hit('wa-signin-cred:' + sha256(givenId), 15).allowed) return failed();
    const credId = /^[A-Za-z0-9_-]{22,1364}$/.test(givenId) ? givenId : null;
    const stored = credId ? await store.getWebauthnCredential(credId) : null;
    if (!stored || stored.revokedAt) return failed();
    const account = await store.getAccountById(stored.accountId);
    if (!account || account.deletedAt) return failed();
    if (!limiter.hit('wa-signin-acct:' + account.id, 15).allowed) return failed();
    // Discoverable sign-in must return the account's user handle.
    const uh = body.credential.response && body.credential.response.userHandle;
    if (typeof uh !== 'string' || uh.length === 0) return failed();
    if (!timingSafeEqual(
      createHash('sha256').update(uh, 'utf8').digest(),
      createHash('sha256').update(webauthnUserId(account.id), 'utf8').digest()
    )) return failed();
    let out;
    try { out = wa.verifyAssertion(body.credential, { challengeHash, config: cfg, stored }); } catch (e) {
      if (e instanceof wa.WebAuthnError) return failed();
      throw e;
    }
    if (!(await store.updateWebauthnCounter(stored.credentialId, { accountId: account.id, expected: stored.signCount, next: out.signCount, backedUp: out.backedUp }, nowMs))) {
      return failed();
    }
    const freshAccount = (await store.getAccountById(account.id)) || account;

    let deviceJkt = null;
    let devicePublicJwk = null;
    const webOrigin = Boolean(request && request.headers && request.headers.origin);
    if (!webOrigin && request && request.headers && request.headers[DPOP_HEADER]) {
      const dp = await verifyRequestDeviceProof(request, { accessTokenSha256Hex: null, required: true });
      if (!dp.ok) return err(response, dp.error, dp.status || 401);
      deviceJkt = dp.proof.jkt;
      devicePublicJwk = dp.proof.jwk;
    }
    const remembered = Boolean(!webOrigin && deviceJkt && ['charity', 'vendor', 'donor'].includes(freshAccount.role));
    const absMs = remembered ? (nowMs + absTtlMs) : null;
    const expMs = remembered ? Math.min(nowMs + idleTtlMs, absMs) : (nowMs + SESSION_TTL_MS);
    const token = 'vcas_' + randomBytes(32).toString('hex');
    const tokenHash = sha256(token);
    await store.createSession({
      tokenHash,
      familyId: randomUUID(),
      accountId: freshAccount.id,
      passkeySignIn: true,
      passcodeOk: true,
      secondFactorOk: true,
      deviceJkt,
      devicePublicJwk,
      remembered,
      webOrigin,
      createdAt: nowMs,
      signedInAt: nowMs,
      refreshRotated: false,
      lastSeenAt: nowMs,
      absoluteExpiresAt: absMs,
      expiresAt: expMs,
    });
    // Adding or removing passkeys still needs a fresh passkey check.
    await store.updateSession(tokenHash, {
      passcodeOk: true,
      secondFactorOk: true,
    });
    if (response && !deviceJkt) setSessionCookie(request, response, token);
    return sendJson(response, 200, {
      signedIn: true,
      method: 'passkey',
      token,
      expiresAt: new Date(expMs).toISOString(),
      absoluteExpiresAt: absMs != null ? new Date(absMs).toISOString() : null,
      remembered,
      deviceBound: Boolean(deviceJkt),
      session: {
        passcodeOk: true,
        secondFactorOk: true,
        expiresAt: new Date(expMs).toISOString(),
        absoluteExpiresAt: absMs != null ? new Date(absMs).toISOString() : null,
        remembered,
        deviceBound: Boolean(deviceJkt),
        stepUpFresh: false,
      },
      ...(await statusView(freshAccount)),
    });
  }

  async function revokeBridgedCharitySessions(filter, at = now()) {
    if (charityPortalStore && typeof charityPortalStore.revokeBridgedSessions === 'function') {
      await charityPortalStore.revokeBridgedSessions(filter, at);
    }
  }

  async function handleLogout(request, response) {
    const ext = extractToken(request, 'authorization');
    if (ext.csrfFailed) return err(response, 'csrf_check_failed', 403);
    if (ext.token) {
      const hash = sha256(ext.token);
      const s = await store.getSession(hash);
      await store.endSessionHandoff(hash, now());
      if (s) await revokeBridgedCharitySessions({ accountId: s.accountId, familyId: s.familyId || null });
      await stopPush('session', hash, 'logout');
    }
    clearSessionCookie(request, response);
    clearSiteData(response);
    return sendJson(response, 200, { signedOut: true });
  }

  const ROUTES = {
    'POST /v1/account/signin/challenge': (q, r) => handleChallenge(q, r, 'signin'),
    'POST /v1/account/signin/finish': handleFinish,
    'GET /v1/account/session': async (q, r) => {
      const ctx = await requireSession(q, r); if (!ctx) return;
      // GET never mutates: no upgrade and no rotation here.
      const creds = await store.listWebauthnCredentials(ctx.account.id);
      const vault = await store.getVault(ctx.account.id);
      return sendJson(r, 200, {
        signedIn: true,
        network: NETWORK,
        account: { id: ctx.account.id, role: ctx.account.role, address: ctx.account.address || null, walletLinked: Boolean(ctx.account.address) },
        session: {
          passcodeOk: ctx.session.passcodeOk,
          secondFactorOk: ctx.session.secondFactorOk,
          expiresAt: ctx.session.expiresAt,
          absoluteExpiresAt: ctx.session.absoluteExpiresAt || null,
          remembered: Boolean(ctx.session.remembered),
          deviceBound: Boolean(ctx.session.deviceJkt),
          stepUpFresh: linkStepUpFresh(ctx),
        },
        passcode: { set: Boolean(ctx.account.passcodeVerifier) },
        secondFactor: { enabled: secondFactorEnabled(ctx.account), totp: Boolean(ctx.account.totpEnabledAt), email: Boolean(ctx.account.emailVerifiedAt), sms: Boolean(ctx.account.phoneVerifiedAt) },
        vault: vault ? { present: true, passkeys: vault.record.slots.filter((slot) => slot.kind === 'webauthn_prf').length } : { present: false, passkeys: 0 },
        passkeyRegistered: creds.length > 0,
        setupNeedsReverify: setupNeedsReverify(ctx),
      });
    },
    'POST /v1/account/session/refresh': async (q, r) => {
      const ctx = await requireSession(q, r); if (!ctx) return;
      const body = await readSafeBody(q, r); if (!body) return;
      if (!onlyFields(body, [])) return err(r, 'unknown_field');
      const nowMs = now();
      // Refresh never binds a key: a bound session already proved its key in requireSession, and an
      // unbound session stays unbound and keeps its 30-minute life.
      const rotated = await rotateSession(ctx, {}, nowMs, q, r, { deviceProof: ctx.deviceProof || null, refresh: true });
      const creds = await store.listWebauthnCredentials(ctx.account.id);
      const vault = await store.getVault(ctx.account.id);
      return sendJson(r, 200, {
        signedIn: true,
        network: NETWORK,
        account: { id: ctx.account.id, role: ctx.account.role, address: ctx.account.address || null, walletLinked: Boolean(ctx.account.address) },
        session: {
          passcodeOk: ctx.session.passcodeOk,
          secondFactorOk: ctx.session.secondFactorOk,
          expiresAt: ctx.session.expiresAt,
          absoluteExpiresAt: ctx.session.absoluteExpiresAt || null,
          remembered: Boolean(ctx.session.remembered),
          deviceBound: Boolean(ctx.session.deviceJkt),
          stepUpFresh: linkStepUpFresh(ctx),
        },
        passcode: { set: Boolean(ctx.account.passcodeVerifier) },
        secondFactor: { enabled: secondFactorEnabled(ctx.account), totp: Boolean(ctx.account.totpEnabledAt), email: Boolean(ctx.account.emailVerifiedAt), sms: Boolean(ctx.account.phoneVerifiedAt) },
        vault: vault ? { present: true, passkeys: vault.record.slots.filter((slot) => slot.kind === 'webauthn_prf').length } : { present: false, passkeys: 0 },
        passkeyRegistered: creds.length > 0,
        setupNeedsReverify: setupNeedsReverify(ctx),
        ...rotated,
      });
    },
    'GET /v1/account/sessions': async (q, r) => {
      const ctx = await requireLinkSession(q, r); if (!ctx) return;
      const list = await store.listAccountSessions(ctx.account.id, now());
      return sendJson(r, 200, {
        sessions: list.map((s) => ({
          id: sha256('session-view:' + s.tokenHash).slice(0, 16),
          current: s.tokenHash === ctx.tokenHash,
          remembered: Boolean(s.remembered),
          deviceBound: Boolean(s.deviceJkt),
          deviceJkt: s.deviceJkt || null,
          createdAt: s.createdAt || null,
          lastSeenAt: s.lastSeenAt || null,
          expiresAt: s.expiresAt,
          absoluteExpiresAt: s.absoluteExpiresAt || null,
          passcodeOk: Boolean(s.passcodeOk),
          secondFactorOk: Boolean(s.secondFactorOk),
        })),
      });
    },
    'POST /v1/account/sessions/logout-all': async (q, r) => {
      const ctx = await requireLinkSession(q, r); if (!ctx) return;
      const body = await readSafeBody(q, r); if (!body) return;
      if (!onlyFields(body, ['keepCurrent'])) return err(r, 'unknown_field');
      if (body.keepCurrent !== undefined && typeof body.keepCurrent !== 'boolean') return err(r, 'invalid_request');
      const keepCurrent = body.keepCurrent === true;
      const nowMs = now();
      const revokedCount = await store.revokeAccountSessions(ctx.account.id, { exceptTokenHash: keepCurrent ? ctx.tokenHash : null }, nowMs);
      await revokeBridgedCharitySessions({ accountId: ctx.account.id, ...(keepCurrent && ctx.session.familyId ? { exceptFamilyId: ctx.session.familyId } : {}) }, nowMs);
      if (!keepCurrent) {
        await stopPush('account', ctx.account.id, 'logout_all');
        clearSessionCookie(q, r);
        clearSiteData(r);
      }
      return sendJson(r, 200, { signedOutAll: !keepCurrent, revokedOthers: keepCurrent, revokedCount });
    },
    'GET /v1/account/security': async (q, r) => { const ctx = await requireSession(q, r); if (!ctx) return; if (!passkeySignInViewFresh(ctx.session) && !(await requirePasskeySettingsStepUp(ctx, r))) return; sendJson(r, 200, { session: { passcodeOk: ctx.session.passcodeOk, secondFactorOk: ctx.session.secondFactorOk, expiresAt: ctx.session.expiresAt, steppedUpAt: ctx.session.steppedUpAt || null, stepUpFresh: linkStepUpFresh(ctx) }, ...(await statusView(ctx.account)) }); },
    'GET /v1/account/passcode/kdf': handleKdf,
    'POST /v1/account/passcode': handlePasscodeSet,
    'POST /v1/account/passcode/rotate': handlePasscodeRotate,
    'POST /v1/account/passcode/verify': handlePasscodeVerify,
    'POST /v1/account/2fa/totp/enroll': handleTotpEnroll,
    'POST /v1/account/2fa/totp/confirm': handleTotpConfirm,
    'POST /v1/account/2fa/email/enroll': (q, r) => handleOtpEnroll(q, r, 'email'),
    'POST /v1/account/2fa/sms/enroll': (q, r) => handleOtpEnroll(q, r, 'sms'),
    'POST /v1/account/2fa/confirm': handleOtpConfirm,
    'POST /v1/account/2fa/send': handleSend,
    'POST /v1/account/2fa/verify': handleVerify,
    'GET /v1/account/vault': handleVaultGet,
    'POST /v1/account/vault': (q, r) => handleVaultPut(q, r),
    'POST /v1/account/vault/rotate': (q, r) => handleVaultPut(q, r, { rotate: true }),
    'POST /v1/account/2fa/recovery-codes': handleRecoveryRegenerate,
    'POST /v1/account/reset/challenge': (q, r) => handleChallenge(q, r, 'reset'),
    'POST /v1/account/reset/finish': handleResetFinish,
    'POST /v1/account/session/logout': handleLogout,
    'POST /v1/account/security/webauthn/register/options': handlePasskeyRegisterOptions,
    'POST /v1/account/security/webauthn/register/verify': handlePasskeyRegisterVerify,
    'GET /v1/account/security/webauthn/credentials': handlePasskeyList,
    'POST /v1/account/security/webauthn/credentials/revoke': handlePasskeyRevoke,
    'POST /v1/account/security/webauthn/step-up/options': handlePasskeyStepUpOptions,
    'POST /v1/account/security/webauthn/step-up/verify': handlePasskeyStepUpVerify,
    'POST /v1/account/security/webauthn/signin/options': handlePasskeySignInOptions,
    'POST /v1/account/security/webauthn/signin/verify': handlePasskeySignInVerify,
    'POST /v1/account/contact/start': handleContactStart,
    'POST /v1/account/contact/reverify': handleContactReverify,
    'POST /v1/account/contact/reverify/finish': handleContactReverifyFinish,
    'POST /v1/account/contact/finish': handleContactFinish,
    'POST /v1/account/contact/attach/start': handleAttachStart,
    'POST /v1/account/contact/attach/finish': handleAttachFinish,
    'POST /v1/account/delete': handleAccountDelete,
    'POST /v1/account/reset/contact': handleContactReset,
    'POST /v1/account/wallet/link/challenge': handleLinkChallenge,
    'POST /v1/account/wallet/link/finish': handleLinkFinish,
  };
  const PATHS = new Set(Object.keys(ROUTES).map((k) => k.split(' ')[1]));

  async function handleAccount(request, response, url) {
    if (!url.pathname.startsWith('/v1/account/')) return false;
    if (!PATHS.has(url.pathname)) return false;
    const handler = ROUTES[request.method + ' ' + url.pathname];
    if (!handler) {
      const allow = Object.keys(ROUTES).filter((k) => k.endsWith(' ' + url.pathname)).map((k) => k.split(' ')[0]).join(', ');
      sendJson(response, 405, { error: 'method_not_allowed' }, { allow });
      return true;
    }
    try {
      await handler(request, response);
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      if (error instanceof sec.AccountSecurityError) { if (!response.headersSent) err(response, error.code, error.status); return true; }
      console.error('Account security request failed.');
      if (!response.headersSent) err(response, 'account_security_unavailable', 503);
    }
    return true;
  }
  handleAccount.requireFullSession = requireFullSession;
  handleAccount.consumeStepUp = consumeStepUp;
  handleAccount.requireSession = requireSession;
  handleAccount.requireRoleSession = requireRoleSession;
  // Donor bookkeeping records: same donor sign-in rules as wallet linking (2-step only when enabled).
  handleAccount.requireDonorRecordsSession = requireLinkSession;
  // Optional proof for donor gift routes: the wallet of a signed-in, unlocked account, or null.
  handleAccount.signedAccount = async (request) => {
    const candidates = [];
    if (request.headers['x-verichar-account-session']) candidates.push(extractToken(request, 'x-verichar-account-session'));
    candidates.push(extractToken(request, 'authorization'));
    const cookie = readSessionCookie(request);
    if (cookie && cookieCsrfAllowed(request)) candidates.push({ token: cookie, csrfFailed: false });
    for (const ext of candidates) {
      if (!ext || ext.csrfFailed || !ext.token) continue;
      const ctx = await loadSession(ext.token, request, { viaCookie: Boolean(ext.viaCookie) });
      if (ctx && !ctx.authError && donorLinkSessionOk(ctx) && typeof ctx.account.address === 'string' && ctx.account.address) return ctx.account.address;
    }
    return null;
  };
  // Explicit vcas_ token only (charity portal bridge); never reads cookies.
  handleAccount.loadAccountSession = async (token, request = null) => {
    if (typeof token !== 'string' || !/^vcas_[0-9a-f]{64}$/.test(token)) return null;
    const ctx = await loadSession(token, request, { viaCookie: false });
    return ctx && !ctx.authError ? ctx : null;
  };
  handleAccount.loadAccountSessionFromRequest = async (request) => {
    if (!request || !request.headers) return null;
    const candidates = [];
    if (request.headers['x-verichar-account-session']) candidates.push(extractToken(request, 'x-verichar-account-session'));
    if (request.headers.authorization) candidates.push(extractToken(request, 'authorization'));
    const cookie = readSessionCookie(request);
    if (cookie) {
      if (!cookieCsrfAllowed(request)) return { csrfFailed: true };
      candidates.push({ token: cookie, viaCookie: true, csrfFailed: false });
    }
    for (const ext of candidates) {
      if (!ext || ext.csrfFailed || !ext.token) continue;
      const ctx = await loadSession(ext.token, request, { viaCookie: Boolean(ext.viaCookie) });
      if (ctx && !ctx.authError) return { token: ext.token, ctx };
    }
    return null;
  };
  handleAccount.isAccountSessionFamilyLive = async (accountId, familyId) => {
    if (!accountId || !familyId) return false;
    return store.isAccountSessionFamilyLive(accountId, familyId, now());
  };
  handleAccount.revokeAccountSessionFamily = async (accountId, familyId) => {
    if (!accountId || !familyId) return;
    const at = now();
    let live = [];
    try { live = (await store.listAccountSessions(accountId, at)).filter((s) => s.familyId === familyId); }
    catch { console.error('Mobile push device lookup failed.'); }
    await store.revokeSessionFamily(familyId, at);
    await revokeBridgedCharitySessions({ accountId, familyId }, at);
    for (const s of live) await stopPush('session', s.tokenHash, 'logout');
  };
  handleAccount.revokeAccountSession = async (token, request = null) => {
    if (typeof token !== 'string' || !/^vcas_[0-9a-f]{64}$/.test(token)) return false;
    const ctx = await loadSession(token, request, { viaCookie: false });
    if (!ctx || ctx.authError || ctx.account.role !== 'charity') return false;
    await store.revokeSession(ctx.tokenHash, now());
    await revokeBridgedCharitySessions({ accountId: ctx.account.id, familyId: ctx.session.familyId || null });
    await stopPush('session', ctx.tokenHash, 'logout');
    return true;
  };
  handleAccount.production = production;
  return handleAccount;
}

module.exports = {
  createAccountSecurityRoutes,
  SESSION_TTL_MS,
  DEFAULT_REMEMBERED_IDLE_TTL_MS,
  DEFAULT_REMEMBERED_ABSOLUTE_TTL_MS,
  STEP_UP_TTL_MS,
};
