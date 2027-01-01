/**
 * Typed VeriChar API client. Header model matches the live backend (backend/src on main):
 *  - /v1/account/*, /v1/mobile/*:  Authorization: Bearer vcas_<64 hex>  (account session, accountSecurityApi.js)
 *  - /v1/charity/* and charity-half: Authorization: Bearer vcs_<64 hex>  (charity portal session, charityPortal.js)
 *    PLUS X-VeriChar-Account-Session: vcas_... (passcode + 2FA full session and 5-minute step-up)
 *  - vendor proof / queue / need / release-kit reads: public (the Xaman signature is the auth, UI spec 2.1)
 *  - sign-in starts (email / phone code start/finish, charity portal Xaman start/finalize, account challenge/finish): no session yet
 *  - M2: email / phone sign-in first (no Xaman), then passcode + 2-step; the Xaman account is linked later, only
 *    when a delivery / release needs a signature (POST /v1/account/wallet/link/*, client: 'mobile').
 * Every call: HTTPS to https://api.verichar.net only (no redirects, no cookies), role + route allowlist, outbound
 * hash-only / no-seed guard, and a Testnet check on any "network" field. Bodies are never logged.
 * Xaman starts send client: 'mobile' so the server builds the pinned verichar://xaman/return link (mobileReturn.js).
 */
import { assertTestnetRuntimeConfig, type RuntimeConfig } from '../config/runtimeConfig.ts';
import { assertCompanionRole, assertCompanionRoute, normalizePath, type CompanionRole } from '../security/scopeGuard.ts';
import { assertSafeOutbound, sha256Hex, type EvidenceCommitment, type buildLocationBlock } from '../security/proofHash.ts';

import type { CharityNeed, NeedInput } from '../state/charityNeeds.ts';
import type { CharityRecord, DonorRecord, RecordsPage } from '../shared/recordsCsv.ts';
import { parseVendorEarningsPage, vendorEarningsRequest, type CompletedOrdersPage, type VendorEarningsQuery } from '../shared/earningsExport.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly body: unknown;
  readonly retryAfter: number | null;
  constructor(status: number, code: string, body?: unknown, retryAfter: number | null = null) {
    super(`${status} ${code}`);
    this.name = 'ApiError';
    this.status = status; this.code = code; this.body = body; this.retryAfter = retryAfter;
  }
  get isStepUpRequired(): boolean { return this.status === 403 && this.code === 'step_up_required'; }
}
export interface StepUpGrant { action: 'vault_open' | 'delivery_confirm' | 'proof_submit' | 'release_handoff'; resourceId?: string }
export class NetworkRefusedError extends Error {
  constructor(seen: unknown) { super(`Server reported network "${String(seen)}"; this app is Testnet-only.`); this.name = 'NetworkRefusedError'; }
}

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string; redirect: 'error'; credentials: 'omit'; signal?: AbortSignal }) => Promise<{ status: number; text(): Promise<string>; headers?: { get(name: string): string | null } }>;
export type LocationBlock = ReturnType<typeof buildLocationBlock>;
export interface XamanLinks { signUrl: string; qrUrl?: string; websocketUrl?: string }
export interface StartedSignature { requestId: string; requestSecret: string; xaman: XamanLinks | null; expiresAt: string }

export interface ClientOptions {
  config: RuntimeConfig;
  fetchImpl?: FetchLike;
  /** Account session (vcas_...), passcode + 2FA. */
  getAccountToken: () => string | null;
  /** Called when the server rotates the account session token on privilege upgrade. */
  onAccountTokenRotated?: (session: { token: string; expiresAt?: string }) => void | Promise<void>;
  /** Saved wallet re-verifications, used only to recover a lost response before unlocking. */
  getPendingWalletReverifications?: () => Promise<Array<{ challengeId: string; requestSecret: string; accountId?: string }>>;
  /** Saved contact re-verification, used only to recover a lost response after the app restarts. */
  pendingContactReverification?: {
    save: (rec: { challengeId: string; code: string; previousHash: string; at: number }) => Promise<void>;
    load: () => Promise<{ challengeId: string; code: string; previousHash: string; at: number } | null>;
    clear: (challengeId?: string) => Promise<void>;
  };
  getAccountGeneration?: () => number;
  /** Companion only: sign a DPoP-style device proof (X-VeriChar-Device-Proof) with this phone's P-256 key. */
  signDeviceProof?: (input: { method: string; path: string; apiOrigin?: string; accessToken?: string }) => Promise<string>;
  onAccountSessionChecked?: (token: string, expiresAt: string) => void | Promise<void>;
  /** Charity portal session (vcs_...), Xaman wallet sign-in by EIN. Charity only. */
  getPortalToken: () => string | null;
  /** The chosen role; every route is checked against it. */
  getRole: () => CompanionRole | null;
  /** Companion: use the full VeriChar account session on charity routes supported by the account-session bridge. */
  charityAccountFallback?: boolean;
  /** Which pinned app return link Xaman starts ask for. Default 'mobile' (verichar://); 'veripro-mobile' (veripro://) for the VeriPro app. */
  xamanClient?: 'mobile' | 'veripro-mobile';
  timeoutMs?: number;
}

const ACCOUNT = /^vcas_[0-9a-f]{64}$/;
const CREDENTIAL_ROTATION_PATHS = new Set([
  '/v1/account/passcode', '/v1/account/passcode/verify', '/v1/account/2fa/totp/confirm',
  '/v1/account/2fa/confirm', '/v1/account/2fa/verify',
  '/v1/account/security/webauthn/register/verify', '/v1/account/security/webauthn/step-up/verify',
]);
const PORTAL = /^vcs_[0-9a-f]{64}$/;
type Auth = 'none' | 'account' | 'portal' | 'portal+account' | 'account-session';

export function authFor(method: string, path: string): Auth {
  if (method === 'POST' && (path === '/v1/account/contact/start' || path === '/v1/account/contact/finish' || path === '/v1/account/signin/challenge' || path === '/v1/account/signin/finish' || path === '/v1/account/security/webauthn/signin/options' || path === '/v1/account/security/webauthn/signin/verify' || path === '/v1/charity/xaman/start' || path === '/v1/charity/xaman/finalize')) return 'none';
  if (path.startsWith('/v1/account/') || path.startsWith('/v1/mobile/')) return 'account';
  if (/^\/v1\/charity\/deliveries\/[^/]+\/decision$/.test(path) || /^\/v1\/charity\/deliveries\/signatures\//.test(path) || /\/charity-half$/.test(path)) return 'portal+account';
  if (path.startsWith('/v1/charity/')) return 'portal';
  if (method === 'GET' && (path === '/v1/donor/gifts/records' || path === '/v1/donor/gifts/records.csv')) return 'account';
  if (path.startsWith('/v1/vendor/')) return 'account-session';
  // Vendor proof start: the API spends one fresh step-up per proof (single use), from the vendor's
  // account session in X-VeriChar-Account-Session. The Xaman signature finish stays public.
  if (method === 'POST' && /^\/v1\/deliveries\/escrows\/[^/]+\/proofs$/.test(path)) return 'account-session';
  return 'none'; // public delivery / custody reads, vendor signature finish (signed in Xaman)
}

function isAccountBridgeRoute(method: string, path: string): boolean {
  const id = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
  const rules: [string, string][] = [
    ['GET', '/v1/charity/session'],
    ['GET', '/v1/charity/portal-config'],
    ['GET', '/v1/charity/needs'], ['POST', '/v1/charity/needs'],
    ['POST', '/v1/charity/needs/' + id + '(/withdraw|/publish|/release-claim)?'],
    ['GET', '/v1/charity/deliveries'],
    ['GET', '/v1/charity/records'],
    ['POST', '/v1/charity/deliveries/' + id + '/decision'],
    ['POST', '/v1/charity/deliveries/signatures/' + id + '/finish'],
    ['GET', '/v1/charity/delivery-notifications'],
    ['POST', '/v1/charity/delivery-notifications/' + id + '/seen'],
    ['POST', '/v1/custody/release-kits/[0-9A-Fa-f]{78}/charity-half'],
  ];
  return rules.some(([m, pattern]) => m === method && new RegExp('^' + pattern + '$', 'i').test(path));
}

type ReverifyChallenge = { challengeId: string; method: 'email' | 'sms'; sentTo: string; expiresAt: string };
let pendingReverify: { key: string; until: number; result: Promise<ReverifyChallenge> } | null = null;

export function createApiClient(opts: ClientOptions) {
  assertTestnetRuntimeConfig(opts.config);
  const xc = opts.xamanClient === 'veripro-mobile' ? 'veripro-mobile' : 'mobile';
  const base = opts.config.apiBaseUrl;
  const fetchImpl: FetchLike = opts.fetchImpl ?? ((url, init) => fetch(url, init as RequestInit) as unknown as ReturnType<FetchLike>);
  if (!base.startsWith('https://') && !(opts.config.variant === 'development' && base.startsWith('http://'))) throw new Error('https_required');

  async function sendCall<T>(method: string, rawPath: string, body?: unknown, query?: Record<string, string>, optionalAccount = false): Promise<T> {
    const path = normalizePath(rawPath);
    assertCompanionRoute(opts.getRole(), method, path);
    assertSafeOutbound(method, path, body);
    const headers: Record<string, string> = { accept: 'application/json', 'x-verichar-client': 'companion/0.1' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const auth = authFor(method, path);
    // Wallet re-verification names the current session so the server binds the challenge to it
    // and revokes only that session after a successful signature.
    const walletReverify = method === 'POST' && (
      (path === '/v1/account/signin/challenge' && !!body && (body as { reverify?: unknown }).reverify === true)
      || (path === '/v1/account/signin/finish' && optionalAccount));
    if (walletReverify) {
      const t = opts.getAccountToken();
      if (t && ACCOUNT.test(t)) headers.authorization = 'Bearer ' + t;
    } else if (optionalAccount) {
      const t = opts.getAccountToken();
      if (t && ACCOUNT.test(t)) headers['x-verichar-account-session'] = t;
    }
    if (auth === 'account' || auth === 'portal+account' || auth === 'account-session') {
      const t = opts.getAccountToken();
      if (!t || !ACCOUNT.test(t)) throw new ApiError(401, 'account_session_required');
      if (auth === 'account') headers.authorization = 'Bearer ' + t; else headers['x-verichar-account-session'] = t;
    }
    if (auth === 'portal' || auth === 'portal+account') {
      const t = opts.getPortalToken();
      if (opts.charityAccountFallback && opts.getRole() === 'charity' && isAccountBridgeRoute(method, path)) {
        // The companion uses the signed-in VeriChar account; a leftover portal session never selects another charity.
        const a = opts.getAccountToken();
        if (!a || !ACCOUNT.test(a)) throw new ApiError(401, 'account_session_required');
        headers['x-verichar-account-session'] = a;
      } else if (t && PORTAL.test(t)) {
        headers.authorization = 'Bearer ' + t;
      } else if (!t && opts.charityAccountFallback && opts.getRole() === 'charity' && isAccountBridgeRoute(method, path)) {
        const a = opts.getAccountToken();
        if (!a || !ACCOUNT.test(a)) throw new ApiError(401, 'account_session_required');
        headers['x-verichar-account-session'] = a;
      } else {
        throw new ApiError(401, 'portal_session_required');
      }
    }
    if (opts.signDeviceProof) {
      const accountToken = (headers.authorization?.startsWith('Bearer vcas_') ? headers.authorization.slice('Bearer '.length) : null)
        ?? (headers['x-verichar-account-session'] && ACCOUNT.test(headers['x-verichar-account-session']) ? headers['x-verichar-account-session'] : null);
      const isSignInFinish = method === 'POST' && (path === '/v1/account/signin/finish' || path === '/v1/account/contact/finish' || path === '/v1/account/reset/finish' || path === '/v1/account/security/webauthn/signin/verify');
      if (accountToken || isSignInFinish) {
        headers['x-verichar-device-proof'] = await opts.signDeviceProof({ method, path, apiOrigin: base, accessToken: accountToken ?? undefined });
      }
    }
    const qs = query ? '?' + new URLSearchParams(query).toString() : '';
    const ctl = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
    const timer = ctl ? setTimeout(() => ctl.abort(), opts.timeoutMs ?? 15_000) : undefined;
    let res: Awaited<ReturnType<FetchLike>>;
    try {
      res = await fetchImpl(base + path + qs, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error', credentials: 'omit', signal: ctl?.signal });
    } finally { if (timer) clearTimeout(timer); }
    const text = await res.text();
    let json: unknown = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    if (json && typeof json === 'object' && 'network' in json && (json as { network: unknown }).network !== 'testnet') throw new NetworkRefusedError((json as { network: unknown }).network);
    if (res.status < 200 || res.status >= 300) {
      // A credential write can fail after the server has rotated the session. Keep the replacement
      // only while the session that sent this request is still the current one.
      if (method === 'POST' && CREDENTIAL_ROTATION_PATHS.has(path) && opts.onAccountTokenRotated && json && typeof json === 'object') {
        const body = json as { sessionToken?: unknown; sessionExpiresAt?: unknown };
        const previous = headers.authorization?.startsWith('Bearer ') ? headers.authorization.slice(7) : headers['x-verichar-account-session'];
        if (typeof body.sessionToken === 'string' && ACCOUNT.test(body.sessionToken) && previous && opts.getAccountToken() === previous) {
          const exp = body.sessionExpiresAt;
          if (trackingEnabled) {
            rotations.set(previous, { token: body.sessionToken, expiresAt: typeof exp === 'string' ? exp : undefined });
            if (rotations.size > 20) rotations.delete(rotations.keys().next().value!);
          }
          await opts.onAccountTokenRotated({ token: body.sessionToken, expiresAt: typeof exp === 'string' ? exp : undefined });
        }
      }
      const code = json && typeof json === 'object' && typeof (json as { error?: unknown }).error === 'string' ? (json as { error: string }).error : 'http_error';
      const ra = Number(res.headers?.get('retry-after'));
      throw new ApiError(res.status, code, json, Number.isFinite(ra) && ra > 0 ? ra : null);
    }
    if (opts.onAccountTokenRotated && path.startsWith('/v1/account/') && json && typeof json === 'object') {
      const rotated = (json as { sessionToken?: unknown; sessionExpiresAt?: unknown }).sessionToken;
      if (typeof rotated === 'string' && ACCOUNT.test(rotated)) {
        const exp = (json as { sessionExpiresAt?: unknown }).sessionExpiresAt;
        const previous = headers.authorization?.startsWith('Bearer ') ? headers.authorization.slice(7) : headers['x-verichar-account-session'];
        if (previous && trackingEnabled) {
          rotations.set(previous, { token: rotated, expiresAt: typeof exp === 'string' ? exp : undefined });
          if (rotations.size > 20) rotations.delete(rotations.keys().next().value!);
        }
        await opts.onAccountTokenRotated({ token: rotated, expiresAt: typeof exp === 'string' ? exp : undefined });
      }
    }
    if (opts.onAccountSessionChecked && method === 'GET' && path === '/v1/account/session'
        && headers.authorization && json && typeof json === 'object' && !('sessionToken' in json)) {
      const exp = (json as { session?: { expiresAt?: unknown } }).session?.expiresAt;
      if (typeof exp === 'string' && Number.isFinite(Date.parse(exp))) {
        await opts.onAccountSessionChecked(headers.authorization.slice('Bearer '.length), exp);
      }
    }
    return json as T;
  }
  type Verification = {
    path: string;
    body: Record<string, string>;
    previous: string;
    generation: number | undefined;
    at: number;
    result?: Record<string, unknown>;
    deliver?: boolean;
    accountId?: string;
  };
  const trackingEnabled = Boolean(opts.getPendingWalletReverifications);
  const verifications = new Map<string, Verification>();
  const finishing = new Map<string, Promise<unknown>>();
  const rotations = new Map<string, { token: string; expiresAt?: string }>();
  let recovering: Promise<boolean> | null = null;
  const WALLET_FINISH = '/v1/account/signin/finish';
  const CONTACT_FINISH = '/v1/account/contact/reverify/finish';
  const REFRESH = '/v1/account/session/refresh';

  const sameGeneration = (v: Verification) => v.generation === opts.getAccountGeneration?.();
  const latest = (token: string): { token: string; expiresAt?: string } => {
    let out: { token: string; expiresAt?: string } = { token };
    for (let i = 0; i < 20 && rotations.has(out.token); i++) out = rotations.get(out.token)!;
    return out;
  };
  const activeVerification = (key: string): Verification | undefined => {
    const v = verifications.get(key);
    if (!v) return undefined;
    if (!sameGeneration(v) || Date.now() - v.at >= 120_000) {
      verifications.delete(key);
      return undefined;
    }
    return v;
  };

  async function trackedFinish<T>(key: string, v: Verification, recover: boolean): Promise<T> {
    for (const k of [...verifications.keys()]) activeVerification(k);
    verifications.set(key, v);
    const promise = (async () => {
      try {
        const out = await sendCall<T>('POST', v.path, v.body, undefined, v.path === WALLET_FINISH);
        const r = out as Record<string, unknown> | null;
        if (r && typeof r.token === 'string' && ACCOUNT.test(r.token) && typeof r.expiresAt === 'string') {
          const account = r.account as { id?: string } | undefined;
          if (v.accountId && account?.id !== v.accountId) {
            verifications.delete(key);
          } else {
            v.result = r;
            v.deliver = recover && v.path === WALLET_FINISH;
            v.at = Date.now();
            // The saved contact record remains until sessions.set has durably saved the replacement.
          }
        } else if (!recover) {
          verifications.delete(key);
          if (v.path === CONTACT_FINISH && v.body.challengeId) {
            await opts.pendingContactReverification?.clear(v.body.challengeId).catch(() => undefined);
          }
        }
        return out;
      } catch (e) {
        const transient = e instanceof ApiError ? e.status >= 500 : !(e instanceof NetworkRefusedError);
        if (!transient) {
          if (!recover) verifications.delete(key);
          // Network failures and server errors keep the record, so a lost response can still be recovered.
          if (v.path === CONTACT_FINISH && v.body.challengeId) {
            await opts.pendingContactReverification?.clear(v.body.challengeId).catch(() => undefined);
          }
        }
        throw e;
      }
    })();
    finishing.set(key, promise);
    try { return await promise; }
    finally { if (finishing.get(key) === promise) finishing.delete(key); }
  }

  async function call<T>(method: string, rawPath: string, body?: unknown, query?: Record<string, string>, optionalAccount = false): Promise<T> {
    if (!trackingEnabled || method !== 'POST') return sendCall<T>(method, rawPath, body, query, optionalAccount);
    const path = normalizePath(rawPath);
    if (path === '/v1/account/session/logout') {
      verifications.clear();
      rotations.clear();
      await opts.pendingContactReverification?.clear().catch(() => undefined);
    }
    const isVerification = (path === WALLET_FINISH && optionalAccount) || path === CONTACT_FINISH;
    const previous = opts.getAccountToken();
    const b = body as Record<string, string> | undefined;
    if (!isVerification || !previous || !b || typeof b.challengeId !== 'string') {
      return sendCall<T>(method, rawPath, body, query, optionalAccount);
    }
    const key = path + ':' + b.challengeId;
    if (recovering) await recovering.catch(() => false);
    const saved = activeVerification(key);
    if (saved?.deliver && saved.result) {
      const nowToken = opts.getAccountToken();
      const current = latest(String(saved.result.token));
      if (nowToken && nowToken === current.token) {
        verifications.delete(key);
        return {
          ...saved.result,
          token: current.token,
          ...(current.token !== saved.result.token && current.expiresAt ? { expiresAt: current.expiresAt } : {}),
        } as T;
      }
    }
    const inflight = finishing.get(key);
    if (inflight) return await inflight as T;
    const started: Verification = {
      path, body: { ...b }, previous: opts.getAccountToken() ?? previous,
      generation: opts.getAccountGeneration?.(), at: Date.now(),
    };
    if (path === CONTACT_FINISH && typeof b.code === 'string') {
      // Saved before sending, so a lost response can still be recovered after the app restarts.
      try {
        const previousHash = await sha256Hex(new TextEncoder().encode(started.previous));
        await opts.pendingContactReverification?.save({ challengeId: b.challengeId, code: b.code, previousHash, at: started.at });
        // The account may have changed while the token was being hashed or saved.
        if (b.challengeId && (!sameGeneration(started) || opts.getAccountToken() !== started.previous)) {
          await opts.pendingContactReverification?.clear(b.challengeId);
        }
      } catch { /* The in-memory verification still allows recovery in this run. */ }
    }
    return trackedFinish<T>(key, started, false);
  }

  async function adoptVerification(previous: string, v: Verification): Promise<boolean> {
    if (!opts.onAccountTokenRotated || !v.result || !sameGeneration(v) || opts.getAccountToken() !== previous || v.previous !== previous) return false;
    const account = v.result.account as { id?: string } | undefined;
    if (v.accountId && account?.id !== v.accountId) return false;
    await opts.onAccountTokenRotated({ token: String(v.result.token), expiresAt: String(v.result.expiresAt) });
    const adopted = opts.getAccountToken() === v.result.token;
    if (adopted && v.path === CONTACT_FINISH) await opts.pendingContactReverification?.clear(v.body.challengeId).catch(() => undefined);
    return adopted;
  }

  async function recoverRefresh(previous: string): Promise<boolean> {
    if (!opts.onAccountTokenRotated || !previous) return false;
    await Promise.allSettled([...finishing.values()]);
    const current = opts.getAccountToken();
    if (!current) return false;
    if (current !== previous) return true;

    for (const key of [...verifications.keys()].reverse()) {
      const v = activeVerification(key);
      if (v?.result && await adoptVerification(previous, v)) return true;
    }

    const candidates: Verification[] = [];
    for (const key of [...verifications.keys()].reverse()) {
      const v = activeVerification(key);
      if (v && !v.result && v.previous === previous) candidates.push(v);
    }
    try {
      const saved = await opts.getPendingWalletReverifications?.() ?? [];
      for (const item of saved) {
        if (!item.challengeId || !item.requestSecret) continue;
        if (candidates.some((v) => v.path === WALLET_FINISH && v.body.challengeId === item.challengeId)) continue;
        candidates.push({
          path: WALLET_FINISH,
          body: { challengeId: item.challengeId, requestSecret: item.requestSecret },
          previous, generation: opts.getAccountGeneration?.(), at: Date.now(),
          ...(item.accountId ? { accountId: item.accountId } : {}),
        });
      }
    } catch { /* Try the verification already held in memory. */ }
    try {
      const saved = await opts.pendingContactReverification?.load() ?? null;
      if (saved && (saved.previousHash !== await sha256Hex(new TextEncoder().encode(previous)) || Date.now() - saved.at >= 120_000 || saved.at > Date.now())) {
        await opts.pendingContactReverification?.clear(saved.challengeId).catch(() => undefined);
      } else if (saved && !candidates.some((v) => v.path === CONTACT_FINISH && v.body.challengeId === saved.challengeId)
          && ![...verifications.values()].some((v) => v.path === CONTACT_FINISH && v.body.challengeId === saved.challengeId && v.result)) {
        candidates.push({
          path: CONTACT_FINISH,
          body: { challengeId: saved.challengeId, code: saved.code },
          previous, generation: opts.getAccountGeneration?.(), at: saved.at,
        });
      }
    } catch { /* Try the verifications already held in memory. */ }

    for (const v of candidates) {
      if (opts.getAccountToken() !== previous) {
        return Boolean(opts.getAccountToken()) && sameGeneration(v);
      }
      if (!sameGeneration(v)) return false;
      const key = v.path + ':' + v.body.challengeId;
      try {
        await trackedFinish(key, v, true);
      } catch { continue; }
      if (await adoptVerification(previous, v)) return true;
      const after = opts.getAccountToken();
      if (after && after !== previous && sameGeneration(v)) return true;
    }
    return false;
  }

  /** Finish routes answer 202 while Xaman is still waiting. */
  async function finish<T>(path: string, body: Record<string, string>, walletReverify = false): Promise<{ pending: true; payloadResolved?: boolean } | ({ pending: false } & T)> {
    const out = await call<Record<string, unknown>>('POST', path, body, undefined, walletReverify);
    const state = out && typeof out.state === 'string' ? out.state : '';
    if (state === 'declined') throw new ApiError(409, 'signature_declined', out);
    if (state === 'expired') throw new ApiError(410, 'signature_expired', out);
    if (out && (state === 'pending' || out.status === 'pending' || state === 'waiting_for_signature' || state === 'waiting_for_ledger') && !('token' in out) && !('session' in out) && !('proof' in out) && !('decision' in out)) {
      const resolved = state === 'waiting_for_ledger' ? true : (typeof out.payloadResolved === 'boolean' ? out.payloadResolved : undefined);
      return { pending: true, ...(resolved !== undefined ? { payloadResolved: resolved } : {}) };
    }
    return { pending: false, ...(out as T) };
  }

  return {
    // ---------- charity portal sign-in (Xaman, by EIN)
    charityXamanStart: (ein: string) => call<{ requestId: string; requestSecret: string; signUrl: string; qrUrl?: string; expiresAt: string }>('POST', '/v1/charity/xaman/start', { ein, client: 'mobile' }),
    charityXamanFinalize: (requestId: string, requestSecret: string) => finish<{ session: { token: string; expiresAt: string; address: string; network: string; authMethod: string } }>('/v1/charity/xaman/finalize', { requestId, requestSecret }),
    charityLogout: () => call<unknown>('POST', '/v1/charity/session/logout'),

    // ---------- account session, M2: email or phone code first (no Xaman), then passcode + 2-step
    contactStart: async (role: CompanionRole, contact: ContactInput) => {
      assertCompanionRole(role);
      return call<{ challengeId: string; method: 'email' | 'sms'; sentTo: string; expiresAt: string }>('POST', '/v1/account/contact/start', contact.method === 'email' ? { role, method: 'email', email: contact.email, client: 'mobile' } : { role, method: 'sms', phone: contact.phone, client: 'mobile' });
    },
    // Sends the existing sign-in code to this account's stored sign-in contact.
    // The sign-in screen unmounts when the user leaves to read the code, so reuse the still-valid code on return.
    contactReverify: async (accountId?: string, force = false): Promise<ReverifyChallenge> => {
      const role = opts.getRole();
      const key = role + ':' + (accountId || '');
      const current = pendingReverify;
      if (!force && accountId && current && current.key === key && current.until > Date.now()) return current.result;
      const accountToken = opts.getAccountToken();
      const generation = opts.getAccountGeneration?.();
      const sameAccount = () => generation === opts.getAccountGeneration?.() && opts.getRole() === role
        && Boolean(opts.getAccountToken())
        && (opts.getAccountGeneration ? true : opts.getAccountToken() === accountToken);
      const result = call<ReverifyChallenge>('POST', '/v1/account/contact/reverify', { client: 'mobile' }).catch(async (e) => {
        // Wallet-only accounts renew their sign-in with the wallet on their own session.
        if (e instanceof ApiError && e.code === 'contact_unavailable' && !(e.body as { wallet?: unknown } | null)?.wallet) {
          try {
            let sec: SecurityStatus;
            try { sec = await call<SecurityStatus>('GET', '/v1/account/session'); }
            catch (readError) {
              if (readError instanceof ApiError || !sameAccount()) throw readError;
              sec = await call<SecurityStatus>('GET', '/v1/account/session');
            }
            const a = sec?.account;
            if (sameAccount() && a && typeof a.id === 'string' && (!accountId || a.id === accountId)
                && typeof a.address === 'string' && a.address) {
              throw new ApiError(e.status, e.code, { ...(e.body as Record<string, unknown>), wallet: { id: a.id, role: a.role, address: a.address } }, e.retryAfter);
            }
          } catch (next) {
            if (next instanceof ApiError && next.code === 'contact_unavailable') throw next;
          }
        }
        throw e;
      });
      const entry = { key, until: Date.now() + 9 * 60_000, result };
      pendingReverify = accountId ? entry : null;
      try { return await result; }
      catch (e) { if (pendingReverify === entry) pendingReverify = null; throw e; }
    },
    contactReverifyFinish: async (challengeId: string, code: string): Promise<{ token: string; expiresAt: string } & SecurityStatus> => {
      try {
        let r: { token: string; expiresAt: string } & SecurityStatus;
        try {
          for (let attempt = 0; ; attempt++) {
            try {
              r = await call<{ token: string; expiresAt: string } & SecurityStatus>('POST', '/v1/account/contact/reverify/finish', { challengeId, code });
              break;
            } catch (e) {
              const transient = e instanceof ApiError ? e.status >= 500 : !(e instanceof NetworkRefusedError);
              if (!transient || attempt >= 2) throw e;
              await new Promise((resolve) => setTimeout(resolve, (attempt + 1) * 300));
            }
          }
        } catch (e) {
          // The previous session ended while the code was being read. The unused code still signs in.
          if (!(e instanceof ApiError) || e.status !== 401) throw e;
          r = await call<{ token: string; expiresAt: string } & SecurityStatus>('POST', '/v1/account/contact/finish', { challengeId, code });
          if (challengeId && r && typeof r.token === 'string' && ACCOUNT.test(r.token) && typeof r.expiresAt === 'string') {
            await opts.pendingContactReverification?.clear(challengeId).catch(() => undefined);
          }
        }
        pendingReverify = null;
        return r;
      } catch (e) {
        if (e instanceof ApiError && (e.status === 410 || e.code === 'too_many_attempts')) pendingReverify = null;
        throw e;
      }
    },
    contactFinish: async (challengeId: string, code: string) => {
      const r = await call<{ token: string; expiresAt: string } & SecurityStatus>('POST', '/v1/account/contact/finish', { challengeId, code });
      pendingReverify = null;
      return r;
    },
    setPasscode: (authVerifier: string, kdf: NewKdf, currentAuthVerifier?: string) => call<SecurityStatus>('POST', '/v1/account/passcode', currentAuthVerifier ? { authVerifier, kdf, currentAuthVerifier } : { authVerifier, kdf }),
    // Change the passcode together with the vault re-wrapped under it (required once a vault exists).
    rotatePasscode: (body: { currentAuthVerifier: string; authVerifier: string; kdf: unknown; record: unknown; expectedVersion: number }) => call<{ passcodeRotated: true; vaultVersion: number }>('POST', '/v1/account/passcode/rotate', body),
    enrollTotp: () => call<{ secret: string; otpauthUri: string; digits: number; period: number }>('POST', '/v1/account/2fa/totp/enroll', {}),
    confirmTotp: (code: string) => call<{ enabled: 'totp'; recoveryCodes?: string[] }>('POST', '/v1/account/2fa/totp/confirm', { code }),
    enrollCode: (contact: ContactInput) => call<{ challengeId: string; sentTo: string }>('POST', contact.method === 'email' ? '/v1/account/2fa/email/enroll' : '/v1/account/2fa/sms/enroll', contact.method === 'email' ? { email: contact.email } : { phone: contact.phone }),
    confirmCode: (challengeId: string, code: string) => call<{ enabled: string; recoveryCodes?: string[] }>('POST', '/v1/account/2fa/confirm', { challengeId, code }),
    // Deferred link: only when a delivery / release needs a signature. Full + fresh session; pinned return link.
    linkChallenge: (address: string) => call<{ challengeId: string; requestSecret: string; xaman?: XamanLinks; expiresAt: string }>('POST', '/v1/account/wallet/link/challenge', { address, via: 'xaman', client: xc }),
    linkFinish: (challengeId: string, requestSecret: string) => finish<{ linked: true } & SecurityStatus>('/v1/account/wallet/link/finish', { challengeId, requestSecret }),
    // Donor: link the wallet from Xaman alone, so no address is typed. The server links the wallet that signs.
    linkChallengeDiscover: () => call<{ challengeId: string; requestSecret: string; xaman?: XamanLinks; expiresAt: string }>('POST', '/v1/account/wallet/link/challenge', { via: 'xaman', client: xc }),

    // ---------- account session (wallet challenge in Xaman, then passcode + 2FA): accounts that already sign in with Xaman
    signInChallenge: async (role: CompanionRole, address: string) => { assertCompanionRole(role); return call<{ challengeId: string; requestSecret: string; xaman?: XamanLinks; expiresAt: string }>('POST', '/v1/account/signin/challenge', { role, address, via: 'xaman', client: xc }); },
    walletReverifyChallenge: async (): Promise<{ challengeId: string; requestSecret: string; xaman?: XamanLinks; expiresAt: string }> =>
      call('POST', '/v1/account/signin/challenge', { reverify: true, via: 'xaman', client: xc }),
    signInFinish: (challengeId: string, requestSecret: string, walletReverify = false) => finish<{ token: string; expiresAt: string }>('/v1/account/signin/finish', { challengeId, requestSecret }, walletReverify),
    logout: () => { pendingReverify = null; return call<{ signedOut: true }>('POST', '/v1/account/session/logout'); },
    getSecurity: () => call<{ session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; steppedUpAt: string | null; stepUpFresh: boolean } } & SecurityStatus>('GET', '/v1/account/security'),
    getSession: () => call<{ signedIn: true; passkeyRegistered: boolean; session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; stepUpFresh: boolean } } & SecurityStatus>('GET', '/v1/account/session'),
    refreshSession: async () => {
      if (!trackingEnabled) return call<{ signedIn: true; passkeyRegistered: boolean; session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; stepUpFresh: boolean } } & SecurityStatus>('POST', REFRESH, {});
      if (recovering) await recovering.catch(() => false);
      await Promise.allSettled([...finishing.values()]);
      const before = opts.getAccountToken();
      if (before) {
        for (const key of [...verifications.keys()].reverse()) {
          const v = activeVerification(key);
          if (v?.result && await adoptVerification(before, v)) {
            // The replacement is new. Read it without rotating it before its caller saves the same response.
            return await call<{ signedIn: true; passkeyRegistered: boolean; session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; stepUpFresh: boolean } } & SecurityStatus>('GET', '/v1/account/session');
          }
        }
      }
      const previous = opts.getAccountToken();
      const generation = opts.getAccountGeneration?.();
      try {
        return await call<{ signedIn: true; passkeyRegistered: boolean; session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; stepUpFresh: boolean } } & SecurityStatus>('POST', REFRESH, {});
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 401 || e.code !== 'account_session_required' || !previous) throw e;
        if (generation !== opts.getAccountGeneration?.() || !opts.getAccountToken()) throw e;
        if (!recovering) recovering = recoverRefresh(previous).finally(() => { recovering = null; });
        const recovered = await recovering;
        if (!recovered || generation !== opts.getAccountGeneration?.() || !opts.getAccountToken()) throw e;
        return await call<{ signedIn: true; passkeyRegistered: boolean; session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; stepUpFresh: boolean } } & SecurityStatus>('GET', '/v1/account/session');
      }
    },
    listSessions: () => call<{ sessions: { id: string; current: boolean; remembered: boolean; deviceBound: boolean; deviceJkt: string | null; createdAt: string | null; lastSeenAt: string | null; expiresAt: string; absoluteExpiresAt: string | null; passcodeOk: boolean; secondFactorOk: boolean }[] }>('GET', '/v1/account/sessions'),
    logoutAllSessions: (keepCurrent = false) => call<{ signedOutAll: boolean; revokedOthers: boolean; revokedCount: number }>('POST', '/v1/account/sessions/logout-all', { keepCurrent }),
    getKdf: () => call<{ kdf: { salt: string; iterations: number } }>('GET', '/v1/account/passcode/kdf'),
    passkeyStepUpOptions: (grant?: StepUpGrant) => call<{ challengeId: string; publicKey: { challenge: string; rpId: string; timeout?: number; allowCredentials?: { type: 'public-key'; id: string; transports?: string[] }[] } }>('POST', '/v1/account/security/webauthn/step-up/options', grant ? { grant } : {}),
    passkeyStepUpVerify: (challengeId: string, credential: Record<string, unknown>, includeVault = false, grant?: StepUpGrant) => call<{ steppedUp: boolean; vault?: import('../crypto/shared/keyVault.js').VaultRecord; vaultVersion?: number }>('POST', '/v1/account/security/webauthn/step-up/verify', { challengeId, credential, ...(includeVault ? { includeVault: true } : {}), ...(grant ? { grant } : {}) }),
    passkeySignInOptions: () => call<{ challengeId: string; publicKey: { challenge: string; rpId: string; timeout?: number; userVerification?: string } }>('POST', '/v1/account/security/webauthn/signin/options', {}),
    passkeySignInVerify: async (challengeId: string, credential: Record<string, unknown>) => {
      const r = await call<{ signedIn: true; method: 'passkey'; token: string; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; session: { passcodeOk: boolean; secondFactorOk: boolean; expiresAt: string; absoluteExpiresAt?: string | null; remembered?: boolean; deviceBound?: boolean; stepUpFresh: boolean } } & SecurityStatus>('POST', '/v1/account/security/webauthn/signin/verify', { challengeId, credential });
      pendingReverify = null;
      return r;
    },
    passkeyRegisterOptions: () => call<{ challengeId: string; publicKey: { challenge: string; rp: { id: string; name: string }; user: { id: string; name: string; displayName: string }; pubKeyCredParams: { type: 'public-key'; alg: number }[]; timeout?: number; attestation?: 'none'; authenticatorSelection?: { userVerification?: string; residentKey?: string }; excludeCredentials?: { type: 'public-key'; id: string; transports?: string[] }[] } }>('POST', '/v1/account/security/webauthn/register/options', {}),
    passkeyRegisterVerify: (challengeId: string, credential: Record<string, unknown>) => call<{ credential: unknown }>('POST', '/v1/account/security/webauthn/register/verify', { challengeId, credential }),
    saveVault: (record: unknown, expectedVersion: number | null) => call<{ vaultVersion: number; keyVersion: number }>('POST', '/v1/account/vault', expectedVersion === null ? { record } : { record, expectedVersion }),
    getVault: (grant?: StepUpGrant) => call<{ vault: import('../crypto/shared/keyVault.js').VaultRecord; vaultVersion: number }>('GET', grant ? '/v1/account/vault?action=' + encodeURIComponent(grant.action) + (grant.resourceId ? '&resourceId=' + encodeURIComponent(grant.resourceId) : '') : '/v1/account/vault'),
    getVaultMetadata: () => call<{ vault: import('../crypto/shared/keyVault.js').VaultRecord; vaultVersion: number }>('GET', '/v1/account/vault?metadata=1'),
    verifyPasscode: (authVerifier: string, grant?: StepUpGrant) => call<{ passcodeOk: boolean; secondFactorRequired: boolean; steppedUp: boolean }>('POST', '/v1/account/passcode/verify', { authVerifier, ...(grant ? { grant } : {}) }),
    sendSecondFactor: (method: 'email' | 'sms') => call<{ challengeId: string; sentTo: string }>('POST', '/v1/account/2fa/send', { method }),
    // M4: self-service deletion. Full session + the current passcode's one-way verifier (never the passcode).
    deleteAccount: (authVerifier: string) => call<{ ok: true; deleted: true }>('POST', '/v1/account/delete', { confirm: 'DELETE', authVerifier }),
    verifySecondFactor: (method: 'totp' | 'email' | 'sms' | 'recovery', code: string, challengeId?: string, grant?: StepUpGrant) => call<{ secondFactorOk?: boolean }>('POST', '/v1/account/2fa/verify', { method, code, ...(challengeId ? { challengeId } : {}), ...(grant ? { grant } : {}) }),

    // ---------- charity itemized needs (charityPortalApi.js)
    getCharityProfile: () => call<{ charity: { id: string; status: string; organizationName: string; einMasked: string; canListNeeds: boolean; canPublish: boolean; postalCode?: string } }>('GET', '/v1/charity/session'),
    listCharityNeeds: () => call<{ network: string; needs: CharityNeed[]; publicDirectory: boolean }>('GET', '/v1/charity/needs'),
    createCharityNeed: (body: NeedInput, draft = false) => call<{ need: CharityNeed }>('POST', '/v1/charity/needs', draft ? { ...body, draft: true } : body),
    updateCharityNeed: (id: string, body: NeedInput) => call<{ need: CharityNeed }>('POST', '/v1/charity/needs/' + encodeURIComponent(id), body),
    releaseCharityClaim: (id: string) => call<{ need: CharityNeed }>('POST', '/v1/charity/needs/' + encodeURIComponent(id) + '/release-claim'),
    publishCharityNeed: (id: string) => call<{ need: CharityNeed }>('POST', '/v1/charity/needs/' + encodeURIComponent(id) + '/publish'),
    withdrawCharityNeed: (id: string) => call<{ need: CharityNeed }>('POST', '/v1/charity/needs/' + encodeURIComponent(id) + '/withdraw'),
    getCharityPortalConfig: () => call<{ shippingTiers: { id: string; label: string }[] }>('GET', '/v1/charity/portal-config'),

    // ---------- vendor completed orders (vendor account session in X-VeriChar-Account-Session)
    vendorCompletedOrders: async (opts2: VendorEarningsQuery = {}): Promise<CompletedOrdersPage> => {
      const req = vendorEarningsRequest(opts2);
      return parseVendorEarningsPage(await call<unknown>('GET', req.path, undefined, req.query));
    },

    // ---------- charity confirm (Flow C)
    charityRecords: (cursor: string | null = null) => call<RecordsPage<CharityRecord>>('GET', '/v1/charity/records', undefined, { limit: '200', ...(cursor ? { cursor } : {}) }),
    donorGiftRecords: (account: string, cursor: string | null = null) => call<RecordsPage<DonorRecord>>('GET', '/v1/donor/gifts/records', undefined, { account, limit: '200', ...(cursor ? { cursor } : {}) }),
    listCharityDeliveries: () => call<CharityDeliveries>('GET', '/v1/charity/deliveries'),
    decideDelivery: (proofId: string, d: { decision: 'confirm'; location: LocationBlock } | { decision: 'dispute'; reason: string }) => call<StartedSignature & { decision: string }>('POST', `/v1/charity/deliveries/${proofId}/decision`, { ...d, client: 'mobile' }),
    finishCharitySignature: (requestId: string, requestSecret: string) => finish<{ decision: string; proof: unknown }>(`/v1/charity/deliveries/signatures/${requestId}/finish`, { requestSecret }),
    getReleaseKit: (condition: string) => call<{ condition: string; oracleShares: unknown[]; gift: { needId: string }; release: { state: string } }>('GET', `/v1/custody/release-kits/${condition}`),
    getReleaseKeys: (needId: string) => call<{ vendor: Record<string, unknown>; charity: Record<string, unknown> }>('GET', `/v1/custody/needs/${needId}/release-keys`),
    postCharityHalf: (condition: string, half: Record<string, unknown>) => call<{ release: { state: string } }>('POST', `/v1/custody/release-kits/${condition}/charity-half`, { half }),

    // ---------- vendor hub (parity with web/vendor.html)
    vendorAnalytics: () => call<{ network: string; analytics: VendorAnalytics; generatedAt: string }>('GET', '/v1/vendor/analytics'),
    getVendorProfile: () => call<{ network: string; profile: VendorProfileView; payoutMethods?: { code: string; label: string }[] }>('GET', '/v1/vendor/profile'),
    saveVendorProfile: (body: VendorProfileUpdate) => call<{ network: string; profile: VendorProfileView }>('PUT', '/v1/vendor/profile', body),
    listVendorShipments: () => call<{ network: string; shipments: VendorShipment[]; carriers?: { code: string; label: string }[] }>('GET', '/v1/vendor/shipments'),
    attachVendorShipment: (escrowId: string, body: { carrier: string; trackingNumber: string }) => call<{ network: string; shipment: VendorShipment }>('POST', `/v1/vendor/shipments/${escrowId}`, body),
    verifyVendorShipment: (escrowId: string) => call<{ network: string; shipment: VendorShipment; charityNotified?: boolean }>('POST', `/v1/vendor/shipments/${escrowId}/verify`, {}),
    delayVendorShipment: (escrowId: string) => call<{ network: string; shipment: VendorShipment }>('POST', `/v1/vendor/shipments/${escrowId}/delay`, {}),
    getVendorNeed: (needId: string) => call<VendorNeedView>('GET', `/v1/deliveries/needs/${needId}`),
    getNeedCandidates: (needId: string) => call<{ candidates: NeedGiftCandidate[]; refused?: RefusedGiftCandidate[]; destinationTag?: number }>('GET', `/v1/deliveries/needs/${needId}/candidates`),
    linkNeedGift: (needId: string, body: { owner: string; sequence: number }) => call<unknown>('POST', `/v1/deliveries/needs/${needId}/escrows`, body),
    registerVendorReleaseKey: (needId: string, body: { role: 'vendor'; publicKeyJwk: Record<string, unknown>; mlKemPublicKey: string; keyProtection: 'zk_vault'; via: 'xaman' }) =>
      call<StartedSignature & { alreadyRegistered?: boolean }>('POST', `/v1/custody/needs/${needId}/release-keys`, {
        role: body.role,
        publicKeyJwk: body.publicKeyJwk,
        mlKemPublicKey: body.mlKemPublicKey,
        keyProtection: 'zk_vault',
        via: 'xaman',
        client: 'mobile',
      }),
    finishReleaseKeySignature: (requestId: string, requestSecret: string) => finish<unknown>(`/v1/custody/release-key-requests/${requestId}/finish`, { requestSecret }),
    getReleaseKitBackup: (condition: string) => call<Record<string, unknown>>('GET', `/v1/custody/release-kits/${condition}/backup`),

    // ---------- vendor proof (Flow B; the start carries the account session for the single-use step-up, the Xaman signature is the auth)
    releaseQueue: (vendor: string) => call<{ gifts: VendorGift[] }>('GET', '/v1/custody/release-queue', undefined, { vendor }),
    submitProof: (escrowId: string, p: { evidence: readonly EvidenceCommitment[]; deliveredAt: string; location: LocationBlock }) => call<StartedSignature>('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, { ...p, client: 'mobile' }),
    finishVendorSignature: (requestId: string, requestSecret: string) => finish<{ proof: unknown }>(`/v1/deliveries/signatures/${requestId}/finish`, { requestSecret }),
    checkEscrow: (escrowId: string) => call<{ escrow: { id: string; status: string }; changed: boolean; ledger?: string }>('POST', `/v1/deliveries/escrows/${escrowId}/check`, {}),

    // ---------- M3 push devices (backend/src/mobilePushApi.js): full session to register / list; 204 on revoke
    registerDevice: (d: DeviceRegistration) => call<{ network: 'testnet'; device: DeviceView }>('POST', '/v1/mobile/devices', d),
    listDevices: () => call<{ network: 'testnet'; maxDevices: number; devices: DeviceView[] }>('GET', '/v1/mobile/devices'),
    revokeDevice: (deviceId: string) => call<null>('DELETE', `/v1/mobile/devices/${deviceId}`),

    // ---------- donor gifts (same public routes as web Donate; the donor signs in their own Xaman)
    donorNeeds: () => call<DonorNeeds>('GET', '/v1/donor/needs'),
    quoteDonorNeed: (needId: string) =>
      call<{ network: string; quote: DonorCheckoutQuote }>('POST', `/v1/donor/needs/${needId}/quote`, {}),
    startDonorGift: (needId: string, body: { condition: string; sealedEnvelope: unknown; oracleShares: unknown; account: string; quote?: DonorCheckoutQuote }) =>
      call<DonorGiftStart>('POST', `/v1/donor/needs/${needId}/gifts`, { method: 'xaman', client: 'mobile', ...body }),
    finishDonorGift: async (giftId: string, requestSecret?: string) => {
      const hasSecret = typeof requestSecret === 'string' && /^[0-9a-f]{64}$/.test(requestSecret) && requestSecret !== '0'.repeat(64);
      const out = await call<Record<string, unknown>>('POST', `/v1/donor/gifts/${giftId}/finish`, hasSecret ? { requestSecret } : {}, undefined, !hasSecret);
      const state = out && typeof out.state === 'string' ? out.state : '';
      if (state === 'declined') throw new ApiError(409, 'signature_declined', out);
      if (state === 'expired') throw new ApiError(410, 'signature_expired', out);
      if (state === 'waiting_for_ledger') return { pending: true as const, payloadResolved: true };
      if (state === 'waiting_for_signature' || state === 'pending') {
        return { pending: true as const, ...(typeof out.payloadResolved === 'boolean' ? { payloadResolved: out.payloadResolved } : {}) };
      }
      if (state !== 'linked') return { pending: true as const };
      return { pending: false as const, ...out };
    },
    donorGifts: (account: string) => call<DonorGifts>('GET', '/v1/donor/gifts', undefined, { account }),
  };
}
export type ApiClient = ReturnType<typeof createApiClient>;

/** Email or E.164 phone, already normalised on this phone (auth/signInSteps.ts parseContact). */
export type ContactInput = { method: 'email'; email: string } | { method: 'sms'; phone: string };
/** The PUBLIC passcode KDF parameters (keyVault.newKdf): the server checks exactly these fields. */
export interface NewKdf { alg: 'PBKDF2'; hash: 'SHA-256'; hkdf: 'HKDF-SHA-256'; iterations: number; salt: string }
/** accountSecurityApi.js statusView (no secrets; contacts masked). */
export type SecurityStatus = {
  account: { id: string; role: string; address: string | null; walletLinked?: boolean; signInContact?: { method: 'email' | 'sms'; sentTo: string | null } | null };
  passcode: { set: boolean; lockedUntil: string | null };
  secondFactor?: { required?: boolean; enabled?: boolean; totp?: boolean; email?: boolean | string; sms?: boolean | string; emailAvailable?: boolean; smsAvailable?: boolean; recoveryCodesLeft?: number };
  vault?: { present: boolean };
};

export interface CharityGift {
  escrow: { id: string; condition: string; amountXrp?: string; destinationTag?: number; refundWindowOpensAt?: string; status?: string };
  proof: { id: string; status: string; deliveredAt?: string; vendorAddress?: string; bundleHash?: string; expiresAt?: string; evidence?: { kind: string; label?: string; sha256: string }[] } | null;
  canConfirm?: boolean; canDispute?: boolean;
}
export interface CharityDeliveries { canDecide: boolean; needs: { need: { id: string; item?: string; quantity?: number; vendor?: { name?: string; address?: string }; amountUsd?: string | null; totalXrp?: string; currency?: string }; stage?: string; gifts: CharityGift[] }[]; disputeReasons: { code: string; label: string }[] }
export interface VendorGift { gift: { id?: string; escrowId?: string; needId?: string; amountDrops?: string; cancelAfter?: number }; release: { state: string }; need?: { id?: string; amountUsd?: string | null; totalXrp?: string; currency?: string } | null }

export interface DeviceRegistration { deviceInstallId: string; platform: 'ios' | 'android'; provider: 'apns' | 'fcm'; pushToken: string; appVersion: string }
export interface DeviceView {
  deviceId: string; deviceInstallId: string; platform: 'ios' | 'android'; provider: 'apns' | 'fcm';
  role: CompanionRole; tokenStatus: 'active' | 'revoked' | 'invalid'; tokenHint: string; appVersion: string; lastSeenAt: string; createdAt: string; expiresAt: string;
}

export interface DonorCheckoutQuote {
  quoteId: string; needId: string; amountUsdCents: number | null; amountUsd: string | null;
  amountDrops: string; amountXrp: string; rateUsdPerXrp: string | null; rateSource: string;
  quotedAt: string; expiresAt: string; signature: string;
}
export interface DonorNeed {
  id: string; item: string; quantity: number; totalXrp: string | null; totalDrops: string | null; amountUsd: string | null; currency?: string;
  description?: string | null; destinationTag: number; vendor: { name: string; address: string } | null; claimed?: boolean;
  area?: import('../veripro/model.ts').CharityArea | null;
  listingExpiresAt: string; cancelAfterDays: number; funded: boolean;
  charity: { id?: string; name: string; walletAddress?: string | null };
  releaseKeys?: { vendor: Record<string, unknown> | null; charity: Record<string, unknown> | null };
  givingPausedReason?: string | null;
}
export interface DonorNeeds { network: string; giving: { xaman: boolean; available: boolean; postQuantumRequired?: boolean }; needs: DonorNeed[] }
export interface DonorGiftStart { network: string; requestSecret?: string; gift: { id: string; heldUntil: string }; unsignedTx: Record<string, unknown>; xaman?: XamanLinks }
export interface DonorGiftRow { need: { id: string; item: string; quantity: number; totalXrp: string | null; amountUsd: string | null; charity?: { name?: string }; vendor: { name: string } }; escrow: { status: string; destinationTag?: number | null } }
export interface DonorGifts { network: string; gifts: DonorGiftRow[]; pending?: { heldUntil: string }[] }

export interface VendorAnalytics {
  vendorAddress: string;
  totalGifts: number;
  totalDeliveries: number;
  pendingConfirmations: number;
  awaitingDelivery: number;
  disputed: number;
  refundedToDonors: number;
  releasedPayouts: { count: number; totalDrops: string; totalXrp: string; totalUsd?: string | number | null };
  averageReleaseTime: { seconds: number | null; hours: number | null; label: string; basedOn: number };
  summary: string;
  feeNote: string;
}

export interface VendorProfileView {
  vendorAddress: string;
  catalog: { name: string; kind: 'goods' | 'services'; unit?: string | null; description?: string | null }[];
  serviceRadiusMiles: number | null;
  websiteUrl: string | null;
  preferredPayoutMethod: 'bank_offramp' | 'paypal' | 'xrp_wallet';
  partnerType: 'local_vendor' | 'freight_carrier' | 'national_retail';
  coverageScope: 'local' | 'regional' | 'nationwide';
  businessName: string | null;
  usdotNumber: string | null;
  mcNumber: string | null;
  updatedAt?: string | null;
}

export interface VendorProfileUpdate {
  catalog: { name: string; kind: 'goods' | 'services'; unit?: string | null; description?: string | null }[];
  serviceRadiusMiles: number | null;
  websiteUrl: string | null;
  preferredPayoutMethod: 'bank_offramp' | 'paypal' | 'xrp_wallet';
  partnerType: 'local_vendor' | 'freight_carrier' | 'national_retail';
  coverageScope: 'local' | 'regional' | 'nationwide';
  businessName: string | null;
  usdotNumber: string | null;
  mcNumber: string | null;
}

export interface VendorShipment {
  escrowId: string;
  carrier: string;
  carrierLabel?: string;
  trackingNumber: string;
  trackingUrl?: string | null;
  status: string;
  statusLabel?: string;
  attachedAt: string;
  carrierDeliveredAt?: string | null;
  lastCheckedAt?: string | null;
  events?: { status: string; at: string }[];
}

export interface VendorNeedGift {
  escrow: {
    id: string;
    owner: string;
    sequence: number;
    condition?: string;
    amountXrp: string;
    destinationTag?: number | null;
    visualCode?: string | null;
    matchNote?: string | null;
    status: string;
    refundWindowOpensAt: string;
  };
  proof: {
    id: string;
    status: string;
    releasePackage?: Record<string, unknown> | null;
  } | null;
  timeline?: { label: string; done?: boolean; at?: string | null }[];
}

export interface VendorNeedView {
  stage: string;
  need: {
    id: string;
    item: string;
    quantity: number;
    totalXrp: string;
    amountUsd: string | null;
    currency?: string | null;
    destinationTag: number;
    vendor: { name: string; address: string };
  };
  charity: { id?: string; name?: string };
  gifts: VendorNeedGift[];
  timeline?: { label: string; done?: boolean; at?: string | null }[];
}

export interface RefusedGiftCandidate {
  owner: string;
  sequence: number;
  destinationTag?: number | null;
  reason: string;
  createTxUrl?: string | null;
}

export interface NeedGiftCandidate {
  owner: string;
  sequence: number;
  matchMethod?: string;
  amountUsd?: string | null;
  amountXrp?: string;
  amountDrops?: string;
  destinationTag?: number | null;
  refundWindowOpensAt?: string | null;
}
