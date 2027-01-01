/**
 * VeriPro API client. Talks only to https://api.verichar.net (same Testnet runtime guard as the companion).
 * Routes are an explicit allowlist of /v1/veripro/* plus the shared hash-only proof start and signature finish.
 * Member session: Authorization: Bearer vcs_....
 * Never logs bodies. Refuses any response whose network is not testnet.
 */
import { assertTestnetRuntimeConfig, type RuntimeConfig } from '../config/runtimeConfig.ts';
import { normalizePath, ScopeError } from '../security/scopeGuard.ts';
import { assertSafeOutbound, type EvidenceCommitment } from '../security/proofHash.ts';
import { ApiError, NetworkRefusedError, type FetchLike, type LocationBlock } from '../api/client.ts';
import type { EscrowView, JobBody, RegisterBody, VeriProJob } from './model.ts';

const U = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const SESSION = /^vcs_[0-9a-f]{64}$/;
const ACCOUNT = /^vcas_[0-9a-f]{64}$/;
const PROOF_START = new RegExp('^/v1/deliveries/escrows/' + U + '/proofs$', 'i');

const ALLOW: readonly (readonly [string, RegExp])[] = [
  ['GET', /^\/v1\/veripro\/status$/],
  ['POST', /^\/v1\/veripro\/auth\/xaman\/start$/],
  ['POST', new RegExp('^/v1/veripro/auth/xaman/' + U + '$', 'i')],
  ['POST', /^\/v1\/veripro\/auth\/logout$/],
  ['POST', /^\/v1\/veripro\/members$/],
  ['GET', new RegExp('^/v1/veripro/members/' + U + '$', 'i')],
  ['POST', new RegExp('^/v1/veripro/members/' + U + '/verify-email$', 'i')],
  ['GET', /^\/v1\/veripro\/jobs$/],
  ['GET', /^\/v1\/veripro\/earnings$/],
  ['GET', /^\/v1\/veripro\/payout-range$/],
  ['POST', /^\/v1\/veripro\/payout-range$/],
  ['GET', /^\/v1\/veripro\/confidentiality$/],
  ['POST', /^\/v1\/veripro\/confidentiality$/],
  ['POST', /^\/v1\/veripro\/jobs$/],
  ['GET', new RegExp('^/v1/veripro/jobs/' + U + '$', 'i')],
  ['POST', new RegExp('^/v1/veripro/jobs/' + U + '/accept$', 'i')],
  ['POST', new RegExp('^/v1/veripro/jobs/' + U + '/withdraw$', 'i')],
  ['POST', new RegExp('^/v1/veripro/jobs/' + U + '/release-claim$', 'i')],
  ['GET', new RegExp('^/v1/veripro/jobs/' + U + '/escrow$', 'i')],
  ['POST', new RegExp('^/v1/deliveries/escrows/' + U + '/proofs$', 'i')],
  ['POST', new RegExp('^/v1/deliveries/signatures/' + U + '/finish$', 'i')],
];

export function assertVeriProRoute(method: string, rawPath: string): string {
  const path = normalizePath(rawPath);
  const m = method.toUpperCase();
  if (!ALLOW.some(([am, re]) => am === m && re.test(path))) throw new ScopeError('route_not_allowlisted', m + ' ' + path + ' is not a VeriPro route.');
  return path;
}

export interface VeriProMember {
  id: string;
  memberRole: string;
  organizationName: string;
  tradeCategory: string;
  jurisdiction: string;
  xrplAddress: string;
  status: string;
  contactEmail?: { address: string; verified: boolean };
}

export interface XamanStart {
  requestId: string;
  requestSecret: string;
  signUrl: string;
  expiresAt: string;
}

export interface VeriProSession {
  token: string;
  expiresAt: string;
  address: string;
  authMethod: string;
}

export interface VeriProEarningsOrder {
  id: string;
  jobId: string;
  jobTitle: string;
  counterparty: string;
  amountUsd: string | null;
  amountXrp: string;
  currency?: string;
  status: string;
  settledAt: string | null;
  settleTxHash: string | null;
}

export interface VeriProEarningsPage {
  network: string;
  scope: string;
  taxYear: number;
  orders: VeriProEarningsOrder[];
  totals: { count: number; amountUsdCents: number | null; amountXrp: string };
  nextCursor: string | null;
  hasMore: boolean;
  undatedReleased?: number;
}

export interface ConfidentialityDocument {
  version: string;
  text: string;
  textSha256: string;
  effectiveDate?: string;
}
export interface ConfidentialityResponse {
  accepted: boolean;
  current: ConfidentialityDocument;
  acceptance: (ConfidentialityDocument & { acceptedAt: string; platform: string }) | null;
}
export interface ConfidentialityAcceptance {
  agreed: true;
  version: string;
  textSha256: string;
  platform: 'web' | 'android' | 'ios' | 'mobile';
}

export interface PayoutRangeValues {
  payoutMinUsd: number | null;
  payoutMaxUsd: number | null;
}

export interface ClientOptions {
  config: RuntimeConfig;
  fetchImpl?: FetchLike;
  getSessionToken: () => string | null;
  /** VeriChar account session (vcas_...): passcode + 2-step, sent as X-VeriChar-Account-Session on proof start. */
  getAccountToken?: () => string | null;
  timeoutMs?: number;
  /** Signs a DPoP-style device proof with this phone's P-256 key, binding Xaman sign-in and registration to this phone. */
  signDeviceProof?: (input: { method: string; path: string; apiOrigin?: string }) => Promise<string>;
}

export function createVeriProClient(opts: ClientOptions) {
  assertTestnetRuntimeConfig(opts.config);
  const base = opts.config.apiBaseUrl;
  const fetchImpl: FetchLike = opts.fetchImpl ?? ((url, init) => fetch(url, init as RequestInit) as unknown as ReturnType<FetchLike>);

  async function call<T>(method: string, rawPath: string, body?: unknown, query?: Record<string, string>, auth = false): Promise<{ status: number; json: T }> {
    const path = assertVeriProRoute(method, rawPath);
    assertSafeOutbound(method, path, body);
    const headers: Record<string, string> = { accept: 'application/json', 'x-verichar-client': 'veripro/0.1' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (auth) {
      const t = opts.getSessionToken();
      if (!t || !SESSION.test(t)) throw new ApiError(401, 'unauthorized');
      headers.authorization = 'Bearer ' + t;
    } else if (method === 'GET' && (path === '/v1/veripro/jobs' || new RegExp('^/v1/veripro/jobs/' + U + '(?:/escrow)?$', 'i').test(path))) {
      // The claiming professional sees the protected charity; other readers get the public view.
      const t = opts.getSessionToken();
      if (t && SESSION.test(t)) headers.authorization = 'Bearer ' + t;
    }
    // Proof start: the API spends one fresh step-up per proof from the professional's VeriChar account
    // session (deliveryApi.js vendorStepUp -> requireFullSession). Same header the companion sends.
    if (method.toUpperCase() === 'POST' && PROOF_START.test(path)) {
      const a = opts.getAccountToken ? opts.getAccountToken() : null;
      if (a && ACCOUNT.test(a)) headers['x-verichar-account-session'] = a;
    }
    const m0 = method.toUpperCase();
    const deviceBound = (m0 === 'POST' && (path === '/v1/veripro/auth/xaman/start' || new RegExp('^/v1/veripro/auth/xaman/' + U + '$', 'i').test(path)))
      || (m0 === 'POST' && path === '/v1/veripro/members' && !!body && typeof body === 'object' && typeof (body as { walletProofToken?: unknown }).walletProofToken === 'string');
    if (deviceBound && opts.signDeviceProof) {
      try {
        headers['x-verichar-device-proof'] = await opts.signDeviceProof({ method: m0, path, apiOrigin: base });
      } catch {
        throw new ApiError(0, 'network');
      }
    }
    const qs = query && Object.keys(query).length ? '?' + new URLSearchParams(query).toString() : '';
    const ctl = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
    const timer = ctl ? setTimeout(() => ctl.abort(), opts.timeoutMs ?? 15_000) : undefined;
    let res: Awaited<ReturnType<FetchLike>>;
    try {
      res = await fetchImpl(base + path + qs, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error', credentials: 'omit', signal: ctl?.signal });
    } catch {
      throw new ApiError(0, 'network');
    } finally { if (timer) clearTimeout(timer); }
    const text = await res.text();
    let json: unknown = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    if (json && typeof json === 'object' && 'network' in json && (json as { network: unknown }).network !== 'testnet') throw new NetworkRefusedError((json as { network: unknown }).network);
    if (res.status < 200 || res.status >= 300) {
      const code = json && typeof json === 'object' && typeof (json as { error?: unknown }).error === 'string' ? (json as { error: string }).error : 'http_error';
      throw new ApiError(res.status, code, json);
    }
    return { status: res.status, json: json as T };
  }

  return {
    status: async () => (await call<{ network: string; gate: { allowed: boolean; reason: string }; tradeCategories: string[]; memberRoles: string[]; shippingTiers: unknown }>('GET', '/v1/veripro/status')).json,
    xamanStart: async () => (await call<XamanStart>('POST', '/v1/veripro/auth/xaman/start', { client: 'veripro-mobile' })).json,
    xamanPoll: async (requestId: string, requestSecret: string) => {
      try {
        const r = await call<{ status?: string; session?: VeriProSession; member?: VeriProMember }>('POST', '/v1/veripro/auth/xaman/' + requestId, { requestSecret });
        if (r.status === 202 || r.json?.status === 'pending') return { pending: true as const };
        return { pending: false as const, session: r.json.session, member: r.json.member };
      } catch (e) {
        if (e instanceof ApiError && e.status === 403 && e.code === 'wallet_not_linked') {
          const body = e.body as { registration?: { xrplAddress?: string; walletProofToken?: string; expiresAt?: string } } | null;
          if (body?.registration?.xrplAddress && body?.registration?.walletProofToken) {
            return {
              pending: false as const,
              needsRegistration: true as const,
              registration: {
                xrplAddress: body.registration.xrplAddress,
                walletProofToken: body.registration.walletProofToken,
                expiresAt: body.registration.expiresAt ?? '',
              },
            };
          }
        }
        throw e;
      }
    },
    logout: async () => (await call<{ signedOut: true }>('POST', '/v1/veripro/auth/logout', {}, undefined, true)).json,
    register: async (body: RegisterBody) => (await call<{ member: VeriProMember; emailVerification: { delivery: string; expiresAt: string; testChallengeToken?: string } }>('POST', '/v1/veripro/members', body)).json,
    verifyEmail: async (memberId: string, token: string) => (await call<{ member: VeriProMember }>('POST', '/v1/veripro/members/' + memberId + '/verify-email', { token })).json,
    getMember: async (memberId: string) => (await call<{ member: VeriProMember }>('GET', '/v1/veripro/members/' + memberId, undefined, undefined, true)).json,
    listJobs: async (query: Record<string, string> = {}) => {
      const jobs: VeriProJob[] = [];
      const cursors = new Set<string>();
      let memberStatusMessage = '';
      let cursor = query.cursor;
      while (true) {
        const page = (await call<{ jobs: VeriProJob[]; nextCursor?: string | null; memberStatus?: string; message?: string }>('GET', '/v1/veripro/jobs', undefined, cursor ? { ...query, cursor } : query)).json;
        jobs.push(...page.jobs);
        if (page.memberStatus && page.message) memberStatusMessage = page.message;
        if (!page.nextCursor) return { jobs, ...(memberStatusMessage ? { memberStatusMessage } : {}) };
        cursor = page.nextCursor;
        if (cursors.has(cursor)) throw new ApiError(502, 'veripro_unavailable');
        cursors.add(cursor);
      }
    },
    releaseClaim: async (needId: string) => (await call<{ released: true }>('POST', '/v1/veripro/jobs/' + needId + '/release-claim', {}, undefined, true)).json,
    getJob: async (needId: string) => (await call<{ job: VeriProJob }>('GET', '/v1/veripro/jobs/' + needId)).json,
    createJob: async (body: JobBody) => (await call<{ job: VeriProJob }>('POST', '/v1/veripro/jobs', body, undefined, true)).json,
    payoutRange: async () => (await call<PayoutRangeValues>('GET', '/v1/veripro/payout-range', undefined, undefined, true)).json,
    savePayoutRange: async (body: PayoutRangeValues) => (await call<PayoutRangeValues>('POST', '/v1/veripro/payout-range', body, undefined, true)).json,
    confidentiality: async () => (await call<ConfidentialityResponse>('GET', '/v1/veripro/confidentiality', undefined, undefined, true)).json,
    acceptConfidentiality: async (body: ConfidentialityAcceptance) => (await call<{ accepted: boolean }>('POST', '/v1/veripro/confidentiality', body, undefined, true)).json,
    acceptJob: async (needId: string) => (await call<{ job: VeriProJob }>('POST', '/v1/veripro/jobs/' + needId + '/accept', {}, undefined, true)).json,
    withdrawJob: async (needId: string) => (await call<{ job: VeriProJob }>('POST', '/v1/veripro/jobs/' + needId + '/withdraw', {}, undefined, true)).json,
    earnings: async (q: { year: number; cursor?: string | null; limit?: number }): Promise<VeriProEarningsPage> => {
      const query: Record<string, string> = { taxYear: String(q.year), limit: String(q.limit ?? 100) };
      if (q.cursor) query.cursor = q.cursor;
      const page = (await call<VeriProEarningsPage>('GET', '/v1/veripro/earnings', undefined, query, true)).json;
      if (!page || page.scope !== 'veripro' || !Array.isArray(page.orders) || !page.totals) throw new ApiError(502, 'invalid_completed_orders');
      return page;
    },
    escrow: async (needId: string) => (await call<EscrowView>('GET', '/v1/veripro/jobs/' + needId + '/escrow')).json,
    submitProof: async (escrowId: string, p: { evidence: readonly EvidenceCommitment[]; deliveredAt: string; location: LocationBlock }) =>
      (await call<{ requestId: string; requestSecret: string; xaman: { signUrl: string } | null; expiresAt: string }>('POST', '/v1/deliveries/escrows/' + escrowId + '/proofs', { ...p, client: 'veripro-mobile' })).json,
    finishProof: async (requestId: string, requestSecret: string) => {
      const r = await call<{ state?: string; status?: string; proof?: unknown }>('POST', '/v1/deliveries/signatures/' + requestId + '/finish', { requestSecret });
      if (r.status === 202 || r.json?.state === 'pending' || r.json?.status === 'pending') return { pending: true as const };
      return { pending: false as const, proof: r.json.proof };
    },
  };
}
export type VeriProClient = ReturnType<typeof createVeriProClient>;
