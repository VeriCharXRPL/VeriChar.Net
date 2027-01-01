/**
 * Role + route guard. The companion serves exactly two verified roles: charity and vendor.
 * Everything else (donor, clinician, enterprise, care vouchers, admin) is refused FAIL-CLOSED, by role AND by path,
 * and any path not on the explicit allowlist is refused too. Mirrors the real routes in backend/src
 * (accountSecurityApi.js, deliveryApi.js, vendorPortalApi.js, fulfillmentCustody routes) at 19f8e5b.
 */
import { VENDOR_EARNINGS_PATH } from '../shared/earningsExport.ts';

export const COMPANION_ROLES = ['charity', 'vendor', 'donor'] as const;
export type CompanionRole = (typeof COMPANION_ROLES)[number];

export class ScopeError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = 'ScopeError';
    this.code = code;
  }
}

export function isCompanionRole(role: unknown): role is CompanionRole {
  return role === 'charity' || role === 'vendor' || role === 'donor';
}
export function assertCompanionRole(role: unknown): asserts role is CompanionRole {
  if (!isCompanionRole(role)) throw new ScopeError('role_not_supported', `The companion app serves charity and vendor accounts only; refused role "${String(role)}".`);
}

const U = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const C = '[0-9a-f]{78}'; // PREIMAGE-SHA-256 condition (donorApi.js releaseKit route)
type Rule = readonly [method: string, pattern: RegExp];
const r = (m: string, p: string): Rule => [m, new RegExp('^' + p + '$', 'i')];

/** Hard deny: wins over any allow. Includes the medical / DV-sensitive and money-moving doors. */
const DENY: readonly RegExp[] = [
  /^\/v1\/care(\/|$)/i, /^\/v1\/clinician(\/|$)/i, /^\/v1\/donors(\/|$)/i, /^\/v1\/enterprise(\/|$)/i,
  /^\/v1\/admin(\/|$)/i, /^\/v1\/review(er)?s?(\/|$)/i, /^\/v1\/donations?(\/|$)/i, /^\/v1\/gifts?(\/|$)/i,
  /^\/v1\/escrows?(\/|$)/i, /^\/v1\/vouchers?(\/|$)/i, /^\/v1\/wallets?(\/|$)/i,
];

const COMMON: readonly Rule[] = [
  // M2: email / phone sign-in, first-time passcode + 2-step set-up, deferred account link (accountSecurityApi.js)
  r('POST', '/v1/account/contact/start'), r('POST', '/v1/account/contact/finish'), r('POST', '/v1/account/contact/reverify'), r('POST', '/v1/account/contact/reverify/finish'), r('POST', '/v1/account/passcode'),
  r('POST', '/v1/account/2fa/totp/enroll'), r('POST', '/v1/account/2fa/totp/confirm'), r('POST', '/v1/account/2fa/email/enroll'),
  r('POST', '/v1/account/2fa/sms/enroll'), r('POST', '/v1/account/2fa/confirm'),
  r('POST', '/v1/account/wallet/link/challenge'), r('POST', '/v1/account/wallet/link/finish'),
  r('POST', '/v1/account/signin/challenge'), r('POST', '/v1/account/signin/finish'), r('POST', '/v1/account/session/logout'),
  r('GET', '/v1/account/security'), r('GET', '/v1/account/session'), r('POST', '/v1/account/session/refresh'), r('GET', '/v1/account/sessions'), r('POST', '/v1/account/sessions/logout-all'), r('POST', '/v1/account/security/webauthn/step-up/options'), r('POST', '/v1/account/security/webauthn/step-up/verify'), r('POST', '/v1/account/security/webauthn/register/options'), r('POST', '/v1/account/security/webauthn/register/verify'), r('POST', '/v1/account/security/webauthn/signin/options'), r('POST', '/v1/account/security/webauthn/signin/verify'), r('GET', '/v1/account/passcode/kdf'), r('POST', '/v1/account/passcode/verify'),
  r('POST', '/v1/account/2fa/send'), r('POST', '/v1/account/2fa/verify'),
  r('POST', '/v1/account/delete'),
  // In-app Account & Security: read the vault and change the passcode together with its re-wrapped vault.
  r('GET', '/v1/account/vault'), r('POST', '/v1/account/vault'), r('POST', '/v1/account/passcode/rotate'),
  r('GET', '/v1/mobile/devices'), r('POST', '/v1/mobile/devices'), r('DELETE', `/v1/mobile/devices/${U}`),
];
const CHARITY: readonly Rule[] = [
  r('GET', '/v1/charity/session'), r('GET', '/v1/charity/portal-config'),
  r('GET', '/v1/charity/needs'), r('POST', '/v1/charity/needs'),
  r('POST', '/v1/charity/needs/' + U), r('POST', '/v1/charity/needs/' + U + '/publish'), r('POST', '/v1/charity/needs/' + U + '/withdraw'),
  r('GET', '/v1/charity/deliveries'),
  r('GET', '/v1/charity/records'), r('POST', `/v1/charity/deliveries/${U}/decision`),
  r('POST', `/v1/charity/deliveries/signatures/${U}/finish`),
  r('GET', '/v1/charity/delivery-notifications'), r('POST', `/v1/charity/delivery-notifications/${U}/seen`),
  r('GET', `/v1/custody/release-kits/${C}`), r('POST', `/v1/custody/release-kits/${C}/charity-half`),
  r('GET', `/v1/custody/needs/${U}/release-keys`), r('POST', '/v1/charity/xaman/start'), r('POST', '/v1/charity/xaman/finalize'),
  r('POST', '/v1/charity/session/logout'),
];
const VENDOR: readonly Rule[] = [
  r('GET', VENDOR_EARNINGS_PATH),
  r('GET', '/v1/vendor/analytics'),
  r('GET', '/v1/vendor/profile'), r('PUT', '/v1/vendor/profile'), r('PATCH', '/v1/vendor/profile'),
  r('GET', '/v1/vendor/shipments'), r('POST', `/v1/vendor/shipments/${U}`),
  r('POST', `/v1/vendor/shipments/${U}/verify`), r('POST', `/v1/vendor/shipments/${U}/delay`),
  r('GET', '/v1/custody/release-queue'),
  r('GET', `/v1/custody/needs/${U}/release-keys`), r('POST', `/v1/custody/needs/${U}/release-keys`),
  r('POST', `/v1/custody/release-key-requests/${U}/finish`),
  r('GET', `/v1/custody/release-kits/${C}/backup`),
  r('GET', `/v1/deliveries/needs/${U}`),
  r('GET', `/v1/deliveries/needs/${U}/candidates`), r('POST', `/v1/deliveries/needs/${U}/escrows`),
  r('POST', `/v1/deliveries/escrows/${U}/proofs`),
  r('POST', `/v1/deliveries/escrows/${U}/check`), r('POST', `/v1/deliveries/signatures/${U}/finish`),
];
// Donor: browse public verified needs, start and finish a gift from the donor's own wallet, and list that wallet's gifts.
const DONOR: readonly Rule[] = [
  r('GET', '/v1/donor/needs'),
  r('POST', '/v1/donor/needs/' + U + '/quote'),
  r('POST', '/v1/donor/needs/' + U + '/gifts'),
  r('POST', '/v1/donor/gifts/' + U + '/finish'),
  r('GET', '/v1/donor/gifts'),
  r('GET', '/v1/donor/gifts/records'),
];
const BY_ROLE: Record<CompanionRole, readonly Rule[]> = { charity: [...COMMON, ...CHARITY], vendor: [...COMMON, ...VENDOR], donor: [...COMMON, ...DONOR] };
// Charity and vendor still cannot call any donor route.
const DONOR_PATH = /^\/v1\/donor(\/|$)/i;

/** Strip the query, then refuse anything that is not a plain, normalised absolute path. */
export function normalizePath(rawPath: string): string {
  const path = rawPath.split('?')[0]!.split('#')[0]!;
  if (!path.startsWith('/') || path.includes('//') || path.includes('\\') || /%(2e|2f|5c)/i.test(path) || /(^|\/)\.\.?(\/|$)/.test(path)) throw new ScopeError('path_invalid', 'Refused a malformed path.');
  return path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path;
}

export function assertCompanionRoute(role: unknown, method: string, rawPath: string): void {
  assertCompanionRole(role);
  const path = normalizePath(rawPath);
  if (DENY.some((d) => d.test(path))) throw new ScopeError('route_forbidden', 'This route is outside the companion app scope.');
  if (role !== 'donor' && DONOR_PATH.test(path)) throw new ScopeError('route_forbidden', 'This route is outside the companion app scope.');
  const m = method.toUpperCase();
  if (!BY_ROLE[role].some(([rm, re]) => rm === m && re.test(path))) throw new ScopeError('route_not_allowlisted', `${m} ${path} is not an allowed ${role} route.`);
}

/** Sign-in challenges may only ask for a companion role. */
export function assertSignInBodyRole(body: { role?: unknown }): void { assertCompanionRole(body.role); }
