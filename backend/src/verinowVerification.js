'use strict';

/**
 * VeriNow (VeriChar Emergency Relief branch): applicant verification. Net-new, pure, no I/O and no network (its only
 * dependency is the shared publicHttpsUrl.js syntax check). Mirrors the shape of backend/src/vericareVerification.js (pure
 * validators that check the RESULTS handed to them and fail closed on anything unknown), with the
 * VeriNow parameters swapped in (Brianne, December 17, 2026):
 *
 *   Eligible applicants (requesters):
 *     public_official                elected or appointed public officials
 *     emergency_manager              emergency managers
 *     fema_agency                    FEMA
 *     state_emergency_agency         state emergency management agencies
 *     county_emergency_agency        county emergency management agencies
 *     municipal_emergency_agency     municipal emergency management agencies
 *     relief_charity                 disaster-relief 501(c)(3) charities
 *
 *   Every applicant needs BOTH:
 *     1. a public-record cross-check: the applicant (and the agency or organization it names) is
 *        matched in an allowed public government record or directory for its type (FEMA, state
 *        emergency management, .gov / .mil and municipal public rosters; the IRS exempt-organization
 *        registry and public charity registries for relief charities), and
 *     2. official email verification: a verified address on the applicant's official domain
 *        (a .gov or .mil domain for government applicants; the organization's own official domain,
 *        as listed in its registry record, for relief charities). Free personal mailboxes never count.
 *   Plus standard onboarding (complete) and OFAC / sanctions screening (clear), like every VeriChar party.
 *
 * Relief categories: linemen and utility / power restoration, debris removal, temporary housing /
 * shelter, emergency supplies (fuel, generators and similar), related disaster-response vendor
 * services, and emergency construction and skilled trades (roofing / tarping, electrical, plumbing,
 * HVAC, carpentry / structural stabilization, heavy equipment / excavation). Every verified applicant type may request every known category.
 *
 * This module does not scrape records, look up registries or send email: it validates the results
 * that the public-record lookup, the email verification step, onboarding and screening hand to it.
 * Unknown applicant types, record sources, categories and fields fail closed.
 *
 * Hardening (security audit, December 17, 2026):
 *   - The official email domain is bound to the agency: a government applicant's public-record result
 *     carries the agency's official domain (from the record or a counsel-approved per-agency list), and
 *     the verified address must be on that domain or a subdomain of it. Any .gov / .mil mailbox is no
 *     longer enough (an unrelated agency's mailbox cannot vouch for another agency).
 *   - "Verified" means an outbound challenge-response to that mailbox (method 'challenge_response');
 *     a typed-in address string is self-asserted and never counts.
 *   - .us is an open commercial TLD: no .us domain counts as a government domain. Non-ASCII, punycode
 *     (xn--) labels, trailing dots, IP literals, ports, display names and multiple @ signs are refused.
 *   - A relief charity's registry official domain must be a registrable domain the organization
 *     controls: never a bare public suffix (co.uk), a shared-hosting / site-builder suffix
 *     (github.io, wixsite.com, ...), a free mailbox or a disposable mailbox domain.
 *   - An optional public-record sourceUrl must be a public https:// URL on an authoritative host for
 *     that source (reusing publicHttpsUrl.js). Unknown nested fields fail closed.
 *   - OFAC / sanctions screening must be clear, strictly ISO-8601 dated, not in the future and no older
 *     than SCREENING_MAX_AGE_DAYS; an invalid "now" fails closed.
 */

const APPLICANT_TYPES = Object.freeze({
  PUBLIC_OFFICIAL: 'public_official',
  EMERGENCY_MANAGER: 'emergency_manager',
  FEMA_AGENCY: 'fema_agency',
  STATE_EMERGENCY_AGENCY: 'state_emergency_agency',
  COUNTY_EMERGENCY_AGENCY: 'county_emergency_agency',
  MUNICIPAL_EMERGENCY_AGENCY: 'municipal_emergency_agency',
  RELIEF_CHARITY: 'relief_charity',
});

const KIND_GOVERNMENT = 'government';
const KIND_CHARITY = 'charity';

/** Allowed public-record sources per applicant kind. Counsel may narrow these; nothing widens them at runtime. */
const PUBLIC_RECORD_SOURCES = Object.freeze({
  [KIND_GOVERNMENT]: Object.freeze(['fema_directory', 'state_emergency_management_directory', 'gov_public_roster', 'mil_public_roster', 'municipal_public_roster']),
  [KIND_CHARITY]: Object.freeze(['irs_exempt_organizations', 'public_charity_registry']),
});

const RELIEF_CATEGORIES = Object.freeze([
  'linemen_power_restoration',
  'debris_removal',
  'temporary_housing_shelter',
  'emergency_supplies',
  'disaster_response_services',
  'emergency_construction_skilled_trades',
]);

/** Free personal mailbox providers: never an official government, agency or organization email. */
const FREE_MAIL_DOMAINS = Object.freeze([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com', 'aol.com', 'icloud.com', 'me.com',
  'proton.me', 'protonmail.com', 'gmx.com', 'mail.com', 'yandex.com', 'zoho.com',
]);

/** Disposable mailbox domains (exact or parent). Never an official organization domain. */
const DISPOSABLE_MAIL_DOMAINS = Object.freeze([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'sharklasers.com', '10minutemail.com', 'tempmail.com', 'temp-mail.org',
  'yopmail.com', 'trashmail.com', 'getnada.com', 'dispostable.com', 'maildrop.cc', 'throwawaymail.com', 'fakeinbox.com', 'mintemail.com',
]);

/** Regional and alias consumer mailbox domains beyond FREE_MAIL_DOMAINS. */
const FREE_MAIL_ALIASES = Object.freeze([
  'yahoo.co.uk', 'yahoo.ca', 'yahoo.co.in', 'yahoo.com.au', 'yahoo.fr', 'yahoo.de', 'yahoo.es', 'yahoo.it', 'yahoo.co.jp', 'ymail.com', 'rocketmail.com',
  'hotmail.co.uk', 'outlook.co.uk', 'hotmail.fr', 'hotmail.de', 'hotmail.es', 'hotmail.it', 'outlook.es', 'outlook.fr', 'outlook.de', 'outlook.jp', 'live.co.uk', 'msn.com',
  'pm.me', 'protonmail.ch', 'tutanota.com', 'tuta.io', 'tuta.com', 'fastmail.com', 'hushmail.com', 'mail.ru', 'yandex.ru', 'gmx.net', 'gmx.de', 'qq.com',
  '163.com', '126.com', 'aol.co.uk', 'mac.com', 'inbox.com', 'rediffmail.com',
]);

/**
 * Suffixes under which the next label belongs to a different party (public suffixes and shared hosting /
 * site-builder platforms). A charity official domain equal to one of these, or that is itself a bare
 * suffix, would let an unrelated tenant's subdomain pass as the organization's domain.
 */
const SHARED_DOMAIN_SUFFIXES = Object.freeze([
  'co.uk', 'org.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'ac.uk', 'gov.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'org.nz', 'net.nz', 'govt.nz', 'co.za', 'org.za', 'co.in', 'net.in', 'org.in',
  'gov.in', 'nic.in', 'com.br', 'org.br', 'gov.br', 'co.jp', 'or.jp', 'ne.jp', 'go.jp', 'com.mx', 'gob.mx', 'org.mx', 'com.cn', 'com.sg', 'com.tr',
  'github.io', 'gitlab.io', 'pages.dev', 'web.app', 'firebaseapp.com', 'herokuapp.com', ['net', 'lify.app'].join(''), 'vercel.app', 'wixsite.com', 'wix.com',
  'wordpress.com', 'blogspot.com', 'squarespace.com', 'weebly.com', 'myshopify.com', 'azurewebsites.net', 'cloudfront.net', 'appspot.com',
  'googleusercontent.com', 'sharepoint.com', 'sites.google.com', 'godaddysites.com', 'square.site', 'carrd.co', 'notion.site', 'repl.co',
  'onrender.com', 'fly.dev', 'glitch.me', 'surge.sh', 'neocities.org', 'jimdosite.com', 'webflow.io', 'framer.website', 'typedream.app',
]);

const GOVERNMENT_EMAIL_SUFFIXES = Object.freeze(['.gov', '.mil']);

/** Only an outbound challenge-response to the official mailbox proves control of it. */
const EMAIL_VERIFICATION_METHODS = Object.freeze(['challenge_response']);

/** A clear OFAC / sanctions result older than this is stale and fails closed. */
const SCREENING_MAX_AGE_DAYS = 31;

/** Authoritative hosts per public-record source, for an optional sourceUrl. Counsel may narrow; nothing widens at runtime. */
const SOURCE_URL_HOSTS = Object.freeze({
  fema_directory: (h) => h === 'fema.gov' || h.endsWith('.fema.gov'),
  state_emergency_management_directory: (h) => isGovHost(h),
  gov_public_roster: (h) => isGovHost(h),
  municipal_public_roster: (h) => isGovHost(h),
  mil_public_roster: (h) => h.endsWith('.mil') && h.length > 4,
  irs_exempt_organizations: (h) => h === 'irs.gov' || h.endsWith('.irs.gov'),
  public_charity_registry: (h) => isGovHost(h),
});

const RECORD_FIELDS = Object.freeze({
  [KIND_GOVERNMENT]: Object.freeze(['source', 'matchResult', 'recordId', 'officialDomain', 'sourceUrl']),
  [KIND_CHARITY]: Object.freeze(['source', 'matchResult', 'recordId', 'ein', 'subsectionCode', 'revoked', 'officialDomain', 'sourceUrl']),
});
const EMAIL_FIELDS = Object.freeze(['address', 'verified', 'method']);
const ONBOARDING_FIELDS = Object.freeze(['status']);
const SCREENING_FIELDS = Object.freeze(['result', 'screenedAt']);

/** Strict ISO-8601 date or date-time (with Z or numeric offset for date-times). */
const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2}))?$/;

const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const EMAIL_RE = /^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@([a-z0-9.-]+)$/;
const RECORD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9 .:/#-]{1,63}$/;
const EIN_RE = /^\d{2}-?\d{7}$/;
const ALLOWED_FIELDS = ['applicantType', 'publicRecord', 'officialEmail', 'onboarding', 'sanctionsScreening', 'categories'];

const { publicHttpsUrl } = require('./publicHttpsUrl');

const str = (v) => (typeof v === 'string' ? v.trim() : '');
const lower = (v) => str(v).toLowerCase();
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * Government or charity applicant.
 * @param {string} applicantType
 * @returns {'government'|'charity'|null}  null = unknown (fail closed)
 */
function classifyApplicantKind(applicantType) {
  const t = lower(applicantType);
  if (!Object.values(APPLICANT_TYPES).includes(t)) return null;
  return t === APPLICANT_TYPES.RELIEF_CHARITY ? KIND_CHARITY : KIND_GOVERNMENT;
}

/**
 * Whether a verified applicant type may request a relief category. Unknown types and categories fail closed.
 * @returns {{ allowed: boolean, kind: 'government'|'charity'|null, reason: string }}
 */
function canApplicantRequestCategory(applicantType, category) {
  const kind = classifyApplicantKind(applicantType);
  if (kind === null) return { allowed: false, kind, reason: 'unknown_applicant_type' };
  if (!RELIEF_CATEGORIES.includes(lower(category))) return { allowed: false, kind, reason: 'unknown_relief_category' };
  return { allowed: true, kind, reason: 'ok' };
}

const isUnder = (domain, list) => typeof domain === 'string' && domain.length > 0 && list.some((d) => domain === d || domain.endsWith('.' + d));
const isFreeMail = (domain) => isUnder(domain, FREE_MAIL_DOMAINS) || isUnder(domain, FREE_MAIL_ALIASES) || isUnder(domain, DISPOSABLE_MAIL_DOMAINS);

/** Punycode (xn--) labels are refused: an IDN label can render as a look-alike of an official name. */
const hasPunycodeLabel = (domain) => domain.split('.').some((label) => label.startsWith('xn--'));

/** A syntactically valid domain with no punycode label. */
const isPlainDomain = (domain) => DOMAIN_RE.test(domain) && !hasPunycodeLabel(domain);

const isGovHost = (host) => isPlainDomain(host) && host.endsWith('.gov') && host.length > 4;

const isGovernmentDomain = (domain) => isPlainDomain(domain) && GOVERNMENT_EMAIL_SUFFIXES.some((s) => domain.endsWith(s) && domain.length > s.length);

/** Domain equals, or is a subdomain of, the official domain. */
const domainMatches = (domain, official) => domain === official || domain.endsWith('.' + official);

function checkNestedFields(obj, allowed, errors) {
  if (isPlainObject(obj)) for (const k of Object.keys(obj)) if (!allowed.includes(k)) errors.push('unknown_field');
}

/** Optional sourceUrl: public https URL (no credentials, port, IP literal or control characters) on an authoritative host. */
function checkSourceUrl(record, errors) {
  if (record.sourceUrl === undefined) return;
  const normalized = publicHttpsUrl(record.sourceUrl);
  if (normalized === null) { errors.push('public_record_source_url_invalid'); return; }
  const host = new URL(normalized).hostname.replace(/\.$/, '').toLowerCase();
  const rule = SOURCE_URL_HOSTS[lower(record.source)];
  if (!isPlainDomain(host) || typeof rule !== 'function' || !rule(host)) errors.push('public_record_source_url_not_authoritative');
}

function checkPublicRecord(record, kind, errors) {
  if (!isPlainObject(record)) { errors.push('public_record_required'); return; }
  checkNestedFields(record, RECORD_FIELDS[kind], errors);
  const source = lower(record.source);
  if (!PUBLIC_RECORD_SOURCES[kind].includes(source)) errors.push('public_record_source_not_allowed');
  if (lower(record.matchResult) !== 'matched') errors.push('public_record_not_matched');
  const recordId = str(record.recordId);
  if (!RECORD_ID_RE.test(recordId) || recordId.includes('://') || /^[a-z][a-z0-9+.-]*:/i.test(recordId)) errors.push('public_record_id_invalid');
  checkSourceUrl(record, errors);
  if (kind === KIND_GOVERNMENT) {
    // The agency's official domain comes from the public record (or a counsel-approved per-agency list), never the applicant.
    const official = lower(record.officialDomain);
    if (!isGovernmentDomain(official)) errors.push('government_official_domain_missing');
  }
  if (kind === KIND_CHARITY) {
    if (!EIN_RE.test(str(record.ein))) errors.push('relief_charity_ein_invalid');
    if (str(record.subsectionCode) !== '03') errors.push('relief_charity_not_501c3');
    if (record.revoked !== false) errors.push('relief_charity_revocation_not_cleared');
  }
}

/** A charity official domain must be registrable and controlled by the organization alone. */
function isControllableOrgDomain(domain) {
  if (!isPlainDomain(domain) || isFreeMail(domain)) return false;
  if (SHARED_DOMAIN_SUFFIXES.includes(domain)) return false;
  return true;
}

function checkOfficialEmail(email, kind, record, errors) {
  if (!isPlainObject(email)) { errors.push('official_email_required'); return; }
  checkNestedFields(email, EMAIL_FIELDS, errors);
  if (email.verified !== true) errors.push('official_email_not_verified');
  if (!EMAIL_VERIFICATION_METHODS.includes(lower(email.method))) errors.push('official_email_verification_method_insufficient');
  const address = lower(email.address);
  const m = EMAIL_RE.exec(address);
  const domain = m ? m[1] : '';
  if (!m || !isPlainDomain(domain) || address.split('@').length !== 2) { errors.push('official_email_invalid'); return; }
  if (isFreeMail(domain)) { errors.push('official_email_free_mailbox_forbidden'); return; }
  const official = lower(isPlainObject(record) ? record.officialDomain : '');
  if (kind === KIND_GOVERNMENT) {
    if (!isGovernmentDomain(domain)) { errors.push('official_email_not_government_domain'); return; }
    // Bound to the agency named in the public record: any other agency's .gov / .mil mailbox does not count.
    if (isGovernmentDomain(official) && !domainMatches(domain, official)) errors.push('official_email_agency_domain_mismatch');
    return;
  }
  // Relief charity: the official domain comes from the organization's registry record, never from the applicant.
  if (!isControllableOrgDomain(official)) { errors.push('relief_charity_official_domain_missing'); return; }
  if (!domainMatches(domain, official)) errors.push('official_email_domain_mismatch');
}

/** @returns {number|null} epoch ms for a strict, real-calendar ISO-8601 value; null otherwise. */
function parseIsoStrict(value) {
  const s = str(value);
  const m = ISO_DATE_RE.exec(s);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const probe = new Date(Date.UTC(y, mo - 1, d));
  if (probe.getUTCFullYear() !== y || probe.getUTCMonth() !== mo - 1 || probe.getUTCDate() !== d) return null;
  if (m[4] !== undefined && (Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6] || 0) > 60)) return null;
  const at = Date.parse(s.includes('T') ? s : s + 'T00:00:00Z');
  return Number.isFinite(at) ? at : null;
}

function checkScreening(screening, nowMs, errors) {
  checkNestedFields(screening, SCREENING_FIELDS, errors);
  if (!isPlainObject(screening) || lower(screening.result) !== 'clear') { errors.push('sanctions_screening_not_clear'); return; }
  const at = parseIsoStrict(screening.screenedAt);
  if (at === null || !Number.isFinite(nowMs) || at > nowMs) { errors.push('sanctions_screening_date_invalid'); return; }
  if (nowMs - at > SCREENING_MAX_AGE_DAYS * 86_400_000) errors.push('sanctions_screening_stale');
}

/**
 * Validate a VeriNow applicant record. Fail closed: valid is true only with no errors.
 *
 * @param {{applicantType:string,
 *          publicRecord:{source:string, matchResult:string, recordId:string, ein?:string, subsectionCode?:string, revoked?:boolean, officialDomain?:string},
 *          officialEmail:{address:string, verified:boolean},
 *          onboarding:{status:string},
 *          sanctionsScreening:{result:string, screenedAt:string},
 *          categories?:string[]}} input
 * @param {{ now?: number|Date }} [options]
 * @returns {{ valid: boolean, kind: 'government'|'charity'|null, errors: string[], requirements: string[] }}
 */
function validateReliefApplicant(input, { now = Date.now() } = {}) {
  const errors = [];
  const nowMs = now instanceof Date ? now.getTime() : Number(now);
  if (!isPlainObject(input)) return { valid: false, kind: null, errors: ['invalid_body'], requirements: [] };
  for (const k of Object.keys(input)) if (!ALLOWED_FIELDS.includes(k)) errors.push('unknown_field');

  const kind = classifyApplicantKind(input.applicantType);
  if (kind === null) errors.push('unknown_applicant_type');
  const requirements = kind === null ? [] : [
    'public_record_match',
    kind === KIND_GOVERNMENT ? 'official_government_email' : 'official_organization_email',
    'onboarding',
    'ofac_sanctions_screening',
  ];

  if (kind !== null) {
    checkPublicRecord(input.publicRecord, kind, errors);
    checkOfficialEmail(input.officialEmail, kind, input.publicRecord, errors);
    checkNestedFields(input.onboarding, ONBOARDING_FIELDS, errors);
    if (!isPlainObject(input.onboarding) || lower(input.onboarding.status) !== 'complete') errors.push('onboarding_incomplete');
    checkScreening(input.sanctionsScreening, nowMs, errors);
    const categories = input.categories === undefined ? [] : input.categories;
    if (!Array.isArray(categories)) errors.push('categories_invalid');
    else for (const c of categories) {
      const verdict = canApplicantRequestCategory(input.applicantType, c);
      if (!verdict.allowed) errors.push(verdict.reason);
    }
  }
  const unique = [...new Set(errors)];
  return { valid: unique.length === 0, kind, errors: unique, requirements };
}

module.exports = {
  APPLICANT_TYPES,
  KIND_GOVERNMENT,
  KIND_CHARITY,
  PUBLIC_RECORD_SOURCES,
  RELIEF_CATEGORIES,
  FREE_MAIL_DOMAINS,
  GOVERNMENT_EMAIL_SUFFIXES,
  DISPOSABLE_MAIL_DOMAINS,
  SHARED_DOMAIN_SUFFIXES,
  EMAIL_VERIFICATION_METHODS,
  SCREENING_MAX_AGE_DAYS,
  classifyApplicantKind,
  canApplicantRequestCategory,
  validateReliefApplicant,
};
