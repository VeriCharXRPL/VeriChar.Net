'use strict';

/**
 * API security hardening for api.verichar.net (pentest readiness). Zero dependencies.
 *
 * 1. applySecurityHeaders(response): production HTTP security headers on EVERY response
 *    (success, error, 204 preflight, 429), set before any route runs. The API serves JSON
 *    only, so the Content-Security-Policy denies every resource type and every framing.
 * 2. createRateLimiter(): in-memory sliding-window (sliding log) limiter keyed by client
 *    IP. A general budget applies to every request and a stricter MUTATION budget to every
 *    state-changing method: POST (intake, waitlist, wallet proof, Xaman payload, vendor
 *    verification), PUT and PATCH (for example the vendor profile), and DELETE. PUT / PATCH /
 *    DELETE used to count only against the general read budget; they now share the same
 *    mutation bucket as POST (one budget per client IP across all four methods). GET, HEAD,
 *    and OPTIONS preflights use the general budget only. Over budget: 429 rate_limited with
 *    Retry-After and X-RateLimit-* headers.
 * 3. jsonNestingDepth(raw): scans raw JSON text (strings and escapes respected) so a
 *    deeply nested body is refused with 400 invalid_json_depth before JSON.parse.
 *
 * Client IP: Render serves every web service through Cloudflare, which sets
 * CF-Connecting-IP to the connecting client and does not let a client supply its own.
 * The leftmost X-Forwarded-For entry is client-controlled, so it is NEVER trusted here.
 * Override the header with RATE_LIMIT_CLIENT_IP_HEADER; without it the socket address
 * is used. In-memory state is per instance: with several instances, each enforces its
 * own budget (documented in SECURITY_AUDIT_SCOPE.md).
 *
 * Tests: RATE_LIMIT_DISABLED=true (or createApiServer({ rateLimiter: null })) disables
 * the limiter; createRateLimiter({ now }) takes an injected clock so window tests are
 * deterministic.
 */

const SECURITY_HEADERS = Object.freeze({
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'geolocation=(), microphone=(), camera=(), payment=()',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-site',
  'x-permitted-cross-domain-policies': 'none',
});

const MAX_JSON_DEPTH = 12;

/** Methods that count against the stricter mutation budget (RATE_LIMIT_POST_PER_WINDOW). */
const MUTATION_METHODS = Object.freeze(['POST', 'PUT', 'PATCH', 'DELETE']);

/** True when an HTTP method changes state (case-insensitive; Node already upper-cases it). */
function isMutationMethod(method) {
  return typeof method === 'string' && MUTATION_METHODS.includes(method.toUpperCase());
}

const DEFAULT_RATE_LIMITS = Object.freeze({
  windowMs: 60_000,
  generalLimit: 120,
  postLimit: 20,
  maxKeys: 10_000,
});

/** Set every security header (and Cache-Control: no-store) on a Node response. */
function applySecurityHeaders(response, { cacheControl = 'no-store' } = {}) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.setHeader(name, value);
  if (cacheControl) response.setHeader('cache-control', cacheControl);
}

/**
 * Maximum nesting depth of objects/arrays in raw JSON text. Characters inside strings
 * (including escaped quotes) are ignored. Returns 0 for scalars.
 * @param {string} raw
 * @returns {number}
 */
function jsonNestingDepth(raw) {
  let depth = 0;
  let max = 0;
  let inString = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (inString) {
      if (ch === 92 /* \ */) i += 1;
      else if (ch === 34 /* " */) inString = false;
      continue;
    }
    if (ch === 34) inString = true;
    else if (ch === 123 /* { */ || ch === 91 /* [ */) {
      depth += 1;
      if (depth > max) max = depth;
    } else if (ch === 125 /* } */ || ch === 93 /* ] */) {
      depth -= 1;
    }
  }
  return max;
}

class JsonDepthError extends Error {
  constructor(depth, maxDepth = MAX_JSON_DEPTH) {
    super(`JSON nesting depth ${depth} exceeds ${maxDepth}`);
    this.name = 'JsonDepthError';
    this.code = 'invalid_json_depth';
  }
}

/** Throw JsonDepthError when raw JSON nests deeper than maxDepth. */
function assertJsonDepth(raw, maxDepth = MAX_JSON_DEPTH) {
  const depth = jsonNestingDepth(raw);
  if (depth > maxDepth) throw new JsonDepthError(depth, maxDepth);
  return depth;
}

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

function isTrue(value) {
  return typeof value === 'string' && ['1', 'true', 'yes'].includes(value.trim().toLowerCase());
}

/**
 * Sliding-window (sliding log) limiter. Each key keeps the timestamps of its requests
 * inside the window; a request is allowed when fewer than `limit` remain.
 * @param {{ windowMs?: number, now?: () => number, maxKeys?: number }} [opts]
 */
function createSlidingWindow({ windowMs = DEFAULT_RATE_LIMITS.windowMs, now = Date.now, maxKeys = DEFAULT_RATE_LIMITS.maxKeys } = {}) {
  const hits = new Map();
  let lastSweep = now();

  function sweep(t) {
    for (const [key, list] of hits) {
      while (list.length && list[0] <= t - windowMs) list.shift();
      if (list.length === 0) hits.delete(key);
    }
    lastSweep = t;
  }

  return {
    hit(key, limit) {
      const t = now();
      if (t - lastSweep >= windowMs) sweep(t);
      let list = hits.get(key);
      if (list) {
        while (list.length && list[0] <= t - windowMs) list.shift();
      } else {
        if (hits.size >= maxKeys) hits.delete(hits.keys().next().value); // bound memory
        list = [];
        hits.set(key, list);
      }
      if (list.length >= limit) {
        const resetMs = Math.max(0, list[0] + windowMs - t);
        return { allowed: false, limit, remaining: 0, resetMs };
      }
      list.push(t);
      const resetMs = Math.max(0, list[0] + windowMs - t);
      return { allowed: true, limit, remaining: limit - list.length, resetMs };
    },
    size() { return hits.size; },
  };
}

function isRateLimitDisabled(env = process.env) {
  return isTrue(env.RATE_LIMIT_DISABLED);
}

/** Client IP: trusted proxy header (CF-Connecting-IP by default), else the socket address. */
function clientIp(request, header = 'cf-connecting-ip') {
  const fromHeader = header ? request.headers[header.toLowerCase()] : undefined;
  if (typeof fromHeader === 'string' && fromHeader.trim() && fromHeader.length <= 64 && !fromHeader.includes(',')) {
    return fromHeader.trim();
  }
  return request.socket?.remoteAddress || 'unknown';
}

/**
 * @param {{ env?: object, now?: () => number, windowMs?: number, generalLimit?: number,
 *   postLimit?: number, maxKeys?: number, ipHeader?: string, exemptPaths?: string[] }} [opts]
 * @returns {null | { check(request, pathname): object }} null when disabled.
 */
function createRateLimiter({
  env = process.env,
  now = Date.now,
  windowMs = positiveInt(env.RATE_LIMIT_WINDOW_MS, DEFAULT_RATE_LIMITS.windowMs),
  generalLimit = positiveInt(env.RATE_LIMIT_GENERAL_PER_WINDOW, DEFAULT_RATE_LIMITS.generalLimit),
  postLimit = positiveInt(env.RATE_LIMIT_POST_PER_WINDOW, DEFAULT_RATE_LIMITS.postLimit),
  maxKeys = DEFAULT_RATE_LIMITS.maxKeys,
  ipHeader = env.RATE_LIMIT_CLIENT_IP_HEADER || 'cf-connecting-ip',
  exemptPaths = ['/healthz'],
} = {}) {
  if (isRateLimitDisabled(env)) return null;
  const general = createSlidingWindow({ windowMs, now, maxKeys });
  const posts = createSlidingWindow({ windowMs, now, maxKeys });

  return {
    windowMs,
    generalLimit,
    postLimit,
    /**
     * @returns {{ allowed: boolean, limit?: number, remaining?: number, resetMs?: number,
     *   bucket?: string, exempt?: boolean }}
     */
    check(request, pathname) {
      if (exemptPaths.includes(pathname)) return { allowed: true, exempt: true };
      const ip = clientIp(request, ipHeader);
      const g = general.hit(ip, generalLimit);
      if (!g.allowed) return { ...g, bucket: 'general' };
      if (isMutationMethod(request.method)) {
        // POST, PUT, PATCH, and DELETE share ONE mutation bucket per client IP, so switching
        // methods cannot multiply the write budget.
        const p = posts.hit(ip, postLimit);
        return { ...p, bucket: 'mutation' };
      }
      return { ...g, bucket: 'general' };
    },
  };
}

/** X-RateLimit-* headers (and Retry-After when refused) for a check() result. */
function rateLimitHeaders(result) {
  if (!result || result.exempt) return {};
  const resetSeconds = Math.max(1, Math.ceil(result.resetMs / 1000));
  const headers = {
    'x-ratelimit-limit': String(result.limit),
    'x-ratelimit-remaining': String(result.remaining),
    'x-ratelimit-reset': String(resetSeconds),
  };
  if (!result.allowed) headers['retry-after'] = String(resetSeconds);
  return headers;
}

module.exports = {
  SECURITY_HEADERS,
  MAX_JSON_DEPTH,
  MUTATION_METHODS,
  DEFAULT_RATE_LIMITS,
  JsonDepthError,
  applySecurityHeaders,
  jsonNestingDepth,
  assertJsonDepth,
  createSlidingWindow,
  createRateLimiter,
  isRateLimitDisabled,
  clientIp,
  isMutationMethod,
  rateLimitHeaders,
};
