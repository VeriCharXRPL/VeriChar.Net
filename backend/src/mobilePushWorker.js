'use strict';

/**
 * Direct APNs + FCM push worker (Mobile Companion M3; spec "M0 Push & Mobile API Contract" §4–5, option A).
 * Drains mobile_push_deliveries and sends each message straight to Apple (APNs, HTTP/2, ES256 provider JWT
 * from the .p8 key) or Google (FCM HTTP v1, RS256 service-account JWT exchanged for an OAuth2 token).
 * There is no third-party push relay.
 *
 * Every message is rebuilt from the closed event table (mobilePushContract.buildGenericPush) and checked by
 * assertGenericPushPayload() right before it is sent: a refusal suppresses the message, it is never sent.
 * A device is only sent to while it is active, unexpired, and its registering session is not revoked.
 * Provider feedback: APNs 410 (Unregistered / ExpiredToken) and 400 BadDeviceToken, FCM UNREGISTERED (404) and
 * INVALID_ARGUMENT (400) mark the device invalid and stop all sends to it until the app registers again.
 * Retries use exponential backoff (30 s doubling, capped at 1 h) up to 8 attempts.
 *
 * Fail closed: the worker refuses to start unless NETWORK=testnet, MOBILE_PUSH_ENABLED=true, a valid
 * APPLICATION_DATA_KEY, a Postgres DATABASE_URL, and at least one COMPLETE provider configuration.
 * Logs carry counts and error codes only: never a token, a device / account id, or message text.
 *
 * Env (secrets live only in Render, never in git): APNS_KEY_ID, APNS_TEAM_ID, APNS_PRIVATE_KEY (.p8 PEM),
 * APNS_TOPIC (net.verichar.companion[.dev|.preview]), APNS_ENV (sandbox | production), FCM_SERVICE_ACCOUNT_JSON.
 */

const http2 = require('node:http2');
const { createPrivateKey, sign } = require('node:crypto');
const { resolveNetwork } = require('./config');
const { mobilePushGate } = require('./mobilePushApi');
const { PushContractError, assertGenericPushPayload, apnsBody, buildGenericPush, fcmMessage } = require('./mobilePushContract');
const { deriveMobilePushKeys, openPushToken, createPgMobilePushStore } = require('./mobilePushStore');

const APNS_HOSTS = Object.freeze({ sandbox: 'api.sandbox.push.apple.com', production: 'api.push.apple.com' });
const APNS_TOPICS = Object.freeze(['net.verichar.companion', 'net.verichar.companion.dev', 'net.verichar.companion.preview']);
const APNS_JWT_TTL_MS = 50 * 60_000; // Apple: refresh no more than every 20 min, never older than 60 min
const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const GOOGLE_TOKEN_URI = 'https://oauth2.googleapis.com/token';
const MAX_ATTEMPTS = 8;
const BASE_BACKOFF_MS = 30_000;
const MAX_BACKOFF_MS = 60 * 60_000;
const ERROR_RE = /^[A-Za-z0-9_]{1,64}$/;

class PushConfigError extends Error {
  constructor(problems) { super('Mobile push worker refused to start: ' + problems.join('; ') + '.'); this.name = 'PushConfigError'; this.problems = problems; }
}

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const pem = (v) => (typeof v === 'string' ? v.replace(/\\n/g, '\n').trim() : '');
const safeError = (v) => (typeof v === 'string' && ERROR_RE.test(v) ? v : (typeof v === 'string' && v ? 'provider_error' : null));

/** Reads provider credentials. Returns { apns, fcm, problems } (names and reasons only, never values). */
function readPushCredentials(env = process.env) {
  const problems = [];
  let apns = null; let fcm = null;
  const apnsNames = ['APNS_KEY_ID', 'APNS_TEAM_ID', 'APNS_PRIVATE_KEY', 'APNS_TOPIC', 'APNS_ENV'];
  const apnsSet = apnsNames.filter((n) => typeof env[n] === 'string' && env[n].trim() !== '');
  if (apnsSet.length > 0) {
    if (apnsSet.length !== apnsNames.length) problems.push('APNs configuration is incomplete (' + apnsNames.filter((n) => !apnsSet.includes(n)).join(', ') + ' missing)');
    else {
      const keyId = env.APNS_KEY_ID.trim(); const teamId = env.APNS_TEAM_ID.trim(); const topic = env.APNS_TOPIC.trim(); const mode = env.APNS_ENV.trim();
      let key = null;
      try { key = createPrivateKey(pem(env.APNS_PRIVATE_KEY)); } catch { key = null; }
      if (!/^[A-Z0-9]{10}$/.test(keyId)) problems.push('APNS_KEY_ID must be the 10-character key id');
      else if (!/^[A-Z0-9]{10}$/.test(teamId)) problems.push('APNS_TEAM_ID must be the 10-character team id');
      else if (!APNS_TOPICS.includes(topic)) problems.push('APNS_TOPIC must be the companion bundle id');
      else if (!Object.prototype.hasOwnProperty.call(APNS_HOSTS, mode)) problems.push('APNS_ENV must be sandbox or production');
      else if (!key || key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') problems.push('APNS_PRIVATE_KEY must be the .p8 (P-256) key');
      else apns = { keyId, teamId, topic, host: APNS_HOSTS[mode], key };
    }
  }
  const rawFcm = typeof env.FCM_SERVICE_ACCOUNT_JSON === 'string' ? env.FCM_SERVICE_ACCOUNT_JSON.trim() : '';
  if (rawFcm) {
    let sa = null;
    try { sa = JSON.parse(rawFcm); } catch { sa = null; }
    let key = null;
    try { key = sa ? createPrivateKey(pem(sa.private_key)) : null; } catch { key = null; }
    if (!sa || sa.type !== 'service_account' || typeof sa.project_id !== 'string' || !/^[a-z][a-z0-9-]{4,61}[a-z0-9]$/.test(sa.project_id)
      || typeof sa.client_email !== 'string' || !/^[^\s@]+@[^\s@]+\.iam\.gserviceaccount\.com$/.test(sa.client_email)) problems.push('FCM_SERVICE_ACCOUNT_JSON must be a Firebase service-account key');
    else if (sa.token_uri !== undefined && sa.token_uri !== GOOGLE_TOKEN_URI) problems.push('FCM_SERVICE_ACCOUNT_JSON token_uri must be the Google OAuth2 token endpoint');
    else if (!key || key.asymmetricKeyType !== 'rsa') problems.push('FCM_SERVICE_ACCOUNT_JSON private_key must be an RSA key');
    else fcm = { projectId: sa.project_id, clientEmail: sa.client_email, key };
  }
  return { apns, fcm, problems };
}

/** Fail-closed start check. Returns { creds, keys } or throws PushConfigError. */
function assertPushWorkerStartAllowed(env = process.env) {
  const problems = [];
  let network;
  try { network = resolveNetwork(env).name; } catch { network = null; }
  const gate = mobilePushGate({ env, network });
  if (gate === 'mobile_push_testnet_only') problems.push('NETWORK must be testnet');
  if (gate === 'mobile_push_disabled') problems.push('MOBILE_PUSH_ENABLED must be true');
  if (!(typeof env.DATABASE_URL === 'string' && env.DATABASE_URL.trim())) problems.push('DATABASE_URL is required');
  let keys = null;
  try { keys = deriveMobilePushKeys(env.APPLICATION_DATA_KEY, env.APPLICATION_DATA_KEY_PREVIOUS); } catch { problems.push('APPLICATION_DATA_KEY (and APPLICATION_DATA_KEY_PREVIOUS, if set) must be valid'); }
  const creds = readPushCredentials(env);
  problems.push(...creds.problems);
  if (!creds.apns && !creds.fcm && creds.problems.length === 0) problems.push('no push provider is configured (APNS_* or FCM_SERVICE_ACCOUNT_JSON)');
  if (problems.length) throw new PushConfigError(problems);
  return { creds: { apns: creds.apns, fcm: creds.fcm }, keys };
}

// ---------------------------------------------------------------- default network transports

/** HTTP/2 POST to APNs; one cached session per host. */
function createHttp2Transport({ timeoutMs = 10_000 } = {}) {
  const sessions = new Map();
  function session(host) {
    let s = sessions.get(host);
    if (!s || s.closed || s.destroyed) {
      s = http2.connect('https://' + host);
      s.on('error', () => sessions.delete(host));
      s.on('close', () => sessions.delete(host));
      s.unref();
      sessions.set(host, s);
    }
    return s;
  }
  return {
    request({ host, path, headers, body }) {
      return new Promise((resolve, reject) => {
        const req = session(host).request({ ':method': 'POST', ':path': path, ...headers });
        let status = 0; const chunks = [];
        req.setTimeout(timeoutMs, () => req.close(http2.constants.NGHTTP2_CANCEL));
        req.on('response', (h) => { status = Number(h[':status']); });
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => resolve({ status, body: Buffer.concat(chunks).toString('utf8') }));
        req.on('error', reject);
        req.end(body);
      });
    },
    close() { for (const s of sessions.values()) s.close(); sessions.clear(); },
  };
}
/** HTTPS POST via fetch (FCM + Google OAuth2). No redirects. */
function createFetchTransport({ fetchImpl = globalThis.fetch, timeoutMs = 10_000 } = {}) {
  return {
    async post(url, { headers, body }) {
      const res = await fetchImpl(url, { method: 'POST', headers, body, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
      return { status: res.status, body: await res.text() };
    },
  };
}

// ---------------------------------------------------------------- provider clients

function createApnsClient(cfg, { http2Transport, now = Date.now }) {
  let jwt = null; let jwtAt = 0;
  function providerToken() {
    const t = now();
    if (jwt && t - jwtAt < APNS_JWT_TTL_MS) return jwt;
    const input = b64url(JSON.stringify({ alg: 'ES256', kid: cfg.keyId })) + '.' + b64url(JSON.stringify({ iss: cfg.teamId, iat: Math.floor(t / 1000) }));
    const sig = sign('sha256', Buffer.from(input), { key: cfg.key, dsaEncoding: 'ieee-p1363' });
    jwt = input + '.' + b64url(sig); jwtAt = t;
    return jwt;
  }
  return {
    providerToken,
    async send(token, payload) {
      const res = await http2Transport.request({
        host: cfg.host,
        path: '/3/device/' + token,
        headers: {
          authorization: 'bearer ' + providerToken(), 'apns-topic': cfg.topic, 'apns-push-type': 'alert', 'apns-priority': '10',
          'apns-expiration': String(Math.floor(now() / 1000) + 86_400), 'content-type': 'application/json',
        },
        body: JSON.stringify(apnsBody(payload)),
      });
      let reason = null;
      try { reason = res.body ? JSON.parse(res.body).reason || null : null; } catch { reason = null; }
      if (res.status === 200) return { outcome: 'sent', httpStatus: 200 };
      if (res.status === 410) return { outcome: 'unregistered', invalidReason: 'apns_unregistered', httpStatus: 410, error: safeError(reason) || 'Unregistered' };
      if (res.status === 400 && reason === 'BadDeviceToken') return { outcome: 'unregistered', invalidReason: 'bad_token', httpStatus: 400, error: 'BadDeviceToken' };
      if (res.status === 403 && (reason === 'ExpiredProviderToken' || reason === 'InvalidProviderToken')) { jwt = null; return { outcome: 'retry', httpStatus: 403, error: reason }; }
      if (res.status === 429 || res.status >= 500) return { outcome: 'retry', httpStatus: res.status, error: safeError(reason) };
      return { outcome: 'failed', httpStatus: res.status >= 100 && res.status <= 599 ? res.status : null, error: safeError(reason) || 'apns_rejected' };
    },
  };
}

function createFcmClient(cfg, { fetchTransport, now = Date.now }) {
  let access = null; let accessUntil = 0;
  async function accessToken() {
    const t = now();
    if (access && t < accessUntil) return access;
    const iat = Math.floor(t / 1000);
    const input = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.'
      + b64url(JSON.stringify({ iss: cfg.clientEmail, scope: FCM_SCOPE, aud: GOOGLE_TOKEN_URI, iat, exp: iat + 3600 }));
    const assertion = input + '.' + b64url(sign('sha256', Buffer.from(input), cfg.key));
    const res = await fetchTransport.post(GOOGLE_TOKEN_URI, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
    });
    let json = null;
    try { json = JSON.parse(res.body); } catch { json = null; }
    if (res.status !== 200 || !json || typeof json.access_token !== 'string') return null;
    access = json.access_token;
    accessUntil = t + Math.max(60, Math.min(Number(json.expires_in) || 3600, 3600) - 60) * 1000;
    return access;
  }
  return {
    accessToken,
    async send(token, payload) {
      const bearer = await accessToken();
      if (!bearer) return { outcome: 'retry', httpStatus: null, error: 'oauth_unavailable' };
      const res = await fetchTransport.post('https://fcm.googleapis.com/v1/projects/' + cfg.projectId + '/messages:send', {
        headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json; charset=utf-8' },
        body: JSON.stringify(fcmMessage(payload, token)),
      });
      if (res.status === 200) return { outcome: 'sent', httpStatus: 200 };
      let code = null;
      try {
        const e = JSON.parse(res.body).error || {};
        const fcmErr = (e.details || []).find((d) => d && typeof d.errorCode === 'string');
        code = fcmErr ? fcmErr.errorCode : (typeof e.status === 'string' ? e.status : null);
      } catch { code = null; }
      const httpStatus = res.status >= 100 && res.status <= 599 ? res.status : null;
      if (code === 'UNREGISTERED' || (res.status === 404 && !code)) return { outcome: 'unregistered', invalidReason: 'fcm_unregistered', httpStatus, error: 'UNREGISTERED' };
      if (code === 'INVALID_ARGUMENT') return { outcome: 'unregistered', invalidReason: 'bad_token', httpStatus, error: 'INVALID_ARGUMENT' };
      if (res.status === 401) { access = null; return { outcome: 'retry', httpStatus, error: safeError(code) || 'UNAUTHENTICATED' }; }
      if (res.status === 429 || res.status >= 500) return { outcome: 'retry', httpStatus, error: safeError(code) };
      return { outcome: 'failed', httpStatus, error: safeError(code) || 'fcm_rejected' };
    },
  };
}

function backoffMs(attempts) { return Math.min(BASE_BACKOFF_MS * 2 ** Math.max(0, attempts - 1), MAX_BACKOFF_MS); }

/**
 * Builds the dispatcher. transports are injectable so tests never touch the network:
 *   { http2Transport: { request({ host, path, headers, body }) -> { status, body } },
 *     fetchTransport: { post(url, { headers, body }) -> { status, body } } }
 */
function createPushDispatcher({ store, keys, creds, transports = {}, now = Date.now, log = console.log }) {
  const apns = creds.apns ? createApnsClient(creds.apns, { http2Transport: transports.http2Transport || createHttp2Transport(), now }) : null;
  const fcm = creds.fcm ? createFcmClient(creds.fcm, { fetchTransport: transports.fetchTransport || createFetchTransport(), now }) : null;

  async function processPendingPushBatch({ limit = 50 } = {}) {
    const tally = { claimed: 0, sent: 0, retried: 0, failed: 0, unregistered: 0, suppressed: 0 };
    const jobs = await store.claimDue({ limit, maxAttempts: MAX_ATTEMPTS }, now());
    tally.claimed = jobs.length;
    for (const job of jobs) {
      const finish = (status, extra = {}) => store.finishDelivery(job.deliveryId, { status, ...extra }, now());
      if (!job.deviceActive || !job.sessionLive) { await finish('suppressed', { error: job.deviceActive ? 'session_revoked' : 'device_inactive' }); tally.suppressed += 1; continue; }
      let payload;
      try {
        payload = assertGenericPushPayload(buildGenericPush(job.eventType, job.resourceId), job.role);
      } catch (e) {
        await finish('suppressed', { error: e instanceof PushContractError ? 'contract_refused' : 'payload_error' });
        tally.suppressed += 1;
        log('ALERT mobile push: a message failed the generic-text contract and was suppressed (' + (e && e.code ? e.code : 'error') + ').');
        continue;
      }
      const client = job.provider === 'apns' ? apns : job.provider === 'fcm' ? fcm : null;
      if (!client) { await finish('failed', { error: 'provider_not_configured' }); tally.failed += 1; continue; }
      let token;
      try { token = openPushToken(keys, { deviceId: job.deviceId, provider: job.provider, platform: job.platform }, job.sealed); } catch {
        await finish('suppressed', { error: 'token_unreadable' }); tally.suppressed += 1; continue;
      }
      let r;
      try { r = await client.send(token, payload); } catch { r = { outcome: 'retry', httpStatus: null, error: 'network_error' }; }
      const extra = { httpStatus: r.httpStatus ?? null, error: r.error ?? null };
      if (r.outcome === 'sent') { await finish('sent', extra); tally.sent += 1; } else if (r.outcome === 'unregistered') {
        await store.markDeviceInvalid(job.deviceId, r.invalidReason, now());
        await finish('unregistered', extra); tally.unregistered += 1;
      } else if (r.outcome === 'retry' && job.attempts < MAX_ATTEMPTS) {
        await finish('retry', { ...extra, retryAtMs: now() + backoffMs(job.attempts) }); tally.retried += 1;
      } else { await finish('failed', extra); tally.failed += 1; }
    }
    return tally;
  }
  return { processPendingPushBatch, apns, fcm };
}

/** Polling loop: drain, sleep, sweep every 10 minutes. Stops when signal aborts. */
async function runMobilePushWorker({ env = process.env, store = null, transports = {}, intervalMs = 5_000, sweepEveryMs = 10 * 60_000, signal, log = console.log, now = Date.now } = {}) {
  const { creds, keys } = assertPushWorkerStartAllowed(env);
  const s = store || createPgMobilePushStore({ connectionString: env.DATABASE_URL.trim() });
  const dispatcher = createPushDispatcher({ store: s, keys, creds, transports, now, log });
  log('Mobile push worker on (Testnet; ' + [creds.apns ? 'APNs' : null, creds.fcm ? 'FCM' : null].filter(Boolean).join(' + ') + ' direct).');
  let lastSweep = 0;
  while (!signal?.aborted) {
    try {
      const t = await dispatcher.processPendingPushBatch();
      if (t.claimed) log('Mobile push batch: ' + JSON.stringify(t));
      if (now() - lastSweep >= sweepEveryMs) { const sw = await s.sweep({}, now()); lastSweep = now(); if (Object.values(sw).some(Boolean)) log('Mobile push sweep: ' + JSON.stringify(sw)); }
    } catch { log('Mobile push batch failed; retrying.'); }
    await new Promise((resolve) => { const t = setTimeout(resolve, intervalMs); signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true }); });
  }
}

if (require.main === module) {
  runMobilePushWorker().catch((error) => {
    console.error(error instanceof PushConfigError ? error.message : 'Mobile push worker stopped (' + (error && error.code ? error.code : 'error') + ').');
    process.exit(1);
  });
}

module.exports = {
  APNS_HOSTS, APNS_TOPICS, MAX_ATTEMPTS, PushConfigError, backoffMs,
  readPushCredentials, assertPushWorkerStartAllowed, createHttp2Transport, createFetchTransport,
  createApnsClient, createFcmClient, createPushDispatcher, runMobilePushWorker,
};
