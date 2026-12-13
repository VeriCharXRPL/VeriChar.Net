'use strict';

/**
 * Mobile push device routes + the outbox notifier (Mobile Companion M3; spec "M0 Push & Mobile API
 * Contract" §3). Testnet only, charity + vendor only, generic text only, zero custody.
 *
 *   POST   /v1/mobile/devices            register / refresh this phone (FULL session: passcode + 2-step)
 *   GET    /v1/mobile/devices            this account's active phones (FULL session); never a token
 *   DELETE /v1/mobile/devices/:deviceId  stop pushes to one phone (any live session); 204, no oracle
 *
 * Auth: Authorization: Bearer vcas_<64 hex> (the account session from accountSecurityApi.js). Native apps
 * send no browser Origin and api.js adds no CORS headers on /v1/mobile/* (a web page must never call them).
 * Gates (fail closed): 503 mobile_push_testnet_only unless NETWORK is testnet, 503 mobile_push_disabled unless
 * MOBILE_PUSH_ENABLED=true, 503 push_privacy_unavailable without a valid APPLICATION_DATA_KEY (registration).
 * The push token is sealed (AES-256-GCM, HKDF subkey of APPLICATION_DATA_KEY) before it is stored and is
 * never returned or logged. Revocation on logout / passcode change / reset / lockout is wired in
 * accountSecurityApi.js; delivery-state events are enqueued through createMobilePushNotifier().
 */

const { createHash, randomUUID } = require('node:crypto');
const sec = require('./accountSecurity');
const { clientIp, createSlidingWindow } = require('./securityHeaders');
const { buildGenericPush, eventAllowedForRole, PUSH_ROLES, UUID_V4 } = require('./mobilePushContract');
const { deriveMobilePushKeys, pushTokenBlindIndexes, sealPushToken } = require('./mobilePushStore');

const MAX_DEVICES = 5;
const DEVICE_TTL_MS = 90 * 86_400_000;
const PER_ACCOUNT_PER_MIN = 10;
const PER_IP_PER_MIN = 30;
const BODY_KEYS = Object.freeze(['deviceInstallId', 'platform', 'provider', 'pushToken', 'appVersion']);
const PROVIDER_FOR = Object.freeze({ ios: 'apns', android: 'fcm' });
const TOKEN_RE = Object.freeze({ apns: /^[0-9a-f]{64,200}$/i, fcm: /^[A-Za-z0-9_:-]{100,4096}$/ });
const VERSION_RE = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/;
const DEVICE_PATH = /^\/v1\/mobile\/devices\/([^/]+)$/;
const sha256 = (v) => createHash('sha256').update(v).digest('hex');

/** MOBILE_PUSH_ENABLED=true and NETWORK=testnet, else the 503 code that applies (null = open). */
function mobilePushGate({ env = process.env, network } = {}) {
  if (network !== 'testnet') return 'mobile_push_testnet_only';
  if (env.MOBILE_PUSH_ENABLED !== 'true') return 'mobile_push_disabled';
  return null;
}

function versionTuple(v) { const m = VERSION_RE.exec(v); return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null; }
function versionBelow(v, min) {
  const a = versionTuple(v); const b = versionTuple(min);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] < b[i];
  return false;
}

/** Validates the exact registration body; returns { value } or { error }. */
function validateRegistration(body) {
  if (!Object.keys(body).every((k) => BODY_KEYS.includes(k))) return { error: 'unknown_field' };
  const { deviceInstallId, platform, provider, pushToken, appVersion } = body;
  if (typeof deviceInstallId !== 'string' || !UUID_V4.test(deviceInstallId)) return { error: 'invalid_device_install_id' };
  if (platform !== 'ios' && platform !== 'android') return { error: 'invalid_platform' };
  if (provider !== 'apns' && provider !== 'fcm') return { error: 'invalid_provider' };
  if (PROVIDER_FOR[platform] !== provider) return { error: 'provider_platform_mismatch' };
  if (typeof pushToken !== 'string' || !TOKEN_RE[provider].test(pushToken)) return { error: 'invalid_push_token' };
  if (typeof appVersion !== 'string' || !VERSION_RE.test(appVersion)) return { error: 'invalid_app_version' };
  const token = provider === 'apns' ? pushToken.toLowerCase() : pushToken;
  return { value: { deviceInstallId: deviceInstallId.toLowerCase(), platform, provider, token, appVersion } };
}

/**
 * Enqueues generic events for an account's active phones. Never throws and never logs ids, names or
 * addresses: a push is a convenience, it must not break the money / delivery path that triggered it.
 * notify({ eventType, resourceId, accountId? | role + address, bucket?, excludeDeviceId? }) -> queued count
 */
function createMobilePushNotifier({ store, accountStore, env = process.env, network, now = Date.now, log = console.error } = {}) {
  const enabled = () => store && mobilePushGate({ env, network }) === null;
  return {
    enabled,
    async notify({ eventType, resourceId, accountId = null, role = null, address = null, bucket = 'once', excludeDeviceId = null }) {
      if (!enabled()) return 0;
      try {
        buildGenericPush(eventType, resourceId); // closed event list + opaque UUIDv4 id, or throw
        let id = accountId;
        if (!id) {
          if (!PUSH_ROLES.includes(role) || !eventAllowedForRole(eventType, role) || typeof address !== 'string' || !accountStore) return 0;
          const account = await accountStore.getAccount(role, address);
          if (!account) return 0;
          id = account.id;
        }
        const dedupeKey = sha256(eventType + '|' + resourceId.toLowerCase() + '|' + String(bucket));
        return await store.enqueue({ accountId: id, eventType, resourceId: resourceId.toLowerCase(), dedupeKey, excludeDeviceId }, now());
      } catch (e) {
        log('Mobile push enqueue skipped (' + (e && e.code ? e.code : 'error') + ').');
        return 0;
      }
    },
  };
}

function createMobilePushRoutes({
  sendJson, readBody, store, accountRoutes, notifier = null, applicationDataKey = null, previousApplicationDataKey,
  env = process.env, network, now = Date.now,
}) {
  const limiter = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 10_000 });
  const err = (response, code, status = 400, extra = {}, headers = {}) => sendJson(response, status, { error: code, ...extra }, headers);
  const limited = (response) => err(response, 'rate_limited', 429, {}, { 'retry-after': '60' });
  const ipAllowed = (request) => limiter.hit('ip:' + clientIp(request), PER_IP_PER_MIN).allowed;
  const accountAllowed = (accountId) => limiter.hit('acct:' + accountId, PER_ACCOUNT_PER_MIN).allowed;
  let keys = null;
  const pushKeys = () => {
    if (!keys) keys = deriveMobilePushKeys(applicationDataKey, previousApplicationDataKey === undefined ? env.APPLICATION_DATA_KEY_PREVIOUS : previousApplicationDataKey);
    return keys;
  };
  const supportedRole = (response, account) => {
    if (PUSH_ROLES.includes(account.role)) return true;
    err(response, 'role_not_supported', 403); return false;
  };

  async function handleRegister(request, response) {
    if (!ipAllowed(request)) return limited(response);
    let k;
    try { k = pushKeys(); } catch { return err(response, 'push_privacy_unavailable', 503); }
    const ctx = await accountRoutes.requireSession(request, response, 'full'); if (!ctx) return undefined;
    if (!supportedRole(response, ctx.account)) return undefined;
    if (!accountAllowed(ctx.account.id)) return limited(response);
    const body = await readBody(request);
    if (body === null || typeof body !== 'object' || Array.isArray(body)) return err(response, 'invalid_json');
    try { sec.assertZeroKnowledgeBody(body); } catch (e) { return err(response, 'forbidden_field', 400, { fields: e.fields }); }
    const checked = validateRegistration(body);
    if (checked.error) return err(response, checked.error);
    const v = checked.value;
    const min = typeof env.MIN_MOBILE_APP_VERSION === 'string' ? env.MIN_MOBILE_APP_VERSION.trim() : '';
    if (min && versionBelow(v.appVersion, min)) return err(response, 'upgrade_required', 426, { minAppVersion: min });
    const nowMs = now();
    const out = await store.upsertDevice({
      accountId: ctx.account.id, role: ctx.account.role, deviceInstallId: v.deviceInstallId, platform: v.platform, provider: v.provider,
      blindIndexes: pushTokenBlindIndexes(k, v.provider, v.token), tokenHint: v.token.slice(-4), appVersion: v.appVersion,
      sessionTokenHash: ctx.tokenHash, maxDevices: MAX_DEVICES, ttlMs: DEVICE_TTL_MS, newDeviceId: randomUUID(),
      seal: (deviceId) => sealPushToken(k, { deviceId, provider: v.provider, platform: v.platform }, v.token),
    }, nowMs);
    if (out.conflict === 'device_cap_reached') return err(response, out.conflict, 409, { maxDevices: MAX_DEVICES });
    if (out.conflict) return err(response, out.conflict, 409);
    // A new phone on the account: tell the account's OTHER phones (generic "review your account security").
    if (out.created && notifier) {
      await notifier.notify({ eventType: 'account_security_alert', resourceId: out.device.deviceId, accountId: ctx.account.id, bucket: 'new_device', excludeDeviceId: out.device.deviceId });
    }
    return sendJson(response, out.created ? 201 : 200, { network: 'testnet', device: out.device });
  }

  async function handleList(request, response) {
    if (!ipAllowed(request)) return limited(response);
    const ctx = await accountRoutes.requireSession(request, response, 'full'); if (!ctx) return undefined;
    if (!supportedRole(response, ctx.account)) return undefined;
    if (!accountAllowed(ctx.account.id)) return limited(response);
    const devices = await store.listActiveDevices(ctx.account.id, now());
    return sendJson(response, 200, { network: 'testnet', maxDevices: MAX_DEVICES, devices });
  }

  async function handleRevoke(request, response, rawId) {
    if (!ipAllowed(request)) return limited(response);
    if (!UUID_V4.test(rawId)) return err(response, 'invalid_device_id');
    // Any live session: someone locked out of the passcode / 2-step can still stop pushes.
    const ctx = await accountRoutes.requireSession(request, response, 'wallet'); if (!ctx) return undefined;
    if (!accountAllowed(ctx.account.id)) return limited(response);
    await store.revokeDevice(ctx.account.id, rawId.toLowerCase(), 'user_revoked', now());
    response.writeHead(204, { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    response.end();
    return undefined;
  }

  return async function handleMobile(request, response, url) {
    if (url.pathname !== '/v1/mobile/devices' && !DEVICE_PATH.test(url.pathname)) return false;
    const gate = mobilePushGate({ env, network });
    try {
      if (url.pathname === '/v1/mobile/devices') {
        if (request.method !== 'GET' && request.method !== 'POST') { err(response, 'method_not_allowed', 405, {}, { allow: 'GET, POST' }); return true; }
        if (gate) { err(response, gate, 503); return true; }
        await (request.method === 'POST' ? handleRegister(request, response) : handleList(request, response));
        return true;
      }
      if (request.method !== 'DELETE') { err(response, 'method_not_allowed', 405, {}, { allow: 'DELETE' }); return true; }
      if (gate) { err(response, gate, 503); return true; }
      await handleRevoke(request, response, DEVICE_PATH.exec(url.pathname)[1]);
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      console.error('Mobile device request failed.');
      if (!response.headersSent) err(response, 'mobile_push_unavailable', 503);
    }
    return true;
  };
}

module.exports = {
  MAX_DEVICES, DEVICE_TTL_MS, mobilePushGate, validateRegistration, versionBelow, createMobilePushNotifier, createMobilePushRoutes,
};
