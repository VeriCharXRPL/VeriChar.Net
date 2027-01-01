'use strict';

/**
 * Mobile push device + outbox store (migrations/020_mobile_push_devices.sql, Mobile Companion M3), two
 * implementations with one interface like the other stores: createMemoryMobilePushStore() for local
 * development and tests, createPgMobilePushStore() for Postgres.
 *
 * A device row holds only: the account id and role (charity | vendor), a random app install id, platform +
 * provider (apns | fcm, direct; no relay), the push token SEALED with AES-256-GCM plus a keyed blind index,
 * a 4-character hint, the app version, and the hash of the session that registered it. The outbox holds a
 * closed event type and an opaque random id, never text. Tokens are sealed / opened only in this process
 * (keys are HKDF-SHA-256 subkeys of APPLICATION_DATA_KEY and never reach Postgres) and are never returned
 * by any API or written to a log.
 *
 * Interface (all async):
 *   upsertDevice({ accountId, role, deviceInstallId, platform, provider, blindIndexes, tokenHint, appVersion,
 *                  sessionTokenHash, maxDevices, ttlMs, newDeviceId, seal }, nowMs)
 *       -> { device, created } | { conflict: 'device_cap_reached' | 'device_identity_mismatch' }
 *       seal(deviceId) -> { ciphertext, nonce, authTag } is called once the row's id is known (it is in the AAD).
 *       Idempotent per (account, install). Any other ACTIVE row holding the same physical token is revoked
 *       ('token_replaced') in the same step.
 *   listActiveDevices(accountId, nowMs) -> device views (no token material)
 *   revokeDevice(accountId, deviceId, reason, nowMs) -> count          only the caller's own row
 *   revokeAccountDevices(accountId, reason, nowMs) -> count
 *   revokeSessionDevices(sessionTokenHash, reason, nowMs) -> count
 *   enqueue({ accountId, eventType, resourceId, dedupeKey, excludeDeviceId }, nowMs) -> queued count
 *       one outbox row per ACTIVE, unexpired device whose session is not revoked and whose role may receive it
 *   claimDue({ limit, leaseMs, maxAttempts }, nowMs) -> jobs   (status 'sending', attempts + 1, leased)
 *   finishDelivery(deliveryId, { status, httpStatus, error, retryAtMs }, nowMs)
 *   markDeviceInvalid(deviceId, reason, nowMs)
 *   sweep({ retentionMs }, nowMs) -> { expired, sessionEnded, purgedDeliveries, purgedDevices }
 */

const { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, randomUUID } = require('node:crypto');
const { Pool } = require('pg');
const { getApplicationDataKey, getPreviousApplicationDataKey } = require('./applicationData');
const { withKeyHeader, openSealedBytes } = require('./sealedRecordKey');
const { eventAllowedForRole } = require('./mobilePushContract');

const ENC_INFO = 'verichar mobile push token encryption v1';
const INDEX_INFO = 'verichar mobile push token blind index v1';
const REVOKE_REASONS = Object.freeze(['user_revoked', 'logout', 'session_ended', 'passcode_rotated', 'account_reset', 'account_locked',
  'account_suspended', 'account_deleted', 'token_replaced', 'apns_unregistered', 'fcm_unregistered', 'bad_token', 'expired']);
const INVALID_REASONS = Object.freeze(['apns_unregistered', 'fcm_unregistered', 'bad_token']);
const DELIVERY_FINAL = Object.freeze(['sent', 'failed', 'unregistered', 'suppressed']);
const iso = (v) => (v == null ? null : new Date(v).toISOString());

// ---------------------------------------------------------------- token crypto

function subkeys(master) {
  return {
    encKey: Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), ENC_INFO, 32)),
    indexKey: Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), INDEX_INFO, 32)),
  };
}
/** HKDF-SHA-256 subkeys of APPLICATION_DATA_KEY (+ the read-only previous key). Throws without a valid key. */
function deriveMobilePushKeys(applicationDataKey, previousApplicationDataKey) {
  const master = Buffer.isBuffer(applicationDataKey) ? applicationDataKey : getApplicationDataKey(applicationDataKey);
  if (master.length !== 32) throw new Error('APPLICATION_DATA_KEY must be 32 bytes encoded as 64 hexadecimal characters.');
  const previous = getPreviousApplicationDataKey(previousApplicationDataKey, master);
  return Object.freeze({ ...subkeys(master), previous: previous ? subkeys(previous) : null });
}
const aad = ({ deviceId, provider, platform }) => Buffer.from(deviceId + ':' + provider + ':' + platform, 'utf8');
function indexWith(indexKey, provider, token) {
  return createHmac('sha256', indexKey).update('push:' + provider + ':' + token, 'utf8').digest('hex');
}
/** [current, previous?] blind indexes of one physical token. */
function pushTokenBlindIndexes(keys, provider, token) {
  const out = [indexWith(keys.indexKey, provider, token)];
  if (keys.previous) out.push(indexWith(keys.previous.indexKey, provider, token));
  return out;
}
function sealPushToken(keys, binding, token) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', keys.encKey, nonce);
  const header = withKeyHeader(keys.encKey, Buffer.alloc(0));
  cipher.setAAD(Buffer.concat([aad(binding), header]));
  const ciphertext = withKeyHeader(keys.encKey, Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]));
  return { ciphertext, nonce, authTag: cipher.getAuthTag() };
}
function openWith(encKey, binding, sealed) {
  return (body, bodyAad) => {
    if (!(sealed.authTag instanceof Uint8Array) || sealed.authTag.length !== 16) throw new Error('push_token_unreadable');
    const d = createDecipheriv('aes-256-gcm', encKey, sealed.nonce, { authTagLength: 16 });
    d.setAAD(bodyAad || aad(binding));
    d.setAuthTag(sealed.authTag);
    return Buffer.concat([d.update(body), d.final()]).toString('utf8');
  };
}
/**
 * Opens under the current key, then the previous key. Throws when neither authenticates.
 * Tokens with a key id header and tokens sealed before it (no header) are both read.
 */
function openPushToken(keys, binding, sealed) {
  const opened = openSealedBytes(Buffer.from(sealed.ciphertext), aad(binding), [
    { key: keys.encKey, open: openWith(keys.encKey, binding, sealed) },
    { key: keys.previous ? keys.previous.encKey : null, open: openWith(keys.previous ? keys.previous.encKey : null, binding, sealed) },
  ]);
  if (!opened) throw new Error('push_token_unreadable');
  return opened.plaintext;
}

// ---------------------------------------------------------------- views

function deviceView(d) {
  return {
    deviceId: d.deviceId, deviceInstallId: d.deviceInstallId, platform: d.platform, provider: d.provider, role: d.role,
    tokenStatus: d.tokenStatus, tokenHint: d.tokenHint, appVersion: d.appVersion,
    createdAt: iso(d.createdAt), lastSeenAt: iso(d.lastSeenAt), expiresAt: iso(d.expiresAt),
  };
}
function checkReason(reason) { if (!REVOKE_REASONS.includes(reason)) throw new Error('unknown push device status reason'); }
const sealedOf = (d) => ({ ciphertext: Buffer.from(d.tokenCiphertext), nonce: Buffer.from(d.tokenNonce), authTag: Buffer.from(d.tokenAuthTag) });
function checkSealed(s) {
  if (!s || !Buffer.isBuffer(s.ciphertext) || s.ciphertext.length < 16 || s.ciphertext.length > 4200
    || !Buffer.isBuffer(s.nonce) || s.nonce.length !== 12 || !Buffer.isBuffer(s.authTag) || s.authTag.length !== 16) throw new Error('push token seal invalid');
}

// ---------------------------------------------------------------- memory

/**
 * @param {{ getSession?: (tokenHash: string) => Promise<object|null>, now?: () => number }} opts
 *   getSession: the account-security store's getSession, so push stops with a revoked session.
 */
function createMemoryMobilePushStore({ getSession = async () => null, now = Date.now } = {}) {
  const devices = new Map();
  const deliveries = new Map();
  const liveSession = async (hash) => { const s = await getSession(hash); return Boolean(s && !s.revokedAt); };
  const revoke = (d, reason, nowMs, status = 'revoked') => {
    d.tokenStatus = status; d.statusReason = reason; d.revokedAt = iso(nowMs);
  };
  return {
    kind: 'memory',
    async upsertDevice(rec, nowMs = now()) {
      // Synchronous body: every check and write runs in one event-loop turn.
      let mine = null;
      for (const d of devices.values()) if (d.accountId === rec.accountId && d.deviceInstallId === rec.deviceInstallId) mine = d;
      if (mine && (mine.platform !== rec.platform || mine.provider !== rec.provider || mine.role !== rec.role)) return { conflict: 'device_identity_mismatch' };
      const deviceId = mine ? mine.deviceId : rec.newDeviceId;
      const active = [...devices.values()].filter((d) => d.accountId === rec.accountId && d.tokenStatus === 'active' && d.deviceId !== deviceId
        && !rec.blindIndexes.includes(d.tokenBlindIndex));
      if (active.length >= rec.maxDevices) return { conflict: 'device_cap_reached' };
      const sealed = rec.seal(deviceId); checkSealed(sealed);
      for (const d of devices.values()) {
        if (d.deviceId !== deviceId && d.tokenStatus === 'active' && rec.blindIndexes.includes(d.tokenBlindIndex)) revoke(d, 'token_replaced', nowMs);
      }
      const t = iso(nowMs);
      const row = mine || { deviceId, accountId: rec.accountId, role: rec.role, deviceInstallId: rec.deviceInstallId, platform: rec.platform, provider: rec.provider, createdAt: t };
      Object.assign(row, {
        tokenCiphertext: sealed.ciphertext, tokenNonce: sealed.nonce, tokenAuthTag: sealed.authTag, tokenBlindIndex: rec.blindIndexes[0],
        tokenHint: rec.tokenHint, appVersion: rec.appVersion, sessionTokenHash: rec.sessionTokenHash, tokenStatus: 'active',
        statusReason: null, revokedAt: null, lastSeenAt: t, expiresAt: iso(nowMs + rec.ttlMs),
      });
      devices.set(deviceId, row);
      return { device: deviceView(row), created: !mine };
    },
    async listActiveDevices(accountId, nowMs = now()) {
      return [...devices.values()].filter((d) => d.accountId === accountId && d.tokenStatus === 'active' && Date.parse(d.expiresAt) > nowMs)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt)).map(deviceView);
    },
    async revokeDevice(accountId, deviceId, reason, nowMs = now()) {
      checkReason(reason);
      const d = devices.get(deviceId);
      if (!d || d.accountId !== accountId || d.tokenStatus !== 'active') return 0;
      revoke(d, reason, nowMs); return 1;
    },
    async revokeAccountDevices(accountId, reason, nowMs = now()) {
      checkReason(reason);
      let n = 0;
      for (const d of devices.values()) if (d.accountId === accountId && d.tokenStatus === 'active') { revoke(d, reason, nowMs); n += 1; }
      return n;
    },
    async revokeSessionDevices(sessionTokenHash, reason, nowMs = now()) {
      checkReason(reason);
      let n = 0;
      for (const d of devices.values()) if (d.sessionTokenHash === sessionTokenHash && d.tokenStatus === 'active') { revoke(d, reason, nowMs); n += 1; }
      return n;
    },
    async enqueue({ accountId, eventType, resourceId, dedupeKey, excludeDeviceId = null }, nowMs = now()) {
      const targets = [];
      for (const d of devices.values()) {
        if (d.accountId !== accountId || d.tokenStatus !== 'active' || Date.parse(d.expiresAt) <= nowMs || d.deviceId === excludeDeviceId) continue;
        if (!eventAllowedForRole(eventType, d.role)) continue;
        targets.push(d);
      }
      let n = 0;
      for (const d of targets) {
        if (!(await liveSession(d.sessionTokenHash))) continue;
        const key = d.deviceId + ':' + dedupeKey;
        if ([...deliveries.values()].some((x) => x.key === key)) continue;
        const id = randomUUID();
        deliveries.set(id, { deliveryId: id, key, deviceId: d.deviceId, eventType, resourceId: resourceId.toLowerCase(), dedupeKey, status: 'queued', attempts: 0,
          notBefore: nowMs, providerHttpStatus: null, providerError: null, createdAt: iso(nowMs), sentAt: null });
        n += 1;
      }
      return n;
    },
    async claimDue({ limit = 50, leaseMs = 60_000, maxAttempts = 8 } = {}, nowMs = now()) {
      const out = [];
      const due = [...deliveries.values()].filter((x) => (x.status === 'queued' || x.status === 'sending') && x.notBefore <= nowMs)
        .sort((a, b) => a.notBefore - b.notBefore);
      for (const x of due) {
        if (x.attempts >= maxAttempts) { Object.assign(x, { status: 'failed', providerError: 'max_attempts' }); continue; }
        if (out.length >= limit) break;
        Object.assign(x, { status: 'sending', attempts: x.attempts + 1, notBefore: nowMs + leaseMs });
        const d = devices.get(x.deviceId);
        out.push({
          deliveryId: x.deliveryId, deviceId: x.deviceId, eventType: x.eventType, resourceId: x.resourceId, attempts: x.attempts,
          role: d.role, platform: d.platform, provider: d.provider, sealed: sealedOf(d),
          deviceActive: d.tokenStatus === 'active' && Date.parse(d.expiresAt) > nowMs, sessionLive: await liveSession(d.sessionTokenHash),
        });
      }
      return out;
    },
    async finishDelivery(deliveryId, { status, httpStatus = null, error = null, retryAtMs = null }, nowMs = now()) {
      const x = deliveries.get(deliveryId);
      if (!x) return;
      if (status === 'retry') Object.assign(x, { status: 'queued', notBefore: retryAtMs, providerHttpStatus: httpStatus, providerError: error });
      else if (DELIVERY_FINAL.includes(status)) Object.assign(x, { status, providerHttpStatus: httpStatus, providerError: error, sentAt: status === 'sent' ? iso(nowMs) : null });
      else throw new Error('unknown delivery status');
    },
    async markDeviceInvalid(deviceId, reason, nowMs = now()) {
      if (!INVALID_REASONS.includes(reason)) throw new Error('unknown invalid reason');
      const d = devices.get(deviceId);
      if (d && d.tokenStatus === 'active') revoke(d, reason, nowMs, 'invalid');
    },
    async sweep({ retentionMs = 30 * 86_400_000 } = {}, nowMs = now()) {
      const out = { expired: 0, sessionEnded: 0, purgedDeliveries: 0, purgedDevices: 0 };
      for (const d of devices.values()) {
        if (d.tokenStatus !== 'active') continue;
        if (Date.parse(d.expiresAt) <= nowMs) { revoke(d, 'expired', nowMs); out.expired += 1; } else if (!(await liveSession(d.sessionTokenHash))) { revoke(d, 'session_ended', nowMs); out.sessionEnded += 1; }
      }
      for (const [id, x] of deliveries) if (Date.parse(x.createdAt) <= nowMs - retentionMs) { deliveries.delete(id); out.purgedDeliveries += 1; }
      for (const [id, d] of devices) {
        if (d.tokenStatus !== 'active' && Date.parse(d.revokedAt) <= nowMs - retentionMs) {
          devices.delete(id); out.purgedDevices += 1;
          for (const [xid, x] of deliveries) if (x.deviceId === id) deliveries.delete(xid);
        }
      }
      return out;
    },
    // Test / audit helpers (never exposed over HTTP).
    async _rawDevice(deviceId) { const d = devices.get(deviceId); return d ? { ...d } : null; },
    async _deliveries() { return [...deliveries.values()].map((x) => ({ ...x })); },
  };
}

// ---------------------------------------------------------------- Postgres

function deviceFromRow(r) {
  return r ? {
    deviceId: r.device_id, accountId: r.account_id, role: r.role, deviceInstallId: r.device_install_id, platform: r.platform, provider: r.provider,
    tokenStatus: r.token_status, statusReason: r.status_reason, tokenHint: r.token_hint, appVersion: r.app_version,
    createdAt: iso(r.created_at), lastSeenAt: iso(r.last_seen_at), expiresAt: iso(r.expires_at), revokedAt: iso(r.revoked_at),
  } : null;
}

function createPgMobilePushStore({ pool = null, connectionString = process.env.DATABASE_URL, getPool: externalGetPool = null } = {}) {
  let own = pool;
  const getPool = () => {
    if (externalGetPool) return externalGetPool();
    if (!own) own = new Pool({ connectionString, max: 4 });
    return own;
  };
  const q = (text, params) => getPool().query(text, params);
  async function tx(fn) {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const out = await fn(client);
      if (out && out.conflict) await client.query('ROLLBACK'); else await client.query('COMMIT');
      return out;
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      client.release();
    }
  }
  return {
    kind: 'postgres',
    getPool,
    async upsertDevice(rec, nowMs = Date.now()) {
      return tx(async (c) => {
        // Serialise registrations per account so the cap and the token move cannot race.
        await c.query("SELECT pg_advisory_xact_lock(hashtext('mobile_push:' || $1::text))", [rec.accountId]);
        const cur = await c.query('SELECT * FROM mobile_push_devices WHERE account_id = $1 AND device_install_id = $2 FOR UPDATE', [rec.accountId, rec.deviceInstallId]);
        const mine = deviceFromRow(cur.rows[0]);
        if (mine && (mine.platform !== rec.platform || mine.provider !== rec.provider || mine.role !== rec.role)) return { conflict: 'device_identity_mismatch' };
        const deviceId = mine ? mine.deviceId : rec.newDeviceId;
        const cap = await c.query("SELECT count(*)::int AS n FROM mobile_push_devices WHERE account_id = $1 AND token_status = 'active' AND device_id <> $2 AND NOT (token_blind_index = ANY($3::text[]))",
          [rec.accountId, deviceId, rec.blindIndexes]);
        if (cap.rows[0].n >= rec.maxDevices) return { conflict: 'device_cap_reached' };
        const t = iso(nowMs);
        await c.query("UPDATE mobile_push_devices SET token_status = 'revoked', status_reason = 'token_replaced', revoked_at = $3 WHERE token_status = 'active' AND device_id <> $1 AND token_blind_index = ANY($2::text[])",
          [deviceId, rec.blindIndexes, t]);
        const sealed = rec.seal(deviceId); checkSealed(sealed);
        const vals = [deviceId, rec.accountId, rec.role, rec.deviceInstallId, rec.platform, rec.provider, sealed.ciphertext, sealed.nonce, sealed.authTag,
          rec.blindIndexes[0], rec.tokenHint, rec.appVersion, rec.sessionTokenHash, t, iso(nowMs + rec.ttlMs)];
        const out = mine
          ? await c.query("UPDATE mobile_push_devices SET token_ciphertext = $7, token_nonce = $8, token_auth_tag = $9, token_blind_index = $10, token_hint = $11, app_version = $12, "
            + "session_token_hash = $13, token_status = 'active', status_reason = NULL, revoked_at = NULL, last_seen_at = $14, expires_at = $15 "
            + 'WHERE device_id = $1 AND account_id = $2 AND role = $3 AND device_install_id = $4 AND platform = $5 AND provider = $6 RETURNING *', vals)
          : await c.query('INSERT INTO mobile_push_devices (device_id, account_id, role, device_install_id, platform, provider, token_ciphertext, token_nonce, token_auth_tag, '
            + 'token_blind_index, token_hint, app_version, session_token_hash, created_at, last_seen_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14, $15) RETURNING *', vals);
        return { device: deviceView(deviceFromRow(out.rows[0])), created: !mine };
      });
    },
    async listActiveDevices(accountId, nowMs = Date.now()) {
      const { rows } = await q("SELECT * FROM mobile_push_devices WHERE account_id = $1 AND token_status = 'active' AND expires_at > $2 ORDER BY created_at", [accountId, iso(nowMs)]);
      return rows.map((r) => deviceView(deviceFromRow(r)));
    },
    async revokeDevice(accountId, deviceId, reason, nowMs = Date.now()) {
      checkReason(reason);
      const { rowCount } = await q("UPDATE mobile_push_devices SET token_status = 'revoked', status_reason = $3, revoked_at = $4 WHERE device_id = $2 AND account_id = $1 AND token_status = 'active'",
        [accountId, deviceId, reason, iso(nowMs)]);
      return rowCount;
    },
    async revokeAccountDevices(accountId, reason, nowMs = Date.now()) {
      checkReason(reason);
      const { rowCount } = await q("UPDATE mobile_push_devices SET token_status = 'revoked', status_reason = $2, revoked_at = $3 WHERE account_id = $1 AND token_status = 'active'", [accountId, reason, iso(nowMs)]);
      return rowCount;
    },
    async revokeSessionDevices(sessionTokenHash, reason, nowMs = Date.now()) {
      checkReason(reason);
      const { rowCount } = await q("UPDATE mobile_push_devices SET token_status = 'revoked', status_reason = $2, revoked_at = $3 WHERE session_token_hash = $1 AND token_status = 'active'", [sessionTokenHash, reason, iso(nowMs)]);
      return rowCount;
    },
    async enqueue({ accountId, eventType, resourceId, dedupeKey, excludeDeviceId = null }, nowMs = Date.now()) {
      const roles = ['charity', 'vendor'].filter((r) => eventAllowedForRole(eventType, r));
      if (roles.length === 0) return 0;
      const { rowCount } = await q(
        'INSERT INTO mobile_push_deliveries (delivery_id, device_id, event_type, resource_id, dedupe_key, not_before, created_at) '
        + 'SELECT gen_random_uuid(), d.device_id, $2, $3, $4, $5, $5 FROM mobile_push_devices d JOIN account_sessions s ON s.token_hash = d.session_token_hash AND s.revoked_at IS NULL '
        + "WHERE d.account_id = $1 AND d.token_status = 'active' AND d.expires_at > $5 AND d.role = ANY($6::text[]) AND ($7::uuid IS NULL OR d.device_id <> $7::uuid) "
        + 'ON CONFLICT (device_id, dedupe_key) DO NOTHING',
        [accountId, eventType, resourceId, dedupeKey, iso(nowMs), roles, excludeDeviceId]);
      return rowCount;
    },
    async claimDue({ limit = 50, leaseMs = 60_000, maxAttempts = 8 } = {}, nowMs = Date.now()) {
      const t = iso(nowMs);
      await q("UPDATE mobile_push_deliveries SET status = 'failed', provider_error = 'max_attempts' WHERE status IN ('queued', 'sending') AND not_before <= $1 AND attempts >= $2", [t, maxAttempts]);
      const { rows } = await q(
        "WITH due AS (SELECT delivery_id FROM mobile_push_deliveries WHERE status IN ('queued', 'sending') AND not_before <= $1 AND attempts < $4 "
        + 'ORDER BY not_before LIMIT $2 FOR UPDATE SKIP LOCKED) '
        + "UPDATE mobile_push_deliveries x SET status = 'sending', attempts = x.attempts + 1, not_before = $3 FROM due WHERE x.delivery_id = due.delivery_id "
        + 'RETURNING x.delivery_id, x.device_id, x.event_type, x.resource_id, x.attempts',
        [t, limit, iso(nowMs + leaseMs), maxAttempts]);
      if (rows.length === 0) return [];
      const devs = await q('SELECT d.*, (s.token_hash IS NOT NULL AND s.revoked_at IS NULL) AS session_live FROM mobile_push_devices d '
        + 'LEFT JOIN account_sessions s ON s.token_hash = d.session_token_hash WHERE d.device_id = ANY($1::uuid[])', [rows.map((r) => r.device_id)]);
      const byId = new Map(devs.rows.map((r) => [r.device_id, r]));
      return rows.map((r) => {
        const d = byId.get(r.device_id);
        return {
          deliveryId: r.delivery_id, deviceId: r.device_id, eventType: r.event_type, resourceId: r.resource_id, attempts: Number(r.attempts),
          role: d.role, platform: d.platform, provider: d.provider,
          sealed: { ciphertext: d.token_ciphertext, nonce: d.token_nonce, authTag: d.token_auth_tag },
          deviceActive: d.token_status === 'active' && new Date(d.expires_at).getTime() > nowMs, sessionLive: Boolean(d.session_live),
        };
      });
    },
    async finishDelivery(deliveryId, { status, httpStatus = null, error = null, retryAtMs = null }, nowMs = Date.now()) {
      if (status === 'retry') {
        await q("UPDATE mobile_push_deliveries SET status = 'queued', not_before = $2, provider_http_status = $3, provider_error = $4 WHERE delivery_id = $1", [deliveryId, iso(retryAtMs), httpStatus, error]);
      } else if (DELIVERY_FINAL.includes(status)) {
        await q('UPDATE mobile_push_deliveries SET status = $2, provider_http_status = $3, provider_error = $4, sent_at = $5 WHERE delivery_id = $1',
          [deliveryId, status, httpStatus, error, status === 'sent' ? iso(nowMs) : null]);
      } else throw new Error('unknown delivery status');
    },
    async markDeviceInvalid(deviceId, reason, nowMs = Date.now()) {
      if (!INVALID_REASONS.includes(reason)) throw new Error('unknown invalid reason');
      await q("UPDATE mobile_push_devices SET token_status = 'invalid', status_reason = $2, revoked_at = $3 WHERE device_id = $1 AND token_status = 'active'", [deviceId, reason, iso(nowMs)]);
    },
    async sweep({ retentionMs = 30 * 86_400_000 } = {}, nowMs = Date.now()) {
      const t = iso(nowMs); const cutoff = iso(nowMs - retentionMs);
      const expired = await q("UPDATE mobile_push_devices SET token_status = 'revoked', status_reason = 'expired', revoked_at = $1 WHERE token_status = 'active' AND expires_at <= $1", [t]);
      const ended = await q("UPDATE mobile_push_devices d SET token_status = 'revoked', status_reason = 'session_ended', revoked_at = $1 FROM account_sessions s "
        + "WHERE d.token_status = 'active' AND s.token_hash = d.session_token_hash AND s.revoked_at IS NOT NULL", [t]);
      const pd = await q('DELETE FROM mobile_push_deliveries WHERE created_at <= $1', [cutoff]);
      const pv = await q("DELETE FROM mobile_push_devices WHERE token_status <> 'active' AND revoked_at <= $1", [cutoff]);
      return { expired: expired.rowCount, sessionEnded: ended.rowCount, purgedDeliveries: pd.rowCount, purgedDevices: pv.rowCount };
    },
  };
}

function createDefaultMobilePushStore(env = process.env, { getSession, getPool } = {}) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgMobilePushStore({ getPool: getPool || null, connectionString: url }) : createMemoryMobilePushStore({ getSession });
}

module.exports = {
  REVOKE_REASONS, INVALID_REASONS,
  deriveMobilePushKeys, pushTokenBlindIndexes, sealPushToken, openPushToken, deviceView,
  createMemoryMobilePushStore, createPgMobilePushStore, createDefaultMobilePushStore,
};
