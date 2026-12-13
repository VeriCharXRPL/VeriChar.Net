'use strict';

/**
 * Mobile push contract (Mobile Companion M3; /workspace spec "M0 Push & Mobile API Contract" §4).
 * Generic text only: a push is a fixed title, a fixed body picked by a CLOSED event type, and an opaque
 * deep-link target { event_type, resource_id (random UUIDv4), network: "testnet" }. Nothing else, ever:
 * no names, emails, phones, XRPL addresses, amounts or currency, hashes, locations, need titles.
 *
 * The event table below is mirrored byte-for-byte in mobile/src/notifications/pushContract.ts and in the
 * SQL event / role matrix of migrations/020_mobile_push_devices.sql; drift tests in both lanes fail on any
 * difference. assertGenericPushPayload() runs on EVERY message right before dispatch (mobilePushWorker.js);
 * a throw means the message is suppressed, never sent.
 */

const PUSH_TITLE = 'VeriChar';

const PUSH_EVENTS = Object.freeze({
  vendor_fulfillment_assigned: Object.freeze({ roles: Object.freeze(['vendor']), body: 'You have a new delivery to complete.', screen: 'VendorAssignments' }),
  charity_confirmation_requested: Object.freeze({ roles: Object.freeze(['charity']), body: 'You have a pending delivery confirmation.', screen: 'CharityConfirmations' }),
  vendor_delivery_confirmed: Object.freeze({ roles: Object.freeze(['vendor']), body: 'A delivery update is waiting.', screen: 'VendorAssignments' }),
  vendor_delivery_disputed: Object.freeze({ roles: Object.freeze(['vendor']), body: 'A delivery update is waiting.', screen: 'VendorAssignments' }),
  escrow_release_confirmed: Object.freeze({ roles: Object.freeze(['charity', 'vendor']), body: 'A release update is waiting.', screen: 'ReleaseStatus' }),
  refund_window_approaching: Object.freeze({ roles: Object.freeze(['charity', 'vendor']), body: 'A deadline is approaching.', screen: 'ReleaseStatus' }),
  account_security_alert: Object.freeze({ roles: Object.freeze(['charity', 'vendor']), body: 'Please review your account security.', screen: 'AccountSecurity' }),
});
const PUSH_EVENT_TYPES = Object.freeze(Object.keys(PUSH_EVENTS));
const PUSH_ROLES = Object.freeze(['charity', 'vendor']);
const DATA_KEYS = 'event_type,network,resource_id';

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Defence in depth: every string must already equal a fixed template or an opaque id; scan for leaks anyway.
// Same patterns, same order, as LEAKS in mobile/src/notifications/pushContract.ts (drift-tested).
const LEAKS = Object.freeze([
  /[$€£]\s?\d/, /\d[\d,.]*\s?(usd|xrp|drops|dollars?)\b/i, /\b(xrp|usd|drops)\b/i, /\br[1-9A-HJ-NP-Za-km-z]{24,34}\b/,
  /-?\d{1,3}\.\d{3,}\s*,\s*-?\d{1,3}\.\d{3,}/, /\b\d{1,6}\s+[A-Za-z]+\s+(st|street|ave|avenue|rd|road|blvd|drive|dr|ln|lane|way)\b/i,
  /[^\s@]+@[^\s@]+\.[a-z]{2,}/i, /\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b/,
]);
// Server-only extra scan (never in the fixed texts): long hex runs (hashes, keys, tokens) and any digit.
const SERVER_LEAKS = Object.freeze([/[0-9a-f]{16,}/i, /\d/]);
// User-facing copy must never use crypto jargon.
const JARGON = /\b(wallet|custody|pool|seed|crypto|ledger|escrow|xrpl|token|drops)\b/i;

class PushContractError extends Error {
  constructor(code) { super(code); this.name = 'PushContractError'; this.code = code; }
}

const isEvent = (ev) => typeof ev === 'string' && Object.prototype.hasOwnProperty.call(PUSH_EVENTS, ev);
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/** True when this event may be delivered to this role (closed matrix; mirrored in the 020 SQL trigger). */
function eventAllowedForRole(eventType, role) {
  return isEvent(eventType) && PUSH_EVENTS[eventType].roles.includes(role);
}

/** The ONLY payload the server ever sends for an event. Throws on an unknown event or a non-opaque id. */
function buildGenericPush(eventType, resourceId) {
  if (!isEvent(eventType)) throw new PushContractError('event_type_unknown');
  if (typeof resourceId !== 'string' || !UUID_V4.test(resourceId)) throw new PushContractError('resource_id_invalid');
  return { title: PUSH_TITLE, body: PUSH_EVENTS[eventType].body, data: { event_type: eventType, resource_id: resourceId.toLowerCase(), network: 'testnet' } };
}

/**
 * Outbound guard (spec §4.3): runs on every message immediately before dispatch.
 * Throws PushContractError; the caller suppresses the message and never sends it.
 */
function assertGenericPushPayload(payload, role, { network = 'testnet' } = {}) {
  if (network !== 'testnet') throw new PushContractError('network_not_testnet');
  if (!PUSH_ROLES.includes(role)) throw new PushContractError('role_not_supported');
  if (!isPlainObject(payload)) throw new PushContractError('payload_invalid');
  if (Object.keys(payload).sort().join() !== 'body,data,title') throw new PushContractError('unknown_key');
  const data = payload.data;
  if (!isPlainObject(data)) throw new PushContractError('data_invalid');
  if (Object.keys(data).sort().join() !== DATA_KEYS) throw new PushContractError('unknown_key');
  for (const v of Object.values(data)) if (typeof v !== 'string') throw new PushContractError('data_invalid');
  if (data.network !== 'testnet') throw new PushContractError('network_not_testnet');
  if (!isEvent(data.event_type)) throw new PushContractError('event_type_unknown');
  if (!eventAllowedForRole(data.event_type, role)) throw new PushContractError('event_not_for_role');
  if (!UUID_V4.test(data.resource_id)) throw new PushContractError('resource_id_invalid');
  if (payload.title !== PUSH_TITLE || payload.body !== PUSH_EVENTS[data.event_type].body) throw new PushContractError('text_not_generic');
  for (const s of [payload.title, payload.body]) {
    if (LEAKS.some((re) => re.test(s)) || SERVER_LEAKS.some((re) => re.test(s)) || JARGON.test(s)) throw new PushContractError('leak_detected');
  }
  return payload;
}

/** APNs body (spec §4.2): alert title/body only; no subtitle, thread-id, mutable-content, content-available. */
function apnsBody(payload) {
  return { aps: { alert: { title: payload.title, body: payload.body } }, ...payload.data };
}
/** FCM HTTP v1 message (spec §4.2); every data value is a string. */
function fcmMessage(payload, token) {
  return {
    message: {
      token,
      notification: { title: payload.title, body: payload.body },
      data: { ...payload.data },
      android: { priority: 'HIGH', ttl: '86400s', notification: { channel_id: 'verichar_updates' } },
    },
  };
}

module.exports = {
  PUSH_TITLE, PUSH_EVENTS, PUSH_EVENT_TYPES, PUSH_ROLES, LEAKS, JARGON, UUID_V4,
  PushContractError, eventAllowedForRole, buildGenericPush, assertGenericPushPayload, apnsBody, fcmMessage,
};
