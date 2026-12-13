/**
 * Generic-text-only push contract (brief Flow D; server side in /workspace/verichar-mobile-m0-backend-spec.md).
 * A push may carry ONLY: a fixed title, a fixed body chosen by a closed event type, and an opaque deep-link target
 * { event_type, resource_id (random UUID), network: "testnet" }. No names, amounts, addresses, locations, need titles.
 * The app resolves the resource AFTER authentication. Anything else is dropped fail-closed.
 */
import type { CompanionRole } from '../security/scopeGuard.ts';

export const PUSH_TITLE = 'VeriChar' as const;

export const PUSH_EVENTS = {
  vendor_fulfillment_assigned: { roles: ['vendor'], body: 'You have a new delivery to complete.', screen: 'VendorAssignments' },
  charity_confirmation_requested: { roles: ['charity'], body: 'You have a pending delivery confirmation.', screen: 'CharityConfirmations' },
  vendor_delivery_confirmed: { roles: ['vendor'], body: 'A delivery update is waiting.', screen: 'VendorAssignments' },
  vendor_delivery_disputed: { roles: ['vendor'], body: 'A delivery update is waiting.', screen: 'VendorAssignments' },
  escrow_release_confirmed: { roles: ['charity', 'vendor'], body: 'A release update is waiting.', screen: 'ReleaseStatus' },
  refund_window_approaching: { roles: ['charity', 'vendor'], body: 'A deadline is approaching.', screen: 'ReleaseStatus' },
  account_security_alert: { roles: ['charity', 'vendor'], body: 'Please review your account security.', screen: 'AccountSecurity' },
} as const;
export type PushEventType = keyof typeof PUSH_EVENTS;
export type PushScreen = (typeof PUSH_EVENTS)[PushEventType]['screen'];

export class PushContractError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.name = 'PushContractError'; this.code = code; }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
// Defence in depth: even though every string must equal a fixed template or an opaque id, scan for leaks anyway.
export const LEAKS: readonly RegExp[] = [
  /[$€£]\s?\d/, /\d[\d,.]*\s?(usd|xrp|drops|dollars?)\b/i, /\b(xrp|usd|drops)\b/i, /\br[1-9A-HJ-NP-Za-km-z]{24,34}\b/,
  /-?\d{1,3}\.\d{3,}\s*,\s*-?\d{1,3}\.\d{3,}/, /\b\d{1,6}\s+[A-Za-z]+\s+(st|street|ave|avenue|rd|road|blvd|drive|dr|ln|lane|way)\b/i,
  /[^\s@]+@[^\s@]+\.[a-z]{2,}/i, /\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b/,
];

export interface PushRoute { eventType: PushEventType; screen: PushScreen; resourceId: string; role: CompanionRole }

/** Validate an incoming notification (title/body/data) and map it to an in-app route. Throws PushContractError. */
export function parsePushPayload(raw: unknown, role: CompanionRole): PushRoute {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new PushContractError('payload_invalid');
  const p = raw as Record<string, unknown>;
  if (Object.keys(p).some((k) => k !== 'title' && k !== 'body' && k !== 'data')) throw new PushContractError('unknown_key');
  const d = p.data;
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new PushContractError('data_invalid');
  const data = d as Record<string, unknown>;
  if (Object.keys(data).sort().join() !== 'event_type,network,resource_id') throw new PushContractError('unknown_key');
  if (data.network !== 'testnet') throw new PushContractError('network_not_testnet');
  const ev = data.event_type;
  if (typeof ev !== 'string' || !Object.prototype.hasOwnProperty.call(PUSH_EVENTS, ev)) throw new PushContractError('event_type_unknown');
  const def = PUSH_EVENTS[ev as PushEventType];
  if (!(def.roles as readonly string[]).includes(role)) throw new PushContractError('event_not_for_role');
  if (typeof data.resource_id !== 'string' || !UUID.test(data.resource_id)) throw new PushContractError('resource_id_invalid');
  if (p.title !== PUSH_TITLE || p.body !== def.body) throw new PushContractError('text_not_generic');
  for (const s of [p.title, p.body]) if (LEAKS.some((re) => re.test(String(s)))) throw new PushContractError('leak_detected');
  return { eventType: ev as PushEventType, screen: def.screen, resourceId: data.resource_id.toLowerCase(), role };
}

/** The exact payload the server sends for an event (mirror of the server-side builder). */
export function buildGenericPush(eventType: PushEventType, resourceId: string) {
  const def = PUSH_EVENTS[eventType];
  return { title: PUSH_TITLE, body: def.body, data: { event_type: eventType, resource_id: resourceId, network: 'testnet' as const } };
}
