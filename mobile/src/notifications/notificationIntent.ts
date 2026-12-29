/**
 * Notification taps -> in-app screens, without ever skipping sign-in (Mobile Companion M5).
 *
 * A tap is never acted on directly. It is kept as a pending intent and resolved only once the app itself has
 * reached the signed-in home for the role (Vendor: Orders, after VeriChar sign-in with passcode + 2-step;
 * Charity: Deliveries, after VeriChar sign-in AND the charity's own wallet sign-in). Until then it waits; a
 * push for the other role, a malformed one, or one older than 10 minutes is dropped. The push itself carries
 * only { event_type, resource_id, network } (routeForNotification + pushContract.ts): the matching order or
 * delivery is found in the list the screen loads with its own authenticated call, so a tap reveals nothing.
 * Detail screens (Charity Confirm, Vendor Proof) open only when that item still needs the person's action;
 * any step-up (passcode / fingerprint) stays inside those screens exactly as for a manual tap.
 */
import type { CompanionRole } from '../security/scopeGuard.ts';
import { routeForNotification, type PushTarget } from './devicePush.ts';

export type NotificationContent = { title?: unknown; body?: unknown; data?: unknown };
export interface PendingIntent { content: NotificationContent; receivedAt: number }
export type IntentDecision = { action: 'wait' } | { action: 'drop'; reason: 'stale' | 'not_for_this_role' } | { action: 'open'; target: PushTarget };

export const INTENT_TTL_MS = 10 * 60_000;
/** The first screens reached only after every sign-in step for the role (App.tsx afterSignIn / CharitySignIn). */
export const SIGNED_IN_HOME = { charity: 'charity-queue', vendor: 'vendor-orders', donor: 'donor-needs' } as const satisfies Record<CompanionRole, PushTarget['at']>;

export function pendingFromTap(content: unknown, nowMs: number): PendingIntent | null {
  if (!content || typeof content !== 'object' || Array.isArray(content)) return null;
  const c = content as NotificationContent;
  return { content: { title: c.title, body: c.body, data: c.data }, receivedAt: nowMs };
}

/** What to do with a pending tap given where the app is now. Pure: App.tsx applies the result. */
export function decideIntent(pending: PendingIntent, state: { role: CompanionRole | null; at: string; nowMs: number }): IntentDecision {
  const age = state.nowMs - pending.receivedAt;
  if (!(age >= -60_000 && age <= INTENT_TTL_MS)) return { action: 'drop', reason: 'stale' };
  if (!state.role || state.at !== SIGNED_IN_HOME[state.role]) return { action: 'wait' };
  const target = routeForNotification(pending.content, state.role);
  return target ? { action: 'open', target } : { action: 'drop', reason: 'not_for_this_role' };
}

interface CharityLike { gift: { escrow: { id: string }; proof: { id: string } | null; canConfirm?: boolean; canDispute?: boolean } }
/** The delivery a charity push points at: open Confirm only while it still awaits the charity's decision. */
export function findCharityFocus<T extends CharityLike>(items: readonly T[], resourceId: string): { item: T; open: boolean } | null {
  const id = resourceId.toLowerCase();
  const item = items.find((i) => i.gift.proof?.id?.toLowerCase() === id) ?? items.find((i) => i.gift.escrow.id.toLowerCase() === id);
  if (!item) return null;
  return { item, open: Boolean(item.gift.proof?.id?.toLowerCase() === id && (item.gift.canConfirm || item.gift.canDispute)) };
}

interface VendorLike { gift: { id?: string; escrowId?: string; needId?: string }; release: { state: string } }
/** The order a vendor push points at: open Proof only while the order still needs the vendor's proof. */
export function findVendorFocus<T extends VendorLike>(gifts: readonly T[], resourceId: string): { item: T; open: boolean } | null {
  const id = resourceId.toLowerCase();
  const item = gifts.find((g) => [g.gift.escrowId, g.gift.id, g.gift.needId].some((x) => typeof x === 'string' && x.toLowerCase() === id));
  if (!item) return null;
  return { item, open: item.release.state === 'waiting_for_delivery_proof' };
}
