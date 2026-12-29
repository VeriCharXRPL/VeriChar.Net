/**
 * Xaman round trip (UI spec 1.3). Pure logic; RN wiring lives in useXamanReturn.ts.
 *  1. start() persists {kind, requestId, requestSecret, expiresAt, ctx} BEFORE leaving the app (the OS may kill it).
 *  2. open() opens only an allowlisted Xaman sign URL.
 *  3. Every return path (cold-start link, warm link, AppState 'active', poll, "I've signed") calls resolvePending().
 *     The link is only a hint: it must match the stored request, or it is ignored with a neutral message.
 *  4. Single-flight: at most one finish call in flight per request id.
 * ctx holds routing info only (screen + ids). Never GPS, hashes, consent times or tokens.
 */
import { ApiError } from '../api/client.ts';
import { assertSafeXamanSignUrl, parseXamanReturn, toNativeXamanSignUrl, type XamanKind } from './xaman.ts';

export interface PendingRequest { kind: XamanKind; requestId: string; requestSecret: string; expiresAt: string; ctx: { screen: string; id?: string }; signUrl?: string }
export type Outcome =
  | { state: 'done'; result: unknown }
  | { state: 'pending'; payloadResolved?: boolean }
  | { state: 'rejected' | 'expired' | 'busy'; code: string }
  | { state: 'error'; code: string; cleared?: boolean }
  | { state: 'step_up' }
  | { state: 'none' }
  | { state: 'foreign_link' };

export interface XamanDeps {
  save(rec: PendingRequest): Promise<void>;
  load(): Promise<PendingRequest | null>;
  clear(): Promise<void>;
  openUrl(url: string): Promise<void>;
  finish(rec: PendingRequest): Promise<{ pending: true; payloadResolved?: boolean } | { pending: false; [k: string]: unknown }>;
  now?: () => number;
}

export const POLL_MS = 2_500;
export const POLL_BACKOFF_MS = [2_000, 2_500, 3_000, 4_000, 5_000, 7_000, 10_000] as const;
export const POLL_WINDOW_MS = 300_000;
export const NOT_INSTALLED_MS = 1_500;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REJECTED = new Set(['xaman_rejected', 'signature_rejected', 'signature_declined', 'signature_invalid', 'wallet_proof_failed']);
const EXPIRED = new Set(['signature_expired', 'signature_request_expired', 'xaman_expired', 'challenge_expired']);

export function createXamanSession(deps: XamanDeps) {
  const now = deps.now ?? Date.now;
  const inflight = new Map<string, Promise<Outcome>>();

  async function openXamanUrl(signUrl: string): Promise<void> {
    const safe = assertSafeXamanSignUrl(signUrl);
    const native = toNativeXamanSignUrl(safe);
    try {
      await deps.openUrl(native);
    } catch (err) {
      if (native === safe) throw err;
      await deps.openUrl(safe);
    }
  }

  async function start(rec: PendingRequest, signUrl: string | null | undefined): Promise<void> {
    if (!UUID.test(rec.requestId) || !/^[0-9a-f]{64}$/.test(rec.requestSecret)) throw new Error('bad_request_record');
    if (!signUrl) throw new ApiError(503, 'xaman_busy');
    assertSafeXamanSignUrl(signUrl);
    await deps.save(rec);
    await openXamanUrl(signUrl);
  }

  async function run(rec: PendingRequest): Promise<Outcome> {
    // Do not drop the request from the local clock alone. Xaman expiry is open/scan before,
    // not resolve before, so an opened payload can still be signed. The server decides.
    try {
      const out = await deps.finish(rec);
      if (out.pending) return { state: 'pending', ...(typeof out.payloadResolved === 'boolean' ? { payloadResolved: out.payloadResolved } : {}) };
      await deps.clear();
      return { state: 'done', result: out };
    } catch (e) {
      if (!(e instanceof ApiError)) return { state: 'error', code: 'network' };
      if (e.isStepUpRequired) return { state: 'step_up' }; // keep the record: retry the SAME finish after step-up
      if (e.status === 202) return { state: 'pending' };
      if (e.code === 'signature_request_used' || e.code === 'xaman_request_used') { await deps.clear(); return { state: 'done', result: { alreadyUsed: true } }; }
      // 401 is a missing or ended VeriChar session, not a Xaman decline. Keep the request.
      if (e.status === 401 && !REJECTED.has(e.code)) return { state: 'error', code: e.code };
      if (REJECTED.has(e.code)) {
        // A phone return can land before Xaman's signed result is readable. Ask again
        // before calling it cancelled. Only a repeated decline is reported as cancelled.
        if (e.code === 'signature_declined' || e.code === 'xaman_rejected' || e.code === 'signature_rejected') {
          for (let i = 0; i < 3; i++) {
            await new Promise((resolve) => setTimeout(resolve, 800));
            try {
              const again = await deps.finish(rec);
              if (again.pending) return { state: 'pending', ...(typeof again.payloadResolved === 'boolean' ? { payloadResolved: again.payloadResolved } : {}) };
              await deps.clear();
              return { state: 'done', result: again };
            } catch (retryErr) {
              if (!(retryErr instanceof ApiError)) return { state: 'error', code: 'network' };
              if (retryErr.status === 202) return { state: 'pending' };
              if (retryErr.isStepUpRequired) return { state: 'step_up' };
              if (REJECTED.has(retryErr.code)) continue;
              if (EXPIRED.has(retryErr.code) || retryErr.status === 410) { await deps.clear(); return { state: 'expired', code: retryErr.code }; }
              if (retryErr.status === 401 && !REJECTED.has(retryErr.code)) return { state: 'error', code: retryErr.code };
              return { state: 'error', code: retryErr.code };
            }
          }
        }
        await deps.clear();
        return { state: 'rejected', code: e.code };
      }
      if (EXPIRED.has(e.code) || e.status === 410) { await deps.clear(); return { state: 'expired', code: e.code }; }
      if (e.status === 429 || e.code === 'xaman_unavailable') return { state: 'busy', code: e.code };
      if (e.status >= 400 && e.status < 500) {
        await deps.clear();
        return { state: 'error', code: e.code, cleared: true };
      }
      return { state: 'error', code: e.code };
    }
  }

  /** reason: 'link' | 'appstate' | 'poll' | 'manual' | 'boot'. url only for 'link'. */
  async function resolvePending(_reason: string, url?: string): Promise<Outcome> {
    const rec = await deps.load();
    if (url !== undefined) {
      const hint = parseXamanReturn(url);
      if (!hint || !rec || hint.kind !== rec.kind || hint.requestId !== rec.requestId.toLowerCase()) return { state: 'foreign_link' };
    }
    if (!rec) return { state: 'none' };
    const key = rec.requestId;
    const existing = inflight.get(key);
    if (existing) return existing;
    const p = run(rec).finally(() => inflight.delete(key));
    inflight.set(key, p);
    return p;
  }

  /**
   * "Open Xaman" on the Approve sheet. Never reopen a request Xaman has already resolved:
   * Xaman then shows "This payload has already been signed or rejected". Check the status first.
   *  - finished (signed): the flow completes here, no extra step.
   *  - still waiting and Xaman reports it resolved (signed, blob or ledger result not in yet): keep waiting.
   *  - still waiting and not resolved: open the same request again.
   *  - status unknown (older server, network error): do not open; the poll / "I've signed" keeps checking.
   */
  async function reopen(): Promise<Outcome | { state: 'opened' }> {
    const rec = await deps.load();
    if (!rec) return { state: 'none' };
    const o = await resolvePending('manual');
    if (o.state !== 'pending') return o;
    if (o.payloadResolved !== false) return o;
    const current = await deps.load();
    if (!current || current.requestId !== rec.requestId) return o;
    const url = typeof current.signUrl === 'string' ? current.signUrl : rec.signUrl;
    if (!url) return o;
    try { await openXamanUrl(url); } catch { return o; }
    return { state: 'opened' };
  }

  /**
   * Check payload status on the server before cancelling on ANY close/cancel path
   * (Cancel button, Android back / Modal.onRequestClose). If Xaman already signed,
   * finish the flow instead of discarding the signature; only report cancelled when
   * Xaman has not resolved the payload (or no request is pending).
   */
  async function tryCancel(): Promise<Outcome | { state: 'cancelled' }> {
    const rec = await deps.load();
    if (!rec) return { state: 'cancelled' };
    const o = await resolvePending('cancel');
    if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired' || o.state === 'step_up') return o;
    if (o.state === 'pending' && o.payloadResolved === true) return o;
    if (o.state === 'error' && o.cleared) return o;
    if (o.state === 'busy' || o.state === 'error') return o;
    await deps.clear();
    return { state: 'cancelled' };
  }

  async function cancel(): Promise<void> { await deps.clear(); }
  const secondsLeft = (rec: PendingRequest) => Math.max(0, Math.floor((Date.parse(rec.expiresAt) - now()) / 1000));

  return { start, resolvePending, reopen, tryCancel, cancel, secondsLeft, load: deps.load };
}
export type XamanSession = ReturnType<typeof createXamanSession>;

/** Plain copy for each outcome. Never a raw code. */
export function outcomeCopy(o: Outcome): string {
  switch (o.state) {
    case 'done': return 'Signed. Thank you.';
    case 'pending': return 'Waiting for Xaman…';
    case 'rejected': return 'Signing was cancelled. You can start again.';
    case 'expired': return 'That request expired. Start again to get a fresh one.';
    case 'busy': return 'Signing is busy. Try again in a minute.';
    case 'step_up': return "Confirm it's you to finish.";
    case 'foreign_link': return "That link isn't for a request on this phone.";
    case 'none': return 'Nothing is waiting to be signed.';
    case 'error':
      if (o.code === 'wrong_network') return 'Xaman is set to a different network. Switch to Testnet in Xaman and try again.';
      if (o.code === 'wrong_wallet' || o.code === 'grant_wrong_owner' || o.code === 'donor_account_mismatch') return 'Please approve in Xaman using the account linked to this order.';
      if (o.code === 'escrow_cancel_after_passed') return 'The refund window is already open, so this gift can no longer be paid out.';
      if (o.code === 'escrow_tx_failed') return 'That gift did not go through. Check your balance and try again.';
      return 'Something went wrong. Nothing was sent. Try again.';
    default: return 'Something went wrong. Nothing was sent. Try again.';
  }
}
