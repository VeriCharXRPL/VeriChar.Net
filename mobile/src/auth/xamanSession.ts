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
export interface DeferredRequest { request: PendingRequest; attempts: number }
export interface RecoveredSignature { request: PendingRequest; result: unknown }
export type CancelOutcome = Outcome | { state: 'cancelled' } | { state: 'deferred'; requestId?: string };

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
  checkLater?: {
    load(): Promise<DeferredRequest[]>;
    save(items: DeferredRequest[]): Promise<void>;
    onReset?(fn: () => void): void;
  };
  finish(rec: PendingRequest): Promise<{ pending: true; payloadResolved?: boolean } | { pending: false; [k: string]: unknown }>;
  now?: () => number;
}

export const POLL_MS = 2_500;
export const POLL_BACKOFF_MS = [2_000, 2_500, 3_000, 4_000, 5_000, 7_000, 10_000] as const;
export const POLL_WINDOW_MS = 300_000;
export const NOT_INSTALLED_MS = 1_500;
export const CANCEL_CHECK_MS = 5_000;
export const CHECK_LATER_MAX_ATTEMPTS = 10;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REJECTED = new Set(['xaman_rejected', 'signature_rejected', 'signature_declined', 'signature_invalid', 'wallet_proof_failed']);
const EXPIRED = new Set(['signature_expired', 'signature_request_expired', 'xaman_expired', 'challenge_expired']);

export function createXamanSession(deps: XamanDeps) {
  const now = deps.now ?? Date.now;
  const inflight = new Map<string, Promise<Outcome>>();
  // Closed requests whose result is still unknown. They stay in SecureStore and are checked quietly.
  const quiet = new Map<string, DeferredRequest>();
  const settled = new Map<string, Outcome>();
  let loadedLater: Promise<void> | null = null;
  let writes: Promise<void> = Promise.resolve();
  let checkingLater: Promise<void> | null = null;
  const listeners = new Set<(e: RecoveredSignature) => void>();
  const undelivered: RecoveredSignature[] = [];
  let cancelling: { promise: Promise<CancelOutcome>; force: () => void } | null = null;

  const forgotten = new Set<string>();
  let generation = 0;
  deps.checkLater?.onReset?.(() => {
    generation++;
    for (const id of [...quiet.keys(), ...inflight.keys()]) forgotten.add(id);
    quiet.clear();
    settled.clear();
    undelivered.length = 0;
  });

  function ensureLater(): Promise<void> {
    if (!loadedLater) {
      const g = generation;
      loadedLater = (async () => {
        if (!deps.checkLater) return;
        const items = await deps.checkLater.load();
        if (g !== generation) return;
        for (const item of items) {
          if (item?.request?.requestId && !quiet.has(item.request.requestId)) quiet.set(item.request.requestId, item);
        }
      })().catch((e) => { loadedLater = null; throw e; });
    }
    return loadedLater;
  }

  function persistLater(): Promise<void> {
    const g = generation;
    const write = writes.catch(() => undefined).then(async () => {
      if (!deps.checkLater || g !== generation) return;
      // Never overwrite saved quiet requests if reading them initially failed.
      await ensureLater();
      if (g !== generation) return;
      await deps.checkLater.save([...quiet.values()]);
    });
    writes = write;
    return write;
  }

  async function clearActive(id?: string): Promise<void> {
    try {
      const current = await deps.load();
      if (!current || (id !== undefined && current.requestId !== id)) return;
    } catch { if (id === undefined) return; }
    try { await deps.clear(); } catch {
      try { await deps.clear(); } catch { /* quiet requests remain hidden until storage recovers */ }
    }
  }

  function onRecovered(listener: (e: RecoveredSignature) => void): () => void {
    listeners.add(listener);
    while (undelivered.length && listeners.size) {
      const e = undelivered.shift()!;
      for (const l of listeners) l(e);
    }
    return () => { listeners.delete(listener); };
  }

  async function settleQuiet(id: string, o: Outcome): Promise<void> {
    const item = quiet.get(id);
    if (!item) return;
    if (o.state !== 'done' && o.state !== 'rejected' && o.state !== 'expired') return;
    quiet.delete(id);
    try { await persistLater(); } catch {
      // A signed result restored again after a storage failure is checked idempotently on the server.
    }
    await clearActive(id);
    if (o.state === 'done') {
      const e = { request: item.request, result: o.result };
      if (listeners.size) for (const l of listeners) l(e);
      else undelivered.push(e);
    }
  }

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
    try { await ensureLater(); } catch { /* finish can still proceed with the active store */ }
    if (quiet.size) {
      try { await persistLater(); } catch {
        const current = await deps.load();
        if (current && quiet.has(current.requestId)) throw new ApiError(503, 'xaman_busy');
      }
    }
    settled.delete(rec.requestId);
    moved.delete(rec.requestId);
    forgotten.delete(rec.requestId);
    await deps.save(rec);
    await openXamanUrl(signUrl);
  }

  async function clearResolved(rec: PendingRequest): Promise<void> {
    if (quiet.has(rec.requestId) || moved.has(rec.requestId)) return;
    await deps.clear();
  }
  const moved = new Set<string>();

  async function run(rec: PendingRequest): Promise<Outcome> {
    // Do not drop the request from the local clock alone. Xaman expiry is open/scan before,
    // not resolve before, so an opened payload can still be signed. The server decides.
    try {
      const out = await deps.finish(rec);
      if (out.pending) return { state: 'pending', ...(typeof out.payloadResolved === 'boolean' ? { payloadResolved: out.payloadResolved } : {}) };
      await clearResolved(rec);
      return { state: 'done', result: out };
    } catch (e) {
      if (!(e instanceof ApiError)) return { state: 'error', code: 'network' };
      if (e.isStepUpRequired) return { state: 'step_up' }; // keep the record: retry the SAME finish after step-up
      if (e.status === 202) return { state: 'pending' };
      if (e.code === 'signature_request_used' || e.code === 'xaman_request_used') { await clearResolved(rec); return { state: 'done', result: { alreadyUsed: true } }; }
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
              await clearResolved(rec);
              return { state: 'done', result: again };
            } catch (retryErr) {
              if (!(retryErr instanceof ApiError)) return { state: 'error', code: 'network' };
              if (retryErr.status === 202) return { state: 'pending' };
              if (retryErr.isStepUpRequired) return { state: 'step_up' };
              if (REJECTED.has(retryErr.code)) continue;
              if (EXPIRED.has(retryErr.code) || retryErr.status === 410) { await clearResolved(rec); return { state: 'expired', code: retryErr.code }; }
              if (retryErr.status === 401 && !REJECTED.has(retryErr.code)) return { state: 'error', code: retryErr.code };
              return { state: 'error', code: retryErr.code };
            }
          }
        }
        await clearResolved(rec);
        return { state: 'rejected', code: e.code };
      }
      if (EXPIRED.has(e.code) || e.status === 410) { await clearResolved(rec); return { state: 'expired', code: e.code }; }
      if (e.status === 429 || e.code === 'xaman_unavailable') return { state: 'busy', code: e.code };
      if (e.status >= 400 && e.status < 500) {
        await clearResolved(rec);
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
    try { await ensureLater(); } catch { /* retry storage on the next check */ }
    if (quiet.has(rec.requestId)) return { state: 'none' };
    if (moved.has(rec.requestId)) {
      // The quiet request already finished, but removing its active copy failed.
      await clearActive(rec.requestId);
      return { state: 'none' };
    }
    return check(rec);
  }

  function check(rec: PendingRequest): Promise<Outcome> {
    const key = rec.requestId;
    const existing = inflight.get(key);
    if (existing) return existing;
    const g = generation;
    const p = run(rec).then(async (o): Promise<Outcome> => {
      if (g !== generation || forgotten.has(key)) {
        quiet.delete(key);
        return { state: 'none' };
      }
      if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired') settled.set(key, o);
      if (quiet.has(key)) {
        await settleQuiet(key, o);
        // The quiet notification delivers success separately without affecting a newer signing sheet.
        return { state: 'none' };
      }
      if (moved.has(key)) {
        // Finished while the request was being moved; deliver a late signature.
        if (o.state === 'done' && !deliveredMoved.has(key)) {
          deliveredMoved.add(key);
          const e = { request: rec, result: o.result };
          if (listeners.size) for (const l of listeners) l(e);
          else undelivered.push(e);
        }
        return { state: 'none' };
      }
      return o;
    }).finally(() => inflight.delete(key));
    inflight.set(key, p);
    return p;
  }

  const deliveredMoved = new Set<string>();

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
   * finish the flow. If the result is unknown, close the sheet but keep the request
   * and its secret in the persistent check-later slot.
   * Pressing Cancel or Back again while the check is running closes the sheet immediately.
   */
  function tryCancel(): Promise<CancelOutcome> {
    if (cancelling) {
      cancelling.force();
      return cancelling.promise;
    }
    let force!: () => void;
    const forced = new Promise<'forced'>((resolve) => { force = () => resolve('forced'); });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<'forced'>((resolve) => { timer = setTimeout(() => resolve('forced'), CANCEL_CHECK_MS); });

    const promise = (async (): Promise<CancelOutcome> => {
      let rec: PendingRequest | null = null;
      let o: Outcome | 'forced' = { state: 'none' };
      try {
        const status = (async (): Promise<Outcome | 'forced'> => {
          try { rec = await deps.load(); } catch { rec = null; }
          if (!rec) return { state: 'none' };
          return resolvePending('cancel');
        })();
        o = await Promise.race([status.catch((): Outcome => ({ state: 'error', code: 'network' })), forced, timeout]);
      } catch {
        o = { state: 'error', code: 'network' };
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }

      let request = rec as PendingRequest | null;
      if (!request) {
        try { request = await deps.load(); } catch { request = null; }
      }
      if (!request) return { state: 'cancelled' };
      const id = request.requestId;
      const known = settled.get(id) ?? (o !== 'forced' ? o : undefined);
      if (known && (known.state === 'done' || known.state === 'rejected' || known.state === 'expired')) {
        await clearActive(id);
        return known;
      }

      try { await ensureLater(); } catch { /* keep the request in memory and retry persistence */ }
      // The in-flight check may have finished while the check-later storage was loading.
      const late = settled.get(id);
      if (late && (late.state === 'done' || late.state === 'rejected' || late.state === 'expired')) {
        await clearActive(id);
        return late;
      }

      // Mark it before any await so a response arriving now is delivered as a recovered signature.
      quiet.set(id, { request, attempts: 0 });
      moved.add(id);
      let persisted = true;
      try {
        await persistLater();
      } catch {
        try { await persistLater(); } catch { persisted = false; }
      }
      // If both writes fail, retain the original SecureStore copy; starting another request retries the move first.
      if (persisted && (quiet.has(id) || moved.has(id))) await clearActive(id);

      const duringSave = settled.get(id);
      if (duringSave?.state === 'done') {
        // If the success notification has not reached a listener yet, hand it directly to this cancellation.
        const i = undelivered.findIndex((e) => e.request.requestId === id);
        if (i >= 0) {
          undelivered.splice(i, 1);
          return duringSave;
        }
      }
      return { state: 'deferred', requestId: id };
    })();
    cancelling = { promise, force };
    void promise.finally(() => { if (cancelling?.promise === promise) cancelling = null; });
    return promise;
  }

  /** Close is handled by the UI. Preserve an unresolved request even if cancellation itself failed. */
  async function deferActive(): Promise<void> {
    try { await ensureLater(); } catch { /* retain below */ }
    const rec = await deps.load();
    if (!rec) return;
    const known = settled.get(rec.requestId);
    if (known && (known.state === 'done' || known.state === 'rejected' || known.state === 'expired')) return;
    if (!quiet.has(rec.requestId)) quiet.set(rec.requestId, { request: rec, attempts: 0 });
    moved.add(rec.requestId);
    await persistLater();
    await clearActive(rec.requestId);
  }

  async function cancel(): Promise<void> { await deferActive(); }
  const secondsLeft = (rec: PendingRequest) => Math.max(0, Math.floor((Date.parse(rec.expiresAt) - now()) / 1000));

  async function load(): Promise<PendingRequest | null> {
    try { await ensureLater(); } catch { /* the active request can still be read */ }
    const rec = await deps.load();
    if (rec && (quiet.has(rec.requestId) || moved.has(rec.requestId))) {
      // Crash or transient delete failure between moving the request and removing its active copy.
      if (quiet.has(rec.requestId)) {
        try { await persistLater(); } catch { return null; }
      }
      await clearActive(rec.requestId);
      return null;
    }
    return rec;
  }

  /** Launch / foreground: quietly check requests whose sheets were closed before their result was known. */
  function checkLater(): Promise<void> {
    if (checkingLater) return checkingLater;
    const p = (async () => {
      try { await ensureLater(); } catch { return; }
      const rounds = 2;
      for (let round = 0; round < rounds; round++) {
        let retry = false;
        for (const id of [...quiet.keys()]) {
          const item = quiet.get(id);
          if (!item || item.attempts >= CHECK_LATER_MAX_ATTEMPTS) continue;
          item.attempts += 1;
          try { await persistLater(); } catch { /* the stored request remains */ }
          if (!quiet.has(id)) continue;
          try {
            await check(item.request);
          } catch { /* retain the request for another check */ }
          const remaining = quiet.get(id);
          if (remaining && remaining.attempts < CHECK_LATER_MAX_ATTEMPTS) retry = true;
        }
        if (!retry) break;
        if (round + 1 < rounds) await new Promise((resolve) => setTimeout(resolve, 2_000));
      }
      // Requests that reach the cap stay stored: only a confirmed result removes their secrets.
    })().finally(() => { checkingLater = null; });
    checkingLater = p;
    return p;
  }

  return { start, resolvePending, reopen, tryCancel, cancel, secondsLeft, load, checkLater, onRecovered };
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
