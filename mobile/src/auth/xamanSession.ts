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

export interface XamanOwner { accountId: string | null; role: string | null }
export interface PendingRequest { kind: XamanKind; requestId: string; requestSecret: string; expiresAt: string; ctx: { screen: string; id?: string }; signUrl?: string; owner?: XamanOwner }
export interface DeferredRequest { request: PendingRequest; attempts: number; accountId?: string | null; role?: string | null; savedAt?: number }
export interface RecoveredSignature { request: PendingRequest; result: unknown; discarded?: 'expired' | 'error' }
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
  /** Atomic compare-and-delete. Production storage serializes this with active-request writes. */
  clearIf?(id: string): Promise<void>;
  /** Undefined means the app has not restored its identity yet. */
  identity?: () => XamanOwner | undefined | Promise<XamanOwner | undefined>;
  requestStepUp?: (rec: PendingRequest) => Promise<boolean>;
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
export const CHECK_LATER_MAX_ENTRIES = 5;

export function isPastCheckLater(item: DeferredRequest, time: number): boolean {
  const expires = Date.parse(item.request.expiresAt);
  return !Number.isFinite(expires) || time >= expires;
}
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REJECTED = new Set(['xaman_rejected', 'signature_rejected', 'signature_declined', 'signature_invalid', 'wallet_proof_failed']);
const EXPIRED = new Set(['signature_expired', 'signature_request_expired', 'xaman_expired', 'challenge_expired']);

export function createXamanSession(deps: XamanDeps) {
  const now = deps.now ?? Date.now;
  const inflight = new Map<string, Promise<Outcome>>();
  // Closed requests whose result is still unknown. They stay in SecureStore and are checked quietly.
  const quiet = new Map<string, DeferredRequest>();
  const settled = new Map<string, Outcome>();
  const lastErrors = new Map<string, Outcome>();
  const quietOutcomes = new Map<string, Outcome>();
  const recoveredAt = new Map<string, number>();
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
    lastErrors.clear();
    quietOutcomes.clear();
    recoveredAt.clear();
    checkingLater = null;
    undelivered.length = 0;
    loadedLater = null;
    cancelling = null;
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
      })();
      const loading = loadedLater;
      loading.catch(() => { if (loadedLater === loading) loadedLater = null; });
      loadedLater = loading;
    }
    return loadedLater;
  }

  function matchesOwner(item: DeferredRequest, owner: XamanOwner | undefined): boolean {
    if (!deps.identity) return true;
    return !!owner && item.accountId !== undefined && item.role !== undefined
      && item.accountId === owner.accountId && item.role === owner.role;
  }
  async function refreshOwner(): Promise<XamanOwner | undefined> {
    if (!deps.identity) return undefined;
    const g = generation;
    const owner = await deps.identity();
    return owner;
  }

  async function boundLater(): Promise<void> {
    const g = generation;
    while (quiet.size > CHECK_LATER_MAX_ENTRIES) {
      const items = [...quiet.entries()];
      const expired = items.find(([, item]) => isPastCheckLater(item, now()));
      const oldest = expired ?? items.reduce((a, b) => ((b[1].savedAt ?? 0) < (a[1].savedAt ?? 0) ? b : a));
      await settleQuiet(oldest[0], { state: 'none' }, false, true);
      if (g !== generation) return;
    }
  }

  /** Remove records belonging to another account or role. Expired records get one final check. */
  async function pruneLater(): Promise<boolean> {
    const g = generation;
    await ensureLater();
    if (g !== generation) return false;
    const owner = await refreshOwner();
    if (g !== generation) return false;
    if (deps.identity && !owner) return false;
    for (const [id, item] of [...quiet]) {
      if (!matchesOwner(item, owner)) {
        await settleQuiet(id, { state: 'expired', code: 'xaman_identity_changed' });
      }
      if (g !== generation) return false;
    }
    await boundLater();
    return g === generation;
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

  async function deleteMatching(id: string): Promise<void> {
    if (deps.clearIf) { await deps.clearIf(id); return; }
    const current = await deps.load();
    if (current && current.requestId === id) await deps.clear();
  }

  async function clearActive(id: string): Promise<void> {
    const g = generation;
    try { await deleteMatching(id); } catch {
      if (g !== generation) return;
      try { await deleteMatching(id); } catch { /* quiet requests remain hidden until storage recovers */ }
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

  const dropped = new Set<string>();
  function notify(e: RecoveredSignature): void {
    if (listeners.size) for (const l of listeners) l(e);
    else {
      undelivered.push(e);
      if (undelivered.length > CHECK_LATER_MAX_ENTRIES) undelivered.shift();
    }
  }

  const terminalQuiet = (o: Outcome): boolean =>
    o.state === 'done' || o.state === 'rejected' || o.state === 'expired' || (o.state === 'error' && o.cleared === true);

  async function settleQuiet(id: string, o: Outcome, notifyDiscard = false, discard = false): Promise<void> {
    const g = generation;
    const item = quiet.get(id);
    if (!item) return;
    if (!terminalQuiet(o) && !discard) return;
    quiet.delete(id);
    dropped.add(id);
    recoveredAt.set(id, item.savedAt ?? 0);
    try {
      await persistLater();
      if (g !== generation) return;
    } catch {
      if (g !== generation) return;
      // A signed result restored again after a storage failure is checked idempotently on the server.
    }
    await clearActive(id);
    if (g !== generation) return;
    const owner = await refreshOwner();
    if (g !== generation || !matchesOwner(item, owner)) return;
    if (o.state === 'done') notify({ request: item.request, result: o.result });
    else if (notifyDiscard || (o.state === 'error' && o.cleared)) {
      notify({ request: item.request, result: o, discarded: 'error' });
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
    const g = generation;
    try { await ensureLater(); } catch { /* finish can still proceed with the active store */ }
    if (g !== generation) throw new ApiError(503, 'xaman_busy');
    try { await pruneLater(); } catch { /* persistence below retains an unsaved move */ }
    if (g !== generation) throw new ApiError(503, 'xaman_busy');
    if (quiet.size) {
      try { await persistLater(); } catch {
        const current = await deps.load();
        if (current && quiet.has(current.requestId)) throw new ApiError(503, 'xaman_busy');
      }
      if (g !== generation) throw new ApiError(503, 'xaman_busy');
    }
    let saved = rec;
    if (deps.identity) {
      const owner = await refreshOwner();
      if (g !== generation) throw new ApiError(503, 'xaman_busy');
      if (owner) saved = { ...rec, owner: { ...owner } };
    }
    settled.delete(rec.requestId);
    moved.delete(rec.requestId);
    forgotten.delete(rec.requestId);
    dropped.delete(rec.requestId);
    lastErrors.delete(rec.requestId);
    quietOutcomes.delete(rec.requestId);
    latestRequest = rec.requestId;
    await deps.save(saved);
    if (g !== generation) { await clearActive(rec.requestId); throw new ApiError(503, 'xaman_busy'); }
    await openXamanUrl(signUrl);
  }

  async function clearResolved(rec: PendingRequest): Promise<void> {
    if (quiet.has(rec.requestId) || moved.has(rec.requestId)) return;
    if (forgotten.has(rec.requestId)) return;
    await deleteMatching(rec.requestId);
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
      if (e.status === 408) return { state: 'error', code: e.code };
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
    const p = runChecked(rec, g).then(async (o): Promise<Outcome> => {
      if (g !== generation || forgotten.has(key)) {
        quiet.delete(key);
        return { state: 'none' };
      }
      if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired') settled.set(key, o);
      if (o.state === 'error' && o.cleared) lastErrors.set(key, o);
      if (quiet.has(key)) {
        quietOutcomes.set(key, o);
        const item = quiet.get(key)!;
        const owner = await refreshOwner();
        if (g !== generation) return { state: 'none' };
        if (!matchesOwner(item, owner)) {
          if (!owner && deps.identity) return { state: 'none' };
          await settleQuiet(key, { state: 'expired', code: 'xaman_identity_changed' });
          return { state: 'none' };
        }
        await settleQuiet(key, o);
        // The quiet notification delivers success separately without affecting a newer signing sheet.
        return { state: 'none' };
      }
      if (dropped.has(key)) return { state: 'none' };
      if (moved.has(key)) {
        // Finished while the request was being moved; deliver a late signature.
        if (o.state === 'done' && !deliveredMoved.has(key)) {
          deliveredMoved.add(key);
          notify({ request: rec, result: o.result });
        }
        return { state: 'none' };
      }
      return o;
    }).finally(() => inflight.delete(key));
    inflight.set(key, p);
    return p;
  }

  const deliveredMoved = new Set<string>();
  let latestRequest: string | null = null;
  async function runChecked(rec: PendingRequest, g: number): Promise<Outcome> {
    if (g !== generation) return { state: 'none' };
    return run(rec);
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
   * finish the flow. If the result is unknown, close the sheet but keep the request
   * and its secret in the persistent check-later slot.
   * Pressing Cancel or Back again while the check is running closes the sheet immediately.
   */
  async function ownerFor(request: PendingRequest): Promise<XamanOwner | undefined> {
    if (!deps.identity) return undefined;
    const current = await refreshOwner();
    if (!current) return undefined;
    if (request.owner && (request.owner.accountId !== current.accountId || request.owner.role !== current.role)) return undefined;
    return current;
  }

  function makeDeferred(request: PendingRequest, owner: XamanOwner | undefined): DeferredRequest {
    // The signing URL is only needed to reopen the approval sheet.
    const { signUrl: _signUrl, ...stored } = request;
    return {
      request: deps.checkLater ? stored : request,
      attempts: 0,
      savedAt: now(),
      ...(owner ? { accountId: owner.accountId, role: owner.role } : {}),
    };
  }

  function tryCancel(): Promise<CancelOutcome> {
    if (cancelling) {
      cancelling.force();
      return cancelling.promise;
    }
    const g = generation;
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
          if (g !== generation) return { state: 'none' };
          if (!rec) return { state: 'none' };
          return resolvePending('cancel');
        })();
        o = await Promise.race([status.catch((): Outcome => ({ state: 'error', code: 'network' })), forced, timeout]);
        if (g !== generation) return { state: 'none' };
      } catch {
        if (g !== generation) return { state: 'none' };
        o = { state: 'error', code: 'network' };
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }

      let request = rec as PendingRequest | null;
      if (!request) {
        try {
          request = await deps.load();
          if (g !== generation) return { state: 'none' };
        } catch {
          if (g !== generation) return { state: 'none' };
          request = null;
        }
      }
      if (!request) return { state: 'cancelled' };
      const id = request.requestId;
      let known: Outcome | undefined = settled.get(id) ?? (o !== 'forced' ? o : undefined);
      if (!known && o === 'forced') known = lastErrors.get(id);
      if (known && (terminalQuiet(known))) {
        await clearActive(id);
        if (g !== generation) return { state: 'none' };
        return known;
      }

      try {
        await ensureLater();
        if (g !== generation) return { state: 'none' };
      } catch {
        if (g !== generation) return { state: 'none' };
        /* keep the request in memory and retry persistence */
      }
      const owner = await ownerFor(request);
      if (g !== generation) return { state: 'none' };

      // The in-flight check may have finished while the check-later storage or identity was loading.
      const late = settled.get(id) ?? lastErrors.get(id);
      if (late && terminalQuiet(late)) {
        await clearActive(id);
        if (g !== generation) return { state: 'none' };
        return late;
      }
      if (deps.identity && !owner) {
        const current = await refreshOwner();
        if (g !== generation) return { state: 'none' };
        if (current) {
          await clearActive(id);
          if (g !== generation) return { state: 'none' };
          return { state: 'deferred', requestId: id };
        }
      }

      // Mark it before any await so a response arriving now is delivered as a recovered signature.
      quiet.set(id, makeDeferred(request, owner ?? request.owner));
      moved.add(id);
      await boundLater();
      if (g !== generation) return { state: 'none' };
      let persisted = true;
      try {
        await persistLater();
        if (g !== generation) return { state: 'none' };
      } catch {
        if (g !== generation) return { state: 'none' };
        try {
          await persistLater();
          if (g !== generation) return { state: 'none' };
        } catch {
          if (g !== generation) return { state: 'none' };
          persisted = false;
        }
      }
      // If both writes fail, retain the original SecureStore copy; starting another request retries the move first.
      if (persisted && (quiet.has(id) || moved.has(id))) {
        await clearActive(id);
        if (g !== generation) return { state: 'none' };
      }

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
    const g = generation;
    try {
      await ensureLater();
      if (g !== generation) return;
    } catch {
      if (g !== generation) return;
      /* retain below */
    }
    const rec = await deps.load();
    if (g !== generation || !rec) return;
    const owner = await ownerFor(rec);
    if (g !== generation) return;
    const known = settled.get(rec.requestId) ?? lastErrors.get(rec.requestId);
    if (known && terminalQuiet(known)) {
      await clearActive(rec.requestId);
      if (g !== generation) return;
      return;
    }
    if (deps.identity && !owner && rec.owner) {
      const current = await refreshOwner();
      if (g !== generation) return;
      if (current) {
        await clearActive(rec.requestId);
        if (g !== generation) return;
      }
      return;
    }
    if (!quiet.has(rec.requestId)) quiet.set(rec.requestId, makeDeferred(rec, owner ?? rec.owner));
    moved.add(rec.requestId);
    await boundLater();
    if (g !== generation) return;
    await persistLater();
    if (g !== generation) return;
    await clearActive(rec.requestId);
    if (g !== generation) return;
  }

  async function cancel(): Promise<void> { await deferActive(); }
  const secondsLeft = (rec: PendingRequest) => Math.max(0, Math.floor((Date.parse(rec.expiresAt) - now()) / 1000));

  async function load(): Promise<PendingRequest | null> {
    const g = generation;
    try { await ensureLater(); } catch { /* the active request can still be read */ }
    if (g !== generation) return null;
    const rec = await deps.load();
    if (g !== generation) return null;
    if (rec && (quiet.has(rec.requestId) || moved.has(rec.requestId))) {
      // Crash or transient delete failure between moving the request and removing its active copy.
      if (quiet.has(rec.requestId)) {
        try { await persistLater(); } catch { return null; }
        if (g !== generation) return null;
      }
      await clearActive(rec.requestId);
      return null;
    }
    if (rec && forgotten.has(rec.requestId)) return null;
    return rec;
  }

  /** Launch / foreground: quietly check requests whose sheets were closed before their result was known. */
  function checkLater(): Promise<void> {
    if (checkingLater) return checkingLater;
    const g = generation;
    const p = (async () => {
      try {
        if (!await pruneLater()) return;
      } catch { return; }
      if (g !== generation) return;
      const rounds = 2;
      const prompted = new Set<string>();
      for (let round = 0; round < rounds; round++) {
        let retry = false;
        let delay = 2_000;
        for (const id of [...quiet.keys()]) {
          const item = quiet.get(id);
          if (!item) continue;
          const owner = await ownerFor(item.request);
          if (g !== generation) return;
          if (deps.identity && (!owner || !matchesOwner(item, owner))) {
            if (owner) await settleQuiet(id, { state: 'expired', code: 'xaman_identity_changed' });
            if (g !== generation) return;
            continue;
          }
          const finalCheck = isPastCheckLater(item, now());
          item.attempts += 1;
          try { await persistLater(); } catch { /* the stored request remains */ }
          if (g !== generation) return;
          if (!quiet.has(id)) continue;
          try { await check(item.request); } catch { /* retain until the payload expires */ }
          if (g !== generation) return;

          if (!finalCheck && quiet.has(id) && quietOutcomes.get(id)?.state === 'step_up'
              && deps.requestStepUp && !prompted.has(id)) {
            prompted.add(id);
            let approved = false;
            try { approved = await deps.requestStepUp(item.request); } catch { approved = false; }
            if (g !== generation) return;
            if (approved && quiet.has(id)) {
              try { await check(item.request); } catch { /* retain until the payload expires */ }
              if (g !== generation) return;
            }
          }

          if (finalCheck && quiet.has(id)) {
            await settleQuiet(id, { state: 'expired', code: 'signature_expired' }, false, true);
            if (g !== generation) return;
          }
          const remaining = quiet.get(id);
          if (remaining && !prompted.has(id)) {
            retry = true;
            delay = Math.max(delay, Math.min(2_000 * (2 ** Math.min(remaining.attempts - 1, 3)), 10_000));
          }
        }
        if (!retry) break;
        if (round + 1 < rounds) {
          await new Promise((resolve) => setTimeout(resolve, delay));
          if (g !== generation) return;
        }
      }
      if (g === generation && quiet.size === 0 && deps.checkLater) {
        try { await persistLater(); } catch { /* next check retries */ }
      }
    })().finally(() => { if (checkingLater === p) checkingLater = null; });
    checkingLater = p;
    return p;
  }

  /** A recovered sign-in may be applied only when this is still the latest request. */
  async function canRecover(id: string): Promise<boolean> {
    const g = generation;
    if (forgotten.has(id) || (latestRequest !== null && latestRequest !== id)) return false;
    const active = await deps.load();
    if (g !== generation) return false;
    if (active && active.requestId !== id) return false;
    const at = recoveredAt.get(id) ?? 0;
    if ([...quiet.values()].some((other) => other.request.requestId !== id && (other.savedAt ?? 0) >= at)) return false;
    return true;
  }

  return { start, resolvePending, reopen, tryCancel, cancel, secondsLeft, load, checkLater, onRecovered, canRecover };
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
