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
import { createdAtOf, minimalActive, minimalDeferred, ownerKey, ownerOfRecord, storedOutcome, withoutSecret } from './xamanRecords.ts';

export interface XamanOwner { accountId: string | null; role: string | null }
export interface PendingRequest { kind: XamanKind; requestId: string; requestSecret: string; expiresAt: string; ctx: { screen: string; id?: string; panel?: 'home' | 'passcode' | 'twostep' | 'link' | 'vault'; dismissed?: boolean; bound?: boolean; restarted?: boolean }; signUrl?: string; owner?: XamanOwner; savedAt?: number; createdAt?: number }
export interface DeferredRequest { request: PendingRequest; attempts: number; accountId?: string | null; role?: string | null; savedAt?: number; recovered?: Omit<RecoveredSignature, 'request'> }
export interface RecoveredSignature { request: PendingRequest; result: unknown; discarded?: 'rejected' | 'expired' | 'error'; reason?: string; gone?: boolean }

export type CancelOutcome = Outcome | { state: 'cancelled' } | { state: 'deferred'; requestId?: string };

export type Outcome =
  | { state: 'done'; result: unknown }
  | { state: 'pending'; payloadResolved?: boolean }
  | { state: 'rejected' | 'expired' | 'busy'; code: string; gone?: boolean }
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
  canRequestStepUp?: () => boolean;
  openUrl(url: string): Promise<void>;
  checkLater?: {
    load(): Promise<DeferredRequest[]>;
    loadOther?(): Promise<DeferredRequest[]>;
    save(items: DeferredRequest[]): Promise<void>;
    onReset?(fn: () => void): void;
  };
  finish(rec: PendingRequest): Promise<{ pending: true; payloadResolved?: boolean } | { pending: false; [k: string]: unknown }>;
  /** Production UIs acknowledge foreground terminal results after receiving them. */
  /** VeriPro sign-in shares the active slot with the shared signer. */
  ownsActive?: (rec: PendingRequest) => boolean;
  persistActiveResults?: boolean;
  migrateActive?: (rec: PendingRequest) => Promise<void>;
  now?: () => number;
}

export const POLL_MS = 2_500;
export const POLL_BACKOFF_MS = [2_000, 2_500, 3_000, 4_000, 5_000, 7_000, 10_000] as const;
export const POLL_WINDOW_MS = 300_000;
export const NOT_INSTALLED_MS = 1_500;
export const CANCEL_CHECK_MS = 5_000;
export const CHECK_LATER_MAX_ENTRIES = 20;
export const XAMAN_MAX_AGE_MS = 7 * 24 * 60 * 60_000;
const promptedThisLaunch = new Set<string>();

function pastMaxAge(savedAt: number | undefined, time: number): boolean {
  return typeof savedAt === 'number' && Number.isFinite(savedAt) && time - savedAt >= XAMAN_MAX_AGE_MS;
}
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REJECTED = new Set(['xaman_rejected', 'signature_rejected', 'signature_declined', 'signature_invalid', 'wallet_proof_failed']);
const EXPIRED = new Set(['signature_expired', 'signature_request_expired', 'xaman_expired', 'challenge_expired']);
// Known server rejections that cannot succeed when the same signed request is checked again.
const PERMANENT_REJECTIONS = new Set([
  'wrong_wallet', 'wrong_account', 'wrong_network', 'grant_wrong_owner', 'donor_account_mismatch',
  'signin_statement_invalid', 'invalid_signature', 'payload_mismatch', 'xaman_payload_mismatch',
  'challenge_mismatch', 'invalid_request', 'invalid_request_secret', 'unknown_field',
  'already_linked', 'address_unavailable', 'account_not_found', 'account_mismatch', 'different_account',
  'charity_link_mismatch', 'wallet_not_linked', 'member_not_verified',
  'escrow_tx_failed', 'not_escrow_create', 'escrow_cancel_after_passed', 'escrow_condition_mismatch',
  'rollover_cancel_after_not_extended', 'escrow_not_found', 'escrow_not_on_ledger', 'escrow_already_linked',
  'escrow_superseded_by_rollover', 'condition_already_used', 'gift_closed', 'gift_not_found',
  'need_not_found', 'need_already_funded', 'release_gate_refused', 'proof_not_pending', 'proof_not_found',
  'proof_not_awaiting_signature', 'gift_has_live_proof', 'gift_disputed', 'gift_not_linked',
  'charity_half_already_set', 'xaman_request_not_found', 'signature_request_not_found',
  'xaman_tx_hash_not_allowed', 'invalid_tx_hash', 'tx_hash_required', 'signature_required',
]);

export function isTerminalXamanOutcome(o: Outcome | CancelOutcome): boolean {
  return o.state === 'done' || o.state === 'rejected' || o.state === 'expired' || (o.state === 'error' && o.cleared === true);
}

function permanentRejection(e: ApiError): boolean {
  if (e.status < 400 || e.status >= 500 || [401, 408, 425, 429].includes(e.status)) return false;
  if (e.isStepUpRequired) return false;
  const body = e.body as { retryable?: unknown } | null;
  if (body && typeof body === 'object' && body.retryable === true) return false;
  return PERMANENT_REJECTIONS.has(e.code);
}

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

  const inbox = new Map<string, DeferredRequest>();
  // A newly issued sign-in can be delivered in this process only; it is never written to the Xaman queue.
  const liveSignIns = new Map<string, unknown>();
  function inboxEvent(item: DeferredRequest): RecoveredSignature {
    const saved = item.recovered!;
    const request = withoutSecret(item.request);
    const id = request.requestId;
    if (liveSignIns.has(id)) return { ...saved, request, result: liveSignIns.get(id) };
    const result = saved.result;
    if (result && typeof result === 'object' && typeof (result as { address?: unknown }).address === 'string') {
      return { ...saved, request, result: { ...result, account: { address: (result as { address: string }).address } } };
    }
    return { ...saved, request };
  }
  function inboxRecord(item: DeferredRequest, event: Omit<RecoveredSignature, 'request'>, o: Outcome): DeferredRequest {
    const clean = minimalDeferred({ ...item, recovered: storedOutcome(event) });
    if (o.state === 'done' && item.request.ctx?.screen === 'veripro-signin' && o.result && typeof o.result === 'object') {
      const r = o.result as { session?: unknown; member?: unknown };
      if (r.session && r.member) liveSignIns.set(item.request.requestId, o.result);
    }
    return clean;
  }
  const offered = new Set<string>();
  const forgotten = new Set<string>();
  let generation = 0;
  deps.checkLater?.onReset?.(() => {
    generation++;
    for (const id of [...quiet.keys(), ...inbox.keys(), ...inflight.keys()]) forgotten.add(id);
    quiet.clear();
    inbox.clear();
    liveSignIns.clear();
    offered.clear();
    foregroundHeld.clear();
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
        for (const original of items) {
          if (!original?.request?.requestId) continue;
          const item = minimalDeferred(original);
          if (item.recovered) {
            if (!inbox.has(item.request.requestId)) inbox.set(item.request.requestId, item);
            moved.add(item.request.requestId);
          } else if (!quiet.has(item.request.requestId)) quiet.set(item.request.requestId, item);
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

  /** Only the hard maximum age permits cleanup without a terminal server result or an explicit user action. */
  async function boundLater(): Promise<void> {
    const g = generation;
    const aged = [...quiet.entries(), ...inbox.entries()]
      .filter(([, item]) => pastMaxAge(item.savedAt ?? item.request.savedAt, now()))
      .sort((a, b) => (a[1].savedAt ?? a[1].request.savedAt ?? 0) - (b[1].savedAt ?? b[1].request.savedAt ?? 0));
    for (const [id, item] of aged) {
      const owner = await refreshOwner();
      if (g !== generation) return;
      if (!item.recovered && quiet.has(id) && matchesOwner(item, owner)) {
        // Give a signed request one last chance to be delivered before the hard age limit.
        try { await check(item.request); } catch { /* hard age limit still applies */ }
        if (g !== generation) return;
        const recovered = inbox.get(id);
        if (recovered) {
          const createdAt = createdAtOf(recovered);
          recovered.savedAt = now();
          recovered.request = { ...recovered.request, savedAt: recovered.savedAt, ...(createdAt !== undefined ? { createdAt } : {}) };
          try { await persistLater(); } catch { /* retry later */ }
          if (g !== generation) return;
          continue;
        }
        if (!quiet.has(id)) continue;
      }
      quiet.delete(id);
      inbox.delete(id);
      liveSignIns.delete(id);
      offered.delete(id);
      dropped.add(id);
      try { await persistLater(); } catch { /* retry on the next check */ }
      if (g !== generation) return;
      await clearActive(id);
      if (g !== generation) return;
    }
  }

  /** Migrate records from earlier builds and keep other accounts' records hidden. */
  async function pruneLater(): Promise<boolean> {
    const g = generation;
    await ensureLater();
    if (g !== generation) return false;
    const owner = await refreshOwner();
    if (g !== generation) return false;
    if (deps.identity && !owner) {
      await boundLater();
      return false;
    }
    let changed = false;
    for (const item of [...quiet.values(), ...inbox.values()]) {
      if (deps.identity && owner && (item.accountId === undefined || item.role === undefined)) {
        const migrated = item.request.owner ?? owner;
        item.accountId = item.accountId !== undefined ? item.accountId : migrated.accountId;
        item.role = item.role !== undefined ? item.role : migrated.role;
        item.request = { ...item.request, owner: { accountId: item.accountId, role: item.role } };
        changed = true;
      }
      if (typeof item.savedAt !== 'number') {
        item.savedAt = item.request.savedAt ?? now();
        changed = true;
      }
    }
    if (changed) {
      try { await persistLater(); } catch { /* retained in memory; retry later */ }
      if (g !== generation) return false;
    }
    await boundLater();
    if (g !== generation) return false;
    for (const [id, item] of inbox) {
      if (matchesOwner(item, owner) && !offered.has(id)) {
        offered.add(id);
        emitRecovered(inboxEvent(item));
      }
    }
    return true;
  }

  function persistLater(): Promise<void> {
    const g = generation;
    const write = writes.catch(() => undefined).then(async () => {
      if (!deps.checkLater || g !== generation) return;
      // Never overwrite saved quiet requests if reading them initially failed.
      await ensureLater();
      if (g !== generation) return;
      await deps.checkLater.save([...quiet.values(), ...inbox.values()].map(minimalDeferred));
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

  const terminalQuiet = (o: Outcome): boolean => isTerminalXamanOutcome(o);

  function emitRecovered(e: RecoveredSignature): void {
    notify(e);
  }

  function terminalEvent(request: PendingRequest, o: Outcome): RecoveredSignature {
    const safe = withoutSecret(request);
    if (o.state === 'done') return { request: safe, result: o.result };
    if (o.state === 'rejected' || o.state === 'expired') {
      return { request: safe, result: o, discarded: o.state, reason: o.code, ...(o.gone ? { gone: true } : {}) };
    }
    return { request: safe, result: o, discarded: 'error', reason: o.state === 'error' ? o.code : o.state };
  }

  async function settleQuiet(id: string, o: Outcome): Promise<void> {
    const g = generation;
    const item = quiet.get(id);
    if (!item || !terminalQuiet(o)) return;
    const event = terminalEvent(item.request, o);
    const { request: _request, ...savedEvent } = event;
    quiet.delete(id);
    dropped.add(id);
    recoveredAt.set(id, item.savedAt ?? 0);
    inbox.set(id, inboxRecord(item, savedEvent, o));
    try {
      await persistLater();
      if (g !== generation) return;
    } catch {
      if (g !== generation) return;
      // Keep the original copies if the terminal result could not be saved.
      inbox.delete(id);
      quiet.set(id, item);
      dropped.delete(id);
      // The listener can still acknowledge delivery through a retry; do not lose the durable request.
      return;
    }
    const owner = await refreshOwner();
    if (g !== generation) return;
    if (matchesOwner(item, owner)) {
      offered.add(id);
      const stored = inbox.get(id);
      if (stored) notify(inboxEvent(stored));
    }
    await clearActive(id);
    if (g !== generation) return;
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
    const capacityOwner = deps.identity ? await refreshOwner() : undefined;
    if (g !== generation) throw new ApiError(503, 'xaman_busy');
    // A new wallet verification replaces any earlier expired notice for the same screen.
    if (rec.kind === 'account' && (rec.ctx.screen === 'xaman-reverify-signin' || rec.ctx.screen === 'xaman-reverify-settings')) {
      let cleared = false;
      for (const [id, item] of [...inbox.entries()]) {
        if (id !== rec.requestId && item.request.kind === 'account' && item.request.ctx.screen === rec.ctx.screen
            && item.recovered?.discarded && item.recovered.gone
            && (!deps.identity || matchesOwner(item, capacityOwner))) {
          inbox.delete(id);
          offered.delete(id);
          liveSignIns.delete(id);
          cleared = true;
        }
      }
      if (cleared) {
        try { await persistLater(); } catch { /* The new request still proceeds. */ }
        if (g !== generation) throw new ApiError(503, 'xaman_busy');
      }
    }
    const capacity = async (owner: XamanOwner | undefined): Promise<number> => {
      let other: DeferredRequest[] = [];
      try {
        if (deps.checkLater) {
          await ensureLater();
          if (deps.checkLater.loadOther) other = await deps.checkLater.loadOther();
        }
      } catch { throw new ApiError(503, 'xaman_busy'); }
      const ids = new Set<string>();
      for (const item of [...quiet.values(), ...inbox.values(), ...other]) {
        if (!item?.request?.requestId) continue;
        if (!deps.identity || matchesOwner(item, owner)
            || (!owner && ownerKey(ownerOfRecord(item)) === ownerKey({ accountId: null, role: null }))) {
          ids.add(item.request.requestId);
        }
      }
      return ids.size;
    };
    if (await capacity(capacityOwner) >= CHECK_LATER_MAX_ENTRIES) throw new ApiError(503, 'xaman_busy');
    if (g !== generation) throw new ApiError(503, 'xaman_busy');
    let createdAt = now();
    for (const item of [...quiet.values(), ...inbox.values()]) {
      const at = createdAtOf(item);
      if (at !== undefined && at >= createdAt) createdAt = at + 1;
    }
    let saved: PendingRequest = { ...rec, savedAt: rec.savedAt ?? now(), createdAt };
    if (deps.identity) {
      const owner = await refreshOwner();
      if (g !== generation) throw new ApiError(503, 'xaman_busy');
      if (owner) saved = { ...saved, owner: { ...owner } };
    }
    const previous = await deps.load();
    if (g !== generation) throw new ApiError(503, 'xaman_busy');
    if (previous) {
      const at = previous.createdAt ?? previous.savedAt;
      if (typeof at === 'number' && Number.isFinite(at) && at >= createdAt) {
        createdAt = at + 1;
        saved = { ...saved, createdAt };
      }
    }
    if (previous && previous.requestId !== rec.requestId && !quiet.has(previous.requestId)
        && !inbox.has(previous.requestId) && !forgotten.has(previous.requestId)) {
      const known = settled.get(previous.requestId);
      if (!known || !terminalQuiet(known)) {
        const owner = previous.owner ?? (deps.identity ? await refreshOwner() : undefined);
        if (g !== generation) throw new ApiError(503, 'xaman_busy');
        const previousOwnerMatches = !deps.identity || (!!owner && !!capacityOwner && ownerKey(owner) === ownerKey(capacityOwner));
        const previousCount = await capacity(owner);
        if (g !== generation) throw new ApiError(503, 'xaman_busy');
        // Moving the previous request must not exceed the limit, and the new request needs room for its own result.
        if (previousCount >= CHECK_LATER_MAX_ENTRIES || (previousOwnerMatches && previousCount + 1 >= CHECK_LATER_MAX_ENTRIES)) {
          throw new ApiError(503, 'xaman_busy');
        }
        quiet.set(previous.requestId, {
          request: { ...previous },
          attempts: 0,
          savedAt: previous.savedAt ?? now(),
          ...(owner ? { accountId: owner.accountId, role: owner.role } : {}),
        });
        moved.add(previous.requestId);
        try {
          await persistLater();
        } catch {
          if (g === generation) {
            quiet.delete(previous.requestId);
            moved.delete(previous.requestId);
          }
          throw new ApiError(503, 'xaman_busy');
        }
        if (g !== generation) throw new ApiError(503, 'xaman_busy');
      }
    }
    if (await capacity(capacityOwner) >= CHECK_LATER_MAX_ENTRIES) throw new ApiError(503, 'xaman_busy');
    if (g !== generation) throw new ApiError(503, 'xaman_busy');
    settled.delete(rec.requestId);
    moved.delete(rec.requestId);
    forgotten.delete(rec.requestId);
    dropped.delete(rec.requestId);
    lastErrors.delete(rec.requestId);
    quietOutcomes.delete(rec.requestId);
    latestRequest = rec.requestId;
    await deps.save(minimalActive(saved));
    if (g !== generation) { await clearActive(rec.requestId); throw new ApiError(503, 'xaman_busy'); }
    await openXamanUrl(signUrl);
  }

  const foregroundResults = new WeakMap<object, string>();
  const foregroundHeld = new Set<string>();

  async function clearResolved(rec: PendingRequest): Promise<void> {
    if (quiet.has(rec.requestId) || moved.has(rec.requestId)) return;
    if (forgotten.has(rec.requestId)) return;
    if (deps.persistActiveResults && deps.checkLater) return;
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
      if (e.code === 'xaman_request_used' && rec.ctx?.screen === 'veripro-signin'
          && (e.body as { outcome?: unknown } | null)?.outcome === 'rejected') {
        await clearResolved(rec);
        return { state: 'rejected', code: 'xaman_rejected' };
      }
      if (e.code === 'signature_request_used' || e.code === 'xaman_request_used') { await clearResolved(rec); return { state: 'done', result: { alreadyUsed: true } }; }
      // Other 401 responses mean a missing or ended VeriChar session. Keep the request.
      // Xaman itself reports a declined or invalid signature with specific 401 codes.
      if (e.status === 401 && e.code !== 'xaman_rejected' && e.code !== 'wallet_proof_failed') {
        // An ended session cannot finish this wallet re-verification; let the person start again.
        if (e.code === 'account_session_required' && rec.kind === 'account'
            && (rec.ctx?.screen === 'xaman-reverify-signin' || rec.ctx?.screen === 'xaman-reverify-settings')) {
          await clearResolved(rec);
          return { state: 'error', code: e.code, cleared: true };
        }
        return { state: 'error', code: e.code };
      }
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
              // VeriPro's server consumes a sign-in request as soon as it reports a decline.
              if (rec.ctx?.screen === 'veripro-signin' && retryErr.code === 'xaman_request_used'
                  && (retryErr.body as { outcome?: unknown } | null)?.outcome === 'rejected') break;
              if (EXPIRED.has(retryErr.code) || retryErr.status === 410) { await clearResolved(rec); return { state: 'expired', code: retryErr.code, ...(retryErr.status === 410 && rec.kind === 'account' && (rec.ctx?.screen === 'xaman-reverify-signin' || rec.ctx?.screen === 'xaman-reverify-settings') ? { gone: true } : {}) }; }
              if (retryErr.status === 401) return { state: 'error', code: retryErr.code };
              if (permanentRejection(retryErr)) { await clearResolved(rec); return { state: 'error', code: retryErr.code, cleared: true }; }
              return { state: 'error', code: retryErr.code };
            }
          }
        }
        await clearResolved(rec);
        return { state: 'rejected', code: e.code };
      }
      if (EXPIRED.has(e.code) || e.status === 410) { await clearResolved(rec); return { state: 'expired', code: e.code, ...(e.status === 410 && rec.kind === 'account' && (rec.ctx?.screen === 'xaman-reverify-signin' || rec.ctx?.screen === 'xaman-reverify-settings') ? { gone: true } : {}) }; }
      if (e.status === 429 || e.code === 'xaman_unavailable') return { state: 'busy', code: e.code };
      if (permanentRejection(e)) { await clearResolved(rec); return { state: 'error', code: e.code, cleared: true }; }
      // Unresolved or unknown results keep the saved request.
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
    if (deps.ownsActive && !deps.ownsActive(rec)) return { state: 'none' };
    try { await ensureLater(); } catch { /* retry storage on the next check */ }
    if (quiet.has(rec.requestId)) return { state: 'none' };
    if (moved.has(rec.requestId)) {
      // The quiet request already finished, but removing its active copy failed.
      await clearActive(rec.requestId);
      return { state: 'none' };
    }
    const g = generation;
    if (deps.identity) {
      const owner = await refreshOwner();
      if (g !== generation || !owner) return { state: 'none' };
      if (rec.owner && (rec.owner.accountId !== owner.accountId || rec.owner.role !== owner.role)) return { state: 'none' };
      if (!rec.owner) {
        rec.owner = { ...owner };
        rec.savedAt = rec.savedAt ?? now();
        if (deps.migrateActive) {
          try { await deps.migrateActive(rec); } catch { /* retain the active record and bind its result later */ }
          if (g !== generation) return { state: 'none' };
        }
      }
    }
    if (pastMaxAge(rec.savedAt, now())) {
      const result = await check(rec);
      if (g !== generation) return { state: 'none' };
      if (terminalQuiet(result)) return result;
      const expired: Outcome = { state: 'expired', code: 'signature_expired' };
      if (!quiet.has(rec.requestId)) {
        // The hard age limit applies even if the last server check was unavailable.
        await clearActive(rec.requestId);
        if (g !== generation) return { state: 'none' };
      }
      return expired;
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
      if (terminalQuiet(o)) settled.set(key, o);
      if (o.state === 'error' && o.cleared) lastErrors.set(key, o);
      if (deps.persistActiveResults && deps.checkLater && terminalQuiet(o)
          && !quiet.has(key) && !moved.has(key) && !dropped.has(key)) {
        try { await ensureLater(); } catch {
          return { state: 'error', code: 'network' };
        }
        if (g !== generation) return { state: 'none' };
        const item = makeDeferred(rec, rec.owner);
        if (deps.identity && !rec.owner) {
          const owner = await refreshOwner();
          if (g !== generation) return { state: 'none' };
          if (owner) { item.accountId = owner.accountId; item.role = owner.role; item.request.owner = { ...owner }; }
        }
        const { request, ...event } = terminalEvent(item.request, o);
        inbox.set(key, inboxRecord(item, event, o));
        foregroundHeld.add(key);
        offered.add(key);
        try {
          await persistLater();
        } catch {
          if (g !== generation) return { state: 'none' };
          // The active record remains available for another check.
          inbox.delete(key);
          foregroundHeld.delete(key);
          offered.delete(key);
          settled.delete(key);
          return { state: 'error', code: 'network' };
        }
        if (g !== generation) return { state: 'none' };
        foregroundResults.set(o, key);
        await clearActive(key);
        if (g !== generation) return { state: 'none' };
        if (quiet.has(key)) {
          quiet.delete(key);
          dropped.add(key);
          foregroundHeld.delete(key);
          const stored = inbox.get(key);
          if (stored) notify(inboxEvent(stored));
          return { state: 'none' };
        }
        return o;
      }
      if (quiet.has(key)) {
        quietOutcomes.set(key, o);
        const item = quiet.get(key)!;
        const owner = await refreshOwner();
        if (g !== generation) return { state: 'none' };
        if (!matchesOwner(item, owner)) {
          // Preserve a terminal result for its original owner, hidden from other accounts.
          if (terminalQuiet(o)) {
            const { request, ...saved } = terminalEvent(item.request, o);
            inbox.set(key, inboxRecord(item, saved, o));
            quiet.delete(key);
            dropped.add(key);
            try { await persistLater(); } catch {
              if (g === generation) {
                inbox.delete(key);
                quiet.set(key, item);
                dropped.delete(key);
              }
            }
          }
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
          notify({ request: withoutSecret(rec), result: o.result });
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
      savedAt: request.savedAt ?? now(),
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


      if (inbox.has(id)) {
        await persistLater();
        if (g !== generation) return { state: 'none' };
        await clearActive(id);
        return g === generation ? { state: 'deferred', requestId: id } : { state: 'none' };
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
          await acknowledge(id);
          if (g !== generation) return { state: 'none' };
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
    if (!quiet.has(rec.requestId) && !inbox.has(rec.requestId)) quiet.set(rec.requestId, makeDeferred(rec, owner ?? rec.owner));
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
    if (rec && deps.ownsActive && !deps.ownsActive(rec)) return null;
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
    if (rec?.owner && deps.identity) {
      const owner = await refreshOwner();
      if (g !== generation || !owner) return null;
      if (rec.owner.accountId !== owner.accountId || rec.owner.role !== owner.role) return null;
    }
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
      for (let round = 0; round < rounds; round++) {
        let retry = false;
        let delay = 2_000;
        for (const id of [...quiet.keys()]) {
          const item = quiet.get(id);
          if (!item) continue;
          const owner = await ownerFor(item.request);
          if (g !== generation) return;
          if (deps.identity && (!owner || !matchesOwner(item, owner))) continue;
          item.attempts += 1;
          try { await persistLater(); } catch { /* the stored request remains */ }
          if (g !== generation) return;
          if (!quiet.has(id)) continue;
          try { await check(item.request); } catch { /* retain until the payload expires */ }
          if (g !== generation) return;

          if (quiet.has(id) && quietOutcomes.get(id)?.state === 'step_up'
              && deps.requestStepUp && !promptedThisLaunch.has(id)
              && (!deps.canRequestStepUp || deps.canRequestStepUp())) {
            promptedThisLaunch.add(id);
            let approved = false;
            try { approved = await deps.requestStepUp(item.request); } catch { approved = false; }
            if (g !== generation) return;
            if (approved && quiet.has(id)) {
              try { await check(item.request); } catch { /* retain until the payload expires */ }
              if (g !== generation) return;
            }
          }

          const remaining = quiet.get(id);
          if (remaining && matchesOwner(remaining, owner) && quietOutcomes.get(id)?.state !== 'step_up') {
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
    await ensureLater();
    if (g !== generation) return false;
    const active = await deps.load();
    if (g !== generation) return false;
    const current = inbox.get(id) ?? quiet.get(id);
    const at = (current ? createdAtOf(current) : undefined) ?? recoveredAt.get(id) ?? 0;
    if (active && active.requestId !== id) {
      const activeAt = active.createdAt ?? active.savedAt;
      if (typeof activeAt !== 'number' || !Number.isFinite(activeAt) || activeAt >= at) return false;
    }
    for (const other of [...quiet.values(), ...inbox.values()]) {
      if (other.request.requestId === id) continue;
      const otherAt = createdAtOf(other);
      if (otherAt !== undefined && otherAt > at) return false;
    }
    return true;
  }

  function isSupersededOutcome(o: Outcome): boolean {
    const id = foregroundResults.get(o);
    return !!id && latestRequest !== null && latestRequest !== id;
  }

  async function acknowledgeOutcome(o: Outcome | CancelOutcome): Promise<void> {
    const id = foregroundResults.get(o);
    if (!id) return;
    foregroundHeld.delete(id);
    await acknowledge(id);
  }

  /** The foreground caller no longer owns this result; send it to the originating screen. */
  async function releaseOutcome(o: Outcome | CancelOutcome): Promise<void> {
    const id = foregroundResults.get(o);
    if (!id || !inbox.has(id)) return;
    foregroundHeld.delete(id);
    offered.delete(id);
    await replayRecovered();
  }

  /** VeriPro sign-in changes identity when it consumes its own result. */
  async function acknowledgeDelivered(id: string): Promise<void> {
    const g = generation;
    const item = inbox.get(id);
    if (!item) return;
    inbox.delete(id);
    offered.delete(id);
    foregroundHeld.delete(id);
    try { await persistLater(); }
    catch (e) {
      if (g === generation && !inbox.has(id)) inbox.set(id, item);
      throw e;
    }
    if (!inbox.has(id)) liveSignIns.delete(id);
  }

  async function acknowledgeDeliveredOutcome(o: Outcome): Promise<void> {
    const id = foregroundResults.get(o);
    if (id) await acknowledgeDelivered(id);
  }

  async function acknowledge(id: string): Promise<void> {
    const g = generation;
    const item = inbox.get(id);
    if (!item) return;
    const owner = await refreshOwner();
    if (g !== generation || !matchesOwner(item, owner)) return;
    inbox.delete(id);
    offered.delete(id);
    try {
      await persistLater();
    } catch (e) {
      if (g === generation && !inbox.has(id)) inbox.set(id, item);
      throw e;
    }
    if (!inbox.has(id)) liveSignIns.delete(id);
  }

  /** Re-offer saved results after unlocking, signing in, or changing the visible screen. */
  async function replayRecovered(): Promise<void> {
    const g = generation;
    try { await ensureLater(); } catch { return; }
    if (g !== generation) return;
    const owner = await refreshOwner();
    if (g !== generation) return;
    for (const [id, item] of inbox) {
      if (matchesOwner(item, owner) && !offered.has(id)) {
        offered.add(id);
        notify(inboxEvent(item));
      }
    }
  }

  async function isRecoveredVisible(id: string): Promise<boolean> {
    const g = generation;
    await ensureLater();
    if (g !== generation) return false;
    const item = inbox.get(id);
    if (!item) return false;
    const owner = await refreshOwner();
    return g === generation && matchesOwner(item, owner);
  }

  /** Find a Settings wallet re-verification that is still waiting or has not been delivered. */
  async function savedWalletReverify(screen: string): Promise<PendingRequest | null> {
    const active = await load();
    await ensureLater();
    const owner = deps.identity ? await refreshOwner() : undefined;
    const candidates: PendingRequest[] = [];
    if (active?.kind === 'account' && active.ctx.screen === screen) candidates.push(active);
    for (const item of [...quiet.values(), ...inbox.values()]) {
      if (item.request.kind !== 'account' || item.request.ctx.screen !== screen) continue;
      if (deps.identity && !matchesOwner(item, owner)) continue;
      if (item.recovered?.discarded) continue;
      candidates.push(item.request);
    }
    const usable = candidates.filter((r) => !r.ctx.dismissed && !forgotten.has(r.requestId));
    usable.sort((a, b) => (b.createdAt ?? b.savedAt ?? 0) - (a.createdAt ?? a.savedAt ?? 0));
    const latest = usable[0];
    return latest ? withoutSecret(latest) : null;
  }

  /**
   * The person left the wallet re-verification screen. Check an active request once, keep any
   * unresolved request deferred, and forget the panel so a later result cannot reopen it.
   */
  async function dismissWalletReverify(screen: string): Promise<{ cancelled: CancelOutcome | null; completed: RecoveredSignature | null; release: Outcome | CancelOutcome | null }> {
    const g = generation;
    let active = await load();
    if (g !== generation) return { cancelled: null, completed: null, release: null };
    let cancelled: CancelOutcome | null = null;
    let release: Outcome | CancelOutcome | null = null;
    if (active && active.kind === 'account' && active.ctx.screen === screen) {
      cancelled = await tryCancel();
      if (g !== generation) return { cancelled: null, completed: null, release: null };
      if (cancelled.state === 'done') {
        const id = foregroundResults.get(cancelled);
        const item = id ? inbox.get(id) : undefined;
        const request = item ? withoutSecret(item.request) : withoutSecret(active);
        return { cancelled, completed: { request, result: cancelled.result }, release: cancelled };
      }
    }
    await ensureLater();
    if (g !== generation) return { cancelled, completed: null, release };
    const owner = deps.identity ? await refreshOwner() : undefined;
    let changed = false;
    for (const [id, item] of [...inbox.entries(), ...quiet.entries()]) {
      if (item.request.kind !== 'account' || item.request.ctx.screen !== screen) continue;
      if (deps.identity && !matchesOwner(item, owner)) continue;
      const { panel: _panel, ...ctx } = item.request.ctx;
      item.request = { ...item.request, ctx: { ...ctx, dismissed: true } };
      changed = true;
      if (inbox.has(id) && item.recovered?.discarded) {
        inbox.delete(id);
        offered.delete(id);
        liveSignIns.delete(id);
      }
    }
    active = await deps.load();
    if (active && active.kind === 'account' && active.ctx.screen === screen && !quiet.has(active.requestId)) {
      const { panel: _panel, ...ctx } = active.ctx;
      await deps.save({ ...active, ctx: { ...ctx, dismissed: true } });
    }
    if (changed) await persistLater();
    return { cancelled, completed: null, release };
  }

  /** Hide queued UI deliveries when the signed-in identity changes, while retaining the saved results. */
  function suspendRecovered(): void {
    offered.clear();
    for (const id of foregroundHeld) offered.add(id);
    undelivered.length = 0;
  }

  /** Keep every account's saved requests while hiding them from a different signed-in account. */
  function switchIdentity(): void {
    foregroundHeld.clear();
    offered.clear();
    undelivered.length = 0;
    latestRequest = null;
  }

  return { dismissWalletReverify, savedWalletReverify, start, resolvePending, reopen, tryCancel, cancel, secondsLeft, load, checkLater, onRecovered, canRecover, isSupersededOutcome, acknowledge, acknowledgeOutcome, acknowledgeDelivered, acknowledgeDeliveredOutcome, releaseOutcome, replayRecovered, isRecoveredVisible, suspendRecovered, switchIdentity };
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
