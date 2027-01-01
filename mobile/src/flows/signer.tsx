/**
 * One place that runs every Xaman signature and every step-up, so all flows behave the same:
 *   sign(): start on the server (client:'mobile') -> persist -> open Xaman -> resolve on link / AppState / poll / button
 *   403 step_up_required during a finish -> step-up sheet -> retry the SAME finish (same request, same secret)
 *   confirmItsYou(): the step-up sheet on its own (before a decision / before the hand-off)
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { AppState } from 'react-native';
import { AppLockedContext } from '../screens/LockScreen.tsx';
import type { ApiClient, StepUpGrant } from '../api/client.ts';
import { createXamanSession, isTerminalXamanOutcome, outcomeCopy, CHECK_LATER_MAX_ENTRIES, type Outcome, type PendingRequest, type RecoveredSignature, type XamanOwner } from '../auth/xamanSession.ts';
import { useXamanReturn } from '../auth/useXamanReturn.ts';
import type { XamanKind } from '../auth/xaman.ts';
import { XamanSheet } from '../sheets/XamanSheet.tsx';
import { StepUpSheet } from '../sheets/StepUpSheet.tsx';
import { sessions } from '../state/sessions.ts';
import { clearXamanPending, deleteItem, loadItem, loadOtherXamanCheckLater, loadXamanCheckLater, migrateXamanPending, onXamanCheckLaterReset, saveItem, saveXamanCheckLater } from '../storage/sessionStore.ts';
import { openUrl } from '../platform/device.ts';
import type { createHardwareSlot } from '../crypto/hardwareSlot.ts';

export interface StartInfo { requestId: string; requestSecret: string; signUrl: string | null | undefined; expiresAt: string }
type Terminal = Exclude<Outcome, { state: 'pending' } | { state: 'step_up' } | { state: 'none' } | { state: 'foreign_link' }> | { state: 'cancelled' } | { state: 'deferred' };
interface Signer {
  sign(input: { kind: XamanKind; purpose: string; ctx: PendingRequest['ctx']; start: () => Promise<StartInfo>; isActive?: () => boolean; isCancelled?: () => boolean }): Promise<Terminal>;
  confirmItsYou(grant?: StepUpGrant): Promise<boolean>;
  leaveWalletReverify?(screen: PendingRequest['ctx']['screen']): Promise<RecoveredSignature | null>;
  savedWalletReverify?(screen: PendingRequest['ctx']['screen']): Promise<PendingRequest | null>;
  walletReverifyCanRestart?(requestId?: string): boolean;
  subscribeRecovered?(handler: RecoveryHandler): () => void;
}
type RecoveryHandler = (e: RecoveredSignature) => boolean | Promise<boolean>;
export interface StepUpBridge { request(rec: PendingRequest): Promise<boolean> }
const Ctx = createContext<Signer | null>(null);
export const XamanStepUpContext = createContext<StepUpBridge | null>(null);
export const useSigner = (): Signer => { const s = useContext(Ctx); if (!s) throw new Error('SignerProvider missing'); return s; };
export const useOptionalSigner = (): Signer | null => useContext(Ctx);

/** Deliver a recovered signature to the screen that started it. Return false to leave it for another screen. */
export function useXamanRecovered(handler: (e: RecoveredSignature) => boolean | void | Promise<boolean | void>): void {
  const signer = useContext(Ctx);
  const latest = useRef(handler);
  latest.current = handler;
  useEffect(() => signer?.subscribeRecovered?.(async (e) => (await latest.current(e)) === true), [signer]);
}

export function recoveredLink(e: RecoveredSignature): string | null {
  const out = e.result as { address?: string | null; account?: { address?: string | null } } | null;
  if (e.discarded) return null;
  if (typeof out?.address === 'string') return out.address;
  return typeof out?.account?.address === 'string' ? out.account.address : null;
}

const pendingGrant = (rec: PendingRequest | null): StepUpGrant | undefined => {
  if (!rec?.ctx?.id) return undefined;
  if (rec.kind === 'decision') return { action: 'delivery_confirm', resourceId: rec.ctx.id };
  if (rec.kind === 'proof') return { action: 'proof_submit', resourceId: rec.ctx.id };
  return undefined;
};

const isWalletReverify = (rec: PendingRequest | null | undefined): boolean =>
  rec?.kind === 'account' && (rec.ctx?.screen === 'xaman-reverify-signin' || rec.ctx?.screen === 'xaman-reverify-settings');

export function SignerProvider({ api, accountId, hardware, children, role = null, identityReady = true, loadIdentity, isAuthenticated, recoverSession, onSettingsReverify, menuOpen = false }: {
  api: ApiClient; accountId: string | null; hardware: ReturnType<typeof createHardwareSlot> | null; children: ReactNode;
  role?: string | null; identityReady?: boolean; loadIdentity?: () => Promise<XamanOwner | undefined>;
  isAuthenticated?: () => boolean;
  recoverSession?: { isAuthenticated(): boolean; onSignInRequired(): void };
  /** Open Settings when a recovered wallet sign-in belongs to a Settings panel that is no longer mounted. */
  onSettingsReverify?: () => boolean;
  menuOpen?: boolean;
}) {
  // Only requests started during this app session may open Xaman again automatically.
  const walletRequestsThisRun = useRef(new Set<string>());
  const menuOpenRef = useRef(menuOpen);
  menuOpenRef.current = menuOpen;
  const settingsReturn = useRef(onSettingsReverify);
  settingsReturn.current = onSettingsReverify;
  const redirected = useRef(new Set<string>());
  const recoveredWaiters = useRef(new Set<(t: Terminal) => void>());
  const signOwners = useRef(new Map<(t: Terminal) => void, { screen: string; isActive?: () => boolean }>());
  const pendingRef = useRef<PendingRequest | null>(null);
  const cancellingRef = useRef(false);
  const identityRef = useRef({ accountId, role, identityReady, loadIdentity, isAuthenticated, recoverSession, api });
  identityRef.current = { accountId, role, identityReady, loadIdentity, isAuthenticated, recoverSession, api };
  const recoveredQueue = useRef<RecoveredSignature[]>([]);
  const recoveryStepUp = useRef<(rec: PendingRequest) => Promise<boolean>>(async () => false);
  const recoveryCanPrompt = useRef<() => boolean>(() => true);
  const deliveryReset = useRef(0);
  const deliveryEpoch = deliveryReset;
  const session = useMemo(() => createXamanSession({
    persistActiveResults: true,
    migrateActive: migrateXamanPending,
    ownsActive: (rec) => rec.ctx?.screen !== 'veripro-signin' && rec.kind !== 'portal',
    save: async (rec) => { pendingRef.current = rec; await saveItem('vc.xamanPending', JSON.stringify(rec)); },
    identity: async () => {
      const current = identityRef.current;
      if (!current.identityReady) return undefined;
      if (current.isAuthenticated && !current.isAuthenticated()) return undefined;
      if (current.loadIdentity) return current.loadIdentity();
      return { accountId: current.accountId, role: current.role };
    },
    requestStepUp: (rec) => recoveryStepUp.current(rec),
    canRequestStepUp: () => recoveryCanPrompt.current(),
    load: async () => {
      try {
        const v = await loadItem('vc.xamanPending');
        const parsed = v ? (JSON.parse(v) as PendingRequest) : null;
        if (parsed) pendingRef.current = parsed;
        return parsed;
      } catch {
        // Transient Android SecureStore read failure on resume: keep the in-memory request instead of reporting "none".
        return pendingRef.current;
      }
    },
    clear: async () => { pendingRef.current = null; await deleteItem('vc.xamanPending'); },
    clearIf: async (id) => {
      if (pendingRef.current?.requestId === id) pendingRef.current = null;
      await clearXamanPending(id);
    },
    checkLater: {
      load: () => loadXamanCheckLater(),
      loadOther: () => loadOtherXamanCheckLater(),
      save: (items) => saveXamanCheckLater(items),
      onReset: (fn) => {
        onXamanCheckLaterReset(() => {
          fn();
          pendingRef.current = null;
          recoveredQueue.current = [];
          deliveryReset.current++;
        });
      },
    },
    openUrl,
    finish: async (rec) => {
      switch (rec.kind) {
        case 'portal': return api.charityXamanFinalize(rec.requestId, rec.requestSecret);
        case 'account': {
          const screen = rec.ctx?.screen;
          if (screen !== 'xaman-reverify-signin' && screen !== 'xaman-reverify-settings') return api.signInFinish(rec.requestId, rec.requestSecret);
          const generation = sessions.accountGeneration();
          let attempt = 0;
          let out: Awaited<ReturnType<ApiClient['signInFinish']>>;
          for (;;) {
            try {
              out = rec.ctx.bound
                ? await api.signInFinish(rec.requestId, rec.requestSecret, true)
                : await api.signInFinish(rec.requestId, rec.requestSecret);
              break;
            } catch (e) {
              // The response may have been lost after the server accepted the signature.
              // Retry the same bound finish; the server issues a different session token.
              const failure = e as { status?: unknown; name?: unknown; body?: unknown } | null;
              const status = failure && typeof failure === 'object' && typeof failure.status === 'number' ? failure.status : null;
              const transient = status !== null ? status >= 500 : !(failure && typeof failure === 'object' && failure.name === 'NetworkRefusedError');
              if (!rec.ctx.bound || !transient || attempt >= 2 || sessions.accountGeneration() !== generation) throw e;
              attempt += 1;
              await new Promise((resolve) => setTimeout(resolve, attempt * 300));
              if (sessions.accountGeneration() !== generation) throw e;
            }
          }
          if (out.pending) return out;
          const r = out as typeof out & { token?: string; expiresAt?: string; account?: { id?: string } };
          if (!r.token || !r.expiresAt) return out;
          if (!r.account?.id || r.account.id !== rec.ctx.id) {
            // Never replace this account with a different one.
            return { pending: false, account: { id: r.account?.id ?? '' } };
          }
          const changed = sessions.accountGeneration() !== generation;
          if (changed && !(sessions.endedByExpiry() && !sessions.account())) return { pending: false };
          // Opening Xaman can unmount the screen or restart the app; keep the new session in secure storage now.
          await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
          return out;
        }
        case 'proof': return api.finishVendorSignature(rec.requestId, rec.requestSecret);
        case 'decision': return api.finishCharitySignature(rec.requestId, rec.requestSecret);
        case 'link': return api.linkFinish(rec.requestId, rec.requestSecret);
        case 'gift': return api.finishDonorGift(rec.requestId, rec.requestSecret);
        case 'key': return api.finishReleaseKeySignature(rec.requestId, rec.requestSecret);
        default: return Promise.reject(Object.assign(new Error(), { code: 'unsupported' }));
      }
    },
  }), [api]);

  const [sheet, setSheet] = useState<{ purpose: string; signUrl: string; expiresAt: string; sendsFunds?: boolean } | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [stepUp, setStepUp] = useState(false);
  const [stepUpGrant, setStepUpGrant] = useState<StepUpGrant | undefined>();
  const waiter = useRef<((t: Terminal) => void) | null>(null);
  const stepWaiter = useRef<((ok: boolean) => void) | null>(null);

  const confirmItsYou = useCallback((grant?: StepUpGrant) => new Promise<boolean>((resolve) => { stepWaiter.current = resolve; setStepUpGrant(grant); setStepUp(true); }), []);
  const finishWith = (t: Terminal) => { setSheet(null); setStatus(null); const w = waiter.current; waiter.current = null; w?.(t); };

  const openBootSheet = useCallback(async () => {
    const rec = await session.load();
    if (!rec || waiter.current) return false;
    const purpose = rec.kind === 'link'
      ? 'Connect your payment details to VeriChar once. Nothing is sent and there is no fee.'
      : rec.kind === 'gift'
        ? 'Sign this gift in Xaman. It is paid only to the vendor after delivery is confirmed.'
        : 'Confirm in Xaman.';
    const restored = () => undefined;
    waiter.current = restored;
    if (isWalletReverify(rec)) recoveredWaiters.current.add(restored);
    setSheet({ purpose, signUrl: typeof rec.signUrl === 'string' ? rec.signUrl : '', expiresAt: rec.expiresAt, sendsFunds: rec.kind === 'gift' });
    return true;
  }, [session]);

  const onOutcome = useCallback(async (o: Outcome) => {
    const currentWaiter = waiter.current;
    const terminal = isTerminalXamanOutcome(o);
    if (terminal) {
      const owner = currentWaiter ? signOwners.current.get(currentWaiter) : undefined;
      if (currentWaiter && (recoveredWaiters.current.has(currentWaiter) || (owner?.isActive && !owner.isActive()))) {
        // The screen that started this wallet sign-in is gone (cold start or remount).
        // Keep the saved result for the screen that is shown now.
        recoveredWaiters.current.delete(currentWaiter);
        signOwners.current.delete(currentWaiter);
        finishWith({ state: 'deferred' });
        await session.releaseOutcome(o);
        return;
      }
      if (!currentWaiter || session.isSupersededOutcome(o)) {
        await session.releaseOutcome(o);
        return;
      }
      if (identityRef.current.isAuthenticated && !identityRef.current.isAuthenticated()) {
        await session.releaseOutcome(o);
        return;
      }
      finishWith(o as Terminal);
      await session.acknowledgeOutcome(o).catch(() => session.releaseOutcome(o));
      return;
    }
    // A status response that arrives after the person dismissed the request must not reopen it
    // or change a request they started afterwards.
    if (o.state === 'pending' || o.state === 'busy' || o.state === 'step_up' || (o.state === 'error' && !o.cleared)) {
      let remaining: PendingRequest | null = null;
      try { remaining = await session.load(); } catch { remaining = null; }
      if (!remaining || waiter.current !== currentWaiter) {
        if (!remaining && currentWaiter && waiter.current === currentWaiter && o.state === 'error') finishWith(o);
        return;
      }
    }
    if (!waiter.current) {
      if (o.state === 'none' || o.state === 'foreign_link') return;
      if (o.state === 'pending' || o.state === 'step_up' || o.state === 'busy' || o.state === 'error') {
        const opened = await openBootSheet();
        if (!opened) return;
      } else {
        return;
      }
    }
    if (o.state === 'pending') return setStatus(outcomeCopy(o));
    if (o.state === 'foreign_link' || o.state === 'none') return setStatus(outcomeCopy(o));
    if (o.state === 'busy') return setStatus(outcomeCopy(o));
    if (o.state === 'error') {
      // If xamanSession cleared the pending request (terminal 4xx), close the sheet and return
      // the error to the caller instead of leaving a dead sheet that says "Nothing is waiting".
      if (o.cleared || !(await session.load())) return finishWith(o);
      return setStatus(outcomeCopy(o));
    }
    if (o.state === 'step_up') {
      setStatus(outcomeCopy(o));
      const ok = await confirmItsYou(pendingGrant(await session.load().catch(() => null)));
      if (!ok) return setStatus('Confirm it’s you to finish, or cancel.');
      const retried = await session.resolvePending('manual');
      if (retried.state === 'step_up') return setStatus(outcomeCopy(retried));
      return onOutcome(retried);
    }
    finishWith(o);
  }, [session, confirmItsYou]);
  const locked = useContext(AppLockedContext);
  const lockedRef = useRef(locked);
  lockedRef.current = locked;
  const screenHandlers = useRef(new Set<RecoveryHandler>());
  const deliveryRunning = useRef(false);
  const deliveryAgain = useRef(false);
  const recoverySession = useRef(session);
  recoverySession.current = session;
  const flushRecovered = useCallback(() => {
    if (deliveryRunning.current) { deliveryAgain.current = true; return; }
    if (lockedRef.current || !identityRef.current.identityReady) return;
    deliveryRunning.current = true;
    void (async () => {
      try {
        do {
          deliveryAgain.current = false;
          if (lockedRef.current || !identityRef.current.identityReady) break;
          const epoch = deliveryEpoch.current;
          const currentSession = recoverySession.current;
          const events = recoveredQueue.current.splice(0);
          for (let i = 0; i < events.length; i++) {
            const e = events[i]!;
            if (epoch !== deliveryEpoch.current) break;
            let handled = false;
            let visible = true;
            try { visible = await currentSession.isRecoveredVisible(e.request.requestId); } catch { visible = false; }
            if (epoch !== deliveryEpoch.current) break;
            if (visible && !lockedRef.current) {
              let delivered = e;
              let verified = false;
              let interrupted = false;
              for (const handler of [...screenHandlers.current]) {
                if (epoch !== deliveryEpoch.current) break;
                try {
                  const recovery = identityRef.current.recoverSession;
                  if (recovery && !verified) {
                    try {
                      if (!recovery.isAuthenticated()) { recovery.onSignInRequired(); break; }
                      const current = identityRef.current;
                      const fresh = await current.api.getSession();
                      if (epoch !== deliveryEpoch.current) break;
                      if (!recovery.isAuthenticated()) { recovery.onSignInRequired(); break; }
                      const identity = await currentSession.isRecoveredVisible(e.request.requestId);
                      if (epoch !== deliveryEpoch.current) break;
                      const expected = identityRef.current;
                      const expectedOwner = expected.loadIdentity
                        ? await expected.loadIdentity()
                        : { accountId: expected.accountId, role: expected.role };
                      if (epoch !== deliveryEpoch.current) break;
                      if (!identity || !fresh?.account || !expectedOwner
                          || fresh.account.id !== expectedOwner.accountId
                          || (!expected.loadIdentity && fresh.account.role !== expectedOwner.role)) break;
                      if (!e.discarded && (e.request.kind === 'link' || e.request.kind === 'account' || e.request.kind === 'portal')) {
                        const saved = e.result && typeof e.result === 'object' ? e.result as Record<string, unknown> : {};
                        const address = fresh.account.address;
                        if (typeof saved.address === 'string' || saved.account || e.request.kind !== 'link') {
                          const { account: _account, address: _address, ...rest } = saved;
                          delivered = {
                            ...e,
                            result: {
                              ...rest,
                              ...(typeof address === 'string' ? { address, account: { address } } : {}),
                            },
                          };
                        }
                      }
                    } catch (err) {
                      if (epoch === deliveryEpoch.current && err && typeof err === 'object' && (err as { status?: number }).status === 401) {
                        recovery.onSignInRequired();
                      }
                      // Keep the saved result until the current session can be read from the server.
                      break;
                    }
                    if (lockedRef.current) break;
                    verified = true;
                  }
                  if ((await handler(delivered)) === true) { handled = true; break; }
                } catch {
                  // Keep the saved result until the current session can be read from the server.
                  // The next screen mount, sign-in, or foreground retries it.
                  interrupted = true;
                  break;
                }
              }
              if (!handled && !interrupted && screenHandlers.current.size === 0 && epoch === deliveryEpoch.current
                  && e.request.kind === 'account' && e.request.ctx.screen === 'xaman-reverify-settings') {
                const recovery = identityRef.current.recoverSession;
                try {
                  if (!recovery || recovery.isAuthenticated()) {
                    const fresh = await identityRef.current.api.getSession();
                    verified = Boolean(fresh?.account && fresh.account.id === e.request.ctx.id
                      && await currentSession.isRecoveredVisible(e.request.requestId));
                  }
                } catch { interrupted = true; }
              }
              if (!handled && !interrupted && epoch === deliveryEpoch.current && !lockedRef.current
                  && e.request.kind === 'account' && e.request.ctx.screen === 'xaman-reverify-settings'
                  && (!identityRef.current.recoverSession || verified)) {
                if (e.discarded && e.gone && !e.request.ctx.dismissed && e.request.ctx.panel) {
                  // Keep the expired result until the person opens this screen again. Do not navigate.
                } else if (e.discarded || e.request.ctx.dismissed || !e.request.ctx.panel) {
                  // An expired, declined, or abandoned return must not reopen Settings later.
                  handled = true;
                } else if (settingsReturn.current && !redirected.current.has(e.request.requestId)) {
                  if (settingsReturn.current()) redirected.current.add(e.request.requestId);
                }
              }
            }
            if (epoch !== deliveryEpoch.current) break;
            if (handled) {
              try { await currentSession.acknowledge(e.request.requestId); }
              catch {
                // The screen consumed it, but storage failed. Retain it for a later reconciliation.
                if (epoch === deliveryEpoch.current) recoveredQueue.current.push(e);
              }
            } else {
              recoveredQueue.current.push(e);
            }
          }
        } while (deliveryAgain.current);
      } finally {
        deliveryRunning.current = false;
      }
    })();
  }, []);
  const subscribeRecovered = useCallback((handler: RecoveryHandler) => {
    screenHandlers.current.add(handler);
    flushRecovered();
    return () => { screenHandlers.current.delete(handler); };
  }, [flushRecovered]);
  useEffect(() => session.onRecovered((e) => {
    recoveredQueue.current.push(e);
    flushRecovered();
  }), [session, flushRecovered]);
  useEffect(() => { flushRecovered(); }, [locked, identityReady, flushRecovered]);
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => { if (state === 'active') flushRecovered(); });
    return () => sub.remove();
  }, [flushRecovered]);

  const authenticated = isAuthenticated ? isAuthenticated() : true;
  recoveryCanPrompt.current = () => !lockedRef.current && !waiter.current && !stepWaiter.current;
  recoveryStepUp.current = async (rec) => {
    if (lockedRef.current || waiter.current || stepWaiter.current) return false;
    const current = identityRef.current;
    if (rec.owner && !current.loadIdentity &&
        (rec.owner.accountId !== current.accountId || rec.owner.role !== current.role)) return false;
    return confirmItsYou(pendingGrant(rec));
  };
  useXamanReturn(session, (o) => { void onOutcome(o); }, identityReady, locked);

  // Cold start after Xaman: the saved request is still there, but the in-memory waiter
  // and the Approve sheet are gone. Show the sheet again and finish the same request.
  useEffect(() => {
    let cancelled = false;
    void openBootSheet().then(async (opened) => {
      if (cancelled || !opened) return;
      const o = await session.resolvePending('boot');
      if (!cancelled) await onOutcome(o);
      else await session.releaseOutcome(o);
    });
    return () => { cancelled = true; };
  }, [session, onOutcome, openBootSheet]);

  const previousIdentity = useRef<XamanOwner | null>(null);
  useEffect(() => {
    if (!identityReady) return;
    const previous = previousIdentity.current;
    const next = { accountId: accountId ?? previous?.accountId ?? null, role };
    previousIdentity.current = next;
    if (!previous) return;
    const roleChanged = previous.role !== next.role;
    const switchedAccount = previous.accountId !== null && accountId !== null && previous.accountId !== accountId;
    if (roleChanged || switchedAccount) {
      deliveryEpoch.current++;
      recoveredQueue.current = [];
      // Records remain bound to their original account and role until explicit sign-out, deletion, or the age limit.
      session.switchIdentity();
      const w = waiter.current;
      waiter.current = null;
      setSheet(null); setStatus(null);
      w?.({ state: 'deferred' });
      void session.checkLater().catch(() => undefined);
      void session.replayRecovered().catch(() => undefined);
    } else {
      // Session expiry hides saved results; the same account can receive them after signing in again.
      deliveryEpoch.current++;
      recoveredQueue.current = [];
      session.suspendRecovered();
    }
  }, [accountId, role, identityReady]);

  const previousAuth = useRef<{ authenticated: boolean; accountId: string | null; identityReady: boolean } | null>(null);
  useEffect(() => {
    const prev = previousAuth.current;
    previousAuth.current = { authenticated, accountId, identityReady };
    if (!identityReady) return;
    if (!authenticated) {
      if (prev?.authenticated) {
        deliveryEpoch.current++;
        recoveredQueue.current = [];
        session.suspendRecovered();
      }
      return;
    }
    if (prev && (!prev.authenticated || prev.accountId !== accountId || !prev.identityReady)) {
      void session.checkLater().catch(() => undefined);
      void session.replayRecovered().then(() => flushRecovered()).catch(() => undefined);
      if (!prev.authenticated) {
        void openBootSheet().then(async (opened) => {
          if (!opened) return;
          await onOutcome(await session.resolvePending('boot'));
        }).catch(() => undefined);
      }
    }
  }, [authenticated, accountId, identityReady, session, flushRecovered, openBootSheet, onOutcome]);

  useEffect(() => onXamanCheckLaterReset(() => {
    setStepUp(false);
    const waiting = stepWaiter.current;
    stepWaiter.current = null;
    waiting?.(false);
    const w = waiter.current;
    waiter.current = null;
    setSheet(null); setStatus(null);
    w?.({ state: 'deferred' });
  }), []);

  const sign: Signer['sign'] = useCallback(async ({ kind, purpose, ctx, start, isActive, isCancelled }) => {
    // Single-flight: never start a second Xaman request while one is already active.
    if (waiter.current) return { state: 'busy', code: 'xaman_busy' };
    const info = await start();
    if (!info.signUrl) return { state: 'busy', code: 'xaman_busy' };
    const rec: PendingRequest = { kind, requestId: info.requestId, requestSecret: info.requestSecret, expiresAt: info.expiresAt, ctx, signUrl: info.signUrl ?? undefined };
    let ownWaiter: ((t: Terminal) => void) | null = null;
    const done = new Promise<Terminal>((resolve) => { ownWaiter = resolve; waiter.current = resolve; });
    const tracked = ownWaiter as ((t: Terminal) => void) | null;
    if (tracked && isWalletReverify(rec)) {
      signOwners.current.set(tracked, { screen: ctx.screen, isActive });
      walletRequestsThisRun.current.add(rec.requestId);
    }
    setSheet({ purpose, signUrl: info.signUrl, expiresAt: info.expiresAt, sendsFunds: kind === 'gift' });
    try {
      await session.start(rec, info.signUrl);
    } catch (err) {
      if (!tracked || waiter.current === tracked) {
        waiter.current = null;
        setSheet(null);
        setStatus(null);
      }
      throw err;
    }
    if (isCancelled?.()) {
      // Back was pressed while this request was being saved.
      await session.dismissWalletReverify(ctx.screen).catch(() => undefined);
      if (tracked && waiter.current === tracked) finishWith({ state: 'deferred' });
    }
    return done;
  }, [session]);

  const leaveWalletReverify = useCallback(async (screen: PendingRequest['ctx']['screen']): Promise<RecoveredSignature | null> => {
    const current = waiter.current;
    const owner = current ? signOwners.current.get(current) : undefined;
    const active = await session.load().catch(() => null);
    const ownsSheet = Boolean(current && (owner?.screen === screen
      || (recoveredWaiters.current.has(current) && active?.ctx.screen === screen)));
    const result = await session.dismissWalletReverify(screen);
    if (ownsSheet && current && waiter.current === current) {
      signOwners.current.delete(current);
      recoveredWaiters.current.delete(current);
      finishWith({ state: result.cancelled?.state === 'cancelled' ? 'cancelled' : 'deferred' });
    }
    if (result.completed) {
      if (result.release) await session.acknowledgeOutcome(result.release).catch(() => undefined);
      return result.completed;
    }
    if (result.cancelled && isTerminalXamanOutcome(result.cancelled)) {
      await session.acknowledgeOutcome(result.cancelled).catch(() => undefined);
    }
    return null;
  }, [session]);

  const walletReverifyCanRestart = useCallback((requestId?: string): boolean => {
    if (lockedRef.current || menuOpenRef.current) return false;
    const state = AppState.currentState;
    if (state === 'background' || state === 'inactive') return false;
    return requestId === undefined || walletRequestsThisRun.current.has(requestId);
  }, []);
  const savedWalletReverify = useCallback((screen: PendingRequest['ctx']['screen']) => session.savedWalletReverify(screen), [session]);
  const value = useMemo(() => ({ sign, confirmItsYou, subscribeRecovered, leaveWalletReverify, savedWalletReverify, walletReverifyCanRestart }),
    [sign, confirmItsYou, subscribeRecovered, leaveWalletReverify, savedWalletReverify, walletReverifyCanRestart]);
  const stepUpBridge = useMemo(() => ({ request: (rec: PendingRequest) => recoveryStepUp.current(rec) }), []);
  return (
    <Ctx.Provider value={value}>
      <XamanStepUpContext.Provider value={stepUpBridge}>
      {children}
      </XamanStepUpContext.Provider>
      <XamanSheet
        visible={!!sheet} purpose={sheet?.purpose ?? ''} expiresAt={sheet?.expiresAt ?? null} status={status} busy={checking} sendsFunds={sheet?.sendsFunds}
        onOpen={async () => {
          // Check the request first: a resolved Xaman request is never reopened (signer checks status).
          const o = await session.reopen();
          if (o.state === 'opened') return true;
          await onOutcome(o);
          return false;
        }}
        onCheck={() => { setChecking(true); void session.resolvePending('manual').then((o) => onOutcome(o)).finally(() => setChecking(false)); }}
        onCancel={() => {
          const second = cancellingRef.current;
          const current = waiter.current;
          if (second) {
            // A second Cancel or Back press forces the pending check to end.
            void session.tryCancel().catch(() => undefined);
            return;
          }
          cancellingRef.current = true;
          setChecking(true);
          void session.tryCancel()
            .then(async (o) => {
              if (waiter.current !== current) { await session.releaseOutcome(o); return; }
              if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired' || (o.state === 'error' && o.cleared)) await onOutcome(o);
              else finishWith({ state: o.state === 'cancelled' ? 'cancelled' : 'deferred' });
            })
            .catch(async () => {
              try { await session.cancel(); } catch { /* retain storage and close the sheet */ }
              if (waiter.current === current) finishWith({ state: 'deferred' });
            })
            .finally(() => { cancellingRef.current = false; setChecking(false); });
        }}
      />
      <StepUpSheet
        visible={stepUp} api={api} accountId={accountId} hardware={hardware} grant={stepUpGrant}
        onDone={() => { setStepUp(false); stepWaiter.current?.(true); stepWaiter.current = null; }}
        onCancel={() => { setStepUp(false); stepWaiter.current?.(false); stepWaiter.current = null; }}
      />
    </Ctx.Provider>
  );
}
