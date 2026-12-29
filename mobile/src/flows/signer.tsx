/**
 * One place that runs every Xaman signature and every step-up, so all flows behave the same:
 *   sign(): start on the server (client:'mobile') -> persist -> open Xaman -> resolve on link / AppState / poll / button
 *   403 step_up_required during a finish -> step-up sheet -> retry the SAME finish (same request, same secret)
 *   confirmItsYou(): the step-up sheet on its own (before a decision / before the hand-off)
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { AppLockedContext } from '../screens/LockScreen.tsx';
import type { ApiClient } from '../api/client.ts';
import { createXamanSession, outcomeCopy, type Outcome, type PendingRequest } from '../auth/xamanSession.ts';
import { View } from 'react-native';
import { Button, Note } from '../ui/kit.tsx';
import { theme } from '../ui/theme.ts';
import { useXamanReturn } from '../auth/useXamanReturn.ts';
import type { XamanKind } from '../auth/xaman.ts';
import { XamanSheet } from '../sheets/XamanSheet.tsx';
import { StepUpSheet } from '../sheets/StepUpSheet.tsx';
import { deleteItem, loadItem, loadXamanCheckLater, onXamanCheckLaterReset, saveItem, saveXamanCheckLater } from '../storage/sessionStore.ts';
import { openUrl } from '../platform/device.ts';
import type { createHardwareSlot } from '../crypto/hardwareSlot.ts';

export interface StartInfo { requestId: string; requestSecret: string; signUrl: string | null | undefined; expiresAt: string }
type Terminal = Exclude<Outcome, { state: 'pending' } | { state: 'step_up' } | { state: 'none' } | { state: 'foreign_link' }> | { state: 'cancelled' } | { state: 'deferred' };
interface Signer {
  sign(input: { kind: XamanKind; purpose: string; ctx: PendingRequest['ctx']; start: () => Promise<StartInfo> }): Promise<Terminal>;
  confirmItsYou(): Promise<boolean>;
}
const Ctx = createContext<Signer | null>(null);
export const useSigner = (): Signer => { const s = useContext(Ctx); if (!s) throw new Error('SignerProvider missing'); return s; };

export function SignerProvider({ api, accountId, hardware, children }: { api: ApiClient; accountId: string | null; hardware: ReturnType<typeof createHardwareSlot> | null; children: ReactNode }) {
  const pendingRef = useRef<PendingRequest | null>(null);
  const cancellingRef = useRef(false);
  const session = useMemo(() => createXamanSession({
    save: async (rec) => { pendingRef.current = rec; await saveItem('vc.xamanPending', JSON.stringify(rec)); },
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
    checkLater: {
      load: () => loadXamanCheckLater(),
      save: (items) => saveXamanCheckLater(items),
      onReset: (fn) => { onXamanCheckLaterReset(fn); },
    },
    openUrl,
    finish: (rec) => {
      switch (rec.kind) {
        case 'portal': return api.charityXamanFinalize(rec.requestId, rec.requestSecret);
        case 'account': return api.signInFinish(rec.requestId, rec.requestSecret);
        case 'proof': return api.finishVendorSignature(rec.requestId, rec.requestSecret);
        case 'decision': return api.finishCharitySignature(rec.requestId, rec.requestSecret);
        case 'link': return api.linkFinish(rec.requestId, rec.requestSecret);
        case 'gift': return api.finishDonorGift(rec.requestId, rec.requestSecret);
        default: return Promise.reject(Object.assign(new Error(), { code: 'unsupported' })); // 'key': release-key registration stays on the web (O-2)
      }
    },
  }), [api]);

  const [sheet, setSheet] = useState<{ purpose: string; signUrl: string; expiresAt: string; sendsFunds?: boolean } | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [stepUp, setStepUp] = useState(false);
  const waiter = useRef<((t: Terminal) => void) | null>(null);
  const stepWaiter = useRef<((ok: boolean) => void) | null>(null);

  const confirmItsYou = useCallback(() => new Promise<boolean>((resolve) => { stepWaiter.current = resolve; setStepUp(true); }), []);
  const finishWith = (t: Terminal) => { setSheet(null); setStatus(null); const w = waiter.current; waiter.current = null; w?.(t); };

  const openBootSheet = useCallback(async () => {
    const rec = await session.load();
    if (!rec || waiter.current) return false;
    const purpose = rec.kind === 'link'
      ? 'Connect your payment details to VeriChar once. Nothing is sent and there is no fee.'
      : rec.kind === 'gift'
        ? 'Sign this gift in Xaman. It is paid only to the vendor after delivery is confirmed.'
        : 'Confirm in Xaman.';
    waiter.current = () => undefined;
    setSheet({ purpose, signUrl: typeof rec.signUrl === 'string' ? rec.signUrl : '', expiresAt: rec.expiresAt, sendsFunds: rec.kind === 'gift' });
    return true;
  }, [session]);

  const onOutcome = useCallback(async (o: Outcome) => {
    const currentWaiter = waiter.current;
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
      const ok = await confirmItsYou();
      if (!ok) return setStatus('Confirm it’s you to finish, or cancel.');
      return onOutcome(await session.resolvePending('manual'));
    }
    finishWith(o);
  }, [session, confirmItsYou]);
  const locked = useContext(AppLockedContext);
  const [recovered, setRecovered] = useState<string | null>(null);
  useEffect(() => session.onRecovered(({ request }) => {
    setRecovered(request.kind === 'gift' ? 'Your gift is locked.'
      : request.kind === 'link' ? 'Signing account connected.'
        : outcomeCopy({ state: 'done', result: null }));
  }), [session]);
  useXamanReturn(session, (o) => { void onOutcome(o); }, true, locked);

  // Cold start after Xaman: the saved request is still there, but the in-memory waiter
  // and the Approve sheet are gone. Show the sheet again and finish the same request.
  useEffect(() => {
    let cancelled = false;
    void openBootSheet().then(async (opened) => {
      if (cancelled || !opened) return;
      const o = await session.resolvePending('boot');
      if (!cancelled) await onOutcome(o);
    });
    return () => { cancelled = true; };
  }, [session, onOutcome, openBootSheet]);

  const sign: Signer['sign'] = useCallback(async ({ kind, purpose, ctx, start }) => {
    // Single-flight: never start a second Xaman request while one is already active.
    if (waiter.current) return { state: 'busy', code: 'xaman_busy' };
    const info = await start();
    if (!info.signUrl) return { state: 'busy', code: 'xaman_busy' };
    const rec: PendingRequest = { kind, requestId: info.requestId, requestSecret: info.requestSecret, expiresAt: info.expiresAt, ctx, signUrl: info.signUrl ?? undefined };
    const done = new Promise<Terminal>((resolve) => { waiter.current = resolve; });
    setSheet({ purpose, signUrl: info.signUrl, expiresAt: info.expiresAt, sendsFunds: kind === 'gift' });
    try {
      await session.start(rec, info.signUrl);
    } catch (err) {
      waiter.current = null;
      setSheet(null);
      setStatus(null);
      throw err;
    }
    return done;
  }, [session]);

  const value = useMemo(() => ({ sign, confirmItsYou }), [sign, confirmItsYou]);
  return (
    <Ctx.Provider value={value}>
      <View style={{ flex: 1 }}>
      {children}
      {recovered && !locked ? (
        <View style={{ paddingHorizontal: theme.space.side, paddingVertical: 8, backgroundColor: theme.bg }}>
          <Note kind="ok">{recovered}</Note>
          <Button label="Close" kind="ghost" onPress={() => setRecovered(null)} />
        </View>
      ) : null}
      </View>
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
              if (waiter.current !== current) return;
              if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired') await onOutcome(o);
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
        visible={stepUp} api={api} accountId={accountId} hardware={hardware}
        onDone={() => { setStepUp(false); stepWaiter.current?.(true); stepWaiter.current = null; }}
        onCancel={() => { setStepUp(false); stepWaiter.current?.(false); stepWaiter.current = null; }}
      />
    </Ctx.Provider>
  );
}
