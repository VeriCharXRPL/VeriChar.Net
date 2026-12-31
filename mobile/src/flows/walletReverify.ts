/**
 * Legacy accounts that sign in only with their wallet: renew the sign-in with the wallet already linked
 * to the account. The signer saves the new session as soon as Xaman finishes, even if this screen closed.
 */
import { useEffect, useRef, useState } from 'react';
import { ApiError, type ApiClient } from '../api/client.ts';
import type { PendingRequest } from '../auth/xamanSession.ts';
import { isCompanionRole } from '../security/scopeGuard.ts';
import { sessions } from '../state/sessions.ts';
import { plain } from '../ui/copy.ts';
import { useOptionalSigner, useXamanRecovered } from './signer.tsx';

export type WalletAccount = { id: string; role: string; address: string };
export type WalletReverifyScreen = 'xaman-reverify-signin' | 'xaman-reverify-settings';
export type WalletReturnPanel = NonNullable<PendingRequest['ctx']['panel']>;

export function walletFromRefusal(e: unknown, expectedId?: string): WalletAccount | null {
  if (!(e instanceof ApiError) || e.code !== 'contact_unavailable') return null;
  const w = (e.body as { wallet?: Partial<WalletAccount> } | null)?.wallet;
  if (!w || typeof w.id !== 'string' || typeof w.address !== 'string' || !w.address || !isCompanionRole(w.role)) return null;
  if (expectedId && w.id !== expectedId) return null;
  return { id: w.id, role: w.role as string, address: w.address };
}

type ExpiredNotice = { id?: string; target: WalletAccount | null; panel?: WalletReturnPanel; reason: string };
// Used only if the screen closes while an already delivered expired result is being shown.
const expiredNotices = new Map<WalletReverifyScreen, ExpiredNotice>();

export function useWalletReverify(
  api: Pick<ApiClient, 'signInChallenge' | 'walletReverifyChallenge'> & Partial<Pick<ApiClient, 'getSession'>>,
  screen: WalletReverifyScreen,
  onDone: () => Promise<void> | void,
  onMessage: (m: { kind: 'warn' | 'err'; text: string }) => void,
  returnPanel?: { save: () => WalletReturnPanel; restore: (panel: WalletReturnPanel) => void; showRestart?: () => void },
  view?: { focused: () => boolean; show: () => void },
) {
  const signer = useOptionalSigner();
  const [wallet, setWalletState] = useState<WalletAccount | null>(null);
  const current = useRef<WalletAccount | null>(null);
  const running = useRef(false);
  const [pending, setPending] = useState(false);
  const pendingRef = useRef(false);
  const mounted = useRef(true);
  const attempt = useRef(0);
  const leaving = useRef(false);
  const panels = useRef(returnPanel);
  panels.current = returnPanel;
  const views = useRef(view);
  views.current = view;
  const focused = () => mounted.current && !leaving.current
    && (!views.current || views.current.focused())
    && (!signer?.walletReverifyCanRestart || signer.walletReverifyCanRestart());

  useEffect(() => {
    mounted.current = true;
    let cancelled = false;
    if (panels.current && signer?.savedWalletReverify) {
      void signer.savedWalletReverify(screen).then((saved) => {
        if (!cancelled && saved?.ctx.panel && !saved.ctx.dismissed) panels.current?.restore(saved.ctx.panel);
      }).catch(() => undefined);
    }
    return () => { cancelled = true; mounted.current = false; };
  }, [signer, screen]);

  const done = useRef(onDone);
  done.current = onDone;

  const complete = async () => {
    pendingRef.current = true;
    try {
      await done.current();
    } catch {
      try { await done.current(); }
      catch (e) { setPending(true); throw e; }
    }
    pendingRef.current = false;
    setPending(false);
  };

  const setWallet = (next: WalletAccount | null) => { current.current = next; setWalletState(next); };

  const walletFor = async (expected?: string): Promise<WalletAccount | null> => {
    if (current.current && (!expected || current.current.id === expected)) return current.current;
    if (!expected || !api.getSession) return null;
    try {
      const sec = await api.getSession();
      const a = sec.account as typeof sec.account & { role?: string; address?: string | null };
      if (a.id === expected && isCompanionRole(a.role)) return { id: a.id, role: a.role, address: a.address ?? '' };
    } catch { /* The screen still offers its existing sign-in action. */ }
    return null;
  };

  const showExpired = async (notice: ExpiredNotice, mine = attempt.current): Promise<void> => {
    const target = notice.target ?? await walletFor(notice.id);
    if (!mounted.current) {
      expiredNotices.set(screen, { ...notice, target });
      return;
    }
    if (attempt.current !== mine || running.current || leaving.current) return;
    if (target) setWallet(target);
    if (panels.current && notice.panel) panels.current.restore(notice.panel);
    if (views.current) views.current.show();
    else panels.current?.showRestart?.();
    onMessage({ kind: 'warn', text: plain(notice.reason) });
  };
  const latestExpired = useRef(showExpired);
  latestExpired.current = showExpired;

  useEffect(() => {
    const notice = expiredNotices.get(screen);
    if (!notice) return;
    expiredNotices.delete(screen);
    const account = sessions.account() as { id?: string } | null;
    if (account?.id && notice.id && account.id !== notice.id) return;
    void latestExpired.current(notice);
  }, [screen]);

  useXamanRecovered(async (event) => {
    if (event.request.kind !== 'account' || event.request.ctx?.screen !== screen) return false;
    const ctx = event.request.ctx;
    const expected = ctx.id;
    if (ctx.dismissed) {
      // The person left this screen. Keep the saved sign-in, but do not pull them into another screen.
      if (!event.discarded && screen === 'xaman-reverify-signin' && sessions.account()) {
        pendingRef.current = true;
        setPending(true);
      }
      return true;
    }
    if (current.current && expected !== current.current.id) return true;
    if (event.discarded) {
      if (event.gone) {
        if (!mounted.current) return false;
        // A newer attempt on this screen replaces an older expired request.
        if (running.current) return true;
        const notice: ExpiredNotice = {
          id: expected, target: current.current, panel: ctx.panel,
          reason: event.reason ?? 'challenge_expired',
        };
        const mine = attempt.current;
        const canRestart = () => Boolean(!ctx.restarted && expected && attempt.current === mine && !running.current
          && focused() && signer?.walletReverifyCanRestart?.(event.request.requestId));
        if (canRestart()) {
          // Let the saved expired result clear before starting its single replacement.
          setTimeout(() => {
            void (async () => {
              if (attempt.current !== mine) return;
              const allowed = canRestart();
              const target = await walletFor(expected);
              if (attempt.current !== mine) return;
              if (!allowed || !canRestart() || !target) {
                await latestExpired.current({ ...notice, target }, mine);
                return;
              }
              if (panels.current && ctx.panel) {
                panels.current.restore(ctx.panel);
                panels.current.showRestart?.();
              }
              await latestStart.current(target, ctx.panel, true);
            })();
          }, 0);
          return true;
        }
        await showExpired(notice, mine);
        return true;
      }
      onMessage({ kind: 'warn', text: plain(event.reason ?? (event.discarded === 'rejected' ? 'signature_declined' : 'challenge_expired')) });
      return true;
    }
    if (!sessions.account()) return true;
    if (panels.current) {
      if (!ctx.panel) return true;
      panels.current.restore(ctx.panel);
    }
    // The signer already saved the verified session.
    setWallet(null);
    try { await complete(); }
    catch (e) { onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') }); }
    return true;
  });

  const latestStart = useRef<(target: WalletAccount, panel?: WalletReturnPanel, restarted?: boolean) => Promise<void>>(async () => undefined);
  const begin = async (target: WalletAccount | null = current.current, savedPanel?: WalletReturnPanel, restarted = false): Promise<void> => {
    if (running.current || leaving.current) return;
    if (pendingRef.current) {
      running.current = true;
      try { await complete(); }
      catch (e) { onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') }); }
      finally { running.current = false; }
      return;
    }
    if (!target) return;
    current.current = target;
    setWalletState(target);
    if (!signer || !isCompanionRole(target.role)) {
      onMessage({ kind: 'err', text: plain('network') });
      return;
    }
    const role = target.role;
    const mine = ++attempt.current;
    expiredNotices.delete(screen);
    const ctx: PendingRequest['ctx'] = {
      screen, id: target.id,
      ...(panels.current ? { panel: savedPanel ?? panels.current.save() } : {}),
      ...(restarted ? { restarted: true } : {}),
    };
    let restart = false;
    let restartAbandoned = false;
    running.current = true;
    try {
      const t = await signer.sign({
        kind: 'account',
        purpose: 'Confirm in Xaman.',
        ctx,
        isActive: () => mounted.current,
        isCancelled: () => attempt.current !== mine,
        start: async () => {
          let r;
          if (sessions.account()) {
            try {
              r = await api.walletReverifyChallenge();
              ctx.bound = true;
              const chosen = r as typeof r & { statement?: { address?: string } };
              if (!target.address && chosen.statement?.address && attempt.current === mine) {
                const updated = { ...target, address: chosen.statement.address };
                current.current = updated;
                setWalletState(updated);
              }
            } catch (e) {
              // The previous session already ended: sign in with the remembered wallet instead.
              if (!(e instanceof ApiError) || e.status !== 401 || e.code !== 'account_session_required') throw e;
              r = await api.signInChallenge(role, target.address);
              ctx.bound = false;
            }
          } else {
            r = await api.signInChallenge(role, target.address);
          }
          if (attempt.current !== mine) return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: null, expiresAt: r.expiresAt };
          if (restarted && !focused()) {
            restartAbandoned = true;
            return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: null, expiresAt: r.expiresAt };
          }
          return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
        },
      });
      if (attempt.current !== mine) return;
      if (restartAbandoned) {
        const notice: ExpiredNotice = { id: target.id, target: current.current ?? target, panel: ctx.panel, reason: 'challenge_expired' };
        setTimeout(() => { void latestExpired.current(notice, mine); }, 0);
        return;
      }
      if (t.state === 'cancelled') return;
      if (t.state === 'deferred') return;
      if (t.state !== 'done') {
        if (t.state === 'expired' && t.gone) {
          if (!restarted && focused()) {
            restart = true;
            return;
          }
          const notice: ExpiredNotice = {
            id: target.id, target: current.current ?? target, panel: ctx.panel,
            reason: (t as { code?: string }).code ?? 'challenge_expired',
          };
          setTimeout(() => { void latestExpired.current(notice, mine); }, 0);
          return;
        }
        onMessage({ kind: 'warn', text: plain((t as { code?: string }).code ?? 'network') });
        return;
      }
      const r = t.result as { token?: string; account?: { id?: string } };
      if (r?.account?.id && r.account.id !== target.id) {
        onMessage({ kind: 'err', text: plain('account_mismatch') });
        return;
      }
      if (!r?.token || !sessions.account()) {
        onMessage({ kind: 'warn', text: plain('challenge_expired') });
        return;
      }
      setWallet(null);
      await complete();
    } catch (e) {
      if (attempt.current === mine) onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') });
    } finally {
      if (attempt.current === mine) {
        running.current = false;
        if (restart) {
          setTimeout(() => {
            if (attempt.current !== mine || running.current || leaving.current) return;
            if (focused()) void latestStart.current(current.current ?? target, ctx.panel, true);
            else void latestExpired.current({
              id: target.id, target: current.current ?? target, panel: ctx.panel, reason: 'challenge_expired',
            }, mine);
          }, 0);
        }
      }
    }
  };
  latestStart.current = begin;
  const start = async (target: WalletAccount | null = current.current): Promise<void> => begin(target);

  /** Leave this screen, ending or deferring its Xaman request. A signature that already completed continues setup. */
  const leave = async (): Promise<void> => {
    if (leaving.current) return;
    expiredNotices.delete(screen);
    leaving.current = true;
    try {
      if (signer?.leaveWalletReverify) {
        const completed = await signer.leaveWalletReverify(screen);
        if (completed) {
          const r = completed.result as { token?: string; account?: { id?: string } };
          if (r?.account?.id && completed.request.ctx.id && r.account.id !== completed.request.ctx.id) {
            onMessage({ kind: 'err', text: plain('account_mismatch') });
          } else if (r?.token && sessions.account()) {
            attempt.current++;
            running.current = false;
            if (panels.current && completed.request.ctx.panel) panels.current.restore(completed.request.ctx.panel);
            setWallet(null);
            try { await complete(); }
            catch (e) { onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') }); }
            return;
          }
        }
      }
    } catch (e) {
      onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') });
    } finally {
      leaving.current = false;
    }
    attempt.current++;
    running.current = false;
    onLeave.current();
  };
  const onLeave = useRef<() => void>(() => undefined);

  /** The latest destination for Back; set by the screen on each render. */
  const back = (go: () => void): void => {
    onLeave.current = go;
    void leave();
  };

  return { wallet, setWallet, start, pending, back };
}
