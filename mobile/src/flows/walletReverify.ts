/**
 * Legacy accounts that sign in only with their wallet: renew the sign-in with the wallet already linked
 * to the account. The signer saves the new session as soon as Xaman finishes, even if this screen closed.
 */
import { useRef, useState } from 'react';
import { ApiError, type ApiClient } from '../api/client.ts';
import { isCompanionRole, type CompanionRole } from '../security/scopeGuard.ts';
import { sessions } from '../state/sessions.ts';
import { plain } from '../ui/copy.ts';
import { useOptionalSigner, useXamanRecovered } from './signer.tsx';

export type WalletAccount = { id: string; role: string; address: string };
export type WalletReverifyScreen = 'xaman-reverify-signin' | 'xaman-reverify-settings';

export function walletFromRefusal(e: unknown, expectedId?: string): WalletAccount | null {
  if (!(e instanceof ApiError) || e.code !== 'contact_unavailable') return null;
  const w = (e.body as { wallet?: Partial<WalletAccount> } | null)?.wallet;
  if (!w || typeof w.id !== 'string' || typeof w.address !== 'string' || !w.address || !isCompanionRole(w.role)) return null;
  if (expectedId && w.id !== expectedId) return null;
  return { id: w.id, role: w.role as string, address: w.address };
}

export function useWalletReverify(
  api: Pick<ApiClient, 'signInChallenge'>,
  screen: WalletReverifyScreen,
  onDone: () => Promise<void> | void,
  onMessage: (m: { kind: 'warn' | 'err'; text: string }) => void,
) {
  const signer = useOptionalSigner();
  const [wallet, setWalletState] = useState<WalletAccount | null>(null);
  const current = useRef<WalletAccount | null>(null);
  const running = useRef(false);
  const [pending, setPending] = useState(false);
  const pendingRef = useRef(false);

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
  const done = useRef(onDone);
  done.current = onDone;

  const setWallet = (next: WalletAccount | null) => { current.current = next; setWalletState(next); };

  useXamanRecovered(async (event) => {
    if (event.request.kind !== 'account' || event.request.ctx?.screen !== screen) return false;
    const expected = event.request.ctx.id;
    if (current.current && expected !== current.current.id) return true;
    if (event.discarded) {
      onMessage({ kind: 'warn', text: plain(event.reason ?? (event.discarded === 'rejected' ? 'signature_declined' : 'challenge_expired')) });
      return true;
    }
    if (!sessions.account()) return true;
    // The signer already saved the verified session.
    setWallet(null);
    try { await complete(); }
    catch (e) { onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') }); }
    return true;
  });

  const start = async (target: WalletAccount | null = current.current) => {
    if (running.current) return;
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
    running.current = true;
    try {
      const t = await signer.sign({
        kind: 'account',
        purpose: 'Confirm in Xaman.',
        ctx: { screen, id: target.id },
        start: async () => {
          const r = await api.signInChallenge(role, target.address);
          return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
        },
      });
      if (t.state === 'cancelled') return;
      if (t.state === 'deferred') return;
      if (t.state !== 'done') {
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
      onMessage({ kind: 'err', text: e instanceof ApiError ? plain(e.code) : plain('network') });
    } finally {
      running.current = false;
    }
  };

  return { wallet, setWallet, start, pending };
}
