/**
 * Sessions live in memory, mirrored to SecureStore (this device only) so a cold start inside the TTL can resume.
 *  - portal: vcs_... (charity Xaman sign-in, 2 h)   - account: vcas_... (passcode + 2FA, 30 min)
 * Cleared at sign-out and expiry. Never logged.
 */
import { clearAllXamanRequests, deleteItem, loadItem, saveItem } from '../storage/sessionStore.ts';

export interface Session { token: string; expiresAt: string; address?: string }
const mem: { portal: Session | null; account: Session | null } = { portal: null, account: null };
const KEY = { portal: 'vc.portalSession', account: 'vc.session' } as const;
const live = (s: Session | null) => (s && Date.parse(s.expiresAt) > Date.now() ? s : null);

function expireRequests(kind: 'portal' | 'account'): void {
  if (mem[kind] && !live(mem[kind])) {
    mem[kind] = null;
    void clearAllXamanRequests().catch(() => undefined);
  }
}

export const sessions = {
  portal: () => { expireRequests('portal'); return live(mem.portal); },
  account: () => { expireRequests('account'); return live(mem.account); },
  async set(kind: 'portal' | 'account', s: Session) { mem[kind] = s; await saveItem(KEY[kind], JSON.stringify(s)); },
  async restore() {
    for (const kind of ['portal', 'account'] as const) {
      try {
        const v = await loadItem(KEY[kind]);
        const s = v ? (JSON.parse(v) as Session) : null;
        mem[kind] = live(s);
        if (s && !mem[kind]) {
          await clearAllXamanRequests();
          await deleteItem(KEY[kind]);
        }
      } catch { mem[kind] = null; }
    }
  },
  /** Drop only the VeriChar account session (vcas_), keeping any portal / member sign-in. */
  async clearAccount() {
    mem.account = null;
    await Promise.all([clearAllXamanRequests(), deleteItem(KEY.account)]);
  },
  async clear() {
    mem.portal = null; mem.account = null;
    await Promise.all([clearAllXamanRequests(), deleteItem(KEY.portal), deleteItem(KEY.account)]);
  },
};
