/**
 * Sessions live in memory, mirrored to SecureStore (this device only).
 *  - portal: vcs_... (charity Xaman sign-in, 2 h)
 *  - account: vcas_... (30 min by default; device-bound Companion sessions stay signed in up to 30d idle / 90d absolute)
 * Cleared at sign-out and expiry. Never logged.
 */
import { clearAllXamanRequests, clearPendingContactReverification, prunePendingContactReverification, deleteItem, loadItem, saveItem } from '../storage/sessionStore.ts';

export interface Session { token: string; expiresAt: string; address?: string }
const mem: { portal: Session | null; account: Session | null } = { portal: null, account: null };
let accountGen = 0;
let endedByExpiry = false;
const KEY = { portal: 'vc.portalSession', account: 'vc.session' } as const;
const live = (s: Session | null) => (s && Date.parse(s.expiresAt) > Date.now() ? s : null);

// Keep saved account data in order: a delayed expiry update must not restore a session after sign-out.
let accountStorage: Promise<unknown> = Promise.resolve();
function serializeAccount<T>(fn: () => Promise<T>): Promise<T> {
  const p = accountStorage.catch(() => undefined).then(fn);
  accountStorage = p.catch(() => undefined);
  return p;
}
const remove = (kind: 'portal' | 'account'): Promise<void> =>
  kind === 'account' ? serializeAccount(() => deleteItem(KEY.account)) : deleteItem(KEY[kind]);

async function cleanupContactAfterSave(cleanup: () => Promise<void>): Promise<void> {
  try { await cleanup(); }
  catch {
    // The next startup also removes records for replaced sessions.
    await cleanup().catch(() => undefined);
  }
}

export const sessions = {
  portal: () => live(mem.portal),
  account: () => live(mem.account),
  /** Increments only when the account session is cleared (not on token rotation). */
  accountGeneration: () => accountGen,
  /** True when the last account session ended only because it expired or the server ended it. */
  endedByExpiry: () => endedByExpiry,
  async set(kind: 'portal' | 'account', s: Session) {
    if (kind === 'account') endedByExpiry = false;
    mem[kind] = s;
    const value = JSON.stringify(s);
    if (kind === 'account') {
      await serializeAccount(async () => {
        try {
          await saveItem(KEY.account, value);
        } catch {
          // Retry a transient storage failure before returning or deleting the recovery record.
          await saveItem(KEY.account, value);
        }
        await cleanupContactAfterSave(() => prunePendingContactReverification({ token: s.token }));
      });
    } else await saveItem(KEY[kind], value);
  },
  /** Save an expiry returned by the server, only for the same session that made the request. */
  async updateAccountExpiry(token: string, expiresAt: string): Promise<void> {
    const cur = live(mem.account);
    if (!cur || cur.token !== token || !Number.isFinite(Date.parse(expiresAt))) return;
    if (Date.parse(expiresAt) <= Date.parse(cur.expiresAt)) return;
    const next = { ...cur, expiresAt };
    mem.account = next;
    await serializeAccount(async () => {
      await saveItem(KEY.account, JSON.stringify(next));
      await cleanupContactAfterSave(() => prunePendingContactReverification({ token: next.token }));
    });
  },
  async restore() {
    for (const kind of ['portal', 'account'] as const) {
      let readOk = false;
      const restoreOne = async () => {
        let v: string | null;
        try {
          v = await loadItem(KEY[kind]);
          readOk = true;
        } catch { mem[kind] = null; return; }
        let s: Session | null = null;
        try {
          s = v ? (JSON.parse(v) as Session) : null;
        } catch {
          // Corrupt saved JSON: drop it so it is not re-read on every start.
          mem[kind] = null;
          await deleteItem(KEY[kind]).catch(() => undefined);
          return;
        }
        mem[kind] = live(s);
        // Saved Xaman requests remain bound to their account after the session expires.
        if (s && !mem[kind]) await deleteItem(KEY[kind]);
      };
      if (kind === 'account') {
        await serializeAccount(async () => {
          try {
            await restoreOne();
          } finally {
            // If the saved session could not be read, keep a current recovery record for the next start.
            const current = mem.account;
            await cleanupContactAfterSave(() => !readOk
              ? prunePendingContactReverification()
              : prunePendingContactReverification(current ? { token: current.token } : null));
          }
        });
      } else await restoreOne();
    }
  },
  /** Drop only the VeriChar account session (vcas_), keeping any portal / member sign-in. */
  async clearAccount() {
    accountGen += 1;
    endedByExpiry = false;
    mem.account = null;
    await Promise.all([clearAllXamanRequests(), clearPendingContactReverification().catch(() => undefined), remove('account')]);
  },
  async clear(options?: { keepXaman?: boolean }) {
    accountGen += 1;
    endedByExpiry = Boolean(options?.keepXaman);
    mem.portal = null; mem.account = null;
    await Promise.all([
      options?.keepXaman ? Promise.resolve() : clearAllXamanRequests(),
      clearPendingContactReverification().catch(() => undefined),
      remove('portal'), remove('account'),
    ]);
  },
};
