/**
 * Local app lock for the signed-in companion. Unlocking only reveals this phone's existing session:
 * it never extends a server session, never stores a passcode or biometric data, and never replaces
 * the server's fresh step-up for proofs, releases, or linking.
 */
// Passkey prompt tracking shared with the passkey module (see credentialOperation.ts).
const CREDENTIAL_RETURN_GRACE_MS = 3000;

type PromptState = { depth: number; endedAt: number | null; timer: ReturnType<typeof setTimeout> | null; listeners: Set<() => void> };
const KEY = '__vericharCredentialPrompt';
function shared(): PromptState {
  // Stored on the process object when there is one, which every module instance shares.
    const host = typeof process === 'object' && process !== null ? process : globalThis;
  const g = host as unknown as Record<string, PromptState | undefined>;
  if (!g[KEY]) g[KEY] = { depth: 0, endedAt: null, timer: null, listeners: new Set() };
  return g[KEY]!;
}

function notify() { for (const l of [...shared().listeners]) l(); }

/** True while a passkey prompt is open, or within the grace period after the last one closed. */
function credentialPromptActive(now: number = Date.now()): boolean {
  const s = shared();
  if (s.depth > 0) return true;
  return s.endedAt !== null && now - s.endedAt < CREDENTIAL_RETURN_GRACE_MS;
}

/** True only while a native passkey prompt is actually open. */
function credentialPromptOpen(): boolean {
  return shared().depth > 0;
}

function subscribeCredentialPrompt(listener: () => void): () => void {
  const s = shared();
  s.listeners.add(listener);
  return () => { s.listeners.delete(listener); };
}

/** Runs a native passkey call and marks the prompt as open for its whole duration. */
async function duringCredentialPrompt<T>(call: () => Promise<T>): Promise<T> {
  const s = shared();
  s.depth += 1;
  if (s.timer) { clearTimeout(s.timer); s.timer = null; }
  try {
    return await call();
  } finally {
    s.depth = Math.max(0, s.depth - 1);
    if (s.depth === 0) {
      s.endedAt = Date.now();
      // Once the grace ends, listeners apply any lock that was held back while the app stayed away.
      // Some test sandboxes have no timers; the next AppState change then settles the held lock.
      if (typeof setTimeout === 'function') {
        s.timer = setTimeout(() => { s.timer = null; notify(); }, CREDENTIAL_RETURN_GRACE_MS + 10);
        (s.timer as unknown as { unref?: () => void }).unref?.();
      }
    }
  }
}

export interface UnlockOptions {
  promptMessage: string;
  cancelLabel: string;
  fallbackLabel: string;
  disableDeviceFallback: false;
}
export interface LockDeps {
  authenticate: (options: UnlockOptions) => Promise<{ success: boolean; error?: string }>;
  /** The current unexpired account session identifier, held in memory only; null when signed out or expired. */
  currentSession: () => string | null;
  /**
   * Increments only when the account session is cleared, never on token rotation.
   * Remembered device-bound sessions rotate their token on every refresh, so the unlock check
   * uses this instead of comparing tokens. Without it, a changed token is treated as a new session.
   */
  currentSessionGeneration?: () => number;
  /** Server check after local unlock. Must not extend the session. */
  verifySession: () => Promise<void>;
  onExpired: () => Promise<void> | void;
  onSignOut: () => Promise<void>;
  now?: () => number;
}

export type LockPhase = 'starting' | 'signedOut' | 'unlocked' | 'locked';
export interface LockState {
  phase: LockPhase;
  authenticating: boolean;
  signingOut: boolean;
  foreground: boolean;
  message: string | null;
}

export const UNLOCK_OPTIONS: UnlockOptions = Object.freeze({
  promptMessage: 'Unlock VeriChar',
  cancelLabel: 'Cancel',
  fallbackLabel: 'Use device passcode',
  disableDeviceFallback: false,
});

/** Resolves once no native passkey prompt is open. Polls, because a prompt can close without a listener. */
function waitForCredentialPromptClose(): Promise<void> {
  return new Promise((resolve) => {
    if (!credentialPromptOpen()) { resolve(); return; }
    let done = false;
    const finish = () => {
      if (done || credentialPromptOpen()) return;
      done = true;
      off();
      if (poll) clearInterval(poll);
      resolve();
    };
    const off = subscribeCredentialPrompt(finish);
    const poll = typeof setInterval === 'function' ? setInterval(finish, 250) : null;
  });
}

export function createAppLock(deps: LockDeps) {
  let state: LockState = { phase: 'starting', authenticating: false, signingOut: false, foreground: true, message: null };
  const listeners = new Set<() => void>();
  let generation = 0;
  let inFlight: Promise<boolean> | null = null;
  let backgroundAt: number | null = null;
  let pendingUnlock: { generation: number; session: string; sessionGeneration: number | null } | null = null;
  let enteredWorkspaceSession = false;
  // Set when the app went to the background while a passkey prompt was open (Google's sheet pauses the app).
  let heldForPrompt = false;

  const set = (patch: Partial<LockState>) => {
    state = { ...state, ...patch };
    if (state.phase === 'unlocked') enteredWorkspaceSession = true;
    else if (state.phase === 'signedOut' || state.phase === 'starting') enteredWorkspaceSession = false;
    for (const l of listeners) l();
  };
  const now = () => (deps.now ? deps.now() : Date.now());

  const expire = async () => {
    generation += 1;
    pendingUnlock = null;
    set({ phase: 'locked', message: 'Your session has ended. Sign in again.' });
    await deps.onExpired();
  };

  const sessionGeneration = (): number | null => (deps.currentSessionGeneration ? deps.currentSessionGeneration() : null);
  /** Same sign-in as when unlock started. A rotated token is still the same sign-in; a cleared one is not. */
  const sameSession = (session: string, startedGeneration: number | null): boolean => {
    if (!deps.currentSession()) return false;
    if (deps.currentSessionGeneration) return sessionGeneration() === startedGeneration;
    return deps.currentSession() === session;
  };

  const finishUnlock = async (g: number, session: string, startedGeneration: number | null): Promise<boolean> => {
    if (g !== generation || state.phase !== 'locked') return false;
    if (!sameSession(session, startedGeneration)) { await expire(); return false; }
    try {
      await deps.verifySession();
    } catch (e) {
      if (g !== generation) return false;
      const status = e && typeof e === 'object' && 'status' in e ? (e as { status: unknown }).status : null;
      if (status === 401) { await expire(); return false; }
      set({ message: 'Could not check your sign-in. Check your connection and try again.' });
      return false;
    }
    if (g !== generation || state.phase !== 'locked') return false;
    if (!sameSession(session, startedGeneration)) { await expire(); return false; }
    if (!state.foreground) {
      // Android may background the app while showing its device-passcode screen.
      pendingUnlock = { generation: g, session, sessionGeneration: startedGeneration };
      return false;
    }
    set({ phase: 'unlocked', message: null });
    return true;
  };

  const unlock = (): Promise<boolean> => {
    if (inFlight) return inFlight;
    if (state.phase !== 'locked' || state.signingOut || !state.foreground) return Promise.resolve(false);
    // Never open the fingerprint prompt while a passkey sheet is open: one cancels the other.
    // Wait for the sheet to close, then continue this same unlock, so the lock screen is never left stuck.
    if (credentialPromptOpen()) {
      const waiting: Promise<boolean> = waitForCredentialPromptClose().then(() => {
        if (inFlight === waiting) inFlight = null;
        return unlock();
      });
      inFlight = waiting;
      return waiting;
    }
    const session = deps.currentSession();
    if (!session) return expire().then(() => false);
    const g = generation;
    const startedGeneration = sessionGeneration();
    set({ authenticating: true, message: null });
    const task = (async () => {
      try {
        const result = await deps.authenticate({ ...UNLOCK_OPTIONS });
        if (g !== generation) return false;
        if (!result || result.success !== true) {
          const code = result?.error;
          const message = code === 'user_cancel' || code === 'app_cancel' || code === 'system_cancel'
            ? 'VeriChar is still locked.'
            : code === 'not_available' || code === 'passcode_not_set' || code === 'not_enrolled'
              ? 'Set up Face ID, fingerprint, or a passcode on your phone, or sign out to use your VeriChar account.'
              : 'Could not unlock. Try again, or sign out.';
          set({ message });
          return false;
        }
        return await finishUnlock(g, session, startedGeneration);
      } catch {
        if (g === generation) set({ message: 'Could not unlock. Try again, or sign out.' });
        return false;
      } finally {
        inFlight = null;
        set({ authenticating: false });
      }
    })();
    inFlight = task;
    return task;
  };

  return {
    getState: () => state,
    subscribe(l: () => void) { listeners.add(l); return () => { listeners.delete(l); }; },
    isBlocked: () => state.phase === 'starting' || state.phase === 'locked',
    /** Sign-in never mounts behind the lock. Only a workspace opened earlier in this session is preserved. */
    canMountRoute(route: string): boolean {
      if (state.phase !== 'starting' && state.phase !== 'locked') return true;
      return state.phase === 'locked' && enteredWorkspaceSession && route !== 'signin';
    },
    restored() {
      generation += 1; pendingUnlock = null;
      enteredWorkspaceSession = false;
      set({ phase: deps.currentSession() ? 'locked' : 'signedOut', message: null });
    },
    /** Only after the server confirmed a full sign-in. A locked or starting app can only be opened by unlock(). */
    signedIn(): boolean {
      if (state.phase === 'starting' || state.phase === 'locked' || state.signingOut) return false;
      generation += 1; pendingUnlock = null;
      set({ phase: deps.currentSession() ? 'unlocked' : 'signedOut', message: null });
      return state.phase === 'unlocked';
    },
    cleared() {
      generation += 1; pendingUnlock = null; backgroundAt = null;
      set({ phase: 'signedOut', signingOut: false, message: null });
    },
    /** Apply a lock that was held back because a passkey prompt was open, once the prompt and its grace are over. */
    settlePromptHold() {
      if (!heldForPrompt || credentialPromptActive(now())) return;
      heldForPrompt = false;
      if (state.foreground) return; // back in the app: the return already decided
      if (state.phase === 'unlocked') {
        generation += 1;
        pendingUnlock = null;
        set({ phase: 'locked', message: null });
      }
    },
    /** True when the last background was the passkey sheet, so the vault must not treat it as leaving. */
    heldForCredentialPrompt(): boolean { return heldForPrompt || credentialPromptActive(now()); },
    /** Returns how long the app was away when it becomes active again, else null. */
    appState(next: string): number | null {
      if (next === 'background') {
        if (backgroundAt === null) backgroundAt = now();
        if (credentialPromptActive(now())) {
          heldForPrompt = true;
          set({ foreground: false });
          return null;
        }
        heldForPrompt = false;
        const protectedSession = state.phase === 'unlocked' || state.phase === 'locked';
        if (state.phase === 'unlocked') {
          generation += 1;
          pendingUnlock = null;
          set({ phase: 'locked', foreground: false, message: null });
        } else {
          set({ foreground: false });
        }
        if (!protectedSession) set({ foreground: false });
        return null;
      }
      // iOS reports inactive for Face ID, Control Center and system alerts; it does not lock the app.
      if (next !== 'active') return null;
      const away = backgroundAt === null ? null : Math.max(0, now() - backgroundAt);
      backgroundAt = null;
      if (!state.foreground) set({ foreground: true });
      if (heldForPrompt) {
        // Returned from the passkey sheet: the app was never locked for it.
        heldForPrompt = false;
        return credentialPromptActive(now()) ? 0 : away;
      }
      const pending = pendingUnlock;
      if (pending) {
        pendingUnlock = null;
        if (pending.generation === generation && state.phase === 'locked') {
          if (sameSession(pending.session, pending.sessionGeneration)) set({ phase: 'unlocked', message: null });
          else void expire();
        }
      }
      return away;
    },
    unlock,
    async signOut() {
      if (state.signingOut) return;
      generation += 1;
      pendingUnlock = null;
      set({ phase: 'locked', signingOut: true, message: null });
      try {
        await deps.onSignOut();
      } finally {
        // Never reveal content if clearing the session failed.
        if (state.signingOut) {
          if (!deps.currentSession()) set({ phase: 'signedOut', signingOut: false });
          else set({ phase: 'locked', signingOut: false, message: 'Could not sign out. Try again.' });
        }
      }
    },
  };
}
export type AppLock = ReturnType<typeof createAppLock>;

/** Build the underlying screen only when the lock allows this route to be mounted. */
export function renderLockGate<T>(lock: Pick<AppLock, 'canMountRoute'>, route: string, content: () => T): T | null {
  return lock.canMountRoute(route) ? content() : null;
}
