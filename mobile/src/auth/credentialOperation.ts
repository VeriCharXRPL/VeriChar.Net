/**
 * Tracks passkey prompts (Credential Manager create/get) that are open on the phone.
 * Android pauses the app while Google's passkey sheet is showing, which looks like the app going to the
 * background. That is part of the passkey prompt, not the person leaving, so the app lock and the vault
 * lock ignore it while a prompt is open and for a short grace after it closes. The app lock also never
 * opens its own fingerprint prompt while a passkey prompt is open.
 *
 * This module is the single source of that tracking: the passkey module, the app lock and App.tsx all use it.
 * The state lives on the process object so every module instance shares it.
 *
 * A native passkey call that never settles must not hold the lock off forever, so a prompt counts as open
 * for at most CREDENTIAL_PROMPT_MAX_MS. Each prompt group carries a generation, so a late finish from a
 * prompt that was given up on cannot change the tracking of a newer prompt.
 */
export const CREDENTIAL_RETURN_GRACE_MS = 3000;
/** Longest a native passkey prompt is treated as open. Longer than the server's 2 minute challenge lifetime. */
export const CREDENTIAL_PROMPT_MAX_MS = 120_000;

type PromptState = {
  depth: number;
  /** When the current prompt group opened (depth went from 0 to 1, or a new prompt replaced an expired one). */
  openedAt: number | null;
  endedAt: number | null;
  generation: number;
  timer: ReturnType<typeof setTimeout> | null;
  capTimer: ReturnType<typeof setTimeout> | null;
  listeners: Set<() => void>;
};
const KEY = '__vericharCredentialPrompt';
function shared(): PromptState {
  // Stored on the process object when there is one, which every module instance shares.
  const host = typeof process === 'object' && process !== null ? process : globalThis;
  const g = host as unknown as Record<string, PromptState | undefined>;
  if (!g[KEY]) g[KEY] = { depth: 0, openedAt: null, endedAt: null, generation: 0, timer: null, capTimer: null, listeners: new Set() };
  const s = g[KEY]!;
  // A group opened before this tracking existed has no openedAt; count it from now rather than forever.
  if (s.depth > 0 && typeof s.openedAt !== 'number') s.openedAt = Date.now();
  if (typeof s.generation !== 'number') s.generation = 0;
  return s;
}

function notify() { for (const l of [...shared().listeners]) l(); }

function arm(s: PromptState, which: 'timer' | 'capTimer', delay: number) {
  // Some test sandboxes have no timers; the next AppState change then settles the held lock.
  if (typeof setTimeout !== 'function') return;
  if (s[which]) clearTimeout(s[which]!);
  const generation = s.generation;
  const t = setTimeout(() => {
    const cur = shared();
    if (cur[which] === t) cur[which] = null;
    if (cur.generation !== generation) return;
    notify();
  }, delay);
  (t as unknown as { unref?: () => void }).unref?.();
  s[which] = t;
}

function clearTimer(s: PromptState, which: 'timer' | 'capTimer') {
  if (s[which]) { clearTimeout(s[which]!); s[which] = null; }
}

/** When the open prompt group stops counting as open, or null when none is open. */
function openUntil(s: PromptState): number | null {
  if (s.depth <= 0 || s.openedAt === null) return null;
  return s.openedAt + CREDENTIAL_PROMPT_MAX_MS;
}

/** True only while a native passkey prompt is actually open and has not passed the time cap. */
export function credentialPromptOpen(now: number = Date.now()): boolean {
  const until = openUntil(shared());
  return until !== null && now < until;
}

/** Milliseconds until the open prompt reaches its cap, or 0 when no prompt counts as open. */
export function credentialPromptRemainingMs(now: number = Date.now()): number {
  const until = openUntil(shared());
  return until === null ? 0 : Math.max(0, until - now);
}

/** True while a passkey prompt is open (within its cap), or within the grace period after the last one closed. */
export function credentialPromptActive(now: number = Date.now()): boolean {
  const s = shared();
  if (credentialPromptOpen(now)) return true;
  if (s.endedAt !== null && now - s.endedAt < CREDENTIAL_RETURN_GRACE_MS) return true;
  return false;
}

export function subscribeCredentialPrompt(listener: () => void): () => void {
  const s = shared();
  s.listeners.add(listener);
  return () => { s.listeners.delete(listener); };
}

/** Runs a native passkey call and marks the prompt as open for its whole duration. */
export async function duringCredentialPrompt<T>(call: () => Promise<T>): Promise<T> {
  const s = shared();
  const startedAt = Date.now();
  if (s.depth <= 0 || !credentialPromptOpen(startedAt)) {
    // First prompt of a group, or the earlier group passed its cap: start a new generation.
    s.generation += 1;
    s.depth = 1;
    s.openedAt = startedAt;
    clearTimer(s, 'capTimer');
    // When the cap passes, listeners apply any lock that was held back while the app stayed away.
    arm(s, 'capTimer', CREDENTIAL_PROMPT_MAX_MS + 10);
  } else {
    s.depth += 1;
  }
  const generation = s.generation;
  clearTimer(s, 'timer');
  try {
    return await call();
  } finally {
    const cur = shared();
    // A late finish from a prompt group that was given up on must not touch the newer group.
    if (cur.generation === generation && cur.depth > 0) {
      cur.depth -= 1;
      if (cur.depth === 0) {
        cur.openedAt = null;
        cur.endedAt = Date.now();
        clearTimer(cur, 'capTimer');
        // Once the grace ends, listeners apply any lock that was held back while the app stayed away.
        arm(cur, 'timer', CREDENTIAL_RETURN_GRACE_MS + 10);
      }
    }
  }
}
