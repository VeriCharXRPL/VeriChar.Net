/**
 * Tracks passkey prompts (Credential Manager create/get) that are open on the phone.
 * Android pauses the app while Google's passkey sheet is showing, which looks like the app going to the
 * background. That is part of the passkey prompt, not the person leaving, so the app lock and the vault
 * lock ignore it while a prompt is open and for a short grace after it closes. The app lock also never
 * opens its own fingerprint prompt while a passkey prompt is open.
 *
 * The state lives on globalThis so the passkey module and the app lock share it without either one
 * importing the other.
 */
export const CREDENTIAL_RETURN_GRACE_MS = 3000;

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
export function credentialPromptActive(now: number = Date.now()): boolean {
  const s = shared();
  if (s.depth > 0) return true;
  return s.endedAt !== null && now - s.endedAt < CREDENTIAL_RETURN_GRACE_MS;
}

/** True only while a native passkey prompt is actually open. */
export function credentialPromptOpen(): boolean {
  return shared().depth > 0;
}

export function subscribeCredentialPrompt(listener: () => void): () => void {
  const s = shared();
  s.listeners.add(listener);
  return () => { s.listeners.delete(listener); };
}

/** Runs a native passkey call and marks the prompt as open for its whole duration. */
export async function duringCredentialPrompt<T>(call: () => Promise<T>): Promise<T> {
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
