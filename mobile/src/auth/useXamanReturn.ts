/**
 * RN wiring for the Xaman round trip. All paths funnel into resolvePending():
 *  - cold start: Linking.getInitialURL() after session restore (link is a hint only)
 *  - warm return: Linking 'url' events
 *  - MANDATORY: AppState 'active' (the user may never tap Xaman's Return button)
 *  - a 12 s foreground poll (every 2.5 s) after each return, then the "I've signed, continue" button
 */
import { useEffect, useRef } from 'react';
import { AppState } from 'react-native';
import * as Linking from 'expo-linking';
import { POLL_BACKOFF_MS, POLL_WINDOW_MS, type Outcome, type XamanSession } from './xamanSession.ts';

export function useXamanReturn(session: XamanSession, onOutcome: (o: Outcome) => void, enabled: boolean, locked = false): void {
  const cb = useRef(onOutcome);
  cb.current = onOutcome;
  const isLocked = useRef(locked);
  isLocked.current = locked;
  const resume = useRef<(() => void) | null>(null);
  useEffect(() => {
    if (!locked) resume.current?.();
  }, [locked]);
  useEffect(() => {
    if (!enabled) return undefined;
    let disposed = false;
    let poll: ReturnType<typeof setTimeout> | undefined;
    let pollStep = 0;
    let stopAt = 0;
    let deferred: { reason: string; url?: string } | null = null;
    const stopPoll = () => { if (poll) clearTimeout(poll); poll = undefined; pollStep = 0; };
    const schedulePoll = () => {
      if (disposed || poll || Date.now() >= stopAt) return;
      const delay = POLL_BACKOFF_MS[Math.min(pollStep, POLL_BACKOFF_MS.length - 1)]!;
      pollStep += 1;
      poll = setTimeout(() => {
        poll = undefined;
        if (disposed) return;
        if (isLocked.current) { stopPoll(); deferred = deferred ?? { reason: 'appstate' }; return; }
        if (Date.now() > stopAt) return stopPoll();
        void session.resolvePending('poll').then((p) => {
          if (disposed) return;
          if (isLocked.current) {
            stopPoll();
            if (p.state === 'done' || p.state === 'rejected' || p.state === 'expired') finished = p;
            else deferred = deferred ?? { reason: 'appstate' };
            return;
          }
          if (p.state !== 'none') cb.current(p);
          if (p.state === 'pending' && Date.now() < stopAt) schedulePoll();
          else stopPoll();
        });
      }, delay);
    };
    const handle = async (reason: string, url?: string) => {
      if (disposed) return;
      if (isLocked.current) {
        // Keep a valid return hint until the person unlocks; never let a deep link reveal the app.
        if (url !== undefined || !deferred) deferred = { reason, ...(url !== undefined ? { url } : {}) };
        return;
      }
      const o = await session.resolvePending(reason, url);
      if (disposed || o.state === 'none') return;
      if (isLocked.current) {
        if (o.state === 'done' || o.state === 'rejected' || o.state === 'expired') {
          // The request finished as the app locked. Deliver its result only after unlocking.
          finished = o;
        } else deferred = { reason: 'appstate' };
        return;
      }
      cb.current(o);
      if (o.state === 'pending') {
        stopAt = Date.now() + POLL_WINDOW_MS;
        if (!poll) schedulePoll();
      } else stopPoll();
    };
    let finished: Outcome | null = null;
    resume.current = () => {
      if (isLocked.current) return;
      if (finished) { const f = finished; finished = null; deferred = null; cb.current(f); return; }
      if (deferred) { const d = deferred; deferred = null; void handle(d.reason, d.url); }
    };
    const checkLater = () => {
      if (disposed || isLocked.current) return;
      void session.checkLater?.().catch(() => undefined);
    };
    const previousResume = resume.current;
    let laterLocked = false;
    const requestLater = () => {
      if (isLocked.current) { laterLocked = true; return; }
      checkLater();
    };
    resume.current = () => {
      previousResume?.();
      if (!isLocked.current && laterLocked) { laterLocked = false; checkLater(); }
    };
    requestLater();
    void Linking.getInitialURL().then((u) => (u ? handle('link', u) : handle('boot')));
    const linkSub = Linking.addEventListener('url', (e) => { void handle('link', e.url); });
    const appSub = AppState.addEventListener('change', (s) => {
      if (s === 'active') { void handle('appstate'); requestLater(); }
    });
    return () => { disposed = true; stopPoll(); resume.current = null; linkSub.remove(); appSub.remove(); };
  }, [session, enabled]);
}
