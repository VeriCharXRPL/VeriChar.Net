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
import { POLL_MS, POLL_WINDOW_MS, type Outcome, type XamanSession } from './xamanSession.ts';

export function useXamanReturn(session: XamanSession, onOutcome: (o: Outcome) => void, enabled: boolean): void {
  const cb = useRef(onOutcome);
  cb.current = onOutcome;
  useEffect(() => {
    if (!enabled) return undefined;
    let poll: ReturnType<typeof setInterval> | undefined;
    let stopAt = 0;
    const stopPoll = () => { if (poll) clearInterval(poll); poll = undefined; };
    const handle = async (reason: string, url?: string) => {
      const o = await session.resolvePending(reason, url);
      if (o.state === 'none') return;
      cb.current(o);
      if (o.state === 'pending' && !poll) {
        stopAt = Date.now() + POLL_WINDOW_MS;
        poll = setInterval(() => {
          if (Date.now() > stopAt) return stopPoll();
          void session.resolvePending('poll').then((p) => { if (p.state !== 'pending') stopPoll(); if (p.state !== 'none') cb.current(p); });
        }, POLL_MS);
      } else if (o.state !== 'pending') stopPoll();
    };
    void Linking.getInitialURL().then((u) => (u ? handle('link', u) : handle('boot')));
    const linkSub = Linking.addEventListener('url', (e) => { void handle('link', e.url); });
    const appSub = AppState.addEventListener('change', (s) => { if (s === 'active') void handle('appstate'); });
    return () => { stopPoll(); linkSub.remove(); appSub.remove(); };
  }, [session, enabled]);
}
