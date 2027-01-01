import { usePrivateScreen } from '../platform/privacyScreen.ts';
import { useEffect, useRef, useState } from 'react';
import { AppState, BackHandler, Platform, ScrollView, Text, View } from 'react-native';
import { ApiError } from '../api/client.ts';
import { Body, Button, Note, Title } from '../ui/kit.tsx';
import { theme } from '../ui/theme.ts';
import type { createVeriProClient, ConfidentialityDocument } from './client.ts';

export const CONFIDENTIALITY_AGREEMENT = {
  version: "1",
  text: "Keep protected charities safe\n\nSome charities on VeriChar protect people whose safety depends on staying hidden. When you accept a protected need, you'll see who the charity is and where to deliver.\n\nBy tapping I agree, you promise:\n• I will never share a protected charity's name, location, or address, or anything I learn about the people it serves. That covers posts, photos, reviews, maps, check-ins, and conversations.\n• I will use these details only to fulfill the need I accepted.\n• This promise never expires, even after I stop using VeriPro.\n\nIf you break this promise, VeriChar may remove you from VeriPro and revoke your verification.\n\nNothing here stops you from reporting a crime, or from answering a court order or law enforcement when the law requires it.\n\nConfidentiality acknowledgment v1 · December 31, 2026",
} as const;

type Api = ReturnType<typeof createVeriProClient>;

const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const transient = (e: unknown) => !(e instanceof ApiError)
  ? true : e.status === 0 || e.status === 408 || e.status === 429 || e.status >= 500;

export function ConfidentialityScreen({ api, readOnly = false, onAgree, onCancel }: {
  api: Api; readOnly?: boolean; onAgree: () => void; onCancel: () => void;
}) {
  usePrivateScreen('veripro-confidentiality');
  const [current, setCurrent] = useState<ConfidentialityDocument | null>(null);
  const [shown, setShown] = useState<string>(CONFIDENTIALITY_AGREEMENT.text);
  const [error, setError] = useState(false);
  const [updated, setUpdated] = useState(false);
  const [saving, setSaving] = useState(false);
  const alive = useRef(true);
  const cancelled = useRef(false);
  const busy = useRef(false);
  const recovery = useRef<ReturnType<typeof setTimeout> | null>(null);
  const callbacks = useRef({ onAgree, onCancel });
  callbacks.current = { onAgree, onCancel };
  const active = () => alive.current && !cancelled.current;

  async function retry<T>(run: () => Promise<T>): Promise<T> {
    let last: unknown;
    for (let i = 0; i < 3; i++) {
      try { return await run(); }
      catch (e) {
        last = e;
        if (!active() || !transient(e)) throw e;
        if (i < 2) await pause(400 * (i + 1));
      }
    }
    throw last;
  }

  function schedule(run: () => Promise<void>) {
    if (!active()) return;
    setError(true);
    if (recovery.current) clearTimeout(recovery.current);
    recovery.current = setTimeout(() => {
      recovery.current = null;
      if (active()) void run();
    }, 5000);
  }

  async function load() {
    try {
      const r = await retry(() => api.confidentiality());
      if (!active()) return;
      if (!r.current || !r.current.version || !r.current.textSha256 || typeof r.current.text !== 'string') {
        throw new Error('invalid_confidentiality');
      }
      setError(false);
      setCurrent(r.current);
      const local = r.current.version === CONFIDENTIALITY_AGREEMENT.version && r.current.text === CONFIDENTIALITY_AGREEMENT.text
        ? CONFIDENTIALITY_AGREEMENT.text : r.current.text;
      if (readOnly) setShown(r.acceptance ? r.acceptance.text : local);
      else if (r.accepted) {
        cancelled.current = true;
        callbacks.current.onAgree();
      } else setShown(local);
    } catch (e) {
      if (!active()) return;
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
        cancelled.current = true;
        callbacks.current.onCancel();
        return;
      }
      schedule(load);
    }
  }

  async function agree() {
    if (!current || busy.current || !active() || readOnly) return;
    busy.current = true;
    setSaving(true);
    try {
      const platform = Platform.OS === 'android' ? 'android' : Platform.OS === 'ios' ? 'ios' : 'mobile';
      const r = await retry(() => {
        if (!active()) return Promise.reject(new Error('cancelled'));
        return api.acceptConfidentiality({
          agreed: true, version: current.version, textSha256: current.textSha256, platform,
        });
      });
      if (!active()) return;
      if (!r.accepted) throw new Error('invalid_confidentiality');
      if (recovery.current) clearTimeout(recovery.current);
      cancelled.current = true;
      callbacks.current.onAgree();
    } catch (e) {
      if (!active()) return;
      if (e instanceof ApiError && e.status === 409) {
        setUpdated(true);
        setCurrent(null);
        await load();
      } else if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
        cancelled.current = true;
        callbacks.current.onCancel();
      } else {
        schedule(agree);
      }
    } finally {
      busy.current = false;
      if (alive.current) setSaving(false);
    }
  }

  function cancel() {
    cancelled.current = true;
    if (recovery.current) clearTimeout(recovery.current);
    callbacks.current.onCancel();
  }
  const cancelRef = useRef(cancel);
  cancelRef.current = cancel;
  const loadRef = useRef(load);
  loadRef.current = load;

  useEffect(() => {
    alive.current = true;
    cancelled.current = false;
    void loadRef.current();
    const back = BackHandler.addEventListener('hardwareBackPress', () => { cancelRef.current(); return true; });
    const sub = AppState.addEventListener('change', (s) => {
      if (s === 'active' && active() && recovery.current) {
        clearTimeout(recovery.current);
        recovery.current = null;
        void loadRef.current();
      }
    });
    return () => {
      alive.current = false;
      cancelled.current = true;
      back.remove();
      sub.remove();
      if (recovery.current) clearTimeout(recovery.current);
    };
  }, []);

  const parts = shown.split('\n\n');
  return (
    <ScrollView contentContainerStyle={{ padding: theme.space.side, paddingBottom: 32, gap: 16 }}>
      {updated ? <Note kind="warn">This agreement was updated. Please read it and agree again.</Note> : null}
      <Title>{parts[0]}</Title>
      {parts.slice(1, -1).map((part, i) => (
        <Text key={i} style={{ color: theme.ink, fontFamily: theme.font.body, fontSize: 16, lineHeight: 25 }}>{part}</Text>
      ))}
      <Body muted>{parts[parts.length - 1]}</Body>
      {error ? <Note kind="warn">Could not reach the VeriPro API.</Note> : null}
      <View style={{ gap: 10, marginTop: 8 }}>
        {!readOnly ? <Button label="I agree" onPress={() => { void agree(); }} busy={saving} disabled={!current || saving} /> : null}
        <Button label={readOnly ? 'Close' : 'Not now'} kind="ghost" onPress={cancel} />
      </View>
    </ScrollView>
  );
}
