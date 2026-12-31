import { useEffect, useRef, useState } from 'react';
import { Text, View } from 'react-native';
import { ApiError } from '../api/client.ts';
import { Body, Button, Field, Note } from '../ui/kit.tsx';
import { theme } from '../ui/theme.ts';
import type { createVeriProClient, PayoutRangeValues } from './client.ts';

type Api = ReturnType<typeof createVeriProClient>;
const INVALID = 'Enter dollar amounts of 0 or more, with the minimum no higher than the maximum.';
const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function parse(raw: string): number | null {
  let s = raw.trim();
  if (!s) return null;
  if (s.startsWith('$')) s = s.slice(1).trim();
  if (/^\d{1,3}(,\d{3})+(\.\d*)?$/.test(s)) s = s.replace(/,/g, '');
  if (!/^(\d+(\.\d*)?|\.\d+)$/.test(s)) return NaN;
  return Number(s);
}

export function PayoutRange({ api, active = true, onSaved }: { api: Api; active?: boolean; onSaved?: () => void }) {
  const [min, setMin] = useState('');
  const [max, setMax] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(true);
  const [message, setMessage] = useState<{ kind: 'err' | 'warn'; text: string } | null>(null);
  const alive = useRef(true);
  const working = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const savedCallback = useRef(onSaved);
  savedCallback.current = onSaved;

  const cancelTimer = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };

  async function run(body?: PayoutRangeValues) {
    if (!alive.current || working.current) return;
    cancelTimer();
    working.current = true;
    setBusy(true);
    setMessage(null);
    try {
      let result: PayoutRangeValues | null = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        if (!alive.current) return;
        try {
          result = body ? await api.savePayoutRange(body) : await api.payoutRange();
          break;
        } catch (e) {
          const transient = !(e instanceof ApiError) || e.status === 0 || e.status === 408 || e.status === 429 || e.status >= 500;
          if (!transient || attempt === 2 || !alive.current) throw e;
          await pause(400 * (attempt + 1));
        }
      }
      if (!alive.current || !result) return;
      setMin(result.payoutMinUsd == null ? '' : String(result.payoutMinUsd));
      setMax(result.payoutMaxUsd == null ? '' : String(result.payoutMaxUsd));
      setLoaded(true);
      if (body) savedCallback.current?.();
    } catch (e) {
      if (!alive.current) return;
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
        setMessage({ kind: 'err', text: 'Sign in with Xaman as a verified professional, tradesperson, or supplier to accept a job.' });
      } else if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408 && e.status !== 429) {
        setMessage({ kind: 'err', text: INVALID });
      } else {
        setMessage({ kind: 'warn', text: 'Could not reach the VeriPro API.' });
        timer.current = setTimeout(() => {
          timer.current = null;
          void run(body);
        }, 5000);
      }
    } finally {
      working.current = false;
      if (alive.current) setBusy(false);
    }
  }

  const runRef = useRef(run);
  runRef.current = run;
  const previousActive = useRef(active);
  useEffect(() => {
    if (active && !previousActive.current && !working.current && !timer.current) void runRef.current();
    previousActive.current = active;
  }, [active]);

  useEffect(() => {
    alive.current = true;
    void runRef.current();
    return () => {
      alive.current = false;
      cancelTimer();
    };
  }, [api]);

  function edit(set: (v: string) => void, value: string) {
    if (timer.current && loaded) {
      cancelTimer();
      setMessage(null);
    } else if (!timer.current) {
      setMessage(null);
    }
    set(value);
  }

  function save() {
    const a = parse(min);
    const b = parse(max);
    if ((a !== null && !Number.isFinite(a)) || (b !== null && !Number.isFinite(b)) || (a !== null && b !== null && a > b)) {
      cancelTimer();
      setMessage({ kind: 'err', text: INVALID });
      return;
    }
    void run({ payoutMinUsd: a, payoutMaxUsd: b });
  }

  return (
    <View style={{ gap: 12, paddingVertical: 8 }}>
      <Text style={{ fontFamily: theme.font.body, fontSize: 18, fontWeight: '600', color: theme.ink }}>Payout range</Text>
      <Body muted>Leave either field blank for no limit.</Body>
      <Field label="Minimum payout in USD (optional)" value={min} onChangeText={(v) => edit(setMin, v)} keyboardType="decimal-pad" editable={loaded && !busy} />
      <Field label="Maximum payout in USD (optional)" value={max} onChangeText={(v) => edit(setMax, v)} keyboardType="decimal-pad" editable={loaded && !busy} />
      {message ? <Note kind={message.kind}>{message.text}</Note> : null}
      <Button label="Save changes" onPress={save} busy={busy && loaded} disabled={!loaded || busy} />
      <Button label="Clear" kind="ghost" onPress={() => { void run({ payoutMinUsd: null, payoutMaxUsd: null }); }} disabled={!loaded || busy} />
    </View>
  );
}
