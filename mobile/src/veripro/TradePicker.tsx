import { useEffect, useRef, useState, type ReactNode } from 'react';
import { View } from 'react-native';
import { ApiError } from '../api/client.ts';
import { Body, Button, Note } from '../ui/kit.tsx';
import type { createVeriProClient } from './client.ts';
import { TRADE_CATEGORIES, TRADE_LABEL } from './model.ts';

type Api = ReturnType<typeof createVeriProClient>;
export type TradeChoices = (props: { value: string; onChange: (value: string) => void; disabled: boolean }) => ReactNode;

export function TradePicker({ api, active = true, onSaved, choices }: {
  api: Api; active?: boolean; onSaved?: () => void; choices: TradeChoices;
}) {
  const [missing, setMissing] = useState(false);
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  const working = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const activeRef = useRef(active);
  activeRef.current = active;
  const saved = useRef(onSaved);
  saved.current = onSaved;
  const pending = useRef<string | undefined | null>(null);

  const cancel = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };

  async function run(trade?: string) {
    if (!alive.current || working.current) return;
    cancel();
    working.current = true;
    pending.current = trade;
    setBusy(true);
    try {
      if (trade) {
        let result: { tradeCategory: string | null };
        try {
          result = await api.saveTrade(trade);
        } catch (e) {
          if (e instanceof ApiError && (e.status === 401 || e.status === 403)) throw e;
          try {
            const latest = await api.getTrade();
            if (!latest.tradeCategory) throw e;
            result = latest;
          } catch (check) {
            throw check instanceof ApiError && (check.status === 401 || check.status === 403) ? check : e;
          }
        }
        if (!alive.current) return;
        if (!result.tradeCategory) throw new Error('trade unavailable');
        pending.current = null;
        setMissing(false);
        setError(null);
        saved.current?.();
      } else {
        const result = await api.getTrade();
        if (!alive.current) return;
        pending.current = null;
        setMissing(result.tradeCategory == null);
        setError(null);
      }
    } catch (e) {
      if (!alive.current) return;
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
        pending.current = null;
        setMissing(false);
        setError(null);
        return;
      }
      setError('Could not reach the VeriPro API.');
      if (activeRef.current) {
        timer.current = setTimeout(() => {
          timer.current = null;
          if (pending.current !== null) void run(pending.current);
        }, 5000);
      }
    } finally {
      working.current = false;
      if (alive.current) setBusy(false);
    }
  }

  const runRef = useRef(run);
  runRef.current = run;
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      if (timer.current) clearTimeout(timer.current);
      timer.current = null;
    };
  }, []);
  useEffect(() => {
    if (active) void runRef.current(pending.current ?? undefined);
    else if (timer.current) {
      clearTimeout(timer.current);
      timer.current = null;
    }
  }, [api, active]);

  if (!missing && !error) return null;
  return (
    <View style={{ gap: 12, paddingVertical: 8 }}>
      {missing ? (
        <>
          <Body>Trade</Body>
          {choices({
            value: selected,
            disabled: busy,
            onChange: (value) => {
              if (working.current) return;
              cancel();
              pending.current = null;
              setError(null);
              setSelected(value);
            },
          })}
        </>
      ) : null}
      {error ? <Note kind="warn">{error}</Note> : null}
      {missing ? (
        <Button label="Save changes" busy={busy}
          disabled={busy || !(TRADE_CATEGORIES as readonly string[]).includes(selected)}
          onPress={() => { void run(selected); }} />
      ) : error ? (
        <Button label="Refresh" kind="ghost" disabled={busy} onPress={() => { void run(pending.current ?? undefined); }} />
      ) : null}
    </View>
  );
}

export const tradeLabel = (value: string) => TRADE_LABEL[value] ?? value;
