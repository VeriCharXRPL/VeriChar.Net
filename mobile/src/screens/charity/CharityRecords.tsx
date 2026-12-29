import { useCallback, useEffect, useRef, useState } from 'react';
import { Share, StyleSheet, Text, View } from 'react-native';
import type { ApiClient } from '../../api/client.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { Body, Button, Note, Title, Workspace } from '../../ui/kit.tsx';
import { say } from '../../ui/copy.ts';
import { toggleReveal } from '../../ui/money.ts';
import { theme } from '../../ui/theme.ts';
import { CHARITY_RECORDS_NOTE, charityRecordsCsv, loadAllRecords, type CharityRecord } from '../../shared/recordsCsv.ts';

const day = (v: string | null) => (v ? v.slice(0, 10) : null);

/** Received gifts and deliveries for this charity, with a CSV for bookkeeping. */
export function CharityRecords({ api, onMenu }: { api: ApiClient; onMenu: () => void }) {
  const [rows, setRows] = useState<CharityRecord[] | null>(null);
  const [totals, setTotals] = useState<{ amountUsd: string | null; gifts: number; released?: unknown; releasedXrp?: unknown } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [preview, setPreview] = useState(false);
  const [limit, setLimit] = useState(30);
  const generation = useRef(0);

  const load = useCallback(async () => {
    const g = ++generation.current;
    setBusy(true); setError(null); setRows(null); setPreview(false);
    try {
      const all = await loadAllRecords<CharityRecord>((cursor) => api.charityRecords(cursor));
      if (g === generation.current) { setRows(all.records); setTotals(all.totals); setLimit(30); }
    } catch (e) {
      if (g === generation.current) setError(say(e));
    } finally {
      if (g === generation.current) setBusy(false);
    }
  }, [api]);

  useEffect(() => {
    void load();
    return () => { generation.current += 1; };
  }, [load]);

  const csv = rows && totals ? charityRecordsCsv(rows, totals) : '';
  const share = async () => {
    if (!csv) return;
    try {
      await Share.share({ title: 'verichar-charity-records.csv', message: csv });
    } catch {
      setError('Sharing did not finish. You can view the export below and select the text to copy it.');
      setPreview(true);
    }
  };

  return (
    <Workspace subtitle="Charity" onMenu={onMenu}>
      <Title>Received gifts & deliveries</Title>
      {error ? <Note kind="err">{error}</Note> : null}
      {busy ? <Body muted>Loading records…</Body> : null}
      {rows && totals ? (
        <>
          <View style={st.total}>
            <Text style={st.totalLabel}>Total received (once per need)</Text>
            <Text style={st.totalText}>{totals.amountUsd === null ? 'Dollar amount unavailable' : '$' + totals.amountUsd}</Text>
            <Body>{totals.gifts === 1 ? '1 gift' : totals.gifts + ' gifts'}{typeof totals.released === 'number' ? ' · ' + totals.released + ' released' : ''}</Body>
          </View>
          <Button label="Share CSV" disabled={!rows.length} onPress={() => { void share(); }} />
          <Button kind="ghost" label={preview ? 'Hide export' : 'View export to copy'} onPress={() => setPreview((p) => !p)} />
          {preview ? <Text selectable style={st.export}>{csv}</Text> : null}
          <Body muted>{CHARITY_RECORDS_NOTE}</Body>
          {!rows.length ? <Body muted>No gifts received yet.</Body> : null}
          {rows.slice(0, limit).map((r) => {
            const src = [{ amountUsd: r.amountUsd, totalXrp: r.amountXrp, currency: r.currency ?? null }];
            return (
              <View key={r.id} style={st.row}>
                <Text style={st.heading}>{r.need}{r.quantity ? ' × ' + r.quantity : ''}</Text>
                {r.vendor ? <Body muted>{r.vendor}</Body> : null}
                <AmountText sources={src} open={revealed === r.id} onToggle={() => setRevealed((o) => toggleReveal(o, r.id))} style={st.amount} />
                <AmountReveal sources={src} open={revealed === r.id} style={st.sub} />
                <Body muted>{'Received ' + (day(r.receivedAt) ?? 'date unavailable')}</Body>
                <Body muted>{'Delivered ' + (day(r.deliveredAt) ?? 'not yet') + ' · ' + (r.releasedAt ? 'Released ' + day(r.releasedAt) : r.returnedAt ? 'Returned ' + day(r.returnedAt) : 'Not released')}</Body>
              </View>
            );
          })}
          {rows.length > limit ? <Button kind="ghost" label="Show more" onPress={() => setLimit((n) => n + 30)} /> : null}
        </>
      ) : null}
      <Button kind="ghost" label="Refresh" disabled={busy} onPress={() => { void load(); }} />
    </Workspace>
  );
}

const st = StyleSheet.create({
  totalLabel: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  total: { backgroundColor: theme.panel2, borderRadius: theme.radius.field, padding: 14, gap: 4 },
  totalText: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 28, flexShrink: 1 },
  row: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 12, gap: 4, minWidth: 0 },
  heading: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, flexShrink: 1 },
  amount: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 17, paddingVertical: 10 },
  sub: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  export: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 14, lineHeight: 20, flexShrink: 1 },
});
