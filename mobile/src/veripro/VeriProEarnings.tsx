import { usePrivateScreen } from '../platform/privacyScreen.ts';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ScrollView, Share, StyleSheet, Text, View } from 'react-native';
import { AmountReveal, AmountText } from '../ui/Amount.tsx';
import { Body, Button, Note, Row, Title } from '../ui/kit.tsx';
import { toggleReveal } from '../ui/money.ts';
import { theme } from '../ui/theme.ts';
import {
  buildEarningsReport, centsToDecimal, currentTaxYear, EARNINGS_DISCLAIMER, earningsCsv, earningsFileName,
  earningsSummary, VERIPRO_USD_NOTE, type EarningsRecord,
} from '../shared/earningsExport.ts';
import type { VeriProClient, VeriProEarningsOrder } from './client.ts';

/** The job's stored dollar amount, counted once per job (same rule as the vendor earnings export). */
export { VERIPRO_USD_NOTE };

export function recordsFromVeriProOrders(orders: readonly VeriProEarningsOrder[]): EarningsRecord[] {
  return orders.map((o) => ({
    id: o.id,
    invoiceGroup: o.jobId,
    status: o.status,
    description: o.jobTitle || 'Job',
    customer: o.counterparty || '',
    quantity: null,
    invoiceUsd: o.amountUsd,
    settlementAmount: o.amountXrp,
    settlementCurrency: o.currency ?? null,
    completedAt: o.settledAt,
    paymentReference: o.settleTxHash,
  }));
}

/** Load every page of one tax year, or fail. A broken cursor never produces a partial report. */
export async function loadVeriProEarningsYear(api: VeriProClient, year: number): Promise<{ orders: VeriProEarningsOrder[]; undated: number }> {
  const orders: VeriProEarningsOrder[] = [];
  const ids = new Set<string>();
  const cursors = new Set<string>();
  let cursor: string | null = null;
  let undated = 0;
  let expected: number | null = null;
  for (;;) {
    const page = await api.earnings({ year, cursor, limit: 100 });
    if (page.taxYear !== year) throw new Error('invalid_completed_orders');
    for (const o of page.orders) if (!ids.has(o.id)) { ids.add(o.id); orders.push(o); }
    undated = Math.max(undated, page.undatedReleased ?? 0);
    if (expected !== null && expected !== page.totals.count) throw new Error('completed_orders_changed');
    expected = page.totals.count;
    if (!page.nextCursor) break;
    if (cursors.has(page.nextCursor)) throw new Error('invalid_completed_orders_cursor');
    cursors.add(page.nextCursor);
    cursor = page.nextCursor;
  }
  if (expected !== null && orders.filter((o) => o.status === 'released').length !== expected) throw new Error('completed_orders_changed');
  return { orders, undated };
}

export function VeriProEarnings({ api, signedIn, onSignIn }: { api: VeriProClient; signedIn: boolean; onSignIn: () => void }) {
  usePrivateScreen('veripro-earnings');
  const [records, setRecords] = useState<EarningsRecord[] | null>(null);
  const [latestYear] = useState(() => currentTaxYear());
  const [year, setYear] = useState<number>(() => currentTaxYear());
  const [undated, setUndated] = useState(0);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<'csv' | 'summary' | null>(null);
  const [limit, setLimit] = useState(30);
  const generation = useRef(0);
  const sharing = useRef(false);

  const load = useCallback(async () => {
    const g = ++generation.current;
    setBusy(true); setError(null); setRecords(null); setPreview(null);
    if (!signedIn) { setBusy(false); return; }
    try {
      const all = await loadVeriProEarningsYear(api, year);
      if (g === generation.current) { setRecords(recordsFromVeriProOrders(all.orders)); setUndated(all.undated); setLimit(30); }
    } catch {
      if (g === generation.current) setError('Earnings could not be loaded. Nothing was changed. Try again.');
    } finally {
      if (g === generation.current) setBusy(false);
    }
  }, [api, year, signedIn]);

  useEffect(() => {
    void load();
    return () => { generation.current += 1; };
  }, [load]);

  const report = records ? buildEarningsReport(records, { year, product: 'VeriPro' }) : null;
  const changeYear = (next: number) => {
    if (next < 2000 || next > latestYear || next === year) return;
    setRecords(null); setPreview(null); setRevealed(null); setError(null);
    setYear(next);
  };

  const share = async (kind: 'csv' | 'summary') => {
    if (!report || sharing.current) return;
    sharing.current = true;
    try {
      const title = kind === 'csv' ? earningsFileName(report) : 'VeriPro earnings summary';
      await Share.share({ title, message: kind === 'csv' ? earningsCsv(report) : earningsSummary(report) });
    } catch {
      setError('Sharing did not finish. You can view the export below and select the text to copy it.');
      setPreview(kind);
    } finally {
      sharing.current = false;
    }
  };

  return (
    <ScrollView contentContainerStyle={st.pad} keyboardShouldPersistTaps="handled">
      <Title>Earnings & past jobs</Title>
      {!signedIn ? (
        <>
          <Body muted>Sign in with your verified VeriPro account to see your paid jobs.</Body>
          <Button label="Sign in" onPress={onSignIn} />
        </>
      ) : null}
      {signedIn ? (
        <>
          <Body>{'Tax year ' + String(year)}</Body>
          <Row>
            <View style={st.year}><Button kind="ghost" label="Previous year" disabled={year <= 2000} onPress={() => changeYear(year - 1)} /></View>
            <View style={st.year}><Button kind="ghost" label="Next year" disabled={year >= latestYear} onPress={() => changeYear(year + 1)} /></View>
          </Row>
          <Body muted>Each year includes jobs paid in that calendar year (UTC).</Body>
          {undated > 0 && report ? <Note kind="warn">{String(undated) + (undated === 1 ? ' paid job has' : ' paid jobs have') + ' no payment date and ' + (undated === 1 ? 'is' : 'are') + ' not included in this yearly report.'}</Note> : null}
          {error ? <Note kind="err">{error}</Note> : null}
          {busy ? <Body muted>Loading paid jobs…</Body> : null}
          {report ? (
            <>
              <View style={st.total}>
                <Text style={st.totalLabel}>Total earned</Text>
                <Text style={st.totalText} accessibilityRole="text">{report.totalUsd}</Text>
                <Body>{report.completedCount === 1 ? '1 paid job' : report.completedCount + ' paid jobs'}</Body>
                {report.missingUsdCount ? <Note kind="warn">{report.missingUsdCount + (report.missingUsdCount === 1 ? ' job has' : ' jobs have') + ' no dollar amount and ' + (report.missingUsdCount === 1 ? 'is' : 'are') + ' not included in this total.'}</Note> : null}
              </View>
              <Button label="Share CSV" onPress={() => { void share('csv'); }} />
              <Button kind="ghost" label="Share summary" onPress={() => { void share('summary'); }} />
              <Button kind="ghost" label={preview ? 'Hide export' : 'View export to copy'} onPress={() => setPreview((p) => p ? null : 'csv')} />
              {preview ? (
                <View style={st.preview}>
                  <Body muted>Press and hold the text to select and copy it.</Body>
                  <Text selectable style={st.export}>{preview === 'csv' ? earningsCsv(report) : earningsSummary(report)}</Text>
                </View>
              ) : null}
              <Body muted>{EARNINGS_DISCLAIMER}</Body>
              <Body muted>{VERIPRO_USD_NOTE}</Body>
              {!report.rows.length ? <Body muted>No paid jobs for this period.</Body> : null}
              {[...report.rows].reverse().slice(0, limit).map((r) => {
                const src = [{
                  amountUsd: r.countedUsdCents === null ? null : centsToDecimal(r.countedUsdCents),
                  totalXrp: r.settlementAmount, currency: r.settlementCurrency,
                }];
                return (
                  <View key={r.id} style={st.row}>
                    <Text style={st.heading}>{r.description}</Text>
                    {r.customer ? <Body muted>{r.customer}</Body> : null}
                    {r.countedUsdCents !== null ? (
                      <>
                        <AmountText sources={src} open={revealed === r.id} onToggle={() => setRevealed((o) => toggleReveal(o, r.id))} style={st.amount} />
                        <AmountReveal sources={src} open={revealed === r.id} style={st.sub} />
                      </>
                    ) : <Body>{r.usdNote === 'Included with another payment for the same invoice' ? 'Included with another payment for the same job' : r.usdNote}</Body>}
                    <Body muted>{r.completedAt ? 'Paid ' + r.completedAt.slice(0, 10) + ' (UTC)' : 'Payment date unavailable'}</Body>
                  </View>
                );
              })}
              {report.rows.length > limit ? <Button kind="ghost" label="Show more jobs" onPress={() => setLimit((n) => n + 30)} /> : null}
            </>
          ) : null}
          <Button kind="ghost" label="Refresh" disabled={busy} onPress={() => { void load(); }} />
        </>
      ) : null}
    </ScrollView>
  );
}

const st = StyleSheet.create({
  pad: { padding: theme.space.side, gap: 10, paddingBottom: 28 },
  year: { flexGrow: 1, flexBasis: '28%', minWidth: 0 },
  totalLabel: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  total: { backgroundColor: theme.panel2, borderRadius: theme.radius.field, padding: 14, gap: 4 },
  totalText: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 28, flexShrink: 1 },
  row: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 12, gap: 4, minWidth: 0 },
  heading: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, flexShrink: 1 },
  amount: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 17, paddingVertical: 10 },
  sub: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  preview: { gap: 8 },
  export: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 14, lineHeight: 20, flexShrink: 1 },
});
