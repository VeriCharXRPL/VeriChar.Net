/**
 * Vendor completed orders and yearly earnings: plain USD totals, CSV, JSON, and printable PDF exports.
 * Preserves usePrivateScreen, race-safe generation checks, and reuses earningsExport.ts.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import { Share, StyleSheet, Text, View } from 'react-native';
import type { ApiClient } from '../../api/client.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { Body, Button, Note, Row, Title, Workspace } from '../../ui/kit.tsx';
import { say } from '../../ui/copy.ts';
import { toggleReveal } from '../../ui/money.ts';
import { theme } from '../../ui/theme.ts';
import { usePrivateScreen } from '../../platform/privacyScreen.ts';
import {
  buildEarningsReport, centsToDecimal, currentTaxYear, EARNINGS_DISCLAIMER, EARNINGS_USD_NOTE, earningsCsv, earningsFileName,
  earningsSummary, loadVendorEarningsYear, recordsFromCompletedOrders, type EarningsRecord,
} from '../../shared/earningsExport.ts';
import { buildVendorEarningsJson } from '../../shared/vendorJson.ts';
import { buildEarningsPrintHtml } from '../../shared/vendorPrint.ts';
import {
  printHtmlDocument,
  saveFileToDevice,
  savePrintablePdfToDevice,
} from '../../platform/exportFiles.ts';
import { VendorTabs, type VendorTabRoute } from './VendorTabs.tsx';

export function VendorEarnings({
  api,
  onMenu,
  onTab,
}: {
  api: ApiClient;
  onMenu: () => void;
  onTab?: (next: VendorTabRoute) => void;
}) {
  usePrivateScreen('vendor-earnings');
  const [records, setRecords] = useState<EarningsRecord[] | null>(null);
  const [vendorAddr, setVendorAddr] = useState<string | null>(null);
  const [latestYear] = useState(() => currentTaxYear());
  const [year, setYear] = useState<number>(() => currentTaxYear());
  const [undated, setUndated] = useState(0);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<'csv' | 'json' | 'summary' | null>(null);
  const [limit, setLimit] = useState(30);
  const generation = useRef(0);
  const sharing = useRef(false);

  const load = useCallback(async () => {
    const g = ++generation.current;
    setBusy(true); setError(null); setNotice(null); setRecords(null); setPreview(null);
    try {
      const sec = await api.getSession();
      if (sec.account.role !== 'vendor' || !sec.session.passcodeOk || !sec.session.secondFactorOk) {
        if (g === generation.current) setError('Sign in with your verified vendor account to see earnings.');
        return;
      }
      if (!sec.account.address) {
        if (g === generation.current) setError('Connect your signing account in Account & Security to see earnings here.');
        return;
      }
      setVendorAddr(sec.account.address);
      const all = await loadVendorEarningsYear((q) => api.vendorCompletedOrders(q), year);
      if (g === generation.current) { setRecords(recordsFromCompletedOrders(all.orders)); setUndated(all.undatedReleased); setLimit(30); }
    } catch (e) {
      if (g === generation.current) setError(say(e));
    } finally {
      if (g === generation.current) setBusy(false);
    }
  }, [api, year]);

  useEffect(() => {
    void load();
    return () => { generation.current += 1; };
  }, [load]);

  const report = records ? buildEarningsReport(records, { year, product: 'VeriChar' }) : null;
  const changeYear = (next: number) => {
    if (next < 2000 || next > latestYear || next === year) return;
    generation.current += 1;
    setRecords(null); setPreview(null); setRevealed(null); setError(null); setNotice(null);
    setYear(next);
  };

  const share = async (kind: 'csv' | 'json' | 'summary') => {
    if (!report || sharing.current) return;
    sharing.current = true;
    setError(null); setNotice(null);
    try {
      const title = kind === 'csv'
        ? earningsFileName(report)
        : kind === 'json'
          ? 'verichar-vendor-earnings-' + year + '.json'
          : 'VeriChar earnings ' + year;
      const message = kind === 'csv'
        ? earningsCsv(report)
        : kind === 'json'
          ? buildVendorEarningsJson(report)
          : earningsSummary(report);
      await Share.share({ title, message });
    } catch {
      setPreview(kind);
      setError('Sharing did not finish. You can view the export below and select the text to copy it.');
    } finally {
      sharing.current = false;
    }
  };

  const saveExport = async (kind: 'csv' | 'json' | 'pdf') => {
    if (!report) return;
    setError(null); setNotice(null);
    if (kind === 'pdf') {
      const filename = 'verichar-vendor-earnings-' + year + '.pdf';
      const res = await savePrintablePdfToDevice(filename, buildEarningsPrintHtml(report, vendorAddr));
      if (res.saved) setNotice('Saved ' + filename + '.');
      else if (!res.cancelled) setError(res.error || 'Could not save PDF.');
      return;
    }
    const filename = kind === 'csv' ? earningsFileName(report) : 'verichar-vendor-earnings-' + year + '.json';
    const mime = kind === 'csv' ? 'text/csv' : 'application/json';
    const content = kind === 'csv' ? earningsCsv(report) : buildVendorEarningsJson(report);
    const res = await saveFileToDevice(filename, content, mime);
    if (res.saved) setNotice('Saved ' + filename + '.');
    else if (!res.cancelled) setError(res.error || 'Could not save file.');
  };

  const printReport = async () => {
    if (!report) return;
    setError(null); setNotice(null);
    try {
      await printHtmlDocument(buildEarningsPrintHtml(report, vendorAddr));
    } catch {
      setError('Printing did not finish. You can save the PDF to Files instead.');
    }
  };

  return (
    <Workspace subtitle="Vendor" onMenu={onMenu}>
      <VendorTabs active="vendor-earnings" onSelect={onTab} />
      <Title>Completed orders &amp; earnings</Title>
      <Body muted>Paid orders for your VeriChar vendor account, in plain US dollars.</Body>
      <Row>
        <View style={st.year}><Button kind="ghost" label={String(year - 1)} disabled={busy || year <= 2000} onPress={() => changeYear(year - 1)} /></View>
        <View style={st.year}><Button label={String(year)} disabled={busy} onPress={() => { void load(); }} /></View>
        <View style={st.year}><Button kind="ghost" label={String(year + 1)} disabled={busy || year >= latestYear} onPress={() => changeYear(year + 1)} /></View>
      </Row>
      {error ? <Note kind="err">{error}</Note> : null}
      {notice ? <Note kind="ok">{notice}</Note> : null}
      {busy ? <Body muted>Loading completed orders…</Body> : null}
      {report ? (
        <>
          <View style={st.total}>
            <Text style={st.totalLabel}>Total earned</Text>
            <Text style={st.totalText} accessibilityRole="text">{report.totalUsd}</Text>
            <Body>{report.completedCount === 1 ? '1 completed order' : report.completedCount + ' completed orders'}</Body>
            {report.missingUsdCount ? <Note kind="warn">{report.missingUsdCount + (report.missingUsdCount === 1 ? ' order has' : ' orders have') + ' no dollar amount and ' + (report.missingUsdCount === 1 ? 'is' : 'are') + ' not included in this total.'}</Note> : null}
            {undated ? <Note kind="warn">{undated + (undated === 1 ? ' completed order has' : ' completed orders have') + ' no payment date and ' + (undated === 1 ? 'is' : 'are') + ' not included in this year.'}</Note> : null}
          </View>
          <Row>
            <View style={st.half}><Button label="Print / PDF" onPress={() => { void printReport(); }} /></View>
            <View style={st.half}><Button kind="ghost" label="Save PDF" onPress={() => { void saveExport('pdf'); }} /></View>
          </Row>
          <Row>
            <View style={st.half}><Button kind="ghost" label="Share CSV" onPress={() => { void share('csv'); }} /></View>
            <View style={st.half}><Button kind="ghost" label="Save CSV" onPress={() => { void saveExport('csv'); }} /></View>
          </Row>
          <Row>
            <View style={st.half}><Button kind="ghost" label="Share JSON" onPress={() => { void share('json'); }} /></View>
            <View style={st.half}><Button kind="ghost" label="Save JSON" onPress={() => { void saveExport('json'); }} /></View>
          </Row>
          <Button kind="ghost" label="Share summary" onPress={() => { void share('summary'); }} />
          <Button kind="ghost" label={preview ? 'Hide export' : 'View export to copy'} onPress={() => setPreview((p) => p ? null : 'csv')} />
          {preview ? (
            <View style={st.preview}>
              <Row>
                <View style={st.year}><Button kind={preview === 'csv' ? 'primary' : 'ghost'} label="CSV" onPress={() => setPreview('csv')} /></View>
                <View style={st.year}><Button kind={preview === 'json' ? 'primary' : 'ghost'} label="JSON" onPress={() => setPreview('json')} /></View>
                <View style={st.year}><Button kind={preview === 'summary' ? 'primary' : 'ghost'} label="Summary" onPress={() => setPreview('summary')} /></View>
              </Row>
              <Body muted>Press and hold the text to select and copy it.</Body>
              <Text selectable style={st.export}>
                {preview === 'csv' ? earningsCsv(report) : preview === 'json' ? buildVendorEarningsJson(report) : earningsSummary(report)}
              </Text>
            </View>
          ) : null}
          <Body muted>{EARNINGS_DISCLAIMER}</Body>
          <Body muted>{EARNINGS_USD_NOTE}</Body>
          {!report.rows.length ? <Body muted>No completed orders for this period.</Body> : null}
          {[...report.rows].reverse().slice(0, limit).map((r) => {
            const src = [{
              amountUsd: r.countedUsdCents !== null ? centsToDecimal(r.countedUsdCents) : null,
              totalXrp: r.settlementAmount, currency: r.settlementCurrency,
            }];
            return (
              <View key={r.id} style={st.row}>
                <Text style={st.heading}>{r.description}{r.quantity ? ' × ' + r.quantity : ''}</Text>
                {r.customer ? <Body muted>{r.customer}</Body> : null}
                {r.countedUsdCents !== null ? (
                  <>
                    <AmountText sources={src} open={revealed === r.id} onToggle={() => setRevealed((o) => toggleReveal(o, r.id))} style={st.amount} />
                    <AmountReveal sources={[r.countedUsdCents !== null ? src[0] : null]} open={revealed === r.id} style={st.sub} />
                  </>
                ) : <Body>{r.usdNote}</Body>}
                <Body muted>{r.completedAt ? 'Paid ' + r.completedAt.slice(0, 10) + ' (UTC)' : 'Payment date unavailable'}</Body>
              </View>
            );
          })}
          {report.rows.length > limit ? <Button kind="ghost" label="Show more orders" onPress={() => setLimit((n) => n + 30)} /> : null}
        </>
      ) : null}
      <Button kind="ghost" label="Refresh" disabled={busy} onPress={() => { void load(); }} />
    </Workspace>
  );
}

const st = StyleSheet.create({
  year: { flexGrow: 1, flexBasis: '28%', minWidth: 0 },
  totalLabel: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  half: { flex: 1, minWidth: 0 },
  total: { borderTopWidth: 1, borderBottomWidth: 1, borderColor: theme.line2, paddingVertical: 14, gap: 4 },
  totalText: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 28, flexShrink: 1 },
  row: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 12, gap: 4, minWidth: 0 },
  heading: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, flexShrink: 1 },
  amount: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 17, paddingVertical: 10 },
  sub: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  preview: { gap: 8 },
  export: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 14, lineHeight: 20, flexShrink: 1 },
});
