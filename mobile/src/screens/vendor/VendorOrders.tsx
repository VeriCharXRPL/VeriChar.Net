/**
 * V0 + V1: Vendor Overview & Orders (parity with web/vendor.html Overview & Deliveries tabs).
 *  - First-time Xaman payout account link (deferred link, M2: nothing is sent, no fee)
 *  - "Your numbers" analytics KPIs and plain-English summary (GET /v1/vendor/analytics)
 *  - "1. Find the order" by Need link or ID (GET /v1/deliveries/needs/:id), with:
 *      • Need details, stage, delivery code, refund-window notice
 *      • "2. Find the donor’s gift" (candidates lookup + manual link)
 *      • "Your release key" status & registration (from unlocked vault + Xaman sign)
 *      • Check payout status (POST /v1/deliveries/escrows/:id/check)
 *      • Download release package (.json) & release-kit backup (.json) — Share + Save to Files
 *      • Print / Save PDF order summary
 *  - Active orders list (Needs proof, Waiting, Confirmed, Done)
 */
import { useCallback, useEffect, useState } from 'react';
import { AppState, FlatList, Pressable, StyleSheet, Text, useWindowDimensions, View } from 'react-native';
import type {
  ApiClient,
  NeedGiftCandidate,
  RefusedGiftCandidate,
  VendorAnalytics,
  VendorGift,
  VendorNeedView,
} from '../../api/client.ts';
import { Body, Button, EmptyState, Field, FilterTabs, Note, Row, Title, Workspace, short } from '../../ui/kit.tsx';
import { theme } from '../../ui/theme.ts';
import { plain, say } from '../../ui/copy.ts';
import { AMOUNT_PENDING, amountView, settlement, toggleReveal } from '../../ui/money.ts';
import { dropsToDecimal } from '../../shared/earningsExport.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { findVendorFocus } from '../../notifications/notificationIntent.ts';
import { saveItem } from '../../storage/sessionStore.ts';
import { recoveredLink, useSigner, useXamanRecovered } from '../../flows/signer.tsx';
import { outcomeCopy } from '../../auth/xamanSession.ts';
import { linkAccount } from '../../flows/linkAccount.ts';
import { linkedAddress } from '../../auth/signInSteps.ts';
import { openVaultPayload, openVaultPublicReleaseKey } from '../../crypto/vault.ts';
import {
  buildReleaseKitBackupFilename,
  sanitizeExportFilename,
  buildReleasePackageFilename,
  extractNeedId,
} from '../../shared/vendorJson.ts';
import { buildOrderSummaryPrintHtml } from '../../shared/vendorPrint.ts';
import {
  printHtmlDocument,
  saveFileToDevice,
  savePrintablePdfToDevice,
  shareTextExport,
} from '../../platform/exportFiles.ts';
import { VendorTabs, type VendorTabRoute } from './VendorTabs.tsx';

type Tab = 'needs' | 'waiting' | 'confirmed' | 'done';
const TAB_OF: Record<string, Tab> = {
  waiting_for_delivery_proof: 'needs',
  waiting_for_charity_confirmation: 'waiting',
  waiting_for_charity_half: 'confirmed',
  ready: 'confirmed',
  released: 'done',
  refunded: 'done',
  disputed: 'done',
};
const STATE_COPY: Record<string, string> = {
  waiting_for_delivery_proof: 'Needs proof',
  waiting_for_charity_confirmation: 'Charity is checking',
  waiting_for_charity_half: 'Charity confirmed',
  ready: 'Ready for payment',
  released: 'Paid',
  refunded: 'Refunded to donor',
  disputed: 'Charity reported a problem',
};
const STAGE_LABEL: Record<string, string> = {
  awaiting_release_keys: 'Waiting for release keys',
  listed: 'Waiting for a gift',
  open: 'Open for giving',
  funded: 'Funded · Needs proof',
  proof_submitted: 'Charity is checking',
  delivered: 'Proof sent',
  confirmed: 'Charity confirmed',
  released: 'Paid',
  refunded: 'Refunded to donor',
  disputed: 'Charity reported a problem',
};

function fmtDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
}

const REFUSED_GIFT_COPY: Record<string, string> = {
  escrow_missing_destination_tag: 'That gift has no gift tag, so it cannot be matched to this need. The donor can wait for the refund window and give again with the right tag.',
  escrow_wrong_destination_tag: 'That gift carries a different gift tag, so it is not for this need.',
  escrow_memo_names_other_need: 'That gift’s note names a different need.',
  legacy_escrow_ambiguous: 'That gift was locked before needs had their own tags, and another need has the same vendor and amount, so it cannot be matched safely.',
};

function settlementText(amount: string | null | undefined, currency?: string | null): string {
  if (typeof amount !== 'string' || !/^\d+(\.\d{1,6})?$/.test(amount)) return '—';
  const revealed = settlement({ totalXrp: amount, currency });
  if (revealed) return revealed;
  const [whole, frac] = amount.split('.');
  return 'Settles as ' + BigInt(whole!).toLocaleString('en-US') + (frac ? '.' + frac : '');
}

function payoutAmount(analytics: VendorAnalytics, gifts: VendorGift[] | null): string {
  const paid = analytics.releasedPayouts;
  if (paid.totalUsd != null && Number(paid.totalUsd) > 0) {
    return '$' + Number(paid.totalUsd).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  if (paid.count === 0) return '—';
  const released = (gifts ?? []).filter((g) => g.release.state === 'released');
  if (released.length === paid.count) {
    let drops = 0n;
    let cents = 0;
    let complete = true;
    const invoices = new Set<string>();
    for (let i = 0; i < released.length; i++) {
      const g = released[i]!;
      if (!g.gift.amountDrops || !/^\d+$/.test(g.gift.amountDrops) || g.need?.amountUsd == null || !/^\d+(\.\d{1,2})?$/.test(g.need.amountUsd)) {
        complete = false;
        break;
      }
      drops += BigInt(g.gift.amountDrops);
      const invoice = g.need.id ?? g.gift.escrowId ?? String(i);
      if (!invoices.has(invoice)) {
        invoices.add(invoice);
        cents += Math.round(Number(g.need.amountUsd) * 100);
      }
    }
    if (complete && cents > 0 && drops.toString() === paid.totalDrops) return amountView({ totalUsd: cents / 100 }).text;
  }
  const currencies = new Set(released.map((g) => g.need?.currency).filter((c): c is string => !!c));
  return settlementText(paid.totalXrp, currencies.size === 1 ? [...currencies][0] : null);
}

export function VendorOrders({
  api,
  onProof,
  onMenu,
  onTab,
  focusId = null,
  onFocusHandled,
}: {
  api: ApiClient;
  onProof: (g: VendorGift, address: string) => void;
  onMenu?: () => void;
  onTab?: (next: VendorTabRoute) => void;
  focusId?: string | null;
  onFocusHandled?: () => void;
}) {
  const { height } = useWindowDimensions();
  const [address, setAddress] = useState<string | null>(null);
  const [gifts, setGifts] = useState<VendorGift[] | null>(null);
  const [analytics, setAnalytics] = useState<VendorAnalytics | null>(null);
  const [tab, setTab] = useState<Tab>('needs');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [revealed, setRevealed] = useState<string | null>(null);

  // "1. Find the order" state
  const [needInput, setNeedInput] = useState('');
  const [needView, setNeedView] = useState<VendorNeedView | null>(null);
  const [needBusy, setNeedBusy] = useState(false);
  const [needMsg, setNeedMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [candidates, setCandidates] = useState<NeedGiftCandidate[] | null>(null);
  const [refusedGifts, setRefusedGifts] = useState<RefusedGiftCandidate[]>([]);
  const [manualOwner, setManualOwner] = useState('');
  const [manualSeq, setManualSeq] = useState('');
  const [showManualLink, setShowManualLink] = useState(false);
  const [releaseKeyInfo, setReleaseKeyInfo] = useState<{ vendor: boolean; charity: boolean } | null>(null);

  const signer = useSigner();
  const refreshLink = useCallback(() => {
    void api.getSession().then(async (s) => {
      const linked = linkedAddress(s);
      if (linked) { setAddress(linked); await saveItem('vc.vendorAddress', linked); return; }
    }).catch((e) => setErr(say(e)));
  }, [api]);

  useEffect(() => { refreshLink(); }, [refreshLink]);
  useEffect(() => {
    if (address) return undefined;
    const t = setInterval(() => { refreshLink(); }, 2500);
    return () => clearInterval(t);
  }, [address, refreshLink]);
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => { if (state === 'active') refreshLink(); });
    return () => sub.remove();
  }, [refreshLink]);

  const link = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await linkAccount(api, signer, null, { screen: 'vendor-orders' });
      if (r.state === 'linked') { await saveItem('vc.vendorAddress', r.address); setAddress(r.address); }
      else if (r.state === 'deferred') setErr(null);
      else setErr(r.state === 'cancelled' ? 'Linking cancelled. You can try again.' : plain(r.code));
    } finally { setBusy(false); }
  };

  useXamanRecovered(async (event) => {
    if (event.request.kind === 'key' && event.request.ctx.screen === 'vendor-orders') {
      if (event.request.ctx.id) await findOrder(event.request.ctx.id);
      if (event.discarded === 'rejected') setNeedMsg({ kind: 'warn', text: outcomeCopy({ state: 'rejected', code: event.reason ?? 'signature_declined' }) });
      else if (event.discarded === 'expired') setNeedMsg({ kind: 'warn', text: outcomeCopy({ state: 'expired', code: event.reason ?? 'signature_expired' }) });
      else if (event.discarded) setNeedMsg({ kind: 'warn', text: outcomeCopy({ state: 'error', code: event.reason ?? 'network' }) });
      else setNeedMsg({ kind: 'ok', text: 'Release key registered for this order.' });
      return true;
    }
    if (event.request.kind !== 'link' || event.request.ctx.screen !== 'vendor-orders') return false;
    const recovered = recoveredLink(event);
    if (recovered) {
      await saveItem('vc.vendorAddress', recovered);
      setAddress(recovered);
      setErr(null);
    } else {
      const error = event.discarded ? event.result as { code: string } : null;
      setErr(plain(error?.code ?? ((event.result as { alreadyUsed?: boolean } | null)?.alreadyUsed ? 'challenge_expired' : 'network')));
    }
    return true;
  });

  const load = useCallback(async () => {
    if (!address) return;
    try {
      const [q, ana] = await Promise.all([
        api.releaseQueue(address),
        api.vendorAnalytics().catch(() => null),
      ]);
      setGifts(q.gifts);
      if (ana?.analytics) setAnalytics(ana.analytics);
      setErr(null);
    } catch (e) { setErr(say(e)); }
  }, [api, address]);

  useEffect(() => {
    if (!focusId || !gifts || !address) return;
    onFocusHandled?.();
    const f = findVendorFocus(gifts, focusId);
    if (!f) return;
    setTab(TAB_OF[f.item.release.state] ?? 'done');
    if (f.open) onProof(f.item, address);
  }, [focusId, gifts, address]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    void load();
    if (!address) return undefined;
    const t = setInterval(() => { void load(); }, 30_000);
    return () => clearInterval(t);
  }, [load, address]);

  const findOrder = async (raw = needInput) => {
    const id = extractNeedId(raw);
    if (!id) {
      setNeedMsg({ kind: 'err', text: 'Paste a valid need link or ID.' });
      return;
    }
    setNeedBusy(true);
    setNeedMsg(null);
    setCandidates(null);
    setRefusedGifts([]);
    try {
      const [view, keys] = await Promise.all([
        api.getVendorNeed(id),
        api.getReleaseKeys(id).catch(() => null),
      ]);
      setNeedView(view);
      setReleaseKeyInfo(keys ? { vendor: Boolean(keys.vendor), charity: Boolean(keys.charity) } : null);
    } catch (e) {
      setNeedView(null);
      setReleaseKeyInfo(null);
      setNeedMsg({ kind: 'err', text: say(e) });
    } finally {
      setNeedBusy(false);
    }
  };

  const findGiftCandidates = async () => {
    if (!needView) return;
    setNeedBusy(true);
    setNeedMsg(null);
    try {
      const r = await api.getNeedCandidates(needView.need.id);
      const list = Array.isArray(r.candidates) ? r.candidates : [];
      const refused = Array.isArray(r.refused) ? r.refused : [];
      setCandidates(list);
      setRefusedGifts(refused);
      if (!list.length && !refused.length) setNeedMsg({ kind: 'info', text: 'No unlinked gifts found yet.' });
      else setNeedMsg(null);
    } catch (e) {
      setNeedMsg({ kind: 'err', text: say(e) });
    } finally {
      setNeedBusy(false);
    }
  };

  const linkGift = async (owner: string, sequence: number) => {
    if (!needView) return;
    setNeedBusy(true);
    setNeedMsg(null);
    try {
      await api.linkNeedGift(needView.need.id, { owner: owner.trim(), sequence });
      setNeedMsg({ kind: 'ok', text: 'Gift linked to this order.' });
      setShowManualLink(false);
      await Promise.all([findOrder(needView.need.id), load()]);
    } catch (e) {
      setNeedMsg({ kind: 'err', text: say(e) });
    } finally {
      setNeedBusy(false);
    }
  };

  const checkPayoutStatus = async (escrowId: string) => {
    setNeedBusy(true);
    setNeedMsg(null);
    try {
      const r = await api.checkEscrow(escrowId);
      const status = r.escrow?.status;
      const payout = status === 'released' ? 'Paid to you.' : status === 'refunded' ? 'Returned to the donor.' : 'Status checked. Still waiting for release.';
      setNeedMsg({ kind: 'ok', text: payout });
      await Promise.all([needView ? findOrder(needView.need.id) : Promise.resolve(), load()]);
      setNeedMsg({ kind: 'ok', text: payout });
    } catch (e) {
      setNeedMsg({ kind: 'err', text: say(e) });
    } finally {
      setNeedBusy(false);
    }
  };

  const startReleaseKeyRegistration = async () => {
    if (!needView) return;
    const pub = openVaultPayload() ? openVaultPublicReleaseKey() : null;
    if (!pub) {
      setNeedMsg({ kind: 'warn', text: 'Unlock your key vault in Account & security first, then return here to register your release key.' });
      return;
    }
    const id = needView.need.id;
    setNeedBusy(true);
    setNeedMsg(null);
    try {
      let alreadyRegistered = false;
      const t = await signer.sign({
        kind: 'key',
        purpose: 'Confirm in Xaman.',
        ctx: { screen: 'vendor-orders', id },
        start: async () => {
          const r = await api.registerVendorReleaseKey(id, {
            role: 'vendor',
            publicKeyJwk: pub.publicKeyJwk,
            mlKemPublicKey: pub.mlKemPublicKey,
            keyProtection: 'zk_vault',
            via: 'xaman',
          });
          alreadyRegistered = r.alreadyRegistered === true;
          return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
        },
      });
      if (alreadyRegistered || t.state === 'done') {
        await findOrder(id);
        setNeedMsg({ kind: 'ok', text: alreadyRegistered ? 'Already registered' : 'Release key registered for this order.' });
      } else if (t.state === 'deferred') {
        setNeedMsg(null);
      } else if (t.state === 'cancelled') {
        setNeedMsg({ kind: 'warn', text: outcomeCopy({ state: 'rejected', code: 'signature_declined' }) });
      } else {
        setNeedMsg({ kind: 'warn', text: outcomeCopy(t) });
      }
    } catch (e) {
      setNeedMsg({ kind: 'err', text: say(e) });
    } finally {
      setNeedBusy(false);
    }
  };

  const exportReleasePackage = async (save: boolean) => {
    const gift = needView?.gifts[0];
    if (!gift?.proof?.releasePackage) return;
    const filename = buildReleasePackageFilename(gift.escrow.owner, gift.escrow.sequence);
    const json = JSON.stringify(gift.proof.releasePackage, null, 2) + '\n';
    if (save) {
      const res = await saveFileToDevice(filename, json, 'application/json');
      if (res.saved) setNeedMsg({ kind: 'ok', text: 'Saved ' + filename + '.' });
      else if (!res.cancelled) setNeedMsg({ kind: 'err', text: res.error || 'Could not save file.' });
    } else {
      try { await shareTextExport(filename, json); }
      catch { setNeedMsg({ kind: 'err', text: 'Sharing did not finish.' }); }
    }
  };

  const exportReleaseKitBackup = async (save: boolean) => {
    const cond = needView?.gifts[0]?.escrow.condition;
    if (!cond) return;
    setNeedBusy(true);
    setNeedMsg(null);
    try {
      const backup = await api.getReleaseKitBackup(cond);
      const filename = buildReleaseKitBackupFilename(cond);
      const json = JSON.stringify(backup, null, 2) + '\n';
      if (save) {
        const res = await saveFileToDevice(filename, json, 'application/json');
        if (res.saved) setNeedMsg({ kind: 'ok', text: 'Saved ' + filename + '.' });
        else if (!res.cancelled) setNeedMsg({ kind: 'err', text: res.error || 'Could not save file.' });
      } else {
        await shareTextExport(filename, json);
      }
    } catch (e) {
      setNeedMsg({ kind: 'err', text: say(e) });
    } finally {
      setNeedBusy(false);
    }
  };

  const printNeedSummary = async (savePdf: boolean) => {
    if (!needView) return;
    const g = needView.gifts[0];
    const usd = needView.need.amountUsd && Number(needView.need.amountUsd) > 0
      ? '$' + Number(needView.need.amountUsd).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })
      : 'Amount on order';
    const html = buildOrderSummaryPrintHtml({
      needId: needView.need.id,
      item: needView.need.item,
      quantity: needView.need.quantity,
      amountLabel: usd,
      charityName: needView.charity?.name || 'Verified charity',
      vendorName: needView.need.vendor.name,
      stage: STAGE_LABEL[needView.stage] || needView.stage,
      destinationTag: g?.escrow.destinationTag ?? needView.need.destinationTag,
      visualCode: g?.escrow.visualCode ?? null,
      refundWindowOpensAt: g?.escrow.refundWindowOpensAt ? fmtDate(g.escrow.refundWindowOpensAt) : null,
    });
    if (savePdf) {
      const filename = sanitizeExportFilename('verichar-order-' + needView.need.id.slice(0, 8).toLowerCase() + '.pdf');
      const res = await savePrintablePdfToDevice(filename, html);
      if (res.saved) setNeedMsg({ kind: 'ok', text: 'Saved ' + filename + '.' });
      else if (!res.cancelled) setNeedMsg({ kind: 'err', text: res.error || 'Could not save PDF.' });
    } else {
      try { await printHtmlDocument(html); }
      catch { setNeedMsg({ kind: 'err', text: 'Printing did not finish.' }); }
    }
  };

  if (!address) {
    return (
      <Workspace home subtitle="Vendor" onMenu={onMenu}>
        <Title>Set up payments</Title>
        <Body>Add your payment details once, then confirm in Xaman. After this, your VeriChar account remembers them. Nothing is sent and there is no fee.</Body>
        <Button label="Confirm in Xaman" busy={busy} onPress={() => { void link(); }} />
        {err ? <Note kind="err">{err}</Note> : null}
      </Workspace>
    );
  }

  const shown = (gifts ?? []).filter((g) => (TAB_OF[g.release.state] ?? 'done') === tab);
  const openedGift = needView?.gifts[0] ?? null;
  const startTooClose = Boolean(
    openedGift
    && openedGift.escrow.status === 'funded'
    && !(openedGift.proof && ['pending', 'confirmed', 'disputed'].includes(openedGift.proof.status))
    && Date.parse(openedGift.escrow.refundWindowOpensAt) - Date.now() <= 15 * 60 * 1000,
  );

  return (
    <Workspace home subtitle="Vendor" onMenu={onMenu}>
      <VendorTabs active="vendor-orders" onSelect={onTab} />
      <Title>Delivered an order? Send your proof.</Title>

      {analytics ? (
        <View style={st.section}>
          <Text style={st.sectionTitle}>Your numbers</Text>
          <View style={st.kpiGrid}>
            <View style={st.kpiCell}><Text style={st.kpiLabel}>Active jobs</Text><Text style={st.kpiVal}>{analytics.awaitingDelivery + analytics.pendingConfirmations}</Text><Text style={st.sub}>{analytics.awaitingDelivery} to deliver · {analytics.pendingConfirmations} with the charity</Text></View>
            <View style={st.kpiCell}><Text style={st.kpiLabel}>Delivered</Text><Text style={st.kpiVal}>{analytics.totalDeliveries}</Text></View>
            <View style={st.kpiCell}><Text style={st.kpiLabel}>Paid to you</Text><Text style={st.kpiVal}>{payoutAmount(analytics, gifts)}</Text><Text style={st.sub}>{analytics.releasedPayouts.count} {analytics.releasedPayouts.count === 1 ? 'payout' : 'payouts'} released</Text></View>
            <View style={st.kpiCell}><Text style={st.kpiLabel}>Avg payout</Text><Text style={st.kpiVal}>{analytics.averageReleaseTime.label}</Text></View>
          </View>
          <Body muted>Waiting for the charity: {analytics.pendingConfirmations} · Problems reported: {analytics.disputed} · Returned to donors: {analytics.refundedToDonors}</Body>
          <Body muted>{analytics.feeNote}</Body>
        </View>
      ) : null}

      <View style={st.section}>
        <Text style={st.sectionTitle}>Orders</Text>
        <FilterTabs tabs={[['needs', 'Needs proof'], ['waiting', 'Waiting'], ['confirmed', 'Confirmed'], ['done', 'Done']] as const} value={tab} onChange={setTab} />
        {err ? <Note kind="err">{err}</Note> : null}
        <FlatList
          style={{ maxHeight: Math.max(260, height - 300) }} data={shown} keyExtractor={(g, i) => (g.gift.escrowId ?? '') + i}
          onRefresh={() => { void load(); }} refreshing={false}
          ListEmptyComponent={gifts ? <EmptyState>No orders here yet.</EmptyState> : <Body muted>Loading…</Body>}
          renderItem={({ item, index }) => {
            const key = (item.gift.escrowId ?? '') + index;
            const src = [item.need as Record<string, unknown> | null | undefined];
            return (
              <Pressable
                accessibilityRole="button"
                style={st.row}
                onPress={() => {
                  if (item.release.state === 'waiting_for_delivery_proof') onProof(item, address);
                  else if (item.gift.needId) { setNeedInput(item.gift.needId); void findOrder(item.gift.needId); }
                }}
              >
                <Text style={st.main}><AmountText sources={src} open={revealed === key} onToggle={() => setRevealed((o) => toggleReveal(o, key))} /> · {STATE_COPY[item.release.state] ?? 'In progress'}</Text>
                <AmountReveal sources={src} open={revealed === key} style={st.reveal} />
                <Text style={st.sub}>{item.release.state === 'ready' ? 'Charity confirmed. Tap for release package & details.' : item.release.state === 'waiting_for_delivery_proof' ? 'Tap to add proof' : 'Tap to view order details'}</Text>
              </Pressable>
            );
          }}
        />
      </View>

      <View style={st.section}>
        <Text style={st.sectionTitle}>1. Find the order</Text>
        <Field
          label="Need link or ID"
          value={needInput}
          onChangeText={setNeedInput}
          autoCapitalize="none"
          autoCorrect={false}
          placeholder="Paste the link or ID"
        />
        <Button label="Find" busy={needBusy} onPress={() => { void findOrder(); }} />
        {needMsg ? <Note kind={needMsg.kind}>{needMsg.text}</Note> : null}

        {needView ? (
          <View style={st.detailBlock}>
            <Text style={st.stage}>{STAGE_LABEL[needView.stage] || needView.stage}</Text>
            <Text style={st.itemTitle}>{needView.need.quantity.toLocaleString('en-US')} × {needView.need.item}</Text>
            <Body muted>For {needView.charity?.name || 'a verified charity'} · paid only to {needView.need.vendor.name} · gift tag {needView.need.destinationTag}</Body>

            {openedGift ? (
              <>
                <Body muted>
                  {openedGift.escrow.status === 'released'
                    ? 'Paid to you.'
                    : openedGift.escrow.status === 'refunded'
                      ? 'Returned to the donor.'
                      : 'Refund window opens ' + fmtDate(openedGift.escrow.refundWindowOpensAt)}
                </Body>
                {openedGift.escrow.visualCode ? (
                  <Body>Delivery code: <Text style={st.mono} selectable>{openedGift.escrow.visualCode}</Text> (write on label or show in live photo)</Body>
                ) : null}
                {startTooClose ? (
                  <Note kind="warn">The refund window opens in 15 minutes or less, so a new delivery cannot start. If this gift was already delivered, the charity can still confirm it and it can still be paid out until the refund window opens.</Note>
                ) : null}
                {openedGift.escrow.status === 'funded' && !openedGift.proof && !startTooClose ? (
                  <Button
                    label="3. Add your proof"
                    onPress={() => onProof({
                      gift: { escrowId: openedGift.escrow.id, needId: needView.need.id },
                      release: { state: 'waiting_for_delivery_proof' },
                      need: { id: needView.need.id, amountUsd: needView.need.amountUsd, totalXrp: needView.need.totalXrp },
                    }, address)}
                  />
                ) : null}
                {openedGift.proof?.status === 'confirmed' && openedGift.proof.releasePackage && openedGift.escrow.status === 'funded' ? (
                  <>
                    <Note kind="ok">The charity confirmed delivery. The payout to you is prepared.</Note>
                    <Row>
                      <View style={st.half}><Button kind="ghost" label="Share release JSON" onPress={() => { void exportReleasePackage(false); }} /></View>
                      <View style={st.half}><Button kind="ghost" label="Save release JSON" onPress={() => { void exportReleasePackage(true); }} /></View>
                    </Row>
                    {openedGift.escrow.condition ? (
                      <Row>
                        <View style={st.half}><Button kind="ghost" label="Share kit backup" onPress={() => { void exportReleaseKitBackup(false); }} /></View>
                        <View style={st.half}><Button kind="ghost" label="Save kit backup" onPress={() => { void exportReleaseKitBackup(true); }} /></View>
                      </Row>
                    ) : null}
                  </>
                ) : null}
                {openedGift.escrow.status === 'funded' ? (
                  <Button kind="ghost" label="Check payout status" busy={needBusy} onPress={() => { void checkPayoutStatus(openedGift.escrow.id); }} />
                ) : null}
              </>
            ) : (
              <View style={st.subBlock}>
                <Text style={st.subhead}>2. Find the donor’s gift</Text>
                <Body muted>Find the donor’s funded gift for this order so you can send proof for it.</Body>
                <Button kind="ghost" label="Look for gifts" busy={needBusy} onPress={() => { void findGiftCandidates(); }} />
                {candidates?.map((c, idx) => {
                  const amount = c.amountDrops != null ? dropsToDecimal(c.amountDrops) : (c.amountXrp ?? null);
                  const sameAmount = amount !== null && Number(amount) === Number(needView.need.totalXrp);
                  const src = [sameAmount ? { amountUsd: needView.need.amountUsd, totalXrp: amount, currency: needView.need.currency } : { amountUsd: c.amountUsd, totalXrp: amount, currency: needView.need.currency }];
                  const key = 'candidate-' + c.owner + '-' + c.sequence;
                  return (
                    <View key={idx} style={st.candRow}>
                      <Body muted>
                        {amountView(...src).text !== AMOUNT_PENDING
                          ? <AmountText sources={src} open={revealed === key} onToggle={() => setRevealed((o) => toggleReveal(o, key))} />
                          : settlementText(amount, needView.need.currency)}
                        {' · '}{short(c.owner)} · #{c.sequence}
                      </Body>
                      <AmountReveal sources={src} open={revealed === key} style={st.reveal} />
                      {c.matchMethod === 'legacy_pre_tag'
                        ? <Body muted>locked before gift tags (no tag)</Body>
                        : (c.matchMethod === 'destination_tag' || c.destinationTag != null) && c.destinationTag != null
                          ? <Body muted>gift tag {c.destinationTag}</Body>
                          : null}
                      {c.refundWindowOpensAt ? <Body muted>{'Refund window opens ' + fmtDate(c.refundWindowOpensAt)}</Body> : null}
                      <Button kind="ghost" label="Use this gift" onPress={() => { void linkGift(c.owner, c.sequence); }} />
                    </View>
                  );
                })}
                {refusedGifts.length > 0 ? (
                  <View style={st.candRow}>
                    <Body muted>Gifts for this amount that cannot be used for this need:</Body>
                    {refusedGifts.map((x, idx) => (
                      <Body key={x.owner + '-' + x.sequence + '-' + idx} muted>From {short(x.owner)}: {REFUSED_GIFT_COPY[x.reason] ?? plain(x.reason)}</Body>
                    ))}
                  </View>
                ) : null}
                <Button kind="ghost" label={showManualLink ? 'Hide gift details form' : 'I have the gift details'} onPress={() => setShowManualLink((v) => !v)} />
                {showManualLink ? (
                  <>
                    <Field label="Donor account" value={manualOwner} onChangeText={setManualOwner} autoCapitalize="none" autoCorrect={false} placeholder="r…" />
                    <Field label="Gift sequence number" value={manualSeq} onChangeText={setManualSeq} keyboardType="number-pad" placeholder="12345" />
                    <Button
                      label="Use this gift"
                      busy={needBusy}
                      onPress={() => {
                        const seq = Number(manualSeq.trim());
                        if (!manualOwner.trim() || !Number.isInteger(seq) || seq <= 0) {
                          setNeedMsg({ kind: 'err', text: 'Enter the donor account and sequence number.' });
                          return;
                        }
                        void linkGift(manualOwner, seq);
                      }}
                    />
                  </>
                ) : null}
              </View>
            )}

            {releaseKeyInfo ? (
              <View style={st.subBlock}>
                <Text style={st.subhead}>Your release key</Text>
                <Body muted>
                  {releaseKeyInfo.vendor ? 'Your release key is registered for this order.' : 'Not registered yet. Donors can give to this order only after you and the charity each register a release key.'}
                  {releaseKeyInfo.charity ? ' Charity key is registered.' : ' Waiting for charity key.'}
                </Body>
                {!releaseKeyInfo.vendor ? (
                  <Button kind="ghost" label="Register release key" busy={needBusy} onPress={() => { void startReleaseKeyRegistration(); }} />
                ) : null}
              </View>
            ) : null}

            <Row>
              <View style={st.half}><Button kind="ghost" label="Print order" onPress={() => { void printNeedSummary(false); }} /></View>
              <View style={st.half}><Button kind="ghost" label="Save order PDF" onPress={() => { void printNeedSummary(true); }} /></View>
            </Row>
          </View>
        ) : null}
      </View>
    </Workspace>
  );
}

const st = StyleSheet.create({
  section: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 14, gap: 10 },
  sectionTitle: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 18 },
  kpiGrid: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 },
  kpiCell: { flexBasis: '44%', flexGrow: 1, minWidth: 0, borderTopWidth: 1, borderColor: theme.line, paddingTop: 8 },
  kpiLabel: { color: theme.muted, fontFamily: theme.font.medium, fontSize: 12.5 },
  kpiVal: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 20, marginTop: 2 },
  row: { minHeight: 72, paddingVertical: 16, gap: 4, borderBottomWidth: 1, borderColor: theme.line2, justifyContent: 'center' },
  main: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, lineHeight: 23 },
  sub: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14, lineHeight: 20 },
  reveal: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  detailBlock: { borderTopWidth: 1, borderColor: theme.line, paddingTop: 12, gap: 8 },
  subBlock: { borderTopWidth: 1, borderColor: theme.line, paddingTop: 10, gap: 8 },
  stage: { color: theme.champ, fontFamily: theme.font.semibold, fontSize: 12.5, textTransform: 'uppercase', letterSpacing: 0.8 },
  itemTitle: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 18 },
  subhead: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 15 },
  mono: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 13 },
  candRow: { borderTopWidth: 1, borderColor: theme.line, paddingTop: 8, gap: 6 },
  half: { flex: 1, minWidth: 0 },
});
