/**
 * Donor role in the companion app. Browse verified needs, connect a signing account once with Xaman,
 * give by signing an EscrowCreate from that signing account, and see gifts with their status.
 * No camera and no location. VeriChar never holds funds or keys. 0% platform fee.
 */
import { useCallback, useEffect, useState, useRef } from 'react';
import { Share, StyleSheet, Text, View } from 'react-native';
import type { ApiClient, DonorCheckoutQuote, DonorGiftRow, DonorNeed } from '../../api/client.ts';
import { ApiError } from '../../api/client.ts';
import Kit from '../../crypto/shared/releaseKit.js';
import { areaLabel } from '../../veripro/model.ts';

type ReleaseKitMaker = { createVerifiedReleaseKit(input: { need: Record<string, unknown>; keys: Record<string, unknown>; network: string; requirePostQuantum?: boolean }): Promise<{ condition: string; sealedEnvelope: unknown; oracleShares: unknown }> };
const ReleaseKit = Kit as unknown as ReleaseKitMaker;
import { recoveredLink, useSigner, useXamanRecovered } from '../../flows/signer.tsx';
import { codeOf, say } from '../../ui/copy.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { Body, Button, EmptyState, FilterTabs, Note, Title, Workspace } from '../../ui/kit.tsx';
import { toggleReveal } from '../../ui/money.ts';
import { theme } from '../../ui/theme.ts';
import { DONOR_RECORDS_NOTE, donorRecordsCsv, loadAllRecords, type DonorRecord } from '../../shared/recordsCsv.ts';

const STATUS: Record<string, string> = { funded: 'Locked for the vendor', released: 'Paid to the vendor', refunded: 'Returned to you' };

function message(e: unknown): string {
  const code = e instanceof ApiError ? e.code : '';
  if (codeOf(e) === 'xaman_busy') return say(e);
  if (code === 'screening_stale') return 'Giving is paused while screening is refreshed. Please try again later.';
  if (code === 'mainnet_closed' || code === 'network_not_allowed') return 'Giving is open on Testnet only right now.';
  if (code === 'step_up_required') return 'Confirm your passcode, then try again.';
  if (code === 'awaiting_pro_claim' || code === 'need_not_claimed') return 'Awaiting verified pro on VeriPro. Giving opens once a pro accepts this need.';
  if (code === 'wallet_link_required') return 'Connect your signing account once, then give.';
  if (code === 'need_already_funded') return 'This need is already given. Thank you.';
  if (code === 'release_keys_not_registered') return 'Giving is paused until this need’s vendor and charity have both registered their release keys.';
  return 'That did not go through. Please try again.';
}

export function DonorHome({ api, view, onMenu }: { api: ApiClient; view: 'needs' | 'gifts'; onMenu: () => void }) {
  const signer = useSigner();
  const [tab, setTab] = useState<'needs' | 'gifts'>(view);
  const [linked, setLinked] = useState<string | null>(null);
  const [hasPasskey, setHasPasskey] = useState(false);
  const [needs, setNeeds] = useState<DonorNeed[] | null>(null);
  const [gifts, setGifts] = useState<DonorGiftRow[] | null>(null);
  const [network, setNetwork] = useState<string>('testnet');
  const [pq, setPq] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [noteKind, setNoteKind] = useState<'ok' | 'warn' | 'err' | 'info'>('info');
  const [revealed, setRevealed] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [chosen, setChosen] = useState<DonorNeed | null>(null);
  const [quote, setQuote] = useState<DonorCheckoutQuote | null>(null);
  const [quoteBusy, setQuoteBusy] = useState(false);
  const [quoteErr, setQuoteErr] = useState<string | null>(null);
  const [exportText, setExportText] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState(false);

  useEffect(() => { setTab(view); }, [view]);

  useXamanRecovered(async (event) => {
    if (event.request.ctx.screen !== 'donor-needs') return false;
    if (event.request.kind === 'link') {
      if (!recoveredLink(event)) {
        setNote('Your signing account was not connected. You can try again.'); setNoteKind('warn');
        return true;
      }
      const address = await loadAccount();
      setNote(address ? 'Signing account connected.' : 'Connecting your signing account is not finished yet.');
      setNoteKind(address ? 'ok' : 'warn');
      return true;
    }
    if (event.request.kind === 'gift') {
      if (event.discarded) {
        const error = event.result as { code: string };
        setNote(message(new ApiError(400, error.code))); setNoteKind('err');
        return true;
      }
      const address = linked ?? await loadAccount();
      setNote('Your gift is locked.'); setNoteKind('ok');
      setChosen((current) => current && current.id === event.request.ctx.id ? null : current);
      await loadNeeds(); await loadGifts(address);
      return true;
    }
    return false;
  });

  const loadAccount = useCallback(async () => {
    const sec = await api.getSession();
    if (sec.account.role !== 'donor') { setNote('Sign in with a donor account to give.'); setNoteKind('warn'); return null; }
    const address = typeof sec.account.address === 'string' ? sec.account.address : null;
    setLinked(address);
    const view = sec as unknown as { vault?: { passkeys?: number }; webauthn?: { credentials?: unknown[] } };
    setHasPasskey(Boolean((sec as { passkeyRegistered?: boolean }).passkeyRegistered || (view.vault && (view.vault.passkeys || 0) > 0) || (view.webauthn && view.webauthn.credentials && view.webauthn.credentials.length > 0)));
    return address;
  }, [api]);

  const loadNeeds = useCallback(async () => {
    const out = await api.donorNeeds();
    setNetwork(out.network);
    setPq(Boolean(out.giving && out.giving.postQuantumRequired));
    setNeeds((out.needs || []).filter((n) => !n.funded));
  }, [api]);

  const loadGifts = useCallback(async (address: string | null) => {
    if (!address) { setGifts([]); return; }
    const out = await api.donorGifts(address);
    setGifts(out.gifts || []);
  }, [api]);

  useEffect(() => {
    void (async () => {
      try {
        const address = await loadAccount();
        await loadNeeds();
        if (tab === 'gifts') await loadGifts(address);
      } catch (e) { setNote(message(e)); setNoteKind('err'); }
    })();
  }, [loadAccount, loadNeeds, loadGifts, tab]);

  async function exportGifts() {
    if (!linked || exportBusy) return;
    setExportBusy(true);
    try {
      const all = await loadAllRecords<DonorRecord>((cursor) => api.donorGiftRecords(linked, cursor));
      const csv = donorRecordsCsv(all.records, all.totals);
      setExportText(csv);
      try { await Share.share({ title: 'verichar-donor-gifts.csv', message: csv }); } catch { /* the export stays visible to copy */ }
    } catch {
      setNote('The export could not be prepared. Please try again.'); setNoteKind('err');
    } finally {
      setExportBusy(false);
    }
  }

  async function linkWallet() {
    setBusy(true); setNote(null);
    try {
      const start = async () => {
        try {
          const r = await api.linkChallengeDiscover();
          return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
        } catch (e) {
          if (e instanceof ApiError && e.code === 'step_up_required') {
            const ok = await signer.confirmItsYou();
            if (!ok) throw e;
            const r = await api.linkChallengeDiscover();
            return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
          }
          throw e;
        }
      };
      const done = await signer.sign({ kind: 'link', purpose: 'Connect your signing account once. Nothing is sent and there is no fee.', ctx: { screen: 'donor-needs' }, start });
      if (done.state === 'done') {
        const address = await loadAccount();
        setNote(address ? 'Signing account connected.' : 'Connecting your signing account is not finished yet.');
        setNoteKind(address ? 'ok' : 'warn');
      } else if (done.state === 'deferred') {
        setNote(null);
      } else if (done.state !== 'cancelled') {
        setNote('Your signing account was not connected. You can try again.'); setNoteKind('warn');
      }
    } catch (e) { setNote(message(e)); setNoteKind('err'); }
    finally { setBusy(false); }
  }

  const quoteSeqRef = useRef(0);

  async function fetchQuote(need: DonorNeed): Promise<DonorCheckoutQuote | null> {
    const seq = ++quoteSeqRef.current;
    setQuoteBusy(true); setQuoteErr(null);
    try {
      const r = await api.quoteDonorNeed(need.id);
      if (quoteSeqRef.current !== seq) return null;
      setQuote(r.quote);
      return r.quote;
    } catch (e) {
      if (quoteSeqRef.current !== seq) return null;
      setQuote(null);
      setQuoteErr(message(e));
      return null;
    } finally {
      if (quoteSeqRef.current === seq) setQuoteBusy(false);
    }
  }

  useEffect(() => {
    if (!chosen || !quote || quote.needId !== chosen.id) return undefined;
    const ms = Math.max(5_000, Date.parse(quote.expiresAt) - Date.now() - 10_000);
    if (!Number.isFinite(ms)) return undefined;
    const t = setTimeout(() => { void fetchQuote(chosen); }, ms);
    return () => { clearTimeout(t); };
  }, [chosen?.id, quote?.quoteId]);

  function openCheckout(need: DonorNeed) {
    setChosen(need);
    setQuote(null);
    setQuoteErr(null);
    void fetchQuote(need);
  }

  async function give(need: DonorNeed) {
    if (!linked) { setNote('Connect your signing account once before you give.'); setNoteKind('warn'); return; }
    if (!hasPasskey) { setNote('Add a passkey once in Account & Security before you give.'); setNoteKind('warn'); return; }
    if (network !== 'testnet') { setNote('Giving is open on Testnet only right now.'); setNoteKind('warn'); return; }
    if (!need.vendor || !need.vendor.address) { setNote(message(new ApiError(409, 'need_not_claimed'))); setNoteKind('warn'); return; }
    const keys = need.releaseKeys || { vendor: null, charity: null };
    if (!keys.vendor || !keys.charity || need.givingPausedReason) { setNote(message(new ApiError(409, need.givingPausedReason || 'release_keys_not_registered'))); setNoteKind('warn'); return; }
    setBusy(true); setNote('Making your gift’s release lock on this phone…'); setNoteKind('warn');
    try {
      let activeQuote: DonorCheckoutQuote | null = (typeof quote !== 'undefined' && quote && quote.needId === need.id && Date.parse(quote.expiresAt) > Date.now() + 10_000) ? quote : null;
      if (!activeQuote && typeof api.quoteDonorNeed === 'function') {
        activeQuote = await fetchQuote(need);
        if (!activeQuote) { setNote((typeof quoteErr === 'string' && quoteErr) || 'Something went wrong. Try again.'); setNoteKind('err'); return; }
      }
      const targetDrops = activeQuote ? activeQuote.amountDrops : need.totalDrops;
      if (!targetDrops) { setNote('Something went wrong. Try again.'); setNoteKind('err'); return; }
      const attemptStart = async (q: DonorCheckoutQuote | null, drops: string) => {
        const kit = await ReleaseKit.createVerifiedReleaseKit({
          need: { id: need.id, vendorAddress: need.vendor!.address, destinationTag: need.destinationTag, totalDrops: drops },
          keys: { vendor: keys.vendor!, charity: keys.charity! },
          network: 'testnet',
          requirePostQuantum: pq,
        });
        const started = await api.startDonorGift(need.id, { condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, account: linked, ...(q ? { quote: q } : {}) });
        return { kit, started, drops };
      };
      let res;
      try {
        res = await attemptStart(activeQuote, String(targetDrops));
      } catch (e) {
        if (codeOf(e) !== 'quote_expired' || typeof api.quoteDonorNeed !== 'function') throw e;
        const fresh = await fetchQuote(need);
        if (!fresh) throw e;
        res = await attemptStart(fresh, fresh.amountDrops);
      }
      const { kit, started, drops } = res;
      const tx = started.unsignedTx || {};
      if (tx.TransactionType !== 'EscrowCreate' || tx.Condition !== kit.condition || tx.Destination !== need.vendor.address || tx.DestinationTag !== need.destinationTag || tx.Amount !== String(drops) || tx.Account !== linked) {
        setNote('The gift details did not match this need. Nothing was signed.'); setNoteKind('err'); return;
      }
      const done = await signer.sign({
        kind: 'gift',
        purpose: 'Sign this gift in Xaman. It is paid only to the vendor after delivery is confirmed.',
        ctx: { screen: 'donor-needs', id: need.id },
        start: async () => ({ requestId: started.gift.id, requestSecret: started.requestSecret ?? '', signUrl: started.xaman?.signUrl, expiresAt: started.gift.heldUntil }),
      });
      if (done.state === 'done') { setNote('Your gift is locked.'); setNoteKind('ok'); setChosen(null); await loadNeeds(); await loadGifts(linked); }
      else if (done.state === 'cancelled') { setNote('Signing was cancelled. Nothing was sent.'); setNoteKind('warn'); }
      else if (done.state === 'deferred') { setNote(null); }
      else if (done.state === 'busy' && done.code === 'xaman_busy') { setNote(say({ code: done.code })); setNoteKind('warn'); }
      else { setNote('The gift is not locked yet. You can check My gifts.'); setNoteKind('warn'); }
    } catch (e) { setNote(message(e)); setNoteKind('err'); }
    finally { setBusy(false); }
  }

  return (
    <Workspace home subtitle="Donor" onMenu={onMenu}>
      <FilterTabs tabs={[['needs', 'Needs'], ['gifts', 'My gifts']] as const} value={tab} onChange={(next) => { setTab(next); if (next === 'gifts') void loadGifts(linked); }} />
      {!linked ? (
        <View style={st.block}>
          <Body>Connect your signing account once with Xaman. You will not be asked for it again.</Body>
          <Button label="Connect signing account with Xaman" onPress={() => { void linkWallet(); }} disabled={busy} />
        </View>
      ) : <Note kind="ok">Your signing account is connected. Gifts are signed from it in Xaman.</Note>}
      {note ? <Note kind={noteKind}>{note}</Note> : null}

      {tab === 'needs' ? (
        <View style={st.block}>
          <Title>Verified needs</Title>
          {network !== 'testnet' ? <Note kind="warn">Giving is open on Testnet only right now.</Note> : null}
          {needs === null ? <Body muted>Loading…</Body> : null}
          {needs && needs.length === 0 ? <EmptyState>No open needs right now.</EmptyState> : null}
          {(needs || []).map((n) => (
            <View key={n.id} style={st.card}>
              <Text style={st.item}>{n.quantity} × {n.item}</Text>
              <Body muted>For {n.charity && n.charity.name ? n.charity.name : 'a verified charity'} · {n.vendor ? ('delivered by ' + n.vendor.name) : 'Awaiting verified pro'}</Body>
              {n.area ? <Body muted>{areaLabel(n.area)}</Body> : null}
              <AmountText sources={[n as unknown as Record<string, unknown>]} open={revealed === n.id} onToggle={() => setRevealed(toggleReveal(revealed, n.id))} style={st.amt} />
              <AmountReveal sources={[n as unknown as Record<string, unknown>]} open={revealed === n.id} style={st.reveal} />
              {chosen && chosen.id === n.id ? (
                <View style={st.block}>
                  {quoteBusy ? <Body muted>Loading…</Body> : null}
                  {quote && quote.needId === n.id ? <AmountReveal sources={[{ amountUsd: n.amountUsd, totalXrp: quote.amountXrp, currency: n.currency }]} open style={st.reveal} /> : null}
                  {quoteErr ? (
                    <>
                      <Note kind="err">{quoteErr}</Note>
                      <Button label="Try again" kind="ghost" onPress={() => { void fetchQuote(n); }} disabled={busy || quoteBusy} />
                    </>
                  ) : null}
                  <Body>Paid only to {n.vendor ? n.vendor.name : 'the accepted pro'}. VeriChar never holds your gift. 0% platform fee.</Body>
                  <Button label="Sign gift in Xaman" onPress={() => { void give(n); }} disabled={busy || quoteBusy || !linked || !quote || quote.needId !== n.id} />
                  <Button label="Back" kind="ghost" onPress={() => { setChosen(null); setQuote(null); setQuoteErr(null); }} />
                </View>
              ) : (
                <Button label="Give this" kind="ghost" onPress={() => openCheckout(n)} disabled={busy || Boolean(n.givingPausedReason)} />
              )}
            </View>
          ))}
        </View>
      ) : (
        <View style={st.block}>
          <Title>My gifts</Title>
          {!linked ? <Body muted>Connect your signing account to see your gifts.</Body> : null}
          {linked && gifts && gifts.length === 0 ? <EmptyState>No gifts from this account yet.</EmptyState> : null}
          {linked && gifts && gifts.length > 0 ? <Button kind="ghost" label="Share CSV of my gifts" disabled={exportBusy} onPress={() => { void exportGifts(); }} /> : null}
          {exportText ? (
            <View style={st.card}>
              <Body muted>{DONOR_RECORDS_NOTE}</Body>
              <Body muted>Press and hold the text to select and copy it.</Body>
              <Text selectable style={st.exportText}>{exportText}</Text>
            </View>
          ) : null}
          {(gifts || []).map((g, i) => {
            const id = 'gift-' + i;
            return (
              <View key={id} style={st.card}>
                <Text style={st.item}>{g.need.quantity} × {g.need.item}</Text>
                <Body muted>{STATUS[g.escrow.status] || g.escrow.status}</Body>
                <AmountText sources={[g.need]} open={revealed === id} onToggle={() => setRevealed(toggleReveal(revealed, id))} style={st.amt} />
                <AmountReveal sources={[g.need]} open={revealed === id} style={st.reveal} />
              </View>
            );
          })}
        </View>
      )}
    </Workspace>
  );
}

const st = StyleSheet.create({
  block: { gap: 12, marginTop: 4 },
  card: { gap: 8, paddingVertical: 18, borderBottomWidth: 1, borderColor: theme.line2 },
  item: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 18, lineHeight: 24 },
  amt: { color: theme.champ, fontFamily: theme.font.medium, fontSize: 22, lineHeight: 28, marginVertical: 4, fontVariant: ['tabular-nums'] },
  reveal: { color: theme.soft, fontFamily: theme.font.body, fontSize: 14 },
  exportText: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 14, lineHeight: 20, flexShrink: 1 },
});
