/**
 * V0 + V1: the vendor's payout account and their orders, after VeriChar sign-in (email / phone, passcode, 2-step).
 * The payout account is the one linked to the VeriChar account; the first time, it is linked here with one Xaman
 * signature (deferred link, M2: nothing is sent, no fee). Proof itself is still authorised by the vendor's own
 * Xaman signature (UI spec 2.1).
 */
import { useCallback, useEffect, useState } from 'react';
import { AppState, FlatList, Pressable, StyleSheet, Text, View } from 'react-native';
import type { ApiClient, VendorGift } from '../../api/client.ts';
import { Body, Button, Field, Note, Row, Title, Workspace } from '../../ui/kit.tsx';
import { theme } from '../../ui/theme.ts';
import { say } from '../../ui/copy.ts';
import { toggleReveal } from '../../ui/money.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { findVendorFocus } from '../../notifications/notificationIntent.ts';
import { saveItem } from '../../storage/sessionStore.ts';
import { recoveredLink, useSigner, useXamanRecovered } from '../../flows/signer.tsx';
import { linkAccount } from '../../flows/linkAccount.ts';
import { linkedAddress } from '../../auth/signInSteps.ts';
import { plain } from '../../ui/copy.ts';

const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
type Tab = 'needs' | 'waiting' | 'confirmed' | 'done';
const TAB_OF: Record<string, Tab> = { waiting_for_delivery_proof: 'needs', waiting_for_charity_confirmation: 'waiting', waiting_for_charity_half: 'confirmed', ready: 'confirmed', released: 'done', refunded: 'done', disputed: 'done' };
const STATE_COPY: Record<string, string> = { waiting_for_delivery_proof: 'Needs proof', waiting_for_charity_confirmation: 'Charity is checking', waiting_for_charity_half: 'Charity confirmed', ready: 'Ready for payment', released: 'Paid', refunded: 'Refunded to donor', disputed: 'Charity reported a problem' };

export function VendorOrders({ api, onProof, onMenu, focusId = null, onFocusHandled }: { api: ApiClient; onProof: (g: VendorGift, address: string) => void; onMenu?: () => void; focusId?: string | null; onFocusHandled?: () => void }) {
  const [address, setAddress] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [gifts, setGifts] = useState<VendorGift[] | null>(null);
  const [tab, setTab] = useState<Tab>('needs');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [revealed, setRevealed] = useState<string | null>(null);
  const signer = useSigner();
  const refreshLink = useCallback(() => {
    void api.getSession().then(async (s) => {
      const linked = linkedAddress(s);
      if (linked) { setAddress(linked); await saveItem('vc.vendorAddress', linked); return; }
      // Only the first-time setup asks for payment details; never reuse another account's cached details.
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
    try { setGifts((await api.releaseQueue(address)).gifts); setErr(null); } catch (e) { setErr(say(e)); }
  }, [api, address]);
  // A tapped push (resolved after sign-in): show its order; open Proof only if it still needs proof.
  useEffect(() => {
    if (!focusId || !gifts || !address) return;
    onFocusHandled?.();
    const f = findVendorFocus(gifts, focusId);
    if (!f) return;
    setTab(TAB_OF[f.item.release.state] ?? 'done');
    if (f.open) onProof(f.item, address);
  }, [focusId, gifts, address]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { void load(); if (!address) return undefined; const t = setInterval(() => { void load(); }, 30_000); return () => clearInterval(t); }, [load, address]);

  if (!address) {
    return (
      <Workspace subtitle="Vendor" onMenu={onMenu}>
        <Title>Set up payments</Title>
        <Body>Add your payment details once, then confirm in Xaman. After this, your VeriChar account remembers them. Nothing is sent and there is no fee.</Body>
                <Button label="Confirm in Xaman" busy={busy} onPress={() => { void link(); }} />
        {err ? <Note kind="err">{err}</Note> : null}
      </Workspace>
    );
  }
  const shown = (gifts ?? []).filter((g) => (TAB_OF[g.release.state] ?? 'done') === tab);
  return (
    <Workspace subtitle="Vendor" onMenu={onMenu}>
      <Title>Orders</Title>
      <Row>
        {([['needs', 'Needs proof'], ['waiting', 'Waiting'], ['confirmed', 'Confirmed'], ['done', 'Done']] as const).map(([t, l]) => (
          <View key={t} style={{ flexBasis: '45%', flexGrow: 1 }}><Button kind={tab === t ? 'primary' : 'ghost'} label={l} onPress={() => setTab(t)} /></View>
        ))}
      </Row>
      {err ? <Note kind="err">{err}</Note> : null}
      <FlatList
        style={{ maxHeight: 260 }} data={shown} keyExtractor={(g, i) => (g.gift.escrowId ?? '') + i}
        onRefresh={() => { void load(); }} refreshing={false}
        ListEmptyComponent={gifts ? <Body muted>No orders here yet.</Body> : <Body muted>Loading…</Body>}
        renderItem={({ item, index }) => { const key = (item.gift.escrowId ?? '') + index; const src = [item.need as Record<string, unknown> | null | undefined]; return (
          <Pressable accessibilityRole="button" style={st.row} onPress={() => (item.release.state === 'waiting_for_delivery_proof' ? onProof(item, address) : undefined)}>
            <Text style={st.main}><AmountText sources={src} open={revealed === key} onToggle={() => setRevealed((o) => toggleReveal(o, key))} /> · {STATE_COPY[item.release.state] ?? 'In progress'}</Text>
            <AmountReveal sources={src} open={revealed === key} style={st.reveal} />
            <Text style={st.sub}>{item.release.state === 'ready' ? 'Charity confirmed. Your own payment tool can complete the payment, or you can do it from VeriChar on a computer.' : 'Tap to open'}</Text>
          </Pressable>
        ); }}
      />
    </Workspace>
  );
}
const st = StyleSheet.create({
  row: { minHeight: 56, paddingVertical: 10, borderBottomWidth: 1, borderColor: theme.line, justifyContent: 'center' },
  main: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 15 },
  sub: { color: theme.muted, fontFamily: theme.font.body, fontSize: 13 },
  reveal: { color: theme.soft, fontFamily: theme.font.body, fontSize: 13 },
});
