/**
 * V0 + V1: the vendor's public payout address (entered once, kept on this phone) and their orders.
 * No VeriChar session is needed: proof is authorised by the vendor's own Xaman signature (UI spec 2.1).
 */
import { useCallback, useEffect, useState } from 'react';
import { FlatList, Pressable, StyleSheet, Text, View } from 'react-native';
import type { ApiClient, VendorGift } from '../../api/client.ts';
import { Body, Button, Field, Note, Row, Title, Workspace } from '../../ui/kit.tsx';
import { theme } from '../../ui/theme.ts';
import { say } from '../../ui/copy.ts';
import { dollars } from '../../ui/money.ts';
import { deleteItem, loadItem, saveItem } from '../../storage/sessionStore.ts';

const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
type Tab = 'needs' | 'waiting' | 'confirmed' | 'done';
const TAB_OF: Record<string, Tab> = { waiting_for_delivery_proof: 'needs', waiting_for_charity_confirmation: 'waiting', waiting_for_charity_half: 'confirmed', ready: 'confirmed', released: 'done', refunded: 'done', disputed: 'done' };
const STATE_COPY: Record<string, string> = { waiting_for_delivery_proof: 'Needs proof', waiting_for_charity_confirmation: 'Charity is checking', waiting_for_charity_half: 'Charity confirmed', ready: 'Ready for your release engine', released: 'Paid out', refunded: 'Refunded to donor', disputed: 'Charity reported a problem' };

export function VendorOrders({ api, onProof, onSettings }: { api: ApiClient; onProof: (g: VendorGift, address: string) => void; onSettings: () => void }) {
  const [address, setAddress] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [gifts, setGifts] = useState<VendorGift[] | null>(null);
  const [tab, setTab] = useState<Tab>('needs');
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { void loadItem('vc.vendorAddress').then((a) => setAddress(a && CLASSIC.test(a) ? a : null)); }, []);
  const load = useCallback(async () => {
    if (!address) return;
    try { setGifts((await api.releaseQueue(address)).gifts); setErr(null); } catch (e) { setErr(say(e)); }
  }, [api, address]);
  useEffect(() => { void load(); if (!address) return undefined; const t = setInterval(() => { void load(); }, 30_000); return () => clearInterval(t); }, [load, address]);

  if (!address) {
    return (
      <Workspace subtitle="Vendor" footer={<Button label="Settings" kind="ghost" onPress={onSettings} />}>
        <Title>Your payout address</Title>
        <Body>Paste the public Xaman account address you use for VeriChar orders (starts with “r”). It is kept on this phone only.</Body>
        <Field label="Payout address" value={draft} onChangeText={(t) => setDraft(t.trim())} autoCapitalize="none" autoCorrect={false} />
        <Button label="Save" disabled={!CLASSIC.test(draft)} onPress={() => { void saveItem('vc.vendorAddress', draft).then(() => setAddress(draft)); }} />
      </Workspace>
    );
  }
  const shown = (gifts ?? []).filter((g) => (TAB_OF[g.release.state] ?? 'done') === tab);
  return (
    <Workspace subtitle="Vendor" footer={<View style={{ width: '100%', gap: 8, alignItems: 'center' }}><Button label="Settings" kind="ghost" onPress={onSettings} /></View>}>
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
        renderItem={({ item }) => (
          <Pressable accessibilityRole="button" style={st.row} onPress={() => (item.release.state === 'waiting_for_delivery_proof' ? onProof(item, address) : undefined)}>
            <Text style={st.main}>{dollars(item.gift as never, item as never)} · {STATE_COPY[item.release.state] ?? 'In progress'}</Text>
            <Text style={st.sub}>{item.release.state === 'ready' ? 'Charity confirmed. Your release engine (or Release now on a computer) sends your payout from your own Xaman account.' : 'Tap to open'}</Text>
          </Pressable>
        )}
      />
      <Button label="Forget this address" kind="ghost" onPress={() => { void deleteItem('vc.vendorAddress').then(() => { setAddress(null); setGifts(null); }); }} />
    </Workspace>
  );
}
const st = StyleSheet.create({
  row: { minHeight: 56, paddingVertical: 10, borderBottomWidth: 1, borderColor: theme.line, justifyContent: 'center' },
  main: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 15 },
  sub: { color: theme.muted, fontFamily: theme.font.body, fontSize: 13 },
});
