/** C1: gifts waiting on the charity. The list scrolls inside the card; the screen itself never does. */
import { useCallback, useEffect, useState } from 'react';
import { FlatList, Pressable, StyleSheet, Text, View } from 'react-native';
import type { ApiClient, CharityDeliveries, CharityGift } from '../../api/client.ts';
import { Body, Button, Note, Row, Title, Workspace } from '../../ui/kit.tsx';
import { theme } from '../../ui/theme.ts';
import { say } from '../../ui/copy.ts';
import { dollars } from '../../ui/money.ts';

export interface QueueItem { gift: CharityGift; need: CharityDeliveries['needs'][number]['need']; reasons: CharityDeliveries['disputeReasons'] }
type Tab = 'needs' | 'handoff' | 'done';

export function CharityQueue({ api, onOpen, onHandoff, onSettings }: { api: ApiClient; onOpen: (i: QueueItem) => void; onHandoff: (i: QueueItem) => void; onSettings: () => void }) {
  const [data, setData] = useState<CharityDeliveries | null>(null);
  const [tab, setTab] = useState<Tab>('needs');
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(async () => { try { setData(await api.listCharityDeliveries()); setErr(null); } catch (e) { setErr(say(e)); } }, [api]);
  useEffect(() => { void load(); }, [load]);
  const items: (QueueItem & { tab: Tab })[] = (data?.needs ?? []).flatMap((n) => n.gifts.map((g) => ({
    gift: g, need: n.need, reasons: data?.disputeReasons ?? [],
    tab: (g.canConfirm || g.canDispute ? 'needs' : g.proof?.status === 'confirmed' && g.escrow.status === 'funded' ? 'handoff' : 'done') as Tab,
  })));
  const shown = items.filter((i) => i.tab === tab);
  const count = (t: Tab) => items.filter((i) => i.tab === t).length;
  return (
    <Workspace subtitle="Charity" footer={<Button label="Settings" kind="ghost" onPress={onSettings} />}>
      <Title>Deliveries</Title>
      <Row>
        {([['needs', 'Needs you'], ['handoff', 'Hand-off'], ['done', 'Done']] as const).map(([t, l]) => (
          <View key={t} style={{ flexGrow: 1 }}><Button kind={tab === t ? 'primary' : 'ghost'} label={`${l} (${count(t)})`} onPress={() => setTab(t)} /></View>
        ))}
      </Row>
      {err ? <Note kind="err">{err}</Note> : null}
      {!data && !err ? <Body muted>Loading…</Body> : null}
      <FlatList
        style={{ maxHeight: 300 }} data={shown} keyExtractor={(i) => i.gift.escrow.id}
        onRefresh={() => { void load(); }} refreshing={false}
        ListEmptyComponent={data ? <Body muted>No gifts here yet. When a donor locks a gift for one of your needs, its status appears here.</Body> : undefined}
        renderItem={({ item }) => (
          <Pressable accessibilityRole="button" style={st.row} onPress={() => (item.tab === 'handoff' ? onHandoff(item) : item.tab === 'needs' ? onOpen(item) : undefined)}>
            <Text style={st.main}>{item.need.item ?? 'Order'}{item.need.quantity ? ' × ' + item.need.quantity : ''}</Text>
            <Text style={st.sub}>{item.need.vendor?.name ?? 'Vendor'} · {dollars(item.gift.escrow as never, item.need as never)}{item.gift.proof?.deliveredAt ? ' · Delivered ' + new Date(item.gift.proof.deliveredAt).toLocaleDateString([], { month: 'short', day: 'numeric' }) : ''}</Text>
          </Pressable>
        )}
      />
    </Workspace>
  );
}
const st = StyleSheet.create({
  row: { minHeight: 56, paddingVertical: 10, borderBottomWidth: 1, borderColor: theme.line, justifyContent: 'center' },
  main: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 15 },
  sub: { color: theme.muted, fontFamily: theme.font.body, fontSize: 13 },
});
