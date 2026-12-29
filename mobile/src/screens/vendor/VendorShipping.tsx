/**
 * Vendor Shipping & Tracking (parity with web/vendor.html Shipping tab).
 * Attach a carrier tracking number, check live carrier status, open carrier tracking,
 * or flag a delayed shipment. A carrier delivered scan only notifies the charity;
 * nothing is paid out until the charity confirms receipt.
 */
import { useCallback, useEffect, useState } from 'react';
import { Linking, StyleSheet, Text, View } from 'react-native';
import type { ApiClient, VendorGift, VendorShipment } from '../../api/client.ts';
import { Body, Button, Choice, Choices, Field, Note, Title, Workspace, short } from '../../ui/kit.tsx';
import { theme } from '../../ui/theme.ts';
import { say } from '../../ui/copy.ts';
import { linkedAddress } from '../../auth/signInSteps.ts';
import {
  CARRIER_LABEL,
  CARRIER_OPTIONS,
  SHIP_STATUS_LABEL,
  isValidTrackingNumber,
  normalizeTrackingNumber,
  type CarrierCode,
} from '../../shared/vendorJson.ts';
import { VendorTabs, type VendorTabRoute } from './VendorTabs.tsx';

const UUID_ONLY = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function fmtWhen(iso?: string | null): string {
  if (!iso) return 'Not yet';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
}

export function VendorShipping({
  api,
  onMenu,
  onTab,
}: {
  api: ApiClient;
  onMenu?: () => void;
  onTab?: (next: VendorTabRoute) => void;
}) {
  const [carrier, setCarrier] = useState<CarrierCode>('ups');
  const [tracking, setTracking] = useState('');
  const [giftId, setGiftId] = useState('');
  const [activeGifts, setActiveGifts] = useState<VendorGift[]>([]);
  const [shipments, setShipments] = useState<VendorShipment[]>([]);
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const [shipRes, session] = await Promise.all([
        api.listVendorShipments(),
        api.getSession().catch(() => null),
      ]);
      setShipments(Array.isArray(shipRes.shipments) ? shipRes.shipments : []);
      const addr = session ? linkedAddress(session) : null;
      if (addr) {
        const q = await api.releaseQueue(addr).catch(() => ({ gifts: [] as VendorGift[] }));
        const open = (q.gifts ?? []).filter((g) => g.release.state !== 'released' && g.release.state !== 'refunded');
        setActiveGifts(open);
        if (!giftId && open[0]?.gift.escrowId) {
          setGiftId(open[0].gift.escrowId);
        }
      }
    } catch (e) {
      setMsg({ kind: 'err', text: say(e) });
    } finally {
      setBusy(false);
    }
  }, [api, giftId]);

  useEffect(() => { void load(); }, [load]);

  const attach = async () => {
    const id = giftId.trim().toLowerCase();
    const cleaned = normalizeTrackingNumber(tracking);
    if (!UUID_ONLY.test(id)) {
      return setMsg({ kind: 'err', text: 'Enter the gift ID. Open an order on Overview to fill it in.' });
    }
    if (!isValidTrackingNumber(carrier, cleaned)) {
      return setMsg({ kind: 'err', text: 'That does not look like a ' + (CARRIER_LABEL[carrier] || 'carrier') + ' tracking number.' });
    }
    setSaving(true);
    setMsg(null);
    try {
      await api.attachVendorShipment(id, { carrier, trackingNumber: cleaned });
      setTracking('');
      setMsg({ kind: 'ok', text: 'Attached. When the carrier scans it delivered, the charity is asked to check the delivery. Nothing is paid out until the charity confirms.' });
      await load();
    } catch (e) {
      setMsg({ kind: 'err', text: say(e) });
    } finally {
      setSaving(false);
    }
  };

  const verify = async (id: string) => {
    setVerifyingId(id);
    setMsg(null);
    try {
      const r = await api.verifyVendorShipment(id);
      setMsg({ kind: 'ok', text: r.charityNotified ? 'Delivered: the charity was asked to check it.' : 'Carrier status updated.' });
      await load();
    } catch (e) {
      setMsg({ kind: 'err', text: say(e) });
    } finally {
      setVerifyingId(null);
    }
  };

  return (
    <Workspace subtitle="Vendor" onMenu={onMenu}>
      <VendorTabs active="vendor-shipping" onSelect={onTab} />
      <Title>Ship it. Track it. The charity gets the notice.</Title>
      <Body muted>Attach a UPS, USPS or FedEx tracking number to a gift. When the carrier scans it delivered, the charity is asked to check what arrived.</Body>
      <Note kind="info">A carrier “delivered” scan never pays out by itself. It only notifies the charity. Nothing is paid out until the charity confirms receipt.</Note>

      <View style={st.section}>
        <Text style={st.sectionTitle}>Attach a tracking number</Text>
        <Body muted>One shipment per gift. Only you and the charity (last 4 characters) ever see it.</Body>
        <Text style={st.fieldLabel}>Carrier</Text>
        <Choices underline>
          {CARRIER_OPTIONS.map((c) => (
            <Choice
              key={c.code}
              columns={2}
              label={c.label}
              selected={carrier === c.code}
              onPress={() => setCarrier(c.code)}
            />
          ))}
        </Choices>
        <Field
          label="Tracking number"
          value={tracking}
          onChangeText={setTracking}
          autoCapitalize="characters"
          autoCorrect={false}
          maxLength={64}
          placeholder="1Z…, 9400…, or 12 digits"
        />
        <Field
          label="Gift ID"
          value={giftId}
          onChangeText={setGiftId}
          autoCapitalize="none"
          autoCorrect={false}
          maxLength={36}
          placeholder="Open an order on Overview"
        />
        {activeGifts.length > 0 ? (
          <View style={st.quickList}>
            <Text style={st.fieldLabel}>Active orders</Text>
            <Choices underline>
              {activeGifts.slice(0, 6).map((g) => {
                const id = g.gift.escrowId || g.gift.id || '';
                if (!id) return null;
                return (
                  <Choice
                    key={id}
                    columns={2}
                    label={'Order ' + short(id)}
                    selected={giftId.trim().toLowerCase() === id.toLowerCase()}
                    onPress={() => setGiftId(id)}
                  />
                );
              })}
            </Choices>
          </View>
        ) : null}
        <Button label="Attach tracking" busy={saving} onPress={() => { void attach(); }} />
        {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
      </View>

      <View style={st.section}>
        <Text style={st.sectionTitle}>Your shipments</Text>
        <Body muted>Live carrier status for gifts payable to you.</Body>
        {busy && !shipments.length ? <Body muted>Loading…</Body> : null}
        {!busy && !shipments.length ? (
          <Body muted>No shipments yet. Attach a tracking number when you ship a gift by UPS, USPS or FedEx.</Body>
        ) : null}
        {shipments.map((s) => {
          const name = s.carrierLabel || CARRIER_LABEL[s.carrier] || s.carrier;
          const statusText = s.statusLabel || SHIP_STATUS_LABEL[s.status] || s.status;
          const url = s.trackingUrl && /^https:\/\//.test(s.trackingUrl) ? s.trackingUrl : null;
          const events = Array.isArray(s.events) ? s.events.slice(-4).reverse() : [];
          return (
            <View key={s.escrowId} style={st.item}>
              <View style={st.itemHead}>
                <Text style={st.itemTitle}>{name}</Text>
                <Text style={st.status}>{statusText}</Text>
              </View>
              <Text style={st.mono} selectable>{s.trackingNumber}</Text>
              <Body muted>Gift {short(s.escrowId)} · Attached {fmtWhen(s.attachedAt)}</Body>
              {s.carrierDeliveredAt ? <Body muted>Carrier delivered {fmtWhen(s.carrierDeliveredAt)}</Body> : null}
              <Body muted>Last checked {fmtWhen(s.lastCheckedAt)}</Body>
              {events.map((ev, idx) => (
                <Text key={idx} style={st.eventLine}>
                  {(SHIP_STATUS_LABEL[ev.status] || ev.status) + ' · ' + fmtWhen(ev.at)}
                </Text>
              ))}
              {s.status === 'delivered' ? (
                <Body muted>The charity was asked to check this delivery. Your payout still waits for its confirmation.</Body>
              ) : null}
              <View style={st.actions}>
                {s.status !== 'delivered' ? (
                  <Button
                    kind="ghost"
                    label="Ask the carrier now"
                    busy={verifyingId === s.escrowId}
                    onPress={() => { void verify(s.escrowId); }}
                  />
                ) : null}
                {url ? (
                  <Button
                    kind="ghost"
                    label={'Track on ' + name}
                    onPress={() => { void Linking.openURL(url); }}
                  />
                ) : null}
              </View>
            </View>
          );
        })}
        <Button kind="ghost" label="Refresh" disabled={busy} onPress={() => { void load(); }} />
      </View>
    </Workspace>
  );
}

const st = StyleSheet.create({
  section: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 14, gap: 10 },
  sectionTitle: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 18 },
  fieldLabel: { color: theme.soft, fontFamily: theme.font.medium, fontSize: 13.5 },
  quickList: { gap: 6 },
  item: { borderTopWidth: 1, borderColor: theme.line, paddingTop: 12, gap: 4 },
  itemHead: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  itemTitle: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, flexShrink: 1 },
  status: { color: theme.champ, fontFamily: theme.font.semibold, fontSize: 13 },
  mono: { color: theme.soft, fontFamily: theme.font.mono, fontSize: 13 },
  eventLine: { color: theme.muted, fontFamily: theme.font.body, fontSize: 12.5 },
  actions: { gap: 8, marginTop: 6 },
});
