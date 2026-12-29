/**
 * Vendor Payouts & Profile (parity with web/vendor.html Payouts & Profile tab).
 * Business catalog (with strict JSON import & export), partner onboarding track,
 * travel radius, website, and payout preference.
 */
import { useCallback, useEffect, useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import type { ApiClient, VendorProfileView } from '../../api/client.ts';
import { Body, Button, Choice, Choices, Field, Note, Row, Title, Workspace } from '../../ui/kit.tsx';
import { theme } from '../../ui/theme.ts';
import { say } from '../../ui/copy.ts';
import {
  MAX_CATALOG_ITEMS,
  buildVendorProfileJson,
  parseCatalogImportJson,
  type CoverageScope,
  type PartnerType,
  type PayoutMethod,
  type VendorCatalogItem,
} from '../../shared/vendorJson.ts';
import { pickJsonTextFile, saveFileToDevice, shareTextExport } from '../../platform/exportFiles.ts';
import { VendorTabs, type VendorTabRoute } from './VendorTabs.tsx';

const PARTNER_OPTIONS: readonly { code: PartnerType; label: string }[] = [
  { code: 'local_vendor', label: 'Local Vendor' },
  { code: 'freight_carrier', label: 'Freight / Carrier' },
  { code: 'national_retail', label: 'National Retail' },
];

const COVERAGE_OPTIONS: readonly { code: CoverageScope; label: string }[] = [
  { code: 'local', label: 'Local' },
  { code: 'regional', label: 'Regional' },
  { code: 'nationwide', label: 'Nationwide' },
];

const PAYOUT_OPTIONS: readonly { code: PayoutMethod; label: string; note: string }[] = [
  { code: 'bank_offramp', label: 'Bank deposit (USD)', note: 'Default · Bank deposit through your off-ramp provider' },
  { code: 'paypal', label: 'PayPal', note: 'PayPal through your off-ramp provider' },
  { code: 'xrp_wallet', label: 'Keep digital cash (XRP)', note: '' },
];

function fromProfileView(p: VendorProfileView): VendorCatalogItem[] {
  return (p.catalog ?? []).map((c) => ({
    name: c.name || '',
    kind: c.kind === 'services' ? 'services' : 'goods',
    unit: c.unit || '',
    description: c.description || '',
  }));
}

export function VendorProfile({
  api,
  onMenu,
  onTab,
}: {
  api: ApiClient;
  onMenu?: () => void;
  onTab?: (next: VendorTabRoute) => void;
}) {
  const [loaded, setLoaded] = useState<VendorProfileView | null>(null);
  const [catalog, setCatalog] = useState<VendorCatalogItem[]>([]);
  const [partnerType, setPartnerType] = useState<PartnerType>('local_vendor');
  const [coverageScope, setCoverageScope] = useState<CoverageScope>('local');
  const [businessName, setBusinessName] = useState('');
  const [usdotNumber, setUsdotNumber] = useState('');
  const [mcNumber, setMcNumber] = useState('');
  const [radius, setRadius] = useState('');
  const [website, setWebsite] = useState('');
  const [payoutMethod, setPayoutMethod] = useState<PayoutMethod>('bank_offramp');
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);

  const applyProfile = useCallback((p: VendorProfileView) => {
    setLoaded(p);
    setCatalog(fromProfileView(p));
    setPartnerType(p.partnerType || 'local_vendor');
    setCoverageScope(p.coverageScope || 'local');
    setBusinessName(p.businessName || '');
    setUsdotNumber(p.usdotNumber || '');
    setMcNumber(p.mcNumber ? (p.mcNumber.startsWith('MC-') ? p.mcNumber : 'MC-' + p.mcNumber) : '');
    setRadius(p.serviceRadiusMiles == null ? '' : String(p.serviceRadiusMiles));
    setWebsite(p.websiteUrl || '');
    setPayoutMethod(p.preferredPayoutMethod || 'bank_offramp');
  }, []);

  const load = useCallback(async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.getVendorProfile();
      applyProfile(r.profile);
    } catch (e) {
      setMsg({ kind: 'err', text: say(e) });
    } finally {
      setBusy(false);
    }
  }, [api, applyProfile]);

  useEffect(() => { void load(); }, [load]);

  const addItem = () => {
    if (catalog.length >= MAX_CATALOG_ITEMS) {
      return setMsg({ kind: 'warn', text: 'Up to 200 items.' });
    }
    setCatalog((prev) => [...prev, { name: '', kind: 'goods', unit: '', description: '' }]);
  };

  const updateItem = (idx: number, patch: Partial<VendorCatalogItem>) => {
    setCatalog((prev) => prev.map((item, i) => (i === idx ? { ...item, ...patch } : item)));
  };

  const removeItem = (idx: number) => {
    setCatalog((prev) => prev.filter((_, i) => i !== idx));
  };

  const importCatalogJson = async () => {
    setMsg(null);
    const picked = await pickJsonTextFile();
    if (!picked.ok) {
      if (!picked.cancelled && picked.error) setMsg({ kind: 'err', text: picked.error });
      return;
    }
    const parsed = parseCatalogImportJson(picked.text);
    if (!parsed.ok) {
      setMsg({ kind: 'err', text: parsed.error });
      return;
    }
    setCatalog(parsed.items);
    setMsg({ kind: 'ok', text: 'Imported ' + parsed.items.length + (parsed.items.length === 1 ? ' item' : ' items') + ' from ' + picked.name + '. Tap Save profile to apply.' });
  };

  const currentExportJson = (): string => buildVendorProfileJson({
    catalog: catalog.filter((c) => c.name.trim()),
    serviceRadiusMiles: radius.trim() === '' ? null : Number(radius),
    websiteUrl: website.trim() || null,
    preferredPayoutMethod: payoutMethod,
    partnerType,
    coverageScope,
    businessName: businessName.trim() || null,
    usdotNumber: usdotNumber.trim() || null,
    mcNumber: mcNumber.trim() || null,
  });

  const shareProfileJson = async () => {
    try {
      await shareTextExport('verichar-vendor-profile.json', currentExportJson());
    } catch {
      setMsg({ kind: 'err', text: 'Sharing did not finish.' });
    }
  };

  const saveProfileJson = async () => {
    const res = await saveFileToDevice('verichar-vendor-profile.json', currentExportJson(), 'application/json');
    if (res.saved) setMsg({ kind: 'ok', text: 'Saved verichar-vendor-profile.json.' });
    else if (!res.cancelled) setMsg({ kind: 'err', text: res.error || 'Could not save file.' });
  };

  const save = async () => {
    setMsg(null);
    const cleanItems = catalog
      .map((c) => ({
        name: c.name.trim(),
        kind: c.kind,
        unit: c.unit.trim() || null,
        description: c.description.trim() || null,
      }))
      .filter((c) => c.name.length > 0);

    let radiusNum: number | null = null;
    if (radius.trim() !== '') {
      const n = Number(radius.trim());
      if (!Number.isInteger(n) || n < 0 || n > 5000) {
        return setMsg({ kind: 'err', text: 'Travel radius must be a whole number from 0 to 5000.' });
      }
      radiusNum = n;
    }

    const webTrim = website.trim();
    if (webTrim && !webTrim.startsWith('https://')) {
      return setMsg({ kind: 'err', text: 'Website must start with https://' });
    }

    setSaving(true);
    try {
      const freight = partnerType === 'freight_carrier';
      const r = await api.saveVendorProfile({
        catalog: cleanItems,
        serviceRadiusMiles: radiusNum,
        websiteUrl: webTrim || null,
        preferredPayoutMethod: payoutMethod,
        partnerType,
        coverageScope,
        businessName: partnerType === 'local_vendor' ? null : (businessName.trim() || null),
        usdotNumber: freight ? (usdotNumber.trim() || null) : null,
        mcNumber: freight ? (mcNumber.trim() || null) : null,
      });
      applyProfile(r.profile);
      setMsg({ kind: 'ok', text: 'Profile saved.' });
    } catch (e) {
      setMsg({ kind: 'err', text: say(e) });
    } finally {
      setSaving(false);
    }
  };

  const freight = partnerType === 'freight_carrier';

  return (
    <Workspace subtitle="Vendor" onMenu={onMenu}>
      <VendorTabs active="vendor-profile" onSelect={onTab} />
      <Title>Payouts &amp; profile</Title>
      <Body muted>Tell charities what you supply and how far you travel, and choose how you want to be paid. Bank deposit is the default.</Body>
      {busy && !loaded ? <Body muted>Loading…</Body> : null}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}

      <View style={st.section}>
        <Text style={st.sectionTitle}>Business profile</Text>
        <Body muted>What charities see when they name you on a need.</Body>

        <Text style={st.subhead}>Catalog: goods &amp; services</Text>
        {catalog.length === 0 ? (
          <Body muted>No items yet. Add what you supply, like “Winter coats” (goods) or “Plumbing repair” (services).</Body>
        ) : null}
        {catalog.map((item, idx) => (
          <View key={idx} style={st.catItem}>
            <Field
              label={'Item or service #' + (idx + 1)}
              value={item.name}
              onChangeText={(v) => updateItem(idx, { name: v })}
              maxLength={120}
              placeholder="Winter coats"
            />
            <Choices underline>
              <Choice columns={2} label="Goods" selected={item.kind === 'goods'} onPress={() => updateItem(idx, { kind: 'goods' })} />
              <Choice columns={2} label="Services" selected={item.kind === 'services'} onPress={() => updateItem(idx, { kind: 'services' })} />
            </Choices>
            <Field
              label="Unit"
              value={item.unit}
              onChangeText={(v) => updateItem(idx, { unit: v })}
              maxLength={40}
              placeholder="each"
            />
            <Field
              label="Description"
              value={item.description}
              onChangeText={(v) => updateItem(idx, { description: v })}
              maxLength={500}
              placeholder="Optional"
            />
            <Button kind="ghost" label="Remove" onPress={() => removeItem(idx)} />
          </View>
        ))}

        <Button kind="ghost" label="Add an item" onPress={addItem} />
        <Row>
          <View style={st.half}><Button kind="ghost" label="Import JSON" onPress={() => { void importCatalogJson(); }} /></View>
          <View style={st.half}><Button kind="ghost" label="Share JSON" onPress={() => { void shareProfileJson(); }} /></View>
        </Row>
        <Button kind="ghost" label="Save profile JSON to Files" onPress={() => { void saveProfileJson(); }} />
      </View>

      <View style={st.section}>
        <Text style={st.subhead}>Partner type</Text>
        <Choices underline>
          {PARTNER_OPTIONS.map((opt) => (
            <Choice
              key={opt.code}
              columns={2}
              label={opt.label}
              selected={partnerType === opt.code}
              onPress={() => {
                setPartnerType(opt.code);
                if (opt.code !== 'local_vendor' && coverageScope === 'local') setCoverageScope('nationwide');
              }}
            />
          ))}
        </Choices>

        <Text style={st.subhead}>Coverage</Text>
        <Choices underline>
          {COVERAGE_OPTIONS.map((opt) => (
            <Choice
              key={opt.code}
              columns={3}
              label={opt.label}
              selected={coverageScope === opt.code}
              onPress={() => setCoverageScope(opt.code)}
            />
          ))}
        </Choices>

        {partnerType !== 'local_vendor' ? (
          <Field
            label="Business name"
            value={businessName}
            onChangeText={setBusinessName}
            maxLength={120}
            placeholder="Legal business name"
          />
        ) : null}

        {freight ? (
          <>
            <Field
              label="USDOT number (Optional, 1 to 8 digits)"
              value={usdotNumber}
              onChangeText={setUsdotNumber}
              keyboardType="number-pad"
              maxLength={20}
            />
            <Field
              label="MC number (Optional, MC- and 5 to 7 digits)"
              value={mcNumber}
              onChangeText={setMcNumber}
              autoCapitalize="characters"
              autoCorrect={false}
              maxLength={20}
            />
          </>
        ) : null}

        <Body muted>Self-serve onboarding tracks for local vendors, freight carriers, and national retailers. Choosing a track does not mean any carrier or retailer has signed on with VeriChar.</Body>

        <Field
          label="Travel radius (miles, 0 to 5000)"
          value={radius}
          onChangeText={setRadius}
          keyboardType="number-pad"
          placeholder="Leave blank if you ship anywhere"
        />
        <Field
          label="Website (Must start with https://)"
          value={website}
          onChangeText={setWebsite}
          autoCapitalize="none"
          autoCorrect={false}
          keyboardType="url"
          maxLength={2048}
          placeholder="https://example.com"
        />
      </View>

      <View style={st.section}>
        <Text style={st.sectionTitle}>Payout preference</Text>
        <Body muted>Bank deposit and PayPal work through your own off-ramp provider.</Body>
        <Choices underline>
          {PAYOUT_OPTIONS.map((opt) => (
            <Choice
              key={opt.code}
              columns={1}
              label={opt.label}
              selected={payoutMethod === opt.code}
              onPress={() => setPayoutMethod(opt.code)}
            />
          ))}
        </Choices>
        {PAYOUT_OPTIONS.find((o) => o.code === payoutMethod)?.note ? <Body muted>{PAYOUT_OPTIONS.find((o) => o.code === payoutMethod)?.note}</Body> : null}
        <Body muted>VeriChar never holds your money, fiat, keys, or the release secret, and charges no fee.</Body>
        <Button label="Save profile" busy={saving} onPress={() => { void save(); }} />
        <Button
          kind="ghost"
          label="Discard changes"
          disabled={!loaded || saving}
          onPress={() => { if (loaded) { applyProfile(loaded); setMsg({ kind: 'info', text: 'Changes discarded.' }); } }}
        />
      </View>
    </Workspace>
  );
}

const st = StyleSheet.create({
  section: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 14, gap: 10 },
  sectionTitle: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 18 },
  subhead: { color: theme.soft, fontFamily: theme.font.semibold, fontSize: 14, marginTop: 4 },
  catItem: { borderTopWidth: 1, borderColor: theme.line, paddingTop: 10, gap: 8 },
  half: { flex: 1, minWidth: 0 },
});
