import { useCallback, useEffect, useRef, useState, type ComponentRef, type RefObject } from 'react';
import { ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import type { ApiClient } from '../../api/client.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { Body, Button, Field, Note, Row, Title, Workspace, FOOTER_LINE } from '../../ui/kit.tsx';
import { codeOf, plain, say } from '../../ui/copy.ts';
import { toggleReveal } from '../../ui/money.ts';
import { theme } from '../../ui/theme.ts';
import { TRADE_CATEGORIES, TRADE_LABEL } from '../../veripro/model.ts';
import {
  canManageNeed, DEFAULT_SHIPPING_TIERS, emptyNeedForm, filterNeeds, formFromNeed, needPreview,
  needStatusLabel, validateNeedForm, type CharityNeed, type NeedFieldKey, type NeedFilter, type NeedForm,
} from '../../state/charityNeeds.ts';

const ERRORS: Record<string, string> = {
  charity_not_verified: 'Your charity needs to be verified before you can manage needs.',
  charity_not_linked: 'No charity is linked to this VeriChar account. Complete your charity setup on verichar.net.',
  charity_account_ambiguous: 'More than one charity matches this account. Please contact VeriChar support.',
  charity_match_ambiguous: 'More than one charity matches this account. Please contact VeriChar support.',
  charity_link_mismatch: 'This VeriChar account does not match this charity. Please contact VeriChar support.',
  charity_not_found: 'No charity is linked to this VeriChar account. Complete your charity setup on verichar.net.',
  charity_under_review: 'Your charity is being re-checked. Listing is paused until the review is done.',
  vendor_is_charity: 'Choose a vendor. Payments go directly to the vendor, never to the charity.',
  custodial_address_rejected: 'Choose a vendor that receives payments directly.',
  invalid_vendor_address: 'Check the receiving details supplied by your vendor.',
  open_need_limit: 'You have reached the limit for open needs. Withdraw a need before publishing another.',
  draft_limit: 'You have reached the limit for drafts. Publish or discard a draft first.',
  need_not_open: 'This need is no longer open. Refresh the list to see its latest status.',
  need_not_found: 'This need could not be found. Refresh the list.',
  wallet_link_required: 'Connect your signing account in Account & Security, then try again.',
};
const message = (e: unknown) => {
  const code = codeOf(e);
  return Object.prototype.hasOwnProperty.call(ERRORS, code) ? ERRORS[code]! : say(e);
};
const date = (v: string) => {
  const d = new Date(v);
  return Number.isFinite(d.getTime()) ? d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' }) : '—';
};

export function CharityNeeds({ api, onMenu }: { api: ApiClient; onMenu: () => void }) {
  const [needs, setNeeds] = useState<CharityNeed[] | null>(null);
  const [charity, setCharity] = useState<{ organizationName: string; einMasked: string; canPublish: boolean; postalCode?: string } | null>(null);
  const [chooseTrade, setChooseTrade] = useState(false);
  const [tiers, setTiers] = useState(DEFAULT_SHIPPING_TIERS);
  const [filter, setFilter] = useState<NeedFilter>('open');
  const [form, setForm] = useState<NeedForm | null>(null);
  const [editing, setEditing] = useState<CharityNeed | null>(null);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<NeedFieldKey, string>>>({});
  const [confirmWithdraw, setConfirmWithdraw] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const working = useRef(false);
  const mounted = useRef(true);
  const scrollRef = useRef<ComponentRef<typeof ScrollView> | null>(null);
  const fieldY = useRef<Partial<Record<NeedFieldKey, number>>>({});
  const itemRef = useRef<ComponentRef<typeof TextInput> | null>(null);
  const quantityRef = useRef<ComponentRef<typeof TextInput> | null>(null);
  const amountUsdRef = useRef<ComponentRef<typeof TextInput> | null>(null);
  const descriptionRef = useRef<ComponentRef<typeof TextInput> | null>(null);
  const listingDaysRef = useRef<ComponentRef<typeof TextInput> | null>(null);
  const cancelAfterDaysRef = useRef<ComponentRef<typeof TextInput> | null>(null);
  const inputRefs: Record<NeedFieldKey, RefObject<ComponentRef<typeof TextInput> | null>> = {
    item: itemRef,
    quantity: quantityRef,
    amountUsd: amountUsdRef,
    description: descriptionRef,
    listingDays: listingDaysRef,
    cancelAfterDays: cancelAfterDaysRef,
  };

  const load = useCallback(async (): Promise<CharityNeed[] | null> => {
    try {
      const [list, profile] = await Promise.all([api.listCharityNeeds(), api.getCharityProfile()]);
      if (!mounted.current) return list.needs;
      setNeeds(list.needs);
      setCharity(profile.charity);
      return list.needs;
    } catch (e) {
      if (mounted.current) setMsg({ kind: 'err', text: message(e) });
      return null;
    }
  }, [api]);

  useEffect(() => {
    mounted.current = true;
    void load();
    void api.getCharityPortalConfig().then((c) => {
      if (mounted.current && Array.isArray(c.shippingTiers) && c.shippingTiers.length) {
        setTiers(c.shippingTiers.map((t) => ({ id: t.id, label: t.label })));
      }
    }).catch(() => undefined);
    return () => { mounted.current = false; };
  }, [api, load]);

  const set = (k: keyof NeedForm, v: string) => {
    setForm((f) => (f ? { ...f, [k]: v } : f));
    if (k in fieldErrors) {
      setFieldErrors((prev) => {
        const next = { ...prev };
        delete next[k as NeedFieldKey];
        return next;
      });
    }
  };
  const start = (n: CharityNeed | null) => {
    setEditing(n);
    setChooseTrade(false);
    const initial = n ? formFromNeed(n) : { ...emptyNeedForm(), tradeCategory: 'general_contracting' };
    const locked = Boolean(n && (n.claimed || n.claimedByPro || n.vendor));
    setForm({ ...initial, postalCode: initial.postalCode || (locked ? '' : charity?.postalCode || '') });
    setFieldErrors({});
    setRevealed(null);
    setConfirmWithdraw(null);
    setMsg(null);
  };
  const close = () => { setForm(null); setEditing(null); setFieldErrors({}); };

  const run = async (fn: () => Promise<void>) => {
    if (working.current) return;
    working.current = true; setBusy(true); setMsg(null);
    try { await fn(); } catch (e) { if (mounted.current) setMsg({ kind: 'err', text: message(e) }); }
    finally { working.current = false; if (mounted.current) setBusy(false); }
  };

  const focusField = (field: NeedFieldKey) => {
    const y = fieldY.current[field];
    if (typeof y === 'number') scrollRef.current?.scrollTo({ y: Math.max(0, y - 16), animated: true });
    inputRefs[field].current?.focus?.();
  };

  const save = (intent: 'draft' | 'publish' | 'save') => run(async () => {
    if (!form) return;
    const v = validateNeedForm(form, Date.now(), editing);
    if (!v.ok) {
      setFieldErrors(v.errors);
      focusField(v.field);
      return;
    }
    setFieldErrors({});
    if (editing) {
      if (editing.claimed || editing.claimedByPro || editing.vendor) {
        delete v.body.tradeCategory;
        delete v.body.postalCode;
      }
      try {
        await api.updateCharityNeed(editing.id, v.body);
      } catch (e) {
        if (codeOf(e) !== 'need_claimed_fields_locked') throw e;
        const list = await load();
        if (!mounted.current) return;
        const current = list && list.find((n) => n.id === editing.id);
        if (current) start(current);
        else start({ ...editing, claimed: true });
        setMsg({ kind: 'err', text: 'Someone already accepted this job.' });
        return;
      }
      if (intent === 'publish' && editing.status === 'draft') {
        try { await api.publishCharityNeed(editing.id); }
        catch (e) {
          setFilter('draft'); close(); await load();
          throw e;
        }
      }
    } else {
      await api.createCharityNeed(v.body, intent === 'draft');
    }
    const isDraft = intent === 'draft' || (intent === 'save' && editing?.status === 'draft');
    setFilter(isDraft ? 'draft' : 'open');
    close();
    await load();
    setMsg({ kind: 'ok', text: isDraft ? 'Draft saved. Only your charity can see it.' : editing && editing.status === 'open' ? 'Need updated.' : 'Need published.' });
  });

  const publish = (n: CharityNeed) => run(async () => {
    await api.publishCharityNeed(n.id);
    setFilter('open'); await load();
    setMsg({ kind: 'ok', text: 'Need published.' });
  });
  const releaseClaim = (n: CharityNeed) => run(async () => {
    try {
      await api.releaseCharityClaim(n.id);
    } catch (e) {
      const list = await load();
      if (!mounted.current) return;
      const code = codeOf(e);
      if (code === 'need_reserved') {
        setNeeds((items) => items && items.map((item) => item.id === n.id ? { ...item, funded: true } : item));
        return;
      }
      if (code === 'need_not_found') {
        setNeeds((items) => items && items.filter((item) => item.id !== n.id));
        return;
      }
      if (code === 'need_not_claimed' && list) {
        const current = list.find((item) => item.id === n.id);
        if (!current || !current.claimedByPro) return;
      }
      const coded = code !== 'network' || Boolean(e && typeof e === 'object' && 'code' in e && e.code === 'network');
      const text = code === 'wallet_signature_required' ? 'Sign in with Xaman first.'
        : code === 'invalid_field' || !coded ? plain(null) : message(e);
      setMsg({ kind: 'err', text: text || plain(null) });
      return;
    }
    const list = await load();
    if (!list && mounted.current) {
      setNeeds((items) => items && items.map((item) => item.id === n.id
        ? { ...item, vendor: null, claimed: false, claimedByPro: false } : item));
    }
  });
  const withdraw = (n: CharityNeed) => run(async () => {
    await api.withdrawCharityNeed(n.id);
    setConfirmWithdraw(null); await load();
    setMsg({ kind: 'ok', text: n.status === 'draft' ? 'Draft discarded.' : 'Need withdrawn.' });
  });

  const note = msg ? <Note kind={msg.kind}>{msg.text}</Note> : null;

  if (form) {
    const preview = needPreview(form);
    const canPublish = charity?.canPublish !== false;
    return (
      <Workspace home subtitle="Charity" onMenu={onMenu} scrollRef={scrollRef}>
        <Title>{editing ? 'Edit need' : 'Post a need'}</Title>
        <View onLayout={(ev) => { fieldY.current.item = ev.nativeEvent.layout.y; }}>
          <Field inputRef={itemRef} label="Item" value={form.item} onChangeText={(v) => set('item', v)} maxLength={120} error={fieldErrors.item} />
        </View>
        <View onLayout={(ev) => { fieldY.current.quantity = ev.nativeEvent.layout.y; }}>
          <Field inputRef={quantityRef} label="Quantity" value={form.quantity} onChangeText={(v) => set('quantity', v)} keyboardType="number-pad" maxLength={7} error={fieldErrors.quantity} />
        </View>
        <View onLayout={(ev) => { fieldY.current.amountUsd = ev.nativeEvent.layout.y; }}>
          <Field inputRef={amountUsdRef} label="Total invoice amount (USD)" value={form.amountUsd} onChangeText={(v) => set('amountUsd', v)} keyboardType="decimal-pad" maxLength={12} placeholder="250.00" error={fieldErrors.amountUsd} />
        </View>
        <View style={st.amount}>
          <AmountText sources={[preview]} open={false} onToggle={() => undefined} style={st.amountText} />
        </View>
        <Body muted>Trade</Body>
        {editing && (editing.claimed || editing.claimedByPro || editing.vendor) ? (
          <Body>{TRADE_LABEL[form.tradeCategory ?? 'general_contracting'] ?? form.tradeCategory ?? ''}</Body>
        ) : (
          <>
            <Button kind="ghost" label={TRADE_LABEL[form.tradeCategory ?? 'general_contracting'] ?? form.tradeCategory ?? ''} onPress={() => setChooseTrade((v) => !v)} />
            {chooseTrade ? (
              <Row>
                {TRADE_CATEGORIES.map((t) => (
                  <Button key={t} kind={(form.tradeCategory ?? 'general_contracting') === t ? 'primary' : 'ghost'} label={TRADE_LABEL[t] ?? t}
                    onPress={() => { set('tradeCategory', t); setChooseTrade(false); }} />
                ))}
              </Row>
            ) : null}
          </>
        )}
        <Field label="ZIP code" value={form.postalCode ?? ''} onChangeText={(v) => set('postalCode', v)} maxLength={12}
          editable={!editing || !(editing.claimed || editing.claimedByPro || editing.vendor)} />

        <View onLayout={(ev) => { fieldY.current.description = ev.nativeEvent.layout.y; }}>
          <Field inputRef={descriptionRef} label="Description" value={form.description} onChangeText={(v) => set('description', v)} maxLength={1000} multiline error={fieldErrors.description} />
        </View>

        <Body muted>Published needs open on VeriPro so any verified pro in that trade can accept and fulfill them.</Body>

        <Text style={st.heading}>Delivery option</Text>
        <Row>
          {tiers.map((t) => (
            <View key={t.id} style={st.half}>
              <Button kind={form.shippingTier === t.id ? 'primary' : 'ghost'} label={t.label} onPress={() => set('shippingTier', t.id)} />
            </View>
          ))}
        </Row>
        <View onLayout={(ev) => { fieldY.current.listingDays = ev.nativeEvent.layout.y; }}>
          <Field inputRef={listingDaysRef} label="Days the listing stays open" value={form.listingDays} onChangeText={(v) => set('listingDays', v)} keyboardType="number-pad" maxLength={3} error={fieldErrors.listingDays} />
        </View>
        <View onLayout={(ev) => { fieldY.current.cancelAfterDays = ev.nativeEvent.layout.y; }}>
          <Field inputRef={cancelAfterDaysRef} label="Refund window (days)" value={form.cancelAfterDays} onChangeText={(v) => set('cancelAfterDays', v)} keyboardType="number-pad" maxLength={3} error={fieldErrors.cancelAfterDays} />
        </View>
        <Body muted>If delivery is not confirmed within this window, the donor’s gift can be returned to the donor.</Body>
        {note}
        {editing ? (
          <>
            <Button label={editing.status === 'draft' ? 'Save draft' : 'Save changes'} busy={busy} onPress={() => { void save('save'); }} />
            {editing.status === 'draft' && canPublish ? <Button kind="ghost" label="Save and publish" disabled={busy} onPress={() => { void save('publish'); }} /> : null}
          </>
        ) : (
          <>
            {canPublish ? <Button label="Publish need" busy={busy} onPress={() => { void save('publish'); }} /> : null}
            <Button kind="ghost" label="Save as draft" disabled={busy} onPress={() => { void save('draft'); }} />
          </>
        )}
        <Button kind="ghost" label="Cancel" disabled={busy} onPress={() => { close(); setMsg(null); }} />
        <Body muted>{FOOTER_LINE}</Body>
      </Workspace>
    );
  }

  const shown = filterNeeds(needs ?? [], filter);
  return (
    <Workspace home subtitle="Charity" onMenu={onMenu}>
      <Title>Itemized needs</Title>
      {charity ? <Body muted>{charity.organizationName}{charity.einMasked ? ' · EIN ' + charity.einMasked : ''}</Body> : null}
      <Button label="Post a need" disabled={!needs || busy} onPress={() => start(null)} />
      <Row>
        {([['open', 'Open'], ['draft', 'Drafts'], ['closed', 'Closed']] as const).map(([k, label]) => (
          <View key={k} style={st.third}>
            <Button kind={filter === k ? 'primary' : 'ghost'} label={label} onPress={() => { setFilter(k); setConfirmWithdraw(null); }} />
          </View>
        ))}
      </Row>
      {note}
      {!needs && !msg ? <Body muted>Loading…</Body> : null}
      {needs && !shown.length ? <Body muted>{filter === 'open' ? 'No open needs yet. Post a need to tell donors what your charity needs.' : filter === 'draft' ? 'No drafts.' : 'No closed needs.'}</Body> : null}
      {shown.map((n) => (
        <View key={n.id} style={st.item}>
          <Text style={st.heading}>{n.item} × {n.quantity}</Text>
          <Body muted>{n.vendor ? n.vendor.name : 'Awaiting verified pro'} · {needStatusLabel(n.status)}</Body>
          <AmountText sources={[n]} open={revealed === n.id} onToggle={() => setRevealed((o) => toggleReveal(o, n.id))} style={st.amountText} />
          <AmountReveal sources={[n]} open={revealed === n.id} style={st.sub} />
          <Body muted>{n.description}</Body>
          <Body muted>{'Listing ends ' + date(n.listingExpiresAt) + ' · Refund window ' + n.cancelAfterDays + ' days'}</Body>
          <Body muted>{'Delivery: ' + (tiers.find((t) => t.id === n.shippingTier)?.label ?? 'Domestic express')}</Body>
          {canManageNeed(n) ? (
            confirmWithdraw === n.id ? (
              <>
                <Note kind="warn">{n.status === 'draft' ? 'Discard this draft?' : 'Withdraw this need? Donors will no longer see it. Gifts already made keep their own terms.'}</Note>
                <Button kind="danger" label={n.status === 'draft' ? 'Yes, discard draft' : 'Yes, withdraw need'} busy={busy} onPress={() => { void withdraw(n); }} />
                <Button kind="ghost" label="Keep it" disabled={busy} onPress={() => setConfirmWithdraw(null)} />
              </>
            ) : (
              <>
                <Button kind="ghost" label="Edit" disabled={busy} onPress={() => start(n)} />
                {n.status === 'open' && n.claimedByPro && !n.funded ? <Button kind="ghost" label="Release claim" disabled={busy} onPress={() => { void releaseClaim(n); }} /> : null}
                {n.status === 'draft' && charity?.canPublish !== false ? <Button label="Publish" disabled={busy} onPress={() => { void publish(n); }} /> : null}
                <Button kind="danger" label={n.status === 'draft' ? 'Discard draft' : 'Withdraw'} disabled={busy} onPress={() => setConfirmWithdraw(n.id)} />
              </>
            )
          ) : null}
        </View>
      ))}
      <Button kind="ghost" label="Refresh" disabled={busy} onPress={() => { setMsg(null); void load(); }} />
      <Body muted>{FOOTER_LINE}</Body>
    </Workspace>
  );
}

const st = StyleSheet.create({
  item: { borderTopWidth: 1, borderColor: theme.line2, paddingTop: 12, gap: 8, minWidth: 0 },
  heading: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 16, flexShrink: 1 },
  amount: { gap: 4 },
  amountText: { color: theme.ink, fontFamily: theme.font.semibold, fontSize: 17, paddingVertical: 10 },
  sub: { color: theme.muted, fontFamily: theme.font.body, fontSize: 14 },
  half: { flexBasis: '45%', flexGrow: 1, minWidth: 0 },
  third: { flexGrow: 1, flexBasis: 0, minWidth: 0 },
});
