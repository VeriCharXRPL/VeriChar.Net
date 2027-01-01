/**
 * C2 Confirm workspace, web order (UI spec D-1): Review -> Verify (consent + receipt photo + location) -> Slide
 * -> step-up (5 min) -> fresh live location -> start decision -> Xaman -> finish -> hand-off.
 * Report a problem needs no step-up and no location. Photo is hashed then deleted; location is never shown.
 */
import { useState } from 'react';
import { FlatList, Text, View } from 'react-native';
import { ApiError, type ApiClient } from '../../api/client.ts';
import { Body, Button, Check, Note, Steps, Title, Workspace, short, s as ks } from '../../ui/kit.tsx';
import { SlideToConfirm } from '../../ui/SlideToConfirm.tsx';
import { say } from '../../ui/copy.ts';
import { AmountReveal, AmountText } from '../../ui/Amount.tsx';
import { usePrivateScreen } from '../../platform/privacyScreen.ts';
import { useSigner, useXamanRecovered } from '../../flows/signer.tsx';
import { buildLocationBlock, type GpsFix } from '../../security/proofHash.ts';
import { CONSENT_TEXT, hashLivePhotoThenDelete } from '../../security/evidence.ts';
import { currentFix, fileIO, takePhoto } from '../../platform/device.ts';
import type { QueueItem } from './CharityQueue.tsx';

const STEPS = ['Review', 'Verify', 'Confirm'] as const;

export function ConfirmWorkspace({ api, item, onBack, onConfirmed }: { api: ApiClient; item: QueueItem; onBack: () => void; onConfirmed: () => void }) {
  const signer = useSigner();
  usePrivateScreen('charity-confirm');
  const proof = item.gift.proof!;
  const [step, setStep] = useState(0);
  const [showSettle, setShowSettle] = useState(false);
  const [dispute, setDispute] = useState(false);
  const [reason, setReason] = useState<string | null>(null);
  // in memory only, for this workspace only; cleared on submit / cancel / unmount
  const [consentAt, setConsentAt] = useState<string | null>(null);
  const [photoMeta, setPhotoMeta] = useState<string | null>(null);
  const [fix, setFix] = useState<GpsFix | null>(null);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const clearPrivate = () => { setConsentAt(null); setPhotoMeta(null); setFix(null); };
  useXamanRecovered((event) => {
    if (event.request.kind !== 'decision' || event.request.ctx.id !== proof.id) return false;
    if (event.request.ctx.screen === 'charity-confirm') {
      clearPrivate();
      if (event.discarded) setMsg({ kind: 'warn', text: 'Confirming did not finish. Start again.' });
      else onConfirmed();
      return true;
    }
    if (event.request.ctx.screen === 'charity-dispute') {
      if (event.discarded) setMsg({ kind: 'warn', text: 'Not reported. Nothing was sent.' });
      else { setMsg({ kind: 'ok', text: 'Reported. The gift is paused; the donor can get a refund after the refund date.' }); setTimeout(onBack, 1500); }
      return true;
    }
    return false;
  });
  const ready = !!consentAt && !!photoMeta && !!fix;

  // One-tap drop-off capture: live receipt photo + foreground GPS fix in a single tap (zero background tracking).
  const captureDropOff = async () => {
    if (!consentAt) return setMsg({ kind: 'err', text: 'First tick “I agree” above.' });
    const f = await takePhoto(); if (!f) return;
    const r = await hashLivePhotoThenDelete(fileIO, f);
    setPhotoMeta(r.photoMetadataSha256);
    try {
      const g = await currentFix();
      if (!g) {
        setFix(null);
        return setMsg({ kind: 'err', text: 'Photo checked and deleted, but location is off for VeriChar. Allow it “While using the app” and tap Take drop-off photo again.' });
      }
      setFix(g);
      setMsg({ kind: 'ok', text: `Drop-off photo and live location checked (about ${Math.round(g.accuracyMeters)} m). Photo deleted from this phone.` });
    } catch (e) {
      setFix(null);
      setMsg({ kind: 'err', text: say(e) });
    }
  };

  const confirm = async () => {
    if (!ready) return;
    setBusy(true); setMsg(null);
    try {
      const grant = { action: 'delivery_confirm' as const, resourceId: proof.id };
      if (!(await signer.confirmItsYou(grant))) { setMsg({ kind: 'warn', text: 'Not confirmed. Slide again when you are ready.' }); return; }
      const live = await currentFix();
      if (!live) { setMsg({ kind: 'err', text: 'We need your current location to confirm.' }); return; }
      const location = buildLocationBlock({ consentAcceptedAt: consentAt!, gps: live, photoMetadataSha256: photoMeta! });
      const t = await signer.sign({ kind: 'decision', purpose: 'Confirm this delivery for your charity.', ctx: { screen: 'charity-confirm', id: proof.id }, start: async () => { let r: Awaited<ReturnType<typeof api.decideDelivery>>; try { r = await api.decideDelivery(proof.id, { decision: 'confirm', location }); } catch (e) { if (!(e instanceof ApiError && e.isStepUpRequired) || !(await signer.confirmItsYou(grant))) throw e; r = await api.decideDelivery(proof.id, { decision: 'confirm', location }); } return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt }; } });
      clearPrivate();
      if (t.state === 'done') onConfirmed(); else if (t.state === 'deferred') setMsg(null); else setMsg({ kind: 'warn', text: t.state === 'cancelled' ? 'Not confirmed. Nothing was sent.' : 'Confirming did not finish. Start again.' });
    } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); }
  };
  const report = async () => {
    if (!reason) return;
    setBusy(true);
    try {
      const t = await signer.sign({ kind: 'decision', purpose: 'Report a problem with this delivery.', ctx: { screen: 'charity-dispute', id: proof.id }, start: async () => { const r = await api.decideDelivery(proof.id, { decision: 'dispute', reason }); return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt }; } });
      if (t.state === 'done') { setMsg({ kind: 'ok', text: 'Reported. The gift is paused; the donor can get a refund after the refund date.' }); setTimeout(onBack, 1500); }
      else if (t.state === 'deferred') setMsg(null);
      else setMsg({ kind: 'warn', text: 'Not reported. Nothing was sent.' });
    } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); }
  };

  const footer = (
    <View style={{ width: '100%', gap: 8, alignItems: 'center' }}>
      {dispute ? <Button label="Back" kind="ghost" onPress={() => setDispute(false)} />
        : step < 2 ? <Button label="Next" onPress={() => setStep(step + 1)} disabled={step === 1 && !ready} />
        : null}
      <Button label={step === 0 || dispute ? 'Close' : 'Back'} kind="ghost" onPress={() => { if (step === 0 || dispute) { clearPrivate(); onBack(); } else setStep(step - 1); }} />
    </View>
  );

  if (dispute) {
    return (
      <Workspace subtitle="Report a problem" footer={footer}>
        <Title>What went wrong?</Title>
        {item.reasons.map((r) => <Check key={r.code} label={r.label} value={reason === r.code} onChange={() => setReason(r.code)} />)}
        <Button label="Approve and report" kind="danger" onPress={() => { void report(); }} disabled={!reason} busy={busy} />
        {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
      </Workspace>
    );
  }
  return (
    <Workspace subtitle="Confirm delivery" footer={footer}>
      <Steps labels={STEPS} at={step} />
      {step === 0 ? (
        <>
          <Title>{item.need.item ?? 'Order'}{item.need.quantity ? ' × ' + item.need.quantity : ''}</Title>
          <Body>{item.need.vendor?.name ?? 'Vendor'} · <AmountText sources={[item.need]} open={showSettle} onToggle={() => setShowSettle((o) => !o)} /> · Gift tag {item.gift.escrow.destinationTag ?? '—'}</Body>
          <AmountReveal sources={[item.need]} open={showSettle} style={ks.body} />
          <Body muted>Refund date {item.gift.escrow.refundWindowOpensAt ? new Date(item.gift.escrow.refundWindowOpensAt).toLocaleDateString() : '—'} · Delivered {proof.deliveredAt ? new Date(proof.deliveredAt).toLocaleDateString() : '—'}</Body>
          <FlatList style={{ maxHeight: 140 }} data={proof.evidence ?? []} keyExtractor={(e, i) => e.sha256 + i}
            renderItem={({ item: e }) => <Text style={ks.body}>{e.label ?? e.kind} · <Text style={{ fontFamily: 'Menlo', fontSize: 14 }}>{short(e.sha256)}</Text></Text>} />
          <Body muted>The vendor sent verification codes for their files, never the files themselves.</Body>
          {item.gift.canDispute ? <Button label="Report a problem" kind="danger" onPress={() => setDispute(true)} /> : null}
        </>
      ) : step === 1 ? (
        <>
          <Title>Check what arrived</Title>
          <Check label={CONSENT_TEXT.charity.title} value={!!consentAt} onChange={(v) => { if (v) setConsentAt(new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')); else clearPrivate(); }} />
          <Body muted>{CONSENT_TEXT.charity.note}</Body>
          <Button label={photoMeta && fix ? 'Drop-off photo & location checked ✓ (retake)' : 'Take drop-off photo'} kind="primary" onPress={() => { void captureDropOff(); }} />
        </>
      ) : (
        <>
          <Title>Confirm delivery</Title>
          <Body>Sliding confirms the delivery and gives the vendor your approval for payment. VeriChar never holds the money.</Body>
          <SlideToConfirm label="Slide to confirm delivery" disabled={!ready || busy || !item.gift.canConfirm} reason={!item.gift.canConfirm ? 'Confirming is paused right now' : 'Finish the checks first'} onComplete={() => { void confirm(); }} />
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
