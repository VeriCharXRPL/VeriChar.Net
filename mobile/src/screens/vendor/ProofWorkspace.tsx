/**
 * V2 proof workspace: Evidence (invoice + delivery record, hashes only) -> Drop-off (consent, live photo, live
 * location) -> Send & sign in Xaman. Files are hashed then deleted; only {kind, sha256} is sent. No free text.
 * No payout button: EscrowFinish stays on the vendor's own release engine / computer.
 */
import { useState } from 'react';
import { FlatList, Text, View } from 'react-native';
import { ApiError, type ApiClient, type VendorGift } from '../../api/client.ts';
import { Body, Button, Check, Note, Row, Steps, Title, Workspace, short, s as ks } from '../../ui/kit.tsx';
import { say } from '../../ui/copy.ts';
import { usePrivateScreen } from '../../platform/privacyScreen.ts';
import { useSigner, useXamanRecovered } from '../../flows/signer.tsx';
import { buildLocationBlock, type EvidenceCommitment, type EvidenceKind, type GpsFix } from '../../security/proofHash.ts';
import { CONSENT_TEXT, MAX_EVIDENCE, evidenceProblem, hashFileThenDelete, hashLivePhotoThenDelete } from '../../security/evidence.ts';
import { currentFix, fileIO, pickFile, takePhoto } from '../../platform/device.ts';

const STEPS = ['Files', 'Drop-off', 'Send'] as const;
const KIND_LABEL: Record<EvidenceKind, string> = { invoice: 'Invoice', receipt: 'Receipt', photo: 'Photo', carrier_tracking: 'Tracking', signed_delivery_note: 'Signed note' };

export function ProofWorkspace({ api, gift, onBack, onSent }: { api: ApiClient; gift: VendorGift; onBack: () => void; onSent: () => void }) {
  const signer = useSigner();
  usePrivateScreen('vendor-proof');
  const [step, setStep] = useState(0);
  const [items, setItems] = useState<EvidenceCommitment[]>([]);
  const [kind, setKind] = useState<EvidenceKind>('invoice');
  const [daysAgo, setDaysAgo] = useState(0);
  const [consentAt, setConsentAt] = useState<string | null>(null);
  const [photoMeta, setPhotoMeta] = useState<string | null>(null);
  const [fix, setFix] = useState<GpsFix | null>(null);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const clearPrivate = () => { setConsentAt(null); setPhotoMeta(null); setFix(null); };
  useXamanRecovered((event) => {
    if (event.request.kind !== 'proof' || event.request.ctx.screen !== 'vendor-proof' || event.request.ctx.id !== gift.gift.escrowId) return false;
    clearPrivate();
    if (event.discarded) setMsg({ kind: 'warn', text: 'Proof not signed. Start again.' });
    else onSent();
    return true;
  });
  const problem = evidenceProblem(items);
  const add = async (from: 'file' | 'camera') => {
    if (items.length >= MAX_EVIDENCE) return setMsg({ kind: 'err', text: 'Up to 16 files.' });
    const f = from === 'file' ? await pickFile() : await takePhoto(); if (!f) return;
    const c = await hashFileThenDelete(fileIO, f, kind);
    setItems((x) => (x.some((i) => i.sha256 === c.sha256 && i.kind === c.kind) ? x : [...x, c]));
    setMsg({ kind: 'ok', text: KIND_LABEL[kind] + ' added. Only its fingerprint is kept.' });
  };
  // One-tap drop-off capture: live photo + foreground GPS fix in a single tap (zero background tracking).
  const captureDropOff = async () => {
    if (!consentAt) return setMsg({ kind: 'err', text: 'First tick “I agree” above.' });
    const f = await takePhoto(); if (!f) return;
    const r = await hashLivePhotoThenDelete(fileIO, f);
    setPhotoMeta(r.photoMetadataSha256);
    setItems((x) => (x.some((i) => i.sha256 === r.commitment.sha256) ? x : [...x, r.commitment]));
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
  const send = async () => {
    const escrowId = gift.gift.escrowId;
    if (!escrowId || problem || !consentAt || !photoMeta || !fix) return;
    setBusy(true); setMsg(null);
    try {
      const deliveredAt = new Date(Date.now() - daysAgo * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
      const location = buildLocationBlock({ consentAcceptedAt: consentAt, gps: fix, photoMetadataSha256: photoMeta });
      // Brianne's rule: confirm it's you (Face ID / fingerprint or passcode) for EVERY proof. The API
      // spends one fresh step-up per proof (single use); a stale or spent one is re-checked once.
      if (!(await signer.confirmItsYou())) { setMsg({ kind: 'warn', text: 'Not sent: confirm it’s you with your fingerprint or passcode first.' }); return; }
      const submit = () => api.submitProof(escrowId, { evidence: items, deliveredAt, location });
      const t = await signer.sign({ kind: 'proof', purpose: 'Sign your proof of delivery.', ctx: { screen: 'vendor-proof', id: escrowId }, start: async () => { let r: Awaited<ReturnType<typeof submit>>; try { r = await submit(); } catch (e) { if (!(e instanceof ApiError && e.isStepUpRequired) || !(await signer.confirmItsYou())) throw e; r = await submit(); } return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt }; } });
      clearPrivate();
      if (t.state === 'done') onSent();
      else if (t.state === 'deferred') setMsg(null);
      else setMsg({ kind: 'warn', text: t.state === 'busy' ? 'Signing is busy. Try again in a minute, then send the proof again.' : 'Proof not signed. Start again.' });
    } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); }
  };
  const canNext = step === 0 ? !problem : step === 1 ? !!consentAt && !!photoMeta && !!fix : false;
  const footer = (
    <View style={{ width: '100%', gap: 8, alignItems: 'center' }}>
      {step < 2 ? <Button label="Next" onPress={() => setStep(step + 1)} disabled={!canNext} /> : <Button label="Send proof" onPress={() => { void send(); }} busy={busy} />}
      <Button label={step === 0 ? 'Close' : 'Back'} kind="ghost" onPress={() => { if (step === 0) { clearPrivate(); onBack(); } else setStep(step - 1); }} />
    </View>
  );
  return (
    <Workspace subtitle="Proof of delivery" footer={footer}>
      <Steps labels={STEPS} at={step} />
      {step === 0 ? (
        <>
          <Title>Invoice and delivery record</Title>
          <Row>{(Object.keys(KIND_LABEL) as EvidenceKind[]).map((k) => <View key={k} style={{ flexBasis: '30%', flexGrow: 1 }}><Button kind={kind === k ? 'primary' : 'ghost'} label={KIND_LABEL[k] + (k === 'invoice' ? ' *' : '')} onPress={() => setKind(k)} /></View>)}</Row>
          <Row>
            <View style={{ flex: 1 }}><Button kind="ghost" label="Choose a file" onPress={() => { void add('file'); }} /></View>
            <View style={{ flex: 1 }}><Button kind="ghost" label="Take a photo" onPress={() => { void add('camera'); }} /></View>
          </Row>
          <FlatList style={{ maxHeight: 110 }} data={items} keyExtractor={(i) => i.kind + i.sha256}
            renderItem={({ item }) => <Text style={ks.body}>{KIND_LABEL[item.kind]} · <Text style={{ fontFamily: 'Menlo', fontSize: 12.5 }}>{short(item.sha256)}</Text></Text>} />
          <Body muted>{items.length} / {MAX_EVIDENCE} · {problem ?? 'Ready.'}</Body>
          <Row>{[0, 1, 2].map((d) => <View key={d} style={{ flex: 1 }}><Button kind={daysAgo === d ? 'primary' : 'ghost'} label={d === 0 ? 'Delivered today' : d === 1 ? 'Yesterday' : '2 days ago'} onPress={() => setDaysAgo(d)} /></View>)}</Row>
        </>
      ) : step === 1 ? (
        <>
          <Title>Drop-off check</Title>
          <Check label={CONSENT_TEXT.vendor.title} value={!!consentAt} onChange={(v) => { if (v) setConsentAt(new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')); else clearPrivate(); }} />
          <Body muted>{CONSENT_TEXT.vendor.note}</Body>
          <Button label={photoMeta && fix ? 'Drop-off photo & location checked ✓ (retake)' : 'Take drop-off photo'} kind="primary" onPress={() => { void captureDropOff(); }} />
        </>
      ) : (
        <>
          <Title>Send and sign</Title>
          <Body>{items.length} file fingerprints · photo checked · location checked.</Body>
          <Body muted>You will sign in Xaman. This sends no money and costs nothing. After the charity confirms, your own payment tool completes the payment. You can also complete it from VeriChar on a computer.</Body>
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
