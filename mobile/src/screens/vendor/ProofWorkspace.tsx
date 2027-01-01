/**
 * V2 proof workspace: Evidence (invoice + delivery record, hashes only) -> Drop-off (consent, live photo, live
 * location) -> Send & sign in Xaman. Files are hashed then deleted; only {kind, sha256} is sent.
 * Optional local delivery-details (.json) stays on this device: only its SHA-256 fingerprint joins the proof,
 * and it can be imported, shared, saved to Files, or printed as a PDF receipt.
 * No payout button: EscrowFinish stays on the vendor's own release engine / computer.
 */
import { useEffect, useState } from 'react';
import { FlatList, Text, View } from 'react-native';
import { ApiError, type ApiClient, type VendorGift } from '../../api/client.ts';
import { Body, Button, Check, Field, Note, Row, Steps, Title, Workspace, short, s as ks } from '../../ui/kit.tsx';
import { say } from '../../ui/copy.ts';
import { usePrivateScreen } from '../../platform/privacyScreen.ts';
import { useSigner, useXamanRecovered } from '../../flows/signer.tsx';
import { buildLocationBlock, sha256Hex, type EvidenceCommitment, type EvidenceKind, type GpsFix } from '../../security/proofHash.ts';
import { CONSENT_TEXT, MAX_EVIDENCE, evidenceProblem, hashFileThenDelete, hashLivePhotoThenDelete } from '../../security/evidence.ts';
import { currentFix, fileIO, pickFile, takePhoto } from '../../platform/device.ts';
import {
  buildDeliveryDetailsFilename,
  buildDeliveryProofFilename,
  buildDeliveryDetailsJson,
  parseDeliveryDetailsImportJson,
} from '../../shared/vendorJson.ts';
import { buildDeliveryReceiptPrintHtml } from '../../shared/vendorPrint.ts';
import {
  pickJsonTextFile,
  printHtmlDocument,
  saveFileToDevice,
  savePrintablePdfToDevice,
  shareTextExport,
} from '../../platform/exportFiles.ts';

const STEPS = ['Files', 'Drop-off', 'Send'] as const;
const KIND_LABEL: Record<EvidenceKind, string> = { invoice: 'Invoice', receipt: 'Receipt', photo: 'Photo', carrier_tracking: 'Tracking', signed_delivery_note: 'Signed note' };

export function ProofWorkspace({ api, gift, onBack, onSent }: { api: ApiClient; gift: VendorGift; onBack: () => void; onSent: () => void }) {
  const signer = useSigner();
  usePrivateScreen('vendor-proof');
  const [step, setStep] = useState(0);
  const [items, setItems] = useState<EvidenceCommitment[]>([]);
  const [kind, setKind] = useState<EvidenceKind>('invoice');
  const [daysAgo, setDaysAgo] = useState(0);
  const [deliveryBase, setDeliveryBase] = useState(() => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'));
  const [importedDeliveredAt, setImportedDeliveredAt] = useState<string | null>(null);
  const [detailEvidence, setDetailEvidence] = useState<EvidenceCommitment | null>(null);
  const [deliveredWhere, setDeliveredWhere] = useState('');
  const [deliveredNote, setDeliveredNote] = useState('');
  const [consentAt, setConsentAt] = useState<string | null>(null);
  const [photoMeta, setPhotoMeta] = useState<string | null>(null);
  const [fix, setFix] = useState<GpsFix | null>(null);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const needId = gift.gift.needId ?? gift.need?.id ?? gift.gift.escrowId ?? 'order';
  const clearPrivate = () => { setConsentAt(null); setPhotoMeta(null); setFix(null); };

  useXamanRecovered((event) => {
    if (event.request.kind !== 'proof' || event.request.ctx.screen !== 'vendor-proof' || event.request.ctx.id !== gift.gift.escrowId) return false;
    clearPrivate();
    if (event.discarded) setMsg({ kind: 'warn', text: 'Proof not signed. Start again.' });
    else onSent();
    return true;
  });

  const evidence = detailEvidence ? [...items, detailEvidence] : items;
  const problem = evidenceProblem(evidence);
  const add = async (from: 'file' | 'camera') => {
    if (evidence.length >= MAX_EVIDENCE) return setMsg({ kind: 'err', text: 'Up to 16 files.' });
    const f = from === 'file' ? await pickFile() : await takePhoto(); if (!f) return;
    const c = await hashFileThenDelete(fileIO, f, kind);
    setItems((x) => (x.some((i) => i.sha256 === c.sha256 && i.kind === c.kind) ? x : [...x, c]));
    setMsg({ kind: 'ok', text: KIND_LABEL[kind] + ' added. Only its fingerprint is kept.' });
  };

  const importDetailsJson = async () => {
    setMsg(null);
    const picked = await pickJsonTextFile();
    if (!picked.ok) {
      if (!picked.cancelled && picked.error) setMsg({ kind: 'err', text: picked.error });
      return;
    }
    const parsed = parseDeliveryDetailsImportJson(picked.text, needId);
    if (!parsed.ok) return setMsg({ kind: 'err', text: parsed.error });
    setDeliveredWhere(parsed.details.where);
    setDeliveredNote(parsed.details.note);
    setImportedDeliveredAt(parsed.details.deliveredAt);
    setMsg({ kind: 'ok', text: 'Loaded delivery details from ' + picked.name + '. They stay on this device.' });
  };

  const currentDeliveredIso = () => importedDeliveredAt ?? new Date(Date.parse(deliveryBase) - daysAgo * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const currentDetailsJson = () => buildDeliveryDetailsJson({
    needId,
    deliveredAt: currentDeliveredIso(),
    where: deliveredWhere,
    note: deliveredNote,
    files: items,
  });

  const shareDetails = async () => {
    try {
      await shareTextExport(buildDeliveryDetailsFilename(needId), currentDetailsJson());
    } catch {
      setMsg({ kind: 'err', text: 'Sharing did not finish.' });
    }
  };

  const saveDetails = async () => {
    const filename = buildDeliveryDetailsFilename(needId);
    const res = await saveFileToDevice(filename, currentDetailsJson(), 'application/json');
    if (res.saved) setMsg({ kind: 'ok', text: 'Saved ' + filename + '.' });
    else if (!res.cancelled) setMsg({ kind: 'err', text: res.error || 'Could not save file.' });
  };

  const printReceipt = async (savePdf: boolean) => {
    const html = buildDeliveryReceiptPrintHtml({
      needId,
      deliveredAt: currentDeliveredIso(),
      where: deliveredWhere.trim() || null,
      note: deliveredNote.trim() || null,
      files: items,
    });
    if (savePdf) {
      const filename = buildDeliveryProofFilename(needId);
      const res = await savePrintablePdfToDevice(filename, html);
      if (res.saved) setMsg({ kind: 'ok', text: 'Saved ' + filename + '.' });
      else if (!res.cancelled) setMsg({ kind: 'err', text: res.error || 'Could not save PDF.' });
    } else {
      try {
        await printHtmlDocument(html);
      } catch {
        setMsg({ kind: 'err', text: 'Printing did not finish.' });
      }
    }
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

  const detailsJson = currentDetailsJson();
  const hasDeliveryDetails = Boolean(deliveredWhere.trim() || deliveredNote.trim());

  useEffect(() => {
    let cancelled = false;
    if (!hasDeliveryDetails) {
      setDetailEvidence(null);
      return;
    }
    void sha256Hex(new TextEncoder().encode(detailsJson)).then((sha256) => {
      if (!cancelled) {
        setDetailEvidence((prev) => prev?.sha256 === sha256 ? prev : { kind: 'signed_delivery_note', sha256 });
      }
    }).catch((e) => {
      if (!cancelled) {
        setDetailEvidence(null);
        setMsg({ kind: 'err', text: say(e) });
      }
    });
    return () => { cancelled = true; };
  }, [detailsJson, hasDeliveryDetails]);

  const advanceStep = () => {
    setStep(step + 1);
  };

  const send = async () => {
    const escrowId = gift.gift.escrowId;
    if (!escrowId || problem || !consentAt || !photoMeta || !fix) return;
    setBusy(true); setMsg(null);
    try {
      const deliveredAt = currentDeliveredIso();
      const currentDetail: EvidenceCommitment | null = hasDeliveryDetails
        ? { kind: 'signed_delivery_note', sha256: await sha256Hex(new TextEncoder().encode(detailsJson)) }
        : null;
      const submittedEvidence = currentDetail ? [...items, currentDetail] : items;
      const evidenceError = evidenceProblem(submittedEvidence);
      if (evidenceError) { setMsg({ kind: 'err', text: evidenceError }); return; }
      const location = buildLocationBlock({ consentAcceptedAt: consentAt, gps: fix, photoMetadataSha256: photoMeta });
      // Brianne's rule: confirm it's you (Face ID / fingerprint or passcode) for EVERY proof. The API
      // spends one fresh step-up per proof (single use); a stale or spent one is re-checked once.
      if (!(await signer.confirmItsYou({ action: 'proof_submit', resourceId: escrowId }))) { setMsg({ kind: 'warn', text: 'Not sent: confirm it’s you with your fingerprint or passcode first.' }); return; }
      const submit = () => api.submitProof(escrowId, { evidence: submittedEvidence, deliveredAt, location });
      const t = await signer.sign({
        kind: 'proof',
        purpose: 'Sign your proof of delivery.',
        ctx: { screen: 'vendor-proof', id: escrowId },
        start: async () => {
          let r: Awaited<ReturnType<typeof submit>>;
          try { r = await submit(); }
          catch (e) {
            if (!(e instanceof ApiError && e.isStepUpRequired) || !(await signer.confirmItsYou({ action: 'proof_submit', resourceId: escrowId }))) throw e;
            r = await submit();
          }
          return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
        },
      });
      clearPrivate();
      if (t.state === 'done') onSent();
      else if (t.state === 'deferred') setMsg(null);
      else setMsg({ kind: 'warn', text: t.state === 'busy' ? 'Signing is busy. Try again in a minute, then send the proof again.' : 'Proof not signed. Start again.' });
    } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); }
  };

  const canNext = step === 0 ? !problem : step === 1 ? !!consentAt && !!photoMeta && !!fix : false;
  const footer = (
    <View style={{ width: '100%', gap: 8, alignItems: 'center' }}>
      {step < 2 ? <Button label="Next" onPress={() => { void advanceStep(); }} disabled={!canNext} /> : <Button label="Send proof" onPress={() => { void send(); }} busy={busy} />}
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
          <FlatList style={{ maxHeight: 110 }} data={evidence} keyExtractor={(i) => i.kind + i.sha256}
            renderItem={({ item }) => <Text style={ks.body}>{KIND_LABEL[item.kind]} · <Text style={{ fontFamily: 'Menlo', fontSize: 14 }}>{short(item.sha256)}</Text></Text>} />
          <Body muted>{evidence.length} / {MAX_EVIDENCE} · {problem ?? 'Ready.'}</Body>
          <Row>{[0, 1, 2].map((d) => <View key={d} style={{ flex: 1 }}><Button kind={!importedDeliveredAt && daysAgo === d ? 'primary' : 'ghost'} label={d === 0 ? 'Delivered today' : d === 1 ? 'Yesterday' : '2 days ago'} onPress={() => { setImportedDeliveredAt(null); setDeliveryBase(new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')); setDaysAgo(d); }} /></View>)}</Row>
          {importedDeliveredAt ? <Body muted>Delivered on {new Date(importedDeliveredAt).toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}</Body> : null}
          <Field
            label="Where it was delivered (stays on this device)"
            value={deliveredWhere}
            onChangeText={setDeliveredWhere}
            maxLength={200}
            placeholder="An address, or just the area"
          />
          <Field
            label="Notes (optional, stays on this device)"
            value={deliveredNote}
            onChangeText={setDeliveredNote}
            maxLength={300}
            placeholder="For example, who received it"
            wrapPlaceholder
          />
          <Button kind="ghost" label="Import delivery details (.json)" onPress={() => { void importDetailsJson(); }} />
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
          <Body>{evidence.length} file fingerprints · photo checked · location checked.</Body>
          <Body muted>Keep a copy of your delivery details. Its fingerprint is part of this proof.</Body>
          <Row>
            <View style={{ flex: 1 }}><Button kind="ghost" label="Share details JSON" onPress={() => { void shareDetails(); }} /></View>
            <View style={{ flex: 1 }}><Button kind="ghost" label="Save details JSON" onPress={() => { void saveDetails(); }} /></View>
          </Row>
          <Row>
            <View style={{ flex: 1 }}><Button kind="ghost" label="Print proof" onPress={() => { void printReceipt(false); }} /></View>
            <View style={{ flex: 1 }}><Button kind="ghost" label="Save proof PDF" onPress={() => { void printReceipt(true); }} /></View>
          </Row>
          <Body muted>You will sign in Xaman. This sends no money and costs nothing. After the charity confirms, your own payment tool completes the payment. You can also complete it from VeriChar on a computer.</Body>
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
