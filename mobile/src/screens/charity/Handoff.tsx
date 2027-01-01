/**
 * C3 hand-off: after the charity confirms, re-lock the charity's half of the release unlock to the vendor's
 * VERIFIED key on this phone (verifyPartyKeys, then relockCharityHalf, as charity.html releaseFromDevice) and upload
 * it. Idempotent: charity_half_already_set counts as success. VeriChar submits nothing and holds nothing.
 */
import { useEffect, useRef, useState } from 'react';
import type { ApiClient } from '../../api/client.ts';
import { ApiError } from '../../api/client.ts';
import { Body, Button, Note, Title, Workspace } from '../../ui/kit.tsx';
import { plain, say } from '../../ui/copy.ts';
import { usePrivateScreen } from '../../platform/privacyScreen.ts';
import { useSigner } from '../../flows/signer.tsx';
import { isVaultOpen, relockForVendor, VaultError } from '../../crypto/vault.ts';
import type { QueueItem } from './CharityQueue.tsx';

type Row = 'confirmed' | 'unlocked' | 'sealed' | 'handed';
const LABEL: Record<Row, string> = { confirmed: 'Confirmed', unlocked: 'Unlocked', sealed: 'Sealed for the vendor', handed: 'Handed over' };

export function Handoff({ api, item, onDone }: { api: ApiClient; item: QueueItem; onDone: () => void }) {
  const signer = useSigner();
  usePrivateScreen('charity-handoff');
  const [done, setDone] = useState<Row[]>(['confirmed']);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const started = useRef(false);

  async function release() {
    setBusy(true); setMsg(null);
    try {
      const condition = item.gift.escrow.condition;
      const kit = await api.getReleaseKit(condition);
      if (kit.release.state === 'ready' || kit.release.state === 'released') { setDone(['confirmed', 'unlocked', 'sealed', 'handed']); return; }
      if (kit.release.state !== 'waiting_for_charity_half') { setMsg({ kind: 'warn', text: 'Not ready yet. Try again in a moment.' }); return; }
      const grant = { action: 'release_handoff' as const, ...(item.gift.proof ? { resourceId: item.gift.proof.id } : {}) };
      if (!isVaultOpen() && !(await signer.confirmItsYou(item.gift.proof ? grant : undefined))) { setMsg({ kind: 'warn', text: 'Unlock to hand your part to the vendor.' }); return; }
      if (!isVaultOpen()) { setMsg({ kind: 'warn', text: 'Your vault is still locked. Open it with your fingerprint or passkey, or your Vault Recovery Kit.' }); return; }
      setDone(['confirmed', 'unlocked']);
      const keys = await api.getReleaseKeys(kit.gift.needId);
      const vendorAddress = item.gift.proof?.vendorAddress ?? item.need.vendor?.address;
      if (!vendorAddress) throw new VaultError('vendor_key_unverified');
      const half = await relockForVendor({ kit, keys, need: { id: kit.gift.needId, vendorAddress }, network: 'testnet' });
      setDone(['confirmed', 'unlocked', 'sealed']);
      let attempt = 0;
      for (;;) {
        try { await api.postCharityHalf(condition, half); break; } catch (e) {
          if (e instanceof ApiError && e.code === 'charity_half_already_set') break;
          if (e instanceof ApiError && e.isStepUpRequired && attempt++ === 0 && (await signer.confirmItsYou(item.gift.proof ? grant : (e.body as { grant?: import('../../api/client.ts').StepUpGrant } | null)?.grant))) continue; // third 5-minute check (D-3)
          throw e;
        }
      }
      setDone(['confirmed', 'unlocked', 'sealed', 'handed']);
    } catch (e) { setMsg({ kind: 'err', text: e instanceof VaultError ? plain(e.code) : say(e) }); } finally { setBusy(false); }
  }
  useEffect(() => { if (!started.current) { started.current = true; void release(); } }, []);
  const finished = done.includes('handed');
  return (
    <Workspace subtitle="Hand-off" footer={<Button label={finished ? 'Done' : 'Back to deliveries'} kind={finished ? 'primary' : 'ghost'} onPress={onDone} />}>
      <Title>{finished ? 'Handed to the vendor' : 'Handing over…'}</Title>
      {(Object.keys(LABEL) as Row[]).map((r) => <Body key={r}>{done.includes(r) ? '✓' : '○'} {LABEL[r]}</Body>)}
      {finished ? <Body muted>The vendor’s own payment tool completes the payment. VeriChar submits nothing and holds nothing.</Body> : null}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
      {!finished ? <Button label="Continue hand-off" onPress={() => { void release(); }} busy={busy} /> : null}
    </Workspace>
  );
}
