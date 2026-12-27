/**
 * Charity hand-off to Xaman, AFTER VeriChar sign-in (screens/AccountSignIn.tsx): the first Xaman step in the app.
 *   1 Connect the charity (EIN + Xaman): the 2-hour Charity Portal sign-in that confirming deliveries needs.
 *   2 The first time only: link that same Xaman account to the VeriChar account (deferred link, M2), so the
 *     charity half can be handed over later (the server matches role + linked address; nothing is sent, no fee).
 * A different Xaman account than the one already linked is refused (account_mismatch), never silently switched.
 */
import { useEffect, useState } from 'react';
import type { ApiClient } from '../../api/client.ts';
import { Body, Button, Field, Note, Title, Workspace } from '../../ui/kit.tsx';
import { plain, say } from '../../ui/copy.ts';
import { useSigner } from '../../flows/signer.tsx';
import { linkAccount } from '../../flows/linkAccount.ts';
import { linkedAddress } from '../../auth/signInSteps.ts';
import { sessions } from '../../state/sessions.ts';

export function CharitySignIn({ api, onReady, onSettings, onMenu }: { api: ApiClient; onReady: (address?: string) => void; onSettings: () => void; onMenu?: () => void }) {
  const signer = useSigner();
  const [ein, setEin] = useState('');
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<void>) => { setBusy(true); setMsg(null); try { await fn(); } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); } };

  /** True once the VeriChar account is linked to the charity's Xaman account (links it the first time). */
  const ensureLinked = async (portalAddress: string): Promise<boolean> => {
    const linked = linkedAddress(await api.getSecurity());
    if (linked) {
      if (linked === portalAddress) return true;
      setMsg({ kind: 'err', text: plain('account_mismatch') });
      return false;
    }
    setMsg({ kind: 'info', text: 'One more quick signature links your charity to your VeriChar account. You only do this once.' });
    const r = await linkAccount(api, signer, portalAddress, { screen: 'charity-signin' });
    if (r.state === 'linked') return true;
    setMsg(r.state === 'cancelled' ? { kind: 'warn', text: 'Linking cancelled. You can try again.' } : { kind: 'err', text: plain(r.code) });
    return false;
  };
  const continueWithPortal = () => run(async () => { const a = sessions.portal()?.address; if (a && (await ensureLinked(a))) onReady(a); });
  useEffect(() => { if (sessions.portal()) void continueWithPortal(); }, []);

  const portalSignIn = () => run(async () => {
    const digits = ein.replace(/\D/g, '');
    if (digits.length !== 9) return setMsg({ kind: 'err', text: 'Enter your 9-digit EIN.' });
    const t = await signer.sign({ kind: 'portal', purpose: 'Sign in to your Charity Portal.', ctx: { screen: 'charity-signin' }, start: async () => { const r = await api.charityXamanStart(digits); return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.signUrl, expiresAt: r.expiresAt }; } });
    setEin('');
    if (t.state !== 'done') return setMsg({ kind: 'warn', text: t.state === 'cancelled' ? 'Sign-in cancelled.' : 'Sign-in did not finish. Try again.' });
    const s = (t.result as { session?: { token: string; expiresAt: string; address: string } }).session;
    if (!s) return setMsg({ kind: 'warn', text: 'That request was already used. Start again.' });
    await sessions.set('portal', { token: s.token, expiresAt: s.expiresAt, address: s.address });
    if (await ensureLinked(s.address)) onReady(s.address);
  });

  const portal = sessions.portal();
  return (
    <Workspace subtitle="Charity" onMenu={onMenu} footer={<Button label="Settings" kind="ghost" onPress={onSettings} />}>
      <Title>Connect your charity</Title>
      <Body>Confirming deliveries needs your charity’s Xaman account. It is a sign request, not a payment: nothing is sent and there is no fee.</Body>
      {portal ? (
        <Button label="Link in Xaman" onPress={() => { void continueWithPortal(); }} busy={busy} />
      ) : (
        <>
          <Field label="EIN (9 digits)" value={ein} onChangeText={setEin} keyboardType="number-pad" maxLength={10} autoComplete="off" />
          <Button label="Sign in with Xaman" onPress={() => { void portalSignIn(); }} busy={busy} />
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
