/**
 * A2 + A3 + A4 in one centered card with a 4-step stepper (UI spec 3.3):
 *   1 Charity sign-in (EIN + Xaman)  2 VeriChar sign-in (Xaman)  3 Passcode (also unlocks the vault)  4 2-step code
 * First-time passcode / 2-step / vault set-up stays on verichar.net/account (Decision O-2, M1 scope).
 */
import { useState } from 'react';
import * as Linking from 'expo-linking';
import type { ApiClient } from '../../api/client.ts';
import { Body, Button, Check, Field, Note, Row, Steps, Title, Workspace } from '../../ui/kit.tsx';
import { say } from '../../ui/copy.ts';
import { useSigner } from '../../flows/signer.tsx';
import { sessions } from '../../state/sessions.ts';
import { deriveAuthVerifier, openVaultWithPasscode } from '../../crypto/vault.ts';
import type { createHardwareSlot } from '../../crypto/hardwareSlot.ts';
import { View } from 'react-native';

const STEPS = ['Charity', 'Sign in', 'Passcode', '2-step'] as const;
type Method = 'totp' | 'email' | 'sms' | 'recovery';

export function CharitySignIn({ api, hardware, onAccount, onReady, onSettings }: { api: ApiClient; hardware: ReturnType<typeof createHardwareSlot> | null; onAccount: (id: string) => void; onReady: () => void; onSettings: () => void }) {
  const signer = useSigner();
  const [step, setStep] = useState(sessions.portal() ? (sessions.account() ? 2 : 1) : 0);
  const [ein, setEin] = useState('');
  const [passcode, setPasscode] = useState('');
  const [useBio, setUseBio] = useState(false);
  const [method, setMethod] = useState<Method>('totp');
  const [code, setCode] = useState('');
  const [challengeId, setChallengeId] = useState<string | undefined>();
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [needsWeb, setNeedsWeb] = useState(false);
  const run = async (fn: () => Promise<void>) => { setBusy(true); setMsg(null); try { await fn(); } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); } };

  const portalSignIn = () => run(async () => {
    const digits = ein.replace(/\D/g, '');
    if (digits.length !== 9) return setMsg({ kind: 'err', text: 'Enter your 9-digit EIN.' });
    const t = await signer.sign({ kind: 'portal', purpose: 'Sign in to your Charity Portal.', ctx: { screen: 'charity-signin' }, start: async () => { const r = await api.charityXamanStart(digits); return { requestId: r.requestId, requestSecret: r.requestSecret, signUrl: r.signUrl, expiresAt: r.expiresAt }; } });
    setEin('');
    if (t.state !== 'done') return setMsg({ kind: 'warn', text: t.state === 'cancelled' ? 'Sign-in cancelled.' : 'Sign-in did not finish. Try again.' });
    const s = (t.result as { session?: { token: string; expiresAt: string; address: string } }).session;
    if (!s) return setMsg({ kind: 'warn', text: 'That request was already used. Start again.' });
    await sessions.set('portal', { token: s.token, expiresAt: s.expiresAt, address: s.address });
    setStep(1);
  });

  const accountSignIn = () => run(async () => {
    const address = sessions.portal()?.address;
    if (!address) { setStep(0); return; }
    const t = await signer.sign({ kind: 'account', purpose: 'Sign in to your VeriChar account.', ctx: { screen: 'charity-signin' }, start: async () => { const r = await api.signInChallenge('charity', address); return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt }; } });
    if (t.state !== 'done') return setMsg({ kind: 'warn', text: t.state === 'cancelled' ? 'Sign-in cancelled.' : 'Sign-in did not finish. Try again.' });
    const r = t.result as { token?: string; expiresAt?: string };
    if (!r.token || !r.expiresAt) return setMsg({ kind: 'warn', text: 'That request was already used. Start again.' });
    await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
    const sec = await api.getSecurity();
    onAccount(sec.account.id);
    if (!sec.passcode.set) { setNeedsWeb(true); return; }
    setStep(2);
  });

  const passcodeStep = () => run(async () => {
    if (!passcode) return setMsg({ kind: 'err', text: 'Enter your passcode.' });
    setMsg({ kind: 'info', text: 'Checking on this phone…' });
    const sec = await api.getSecurity(); const acct = sessions.account();
    if (!acct) { setStep(1); return; }
    const vault = await api.getVault().catch(() => null);
    const verifier = vault
      ? await openVaultWithPasscode(vault.vault, passcode, { accountId: sec.account.id, sessionExpiresAt: acct.expiresAt, beforeWipe: useBio && hardware ? (dek, payload) => hardware.enable(vault.vault, sec.account.id, dek, payload) : undefined })
      : await deriveAuthVerifier(passcode, (await api.getKdf()).kdf);
    setPasscode('');
    const r = await api.verifyPasscode(verifier);
    if (!vault) setNeedsWeb(true);
    if (r.secondFactorRequired) { setStep(3); setMsg(null); } else onReady();
  });

  const sendCode = (m: 'email' | 'sms') => run(async () => { const r = await api.sendSecondFactor(m); setChallengeId(r.challengeId); setMsg({ kind: 'ok', text: 'Code sent to ' + r.sentTo + '.' }); });
  const codeStep = () => run(async () => { await api.verifySecondFactor(method, code.trim(), challengeId); setCode(''); onReady(); });

  return (
    <Workspace subtitle="Charity" footer={<Button label="Settings" kind="ghost" onPress={onSettings} />}>
      <Steps labels={STEPS} at={step} />
      {needsWeb ? (
        <>
          <Title>One-time set-up first</Title>
          <Body>Set your passcode, 2-step code and VeriChar vault on verichar.net/account, then come back here.</Body>
          <Button label="Open verichar.net/account" onPress={() => { void Linking.openURL('https://verichar.net/account'); }} />
        </>
      ) : step === 0 ? (
        <>
          <Title>Sign in to your charity</Title>
          <Field label="EIN (9 digits)" value={ein} onChangeText={setEin} keyboardType="number-pad" maxLength={10} autoComplete="off" />
          <Button label="Sign in with Xaman" onPress={() => { void portalSignIn(); }} busy={busy} />
        </>
      ) : step === 1 ? (
        <>
          <Title>Sign in to VeriChar</Title>
          <Body>One more quick signature in Xaman for your passcode and 2-step check.</Body>
          <Button label="Sign in with Xaman" onPress={() => { void accountSignIn(); }} busy={busy} />
        </>
      ) : step === 2 ? (
        <>
          <Title>Your passcode</Title>
          <Field label="VeriChar passcode" value={passcode} onChangeText={setPasscode} secureTextEntry autoComplete="current-password" textContentType="password" />
          {hardware ? <Check label="Use Face ID / fingerprint on this phone next time" value={useBio} onChange={setUseBio} /> : null}
          <Button label="Continue" onPress={() => { void passcodeStep(); }} busy={busy} />
          <Body muted>Checked on this phone. VeriChar never sees your passcode.</Body>
        </>
      ) : (
        <>
          <Title>2-step code</Title>
          <Row>
            {(['totp', 'email', 'sms', 'recovery'] as const).map((m) => (
              <View key={m} style={{ flexBasis: '22%', flexGrow: 1 }}><Button kind={method === m ? 'primary' : 'ghost'} label={m === 'totp' ? 'App' : m === 'sms' ? 'Text' : m === 'email' ? 'Email' : 'Recovery'} onPress={() => { setMethod(m); setChallengeId(undefined); }} /></View>
            ))}
          </Row>
          {method === 'email' || method === 'sms' ? <Button kind="ghost" label={challengeId ? 'Send a new code' : 'Send me a code'} onPress={() => { void sendCode(method); }} disabled={busy} /> : null}
          <Field label={method === 'recovery' ? 'Recovery code' : '6-digit code'} value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType={method === 'recovery' ? 'default' : 'number-pad'} />
          <Button label="Finish" onPress={() => { void codeStep(); }} busy={busy} disabled={!code.trim()} />
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
