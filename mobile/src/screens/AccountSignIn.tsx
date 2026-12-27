/**
 * M2 sign-in, one centered card for charities and vendors (UI spec 3.3 layout, plain words only):
 *   1 Sign in: email or mobile number, then a 6-digit code (sign-up and sign-in are the same step; no Xaman here)
 *   2 Passcode: create one (first time) or enter it. Derived on this phone; only a one-way verifier is sent.
 *   3 2-step: turn it on (authenticator app, or a DIFFERENT email / number) or enter a code -> full session.
 * Xaman comes later, only when a delivery or release needs a signature (deferred link, flows/linkAccount.ts).
 * People who already sign in with Xaman can still do that from a secondary button (backward compatible).
 */
import { useEffect, useState } from 'react';
import * as Linking from 'expo-linking';
import { View } from 'react-native';
import type { ApiClient, SecurityStatus } from '../api/client.ts';
import { Body, Button, Check, Field, FOOTER_LINE, Note, Row, Steps, Title, Workspace } from '../ui/kit.tsx';
import { say } from '../ui/copy.ts';
import { useSigner } from '../flows/signer.tsx';
import { sessions } from '../state/sessions.ts';
import { deriveAuthVerifier, MIN_PASSCODE_LENGTH, newPasscodeVerifier } from '../crypto/vault.ts';
import { newPasscodeProblem, nextStep, parseContact } from '../auth/signInSteps.ts';
import { usePrivateScreen } from '../platform/privacyScreen.ts';
import type { CompanionRole } from '../security/scopeGuard.ts';

const STEPS = ['Sign in', 'Passcode', '2-step'] as const;
const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
type Stage = 'contact' | 'code' | 'xaman' | 'passcode-new' | 'passcode' | 'second-new' | 'second' | 'codes';
type Method = 'totp' | 'email' | 'sms' | 'recovery';
type Enroll = { kind: 'totp'; uri: string; key: string } | { kind: 'code'; challengeId: string; sentTo: string } | null;
const AT: Record<Stage, number> = { contact: 0, code: 0, xaman: 0, 'passcode-new': 1, passcode: 1, 'second-new': 2, second: 2, codes: 2 };

export interface AccountSignInProps {
  api: ApiClient;
  role: CompanionRole;
  onPickRole?: (r: CompanionRole) => void;
  initialContact?: string | null;
  remembered?: boolean;
  onAccount: (id: string) => void;
  onIdentity?: (sec: SecurityStatus, enteredContact?: string) => void;
  onReady: (sec?: SecurityStatus) => void;
  onSettings?: () => void;
  onMenu?: () => void;
}

export function AccountSignIn({
  api,
  role,
  onPickRole,
  initialContact,
  remembered = false,
  onAccount,
  onIdentity,
  onReady,
  onSettings,
  onMenu,
}: AccountSignInProps) {
  usePrivateScreen('account-signin');
  const signer = useSigner();
  const [stage, setStage] = useState<Stage>('contact');
  const [contact, setContact] = useState(initialContact ?? '');
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [challengeId, setChallengeId] = useState<string | undefined>();
  const [code, setCode] = useState('');
  const [passcode, setPasscode] = useState('');
  const [passcode2, setPasscode2] = useState('');
  const [method, setMethod] = useState<Method>('totp');
  const [enrollBy, setEnrollBy] = useState<'app' | 'code'>('app');
  const [enroll, setEnroll] = useState<Enroll>(null);
  const [other, setOther] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);
  const [address, setAddress] = useState('');
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<void>) => { setBusy(true); setMsg(null); try { await fn(); } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); } };

  useEffect(() => {
    if (initialContact && !contact) setContact(initialContact);
  }, [initialContact]);

  /** Ask the server where this account stands, then show the next step (or finish). */
  const advance = async (enteredContact?: string) => {
    const sec = await api.getSecurity();
    onAccount(sec.account.id);
    onIdentity?.(sec, enteredContact);
    const next = nextStep(sec);
    setCode(''); setChallengeId(undefined);
    if (next === 'done') { onReady(sec); return; }
    setStage(next);
  };
  useEffect(() => { if (sessions.account()) void run(() => advance()); }, []);

  const sendSignInCode = () => run(async () => {
    const c = parseContact(contact);
    if (!c) return setMsg({ kind: 'err', text: 'Enter your email, or your mobile number with area code.' });
    const r = await api.contactStart(role, c);
    setChallengeId(r.challengeId); setSentTo(r.sentTo); setCode(''); setStage('code');
  });
  const finishSignIn = () => run(async () => {
    if (!challengeId) { setStage('contact'); return; }
    const r = await api.contactFinish(challengeId, code.trim());
    setCode('');
    await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
    await advance(contact.trim() || undefined);
  });
  const xamanSignIn = () => run(async () => {
    const a = address.trim();
    if (!CLASSIC.test(a)) return setMsg({ kind: 'err', text: 'Paste the Xaman account address you use with VeriChar (starts with “r”).' });
    const t = await signer.sign({ kind: 'account', purpose: 'Sign in to your VeriChar account.', ctx: { screen: 'account-signin' }, start: async () => { const r = await api.signInChallenge(role, a); return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt }; } });
    if (t.state !== 'done') return setMsg({ kind: 'warn', text: t.state === 'cancelled' ? 'Sign-in cancelled.' : 'Sign-in did not finish. Try again.' });
    const r = t.result as { token?: string; expiresAt?: string };
    if (!r.token || !r.expiresAt) return setMsg({ kind: 'warn', text: 'That request was already used. Start again.' });
    await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
    await advance();
  });
  const createPasscode = () => run(async () => {
    const problem = newPasscodeProblem(passcode, passcode2, MIN_PASSCODE_LENGTH);
    if (problem) return setMsg({ kind: 'err', text: problem });
    setMsg({ kind: 'info', text: 'Setting it up on this phone…' });
    const { authVerifier, kdf } = await newPasscodeVerifier(passcode);
    setPasscode(''); setPasscode2('');
    await api.setPasscode(authVerifier, kdf);
    await advance();
  });
  const checkPasscode = () => run(async () => {
    if (!passcode) return setMsg({ kind: 'err', text: 'Enter your passcode.' });
    setMsg({ kind: 'info', text: 'Checking on this phone…' });
    const verifier = await deriveAuthVerifier(passcode, (await api.getKdf()).kdf);
    setPasscode('');
    await api.verifyPasscode(verifier);
    await advance();
  });
  const startApp = () => run(async () => { const r = await api.enrollTotp(); setEnroll({ kind: 'totp', uri: r.otpauthUri, key: r.secret }); });
  const sendEnrollCode = () => run(async () => {
    const c = parseContact(other);
    if (!c) return setMsg({ kind: 'err', text: 'Enter a different email, or a different mobile number with area code.' });
    const r = await api.enrollCode(c);
    setEnroll({ kind: 'code', challengeId: r.challengeId, sentTo: r.sentTo });
  });
  const turnOn = () => run(async () => {
    if (!enroll) return;
    const r = enroll.kind === 'totp' ? await api.confirmTotp(code.trim()) : await api.confirmCode(enroll.challengeId, code.trim());
    setCode(''); setEnroll(null); setOther('');
    if (r.recoveryCodes && r.recoveryCodes.length) { setCodes(r.recoveryCodes); setSaved(false); setStage('codes'); return; }
    await advance();
  });
  const sendCode = (m: 'email' | 'sms') => run(async () => { const r = await api.sendSecondFactor(m); setChallengeId(r.challengeId); setMsg({ kind: 'ok', text: 'Code sent to ' + r.sentTo + '.' }); });
  const verifyCode = () => run(async () => { await api.verifySecondFactor(method, code.trim(), challengeId); await advance(); });

  const codeField = (label = '6-digit code') => <Field label={label} value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType="number-pad" maxLength={6} />;
  const footer = onSettings && sessions.account()
    ? <Button label="Settings" kind="ghost" onPress={onSettings} />
    : <Body muted>{FOOTER_LINE}</Body>;

  return (
    <Workspace subtitle={role === 'charity' ? 'Charity' : 'Vendor'} footer={footer} onMenu={onMenu}>
      <Steps labels={STEPS} at={AT[stage]} />
      {stage === 'contact' ? (
        <>
          <Title>{remembered ? 'Welcome back' : 'Sign in to VeriChar'}</Title>
          <Body>
            {remembered
              ? 'Sign in with your VeriChar info. Your account stays remembered on this phone.'
              : 'Sign in with your VeriChar email or mobile number. We remember your account on this phone.'}
          </Body>
          {onPickRole ? (
            <Row>
              {(['charity', 'vendor'] as const).map((r) => (
                <View key={r} style={{ flexBasis: '45%', flexGrow: 1 }}>
                  <Button kind={role === r ? 'primary' : 'ghost'} label={r === 'charity' ? 'Charity' : 'Vendor'} onPress={() => onPickRole(r)} disabled={busy} />
                </View>
              ))}
            </Row>
          ) : null}
          <Field label="Email or mobile number" value={contact} onChangeText={setContact} autoCapitalize="none" autoCorrect={false} autoComplete="email" keyboardType="email-address" />
          <Button label="Send me a code" onPress={() => { void sendSignInCode(); }} busy={busy} disabled={!contact.trim()} />
          <Button label="I already sign in with Xaman" kind="ghost" onPress={() => { setMsg(null); setStage('xaman'); }} disabled={busy} />
        </>
      ) : stage === 'code' ? (
        <>
          <Title>Enter your code</Title>
          <Body>{sentTo ? 'We sent a 6-digit code to ' + sentTo + '. It works once, for 10 minutes.' : 'Enter the 6-digit code we sent you.'}</Body>
          {codeField()}
          <Button label="Continue" onPress={() => { void finishSignIn(); }} busy={busy} disabled={code.trim().length !== 6} />
          <Button label="Use a different email or number" kind="ghost" onPress={() => { setCode(''); setStage('contact'); }} disabled={busy} />
        </>
      ) : stage === 'xaman' ? (
        <>
          <Title>Sign in with Xaman</Title>
          <Body>For accounts that already sign in with Xaman. Nothing is sent and there is no fee.</Body>
          <Field label="Your Xaman account address" value={address} onChangeText={(t) => setAddress(t.trim())} autoCapitalize="none" autoCorrect={false} />
          <Button label="Sign in with Xaman" onPress={() => { void xamanSignIn(); }} busy={busy} disabled={!CLASSIC.test(address)} />
          <Button label="Use email or mobile number instead" kind="ghost" onPress={() => { setMsg(null); setStage('contact'); }} disabled={busy} />
        </>
      ) : stage === 'passcode-new' ? (
        <>
          <Title>Create your passcode</Title>
          <Field label={'New passcode (at least ' + MIN_PASSCODE_LENGTH + ' characters)'} value={passcode} onChangeText={setPasscode} secureTextEntry autoComplete="new-password" textContentType="newPassword" />
          <Field label="Type it again" value={passcode2} onChangeText={setPasscode2} secureTextEntry autoComplete="new-password" textContentType="newPassword" />
          <Button label="Save passcode" onPress={() => { void createPasscode(); }} busy={busy} />
          <Body muted>Made on this phone. VeriChar never sees your passcode and cannot reset it for you.</Body>
        </>
      ) : stage === 'passcode' ? (
        <>
          <Title>Your passcode</Title>
          <Field label="VeriChar passcode" value={passcode} onChangeText={setPasscode} secureTextEntry autoComplete="current-password" textContentType="password" onSubmitEditing={() => { void checkPasscode(); }} />
          <Button label="Continue" onPress={() => { void checkPasscode(); }} busy={busy} />
          <Body muted>Checked on this phone. VeriChar never sees your passcode.</Body>
        </>
      ) : stage === 'second-new' ? (
        <>
          <Title>Turn on 2-step</Title>
          <Row>
            {(['app', 'code'] as const).map((m) => (
              <View key={m} style={{ flexBasis: '45%', flexGrow: 1 }}><Button kind={enrollBy === m ? 'primary' : 'ghost'} label={m === 'app' ? 'Authenticator app' : 'Text or email'} onPress={() => { setEnrollBy(m); setEnroll(null); setCode(''); }} /></View>
            ))}
          </Row>
          {enrollBy === 'app' ? (
            enroll && enroll.kind === 'totp' ? (
              <>
                <Button label="Open my authenticator app" kind="ghost" onPress={() => { void Linking.openURL(enroll.uri); }} />
                <Body muted>{'Or type this setup key in the app: ' + enroll.key}</Body>
                {codeField('6-digit code from the app')}
              </>
            ) : <Button label="Set up an authenticator app" onPress={() => { void startApp(); }} busy={busy} />
          ) : enroll && enroll.kind === 'code' ? (
            <>
              <Body>{'Code sent to ' + enroll.sentTo + '.'}</Body>
              {codeField()}
            </>
          ) : (
            <>
              <Field label="A different email or mobile number" value={other} onChangeText={setOther} autoCapitalize="none" autoCorrect={false} />
              <Body muted>Not the one you sign in with, so 2-step stays a real second check.</Body>
              <Button label="Send me a code" onPress={() => { void sendEnrollCode(); }} busy={busy} disabled={!other.trim()} />
            </>
          )}
          {enroll ? <Button label="Turn on 2-step" onPress={() => { void turnOn(); }} busy={busy} disabled={code.trim().length !== 6} /> : null}
        </>
      ) : stage === 'second' ? (
        <>
          <Title>2-step code</Title>
          <Row>
            {(['totp', 'email', 'sms', 'recovery'] as const).map((m) => (
              <View key={m} style={{ flexBasis: '22%', flexGrow: 1 }}><Button kind={method === m ? 'primary' : 'ghost'} label={m === 'totp' ? 'App' : m === 'sms' ? 'Text' : m === 'email' ? 'Email' : 'Recovery'} onPress={() => { setMethod(m); setChallengeId(undefined); }} /></View>
            ))}
          </Row>
          {method === 'email' || method === 'sms' ? <Button kind="ghost" label={challengeId ? 'Send a new code' : 'Send me a code'} onPress={() => { void sendCode(method); }} disabled={busy} /> : null}
          <Field label={method === 'recovery' ? 'Recovery code' : '6-digit code'} value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType={method === 'recovery' ? 'default' : 'number-pad'} />
          <Button label="Finish" onPress={() => { void verifyCode(); }} busy={busy} disabled={!code.trim()} />
        </>
      ) : (
        <>
          <Title>Save your recovery codes</Title>
          <Body>Each code works once if you lose your phone or 2-step. Keep them somewhere safe, away from this phone.</Body>
          <Body>{(codes ?? []).join('\n')}</Body>
          <Check label="I saved these codes" value={saved} onChange={setSaved} />
          <Button label="Continue" disabled={!saved} onPress={() => { setCodes(null); void run(() => advance()); }} busy={busy} />
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
