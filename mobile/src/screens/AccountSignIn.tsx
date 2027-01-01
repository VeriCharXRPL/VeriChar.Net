/**
 * M2 sign-in, one centered card for charities and vendors (UI spec 3.3 layout, plain words only):
 *   1 Sign in: email or mobile number, then a 6-digit code (sign-up and sign-in are the same step; no Xaman here)
 *   2 Passcode: create one (first time) or enter it. Derived on this phone; only a one-way verifier is sent.
 *   3 2-step: turn it on (authenticator app, or a DIFFERENT email / number) or enter a code -> full session.
 * Xaman comes later, only when a delivery or release needs a signature (deferred link, flows/linkAccount.ts).
 * Sign-in itself never asks for a Xaman account address: the linked signing account already lives on the VeriChar account.
 */
import { useContext, useEffect, useRef, useState } from 'react';
import { AppLockedContext } from './LockScreen.tsx';
import * as Linking from 'expo-linking';
import { ApiError, type ApiClient, type SecurityStatus } from '../api/client.ts';
import { Body, Button, Check, Choice, Choices, Field, FOOTER_LINE, Note, RecoveryCodes, Steps, Title, Workspace } from '../ui/kit.tsx';
import { say } from '../ui/copy.ts';
import { sessions } from '../state/sessions.ts';
import { deriveAuthVerifier, MIN_PASSCODE_LENGTH, newPasscodeVerifier } from '../crypto/vault.ts';
import { passkeysSupported, signInWithPasskey } from '../auth/passkeys.ts';
import { newPasscodeProblem, nextStep, parseContact } from '../auth/signInSteps.ts';
import { usePrivateScreen } from '../platform/privacyScreen.ts';
import type { CompanionRole } from '../security/scopeGuard.ts';
import { useWalletReverify, walletFromRefusal, type WalletAccount } from '../flows/walletReverify.ts';

const STEPS = ['Sign in', 'Passcode', '2-step'] as const;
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
  rememberedWallet?: WalletAccount | null;
  onAccount: (id: string) => void;
  onIdentity?: (sec: SecurityStatus, enteredContact?: string) => void;
  onReady: (sec?: SecurityStatus) => void;
  onMenu?: () => void;
  resetKey?: number;
  onSessionExpired?: () => void;
}

export function AccountSignIn({
  api,
  role,
  onPickRole,
  initialContact,
  remembered = false,
  rememberedWallet = null,
  onAccount,
  onIdentity,
  onReady,
  onMenu,
  resetKey = 0,
  onSessionExpired,
}: AccountSignInProps) {
  usePrivateScreen('account-signin');
  const locked = useContext(AppLockedContext);
  const lockedRef = useRef(locked);
  lockedRef.current = locked;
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
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  // First-time setup refused because this session is not fresh from sign-in: send the existing
  // sign-in code to the stored sign-in contact and show the existing code step. Finishing it
  // renews the sign-in, and advance() returns to the setup step.
  const reverifying = useRef(false);
  const reverifyAccount = useRef<string | undefined>(undefined);
  const [walletAvailable, setWalletAvailable] = useState<WalletAccount | null>(null);
  const walletReverify = useWalletReverify(api, 'xaman-reverify-signin', async () => {
    setWalletAvailable(null);
    setEnroll(null); setCode(''); setChallengeId(undefined);
    await advance();
  }, setMsg, undefined, {
    focused: () => stage === 'xaman' && !lockedRef.current,
    show: () => setStage('xaman'),
  });
  const startReverify = async (accountId?: string, force = false) => {
    if (accountId) reverifyAccount.current = accountId;
    try {
      let r;
      try {
        r = await api.contactReverify(reverifyAccount.current, force);
      } catch (e) {
        if (e instanceof ApiError) throw e;
        // Retry one connection failure; the latest code is the one shown.
        r = await api.contactReverify(reverifyAccount.current, force);
      }
      reverifying.current = true;
      setChallengeId(r.challengeId); setSentTo(r.sentTo); setCode(''); setEnroll(null); setStage('code');
      setMsg({ kind: 'ok', text: 'Code sent to ' + r.sentTo + '.' });
    } catch (e) {
      reverifying.current = false;
      setChallengeId(undefined); setCode('');
      const account = walletFromRefusal(e, reverifyAccount.current);
      if (account) {
        walletReverify.setWallet(account);
        setEnroll(null); setStage('xaman'); setMsg(null);
        return;
      }
      if (await returnToSignIn(e)) return;
      setStage('contact');
      setMsg({ kind: 'err', text: say(e) });
    }
  };
  const reverifyIfNeeded = async (e: unknown): Promise<boolean> => {
    const body = e instanceof ApiError ? (e.body as { error?: string; reverifySignIn?: boolean } | null) : null;
    if (!body || body.error !== 'step_up_required' || body.reverifySignIn !== true) return false;
    await startReverify();
    return true;
  };
  const resetSignIn = (message: { kind: 'err'; text: string } | null = null) => {
    setStage('contact'); setCode(''); setChallengeId(undefined); setSentTo(null);
    setPasscode(''); setPasscode2(''); setEnroll(null); setCodes(null); setSaved(false);
    reverifying.current = false; reverifyAccount.current = undefined;
    setWalletAvailable(null);
    setBusy(false);
    setMsg(message);
  };
  const lastReset = useRef(resetKey);
  useEffect(() => {
    if (lastReset.current === resetKey) return;
    lastReset.current = resetKey;
    resetSignIn();
  }, [resetKey]);
  const returnToSignIn = async (e: unknown): Promise<boolean> => {
    if (!(e instanceof ApiError && e.status === 401
      && ['account_session_required', 'session_expired_or_invalid', 'unauthorized'].includes(e.code))) return false;
    resetSignIn({ kind: 'err', text: say(e) });
    if (onSessionExpired) onSessionExpired();
    else await sessions.clearAccount().catch(() => undefined);
    return true;
  };
  const run = async (fn: () => Promise<void>) => { setBusy(true); setMsg(null); try { await fn(); } catch (e) { if (!(await reverifyIfNeeded(e)) && !(await returnToSignIn(e))) setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); } };

  useEffect(() => {
    if (initialContact && !contact) setContact(initialContact);
  }, [initialContact]);

  /** Ask the server where this account stands, then show the next step (or finish). */
  const advance = async (enteredContact?: string) => {
    if (lockedRef.current) return;
    const sec = await api.getSession();
    if (lockedRef.current) return;
    onAccount(sec.account.id);
    onIdentity?.(sec, enteredContact);
    const next = nextStep(sec);
    reverifyAccount.current = sec.account.id;
    // A remembered session that is not fresh from sign-in re-verifies the sign-in contact first.
    if ((next === 'passcode-new' || next === 'second-new') && (sec as { setupNeedsReverify?: boolean }).setupNeedsReverify === true) {
      await startReverify(sec.account.id);
      return;
    }
    reverifying.current = false;
    setCode(''); setChallengeId(undefined);
    // Donor 2-step is optional. After email sign-in and the passcode, the donor continues;
    // a passkey and the Xaman link are finished once, from Account & Security or Donate.
    if (role === 'donor' && sec.account.role === 'donor' && sec.session.passcodeOk && (!sec.secondFactor?.enabled || sec.session.secondFactorOk)) { onReady(sec); return; }
    if (next === 'done') { onReady(sec); return; }
    setStage(next);
  };
  useEffect(() => { if (!lockedRef.current && sessions.account()) void run(() => advance()); }, []);

  const passkeyAvailable = passkeysSupported();
  const signInPasskey = () => run(async () => {
    const r = await signInWithPasskey(api);
    if (!r.ok) {
      setMsg({ kind: 'err', text: r.message });
      return;
    }
    await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
    await advance();
  });

  const sendSignInCode = () => run(async () => {
    const c = parseContact(contact);
    if (role === 'donor' && (!c || c.method !== 'email')) return setMsg({ kind: 'err', text: 'Enter your email.' });
    if (!c) return setMsg({ kind: 'err', text: 'Enter your email, or your mobile number with area code.' });
    const r = await api.contactStart(role, c);
    reverifying.current = false;
    setChallengeId(r.challengeId); setSentTo(r.sentTo); setCode(''); setStage('code');
  });
  const finishSignIn = () => run(async () => {
    if (!challengeId) { setStage('contact'); return; }
    let r;
    if (reverifying.current) {
      try {
        r = await api.contactReverifyFinish(challengeId, code.trim());
      } catch (e) {
        if (e instanceof ApiError && (e.status === 410 || e.code === 'too_many_attempts')) {
          await startReverify(reverifyAccount.current, true);
          return;
        }
        throw e;
      }
    } else {
      r = await api.contactFinish(challengeId, code.trim());
    }
    reverifying.current = false;
    setCode('');
    await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
    await advance(contact.trim() || undefined);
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
  const footer = <Body muted>{FOOTER_LINE}</Body>;

  return (
    <Workspace entry prominent={stage === 'contact'} subtitle={role === 'charity' ? 'Charity' : role === 'donor' ? 'Donor' : 'Vendor'} footer={footer} onMenu={onMenu}>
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
            <Choices>
              {(['charity', 'vendor', 'donor'] as const).map((r) => (
                <Choice key={r} selected={role === r} label={r === 'charity' ? 'Charity' : r === 'vendor' ? 'Vendor' : 'Donor'} onPress={() => onPickRole(r)} disabled={busy} />
              ))}
            </Choices>
          ) : null}
          {passkeyAvailable ? <Button label="Unlock with passkey" onPress={() => { void signInPasskey(); }} busy={busy} /> : null}
          <Field label={role === 'donor' ? 'Email' : 'Email or mobile number'} value={contact} onChangeText={setContact} autoCapitalize="none" autoCorrect={false} autoComplete="email" keyboardType="email-address" />
          <Button label="Send me a code" onPress={() => { void sendSignInCode(); }} busy={busy} disabled={!contact.trim()} />
          {walletAvailable && walletReverify.pending ? (
            <Button label="Continue" kind="ghost" onPress={() => { setMsg(null); setStage('xaman'); }} disabled={busy} />
          ) : (walletAvailable ?? rememberedWallet) ? <Button label="Sign in with Xaman" kind="ghost" onPress={() => { const w = walletAvailable ?? rememberedWallet; setMsg(null); setStage('xaman'); walletReverify.setWallet(w); }} disabled={busy} /> : null}
        </>
      ) : stage === 'xaman' ? (
        <>
          <Title>Sign in with Xaman</Title>
          <Body>{walletReverify.wallet?.address}</Body>
          <Button label={walletReverify.pending ? 'Continue' : 'Sign in with Xaman'} onPress={() => { void run(() => walletReverify.start()); }} busy={busy} disabled={!walletReverify.wallet && !walletReverify.pending} />
          <Button label="Back" kind="ghost" onPress={() => walletReverify.back(() => {
            const w = walletReverify.wallet ?? rememberedWallet;
            setWalletAvailable(w);
            reverifying.current = false;
            setMsg(null);
            setStage('contact');
          })} />
        </>
      ) : stage === 'code' ? (
        <>
          <Title>Enter your code</Title>
          <Body>{sentTo ? 'We sent a 6-digit code to ' + sentTo + '. It works once, for 10 minutes.' : 'Enter the 6-digit code we sent you.'}</Body>
          {codeField()}
          <Button label="Continue" onPress={() => { void finishSignIn(); }} busy={busy} disabled={code.trim().length !== 6} />
          <Button label="Use a different email or number" kind="ghost" onPress={() => { reverifying.current = false; setCode(''); setStage('contact'); }} disabled={busy} />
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
          <Choices>
            {(['app', 'code'] as const).map((m) => (
              <Choice key={m} columns={2} selected={enrollBy === m} label={m === 'app' ? 'Authenticator app' : 'Text or email'} onPress={() => { setEnrollBy(m); setEnroll(null); setCode(''); }} />
            ))}
          </Choices>
          {enrollBy === 'app' ? (
            enroll && enroll.kind === 'totp' ? (
              <>
                <Button label="Open my authenticator app" kind="ghost" subtle onPress={() => { if (typeof enroll.uri === 'string' && /^otpauth:\/\/totp\//i.test(enroll.uri)) void Linking.openURL(enroll.uri); }} />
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
          <Choices>
            {(['totp', 'email', 'sms', 'recovery'] as const).map((m) => (
              <Choice key={m} columns={2} selected={method === m} label={m === 'totp' ? 'App' : m === 'sms' ? 'Text' : m === 'email' ? 'Email' : 'Sign-in recovery'} onPress={() => { setMethod(m); setChallengeId(undefined); }} />
            ))}
          </Choices>
          {method === 'email' || method === 'sms' ? <Button kind="ghost" label={challengeId ? 'Send a new code' : 'Send me a code'} onPress={() => { void sendCode(method); }} disabled={busy} /> : null}
          <Field label={method === 'recovery' ? 'Sign-in recovery code' : '6-digit code'} value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType={method === 'recovery' ? 'default' : 'number-pad'} />
          <Button label="Finish" onPress={() => { void verifyCode(); }} busy={busy} disabled={!code.trim()} />
        </>
      ) : (
        <>
          <Title>Save your sign-in recovery codes</Title>
          <Body>Each code works once if you lose your phone or 2-step. Keep them somewhere safe, away from this phone.</Body>
          <RecoveryCodes>{(codes ?? []).join('\n')}</RecoveryCodes>
          <Check label="I saved these codes" value={saved} onChange={setSaved} />
          <Button label="Continue" disabled={!saved} onPress={() => { setCodes(null); void run(() => advance()); }} busy={busy} />
        </>
      )}
      {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
    </Workspace>
  );
}
