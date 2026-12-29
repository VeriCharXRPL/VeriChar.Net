/**
 * Account & Security, inside the app. A signed-in person never leaves the app for the website account page and never signs in
 * a second time. Opening the controls asks for Face ID, fingerprint, or the phone passcode (securityUnlock.ts).
 * Passcode, 2-step, and the Xaman signing account are managed here with the existing account-session routes.
 * Account deletion stays on its own two-step screen (App Store 5.1.1(v)).
 */
import { useEffect, useRef, useState } from 'react';
import * as Linking from 'expo-linking';
import { Share, View } from 'react-native';
import { Body, Button, Check, Field, FOOTER_LINE, Note, Row, Title, Workspace } from '../ui/kit.tsx';
import { deriveAuthVerifier, isVaultOpen, lockVault, MIN_PASSCODE_LENGTH, openVaultDek, openVaultPayload, openVaultWithPasscode, setOpen, wipe } from '../crypto/vault.ts';
import Vault from '../crypto/shared/keyVault.js';
import { ApiError } from '../api/client.ts';
import { sessions } from '../state/sessions.ts';
import type { ApiClient, SecurityStatus } from '../api/client.ts';
import type { UnlockOptions } from '../auth/appLock.ts';
import { unlockAccountSecurity } from '../auth/securityUnlock.ts';
import { addAccountPasskey, stepUpWithPasskey, unlockVaultWithAccountPasskey } from '../auth/passkeys.ts';
import { linkedAddress } from '../auth/signInSteps.ts';
import { parseContact } from '../auth/signInSteps.ts';
import { saveAccountPasscode, securitySummary, type SecuritySnapshot } from '../flows/accountSecurity.ts';
import { linkAccount } from '../flows/linkAccount.ts';
import { useSigner } from '../flows/signer.tsx';
import { plain, say } from '../ui/copy.ts';

type Panel = 'home' | 'passcode' | 'twostep' | 'link' | 'vault';
type Enroll = { kind: 'totp'; uri: string; key: string } | { kind: 'code'; challengeId: string; sentTo: string } | null;

export function SettingsScreen({
  role, api, authenticate, onBack, onSignOut, onDeleteAccount, onMenu, onIdentity,
}: {
  role: 'charity' | 'vendor' | 'donor';
  api: ApiClient;
  authenticate: (options: UnlockOptions) => Promise<{ success: boolean; error?: string }>;
  onBack: () => void;
  onSignOut: () => void;
  onDeleteAccount?: () => void;
  onMenu?: () => void;
  onIdentity?: (sec: SecurityStatus) => void;
}) {
  const acct = sessions.account();
  const signer = useSigner();
  const [unlocked, setUnlocked] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [lockMsg, setLockMsg] = useState<string | null>(null);
  const [sec, setSec] = useState<SecuritySnapshot | null>(null);
  const [panel, setPanel] = useState<Panel>('home');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'err' | 'info'; text: string } | null>(null);
  const prompted = useRef(false);

  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');

  const [enrollBy, setEnrollBy] = useState<'app' | 'code'>('app');
  const [enroll, setEnroll] = useState<Enroll>(null);
  const [other, setOther] = useState('');
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);

  const [draft, setDraft] = useState('');
  const [fallback, setFallback] = useState(false);
  const [fallbackPass, setFallbackPass] = useState('');
  const [fallbackCode, setFallbackCode] = useState('');
  const [fallbackMethod, setFallbackMethod] = useState<'totp' | 'email' | 'sms' | 'recovery'>('totp');
  const [fallbackChallenge, setFallbackChallenge] = useState<string | undefined>();

  const [vaultPass, setVaultPass] = useState('');
  const [recoveryKey, setRecoveryKey] = useState('');
  const [kit, setKit] = useState<{ key: string; text: string } | null>(null);
  const [, setVaultTick] = useState(0);
  const vaultChanged = () => setVaultTick((n) => n + 1);

  const t = (iso?: string) => (iso ? new Date(iso).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }) : '—');

  const refresh = async () => {
    const s = await api.getSecurity();
    setSec(s);
    onIdentity?.(s);
  };

  const openSecurity = async () => {
    setUnlocking(true);
    setLockMsg(null);
    try {
      const light = await api.getSession();
      if (light.passkeyRegistered) {
        const stepped = await stepUpWithPasskey(api);
        setUnlocking(false);
        if (!stepped.ok) { setLockMsg(stepped.message); setFallback(true); return; }
      } else {
        const out = await unlockAccountSecurity(authenticate);
        setUnlocking(false);
        if (!out.ok) { setLockMsg(out.message); return; }
      }
      setUnlocked(true);
      try { await refresh(); } catch (e) { setMsg({ kind: 'err', text: say(e) }); }
    } catch (e) {
      setUnlocking(false);
      setLockMsg(say(e));
    }
  };

  useEffect(() => {
    if (!acct || prompted.current) return;
    prompted.current = true;
    void openSecurity();
  }, [acct]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setMsg(null);
    try { await fn(); } catch (e) { setMsg({ kind: 'err', text: say(e) }); } finally { setBusy(false); }
  };

  const savePasscode = () => run(async () => {
    const out = await saveAccountPasscode(api, { current, next, again, alreadySet: sec?.passcode.set === true });
    setCurrent(''); setNext(''); setAgain('');
    if (!out.ok) { setMsg({ kind: 'err', text: out.message ?? plain(out.code) }); return; }
    await refresh();
    setPanel('home');
    setMsg({ kind: 'ok', text: sec?.passcode.set ? 'Your passcode was changed.' : 'Your passcode is set.' });
  });

  const startApp = () => run(async () => {
    const r = await api.enrollTotp();
    setEnroll({ kind: 'totp', uri: r.otpauthUri, key: r.secret });
  });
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
    if (r.recoveryCodes && r.recoveryCodes.length) { setCodes(r.recoveryCodes); setSaved(false); return; }
    await refresh();
    setPanel('home');
    setMsg({ kind: 'ok', text: '2-step verification is on.' });
  });

  const link = () => run(async () => {
    const r = await linkAccount(api, signer, null, { screen: 'settings' });
    if (r.state === 'linked') {
      setDraft('');
      await refresh();
      setPanel('home');
      setMsg({ kind: 'ok', text: 'Your signing account is connected.' });
      return;
    }
    setMsg({ kind: r.state === 'cancelled' ? 'warn' : 'err', text: r.state === 'cancelled' ? 'Linking cancelled. You can try again.' : plain(r.code) });
  });

  const accountId = sec?.account?.id ?? '';
  const vaultPresent = sec?.vault?.present === true;
  const fetchVaultOrNone = async () => {
    try { return await api.getVault(); } catch (e) {
      if (e instanceof ApiError && e.status === 404 && e.code === 'vault_not_found') return null;
      throw e;
    }
  };
  const createVault = () => run(async () => {
    if (!vaultPass) return setMsg({ kind: 'err', text: 'Enter your passcode.' });
    if (!acct || !accountId) return;
    const k = await api.getKdf();
    let made;
    try { made = await Vault.createVault({ passcode: vaultPass, accountId, kdf: k.kdf }); } catch { setVaultPass(''); return setMsg({ kind: 'err', text: 'Could not create the vault on this phone.' }); }
    setVaultPass('');
    try { await api.saveVault(made.record, null); } catch (e) { Vault.wipe(made.dek); throw e; }
    try { setOpen(made.payload, made.record.publicKeys.keyId, acct.expiresAt, made.dek); } finally { Vault.wipe(made.dek); }
    await refresh();
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Vault saved. Only ciphertext and your public key were uploaded. Add a passkey so Face ID, fingerprint or your device PIN can open it on all your devices.' });
  });
  const unlockVaultPass = () => run(async () => {
    if (!vaultPass) return setMsg({ kind: 'err', text: 'Enter your passcode.' });
    const v = await fetchVaultOrNone();
    const pass = vaultPass; setVaultPass('');
    if (!v || !acct) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    try { await openVaultWithPasscode(v.vault, pass, { accountId, sessionExpiresAt: acct.expiresAt }); } catch { return setMsg({ kind: 'err', text: 'That passcode did not unlock your vault. Check it and try again.' }); }
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Unlocked on this phone.' });
  });
  const unlockVaultPasskey = () => run(async () => {
    const v = await fetchVaultOrNone();
    if (!v || !acct) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    const out = await unlockVaultWithAccountPasskey(v.vault, accountId);
    if (!out.ok) {
      const text = out.reason === 'no_passkey_in_vault' ? 'No passkey opens this vault yet. Unlock with your passcode, then add a passkey.'
        : out.reason === 'cancelled' ? 'The passkey prompt was cancelled.'
        : 'That passkey could not unlock your vault. Use your passcode instead.';
      return setMsg({ kind: out.reason === 'cancelled' ? 'warn' : 'err', text });
    }
    try { setOpen(out.payload, v.vault.publicKeys.keyId, acct.expiresAt, out.dek); } finally { wipe(out.dek); }
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Unlocked with your passkey.' });
  });
  const unlockVaultRecovery = () => run(async () => {
    const key = recoveryKey.trim();
    if (!key) return setMsg({ kind: 'err', text: 'Enter your Recovery Key.' });
    const v = await fetchVaultOrNone();
    setRecoveryKey('');
    if (!v || !acct) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    let u;
    try { u = await Vault.unlockWithRecoveryKey(v.vault, key, { accountId }); } catch (e) {
      const code = e instanceof Error ? e.message : '';
      return setMsg({ kind: 'err', text: code === 'no_recovery_slot' ? 'No Recovery Kit has been set up for this vault.' : 'That Recovery Key is not valid. Check for typos and try again.' });
    }
    try { setOpen(u.payload, v.vault.publicKeys.keyId, acct.expiresAt, u.dek); } finally { wipe(u.dek); }
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Unlocked with your Recovery Kit on this phone.' });
  });
  const createRecoveryKit = () => run(async () => {
    const dek = openVaultDek(); const payload = openVaultPayload();
    if (!dek || !payload) return setMsg({ kind: 'warn', text: 'Unlock your vault first.' });
    const v = await fetchVaultOrNone();
    if (!v) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    const out = await Vault.addRecoverySlot(v.vault, { dek, payload, accountId });
    await api.saveVault(out.record, v.vaultVersion);
    setKit({
      key: out.recoveryKey,
      text: Vault.formatRecoveryKitText({ accountId, role, recoveryId: out.recoveryId, recoveryKey: out.recoveryKey, keyId: out.record.publicKeys.keyId }),
    });
    setMsg({ kind: 'ok', text: 'Recovery Kit created on this phone. Only the wrapped slot was uploaded; save the key offline.' });
  });
  const addPasskey = () => run(async () => {
    const v = await fetchVaultOrNone();
    const dek = openVaultDek(); const payload = openVaultPayload();
    if (v && (!dek || !payload)) { setPanel('vault'); return setMsg({ kind: 'warn', text: 'Unlock your vault first, then add a passkey so it can open your vault.' }); }
    const out = await addAccountPasskey(api, v && dek && payload ? { record: v.vault, vaultVersion: v.vaultVersion, dek, payload, accountId } : null);
    if (!out.ok) return setMsg({ kind: 'warn', text: out.message });
    await refresh();
    if (v && !out.vaultSlot) return setMsg({ kind: 'warn', text: 'Passkey added, but this phone did not let it open your vault. Your passcode or Recovery Kit still opens it.' });
    setMsg({ kind: 'ok', text: out.vaultSlot ? 'Passkey added. It can open your vault on every device where the passkey syncs.' : 'Passkey added.' });
  });

  const summary = sec ? securitySummary(sec, role) : null;
  const backToHome = () => { setPanel('home'); setMsg(null); setEnroll(null); setCodes(null); setCode(''); };

  return (
    <Workspace
      subtitle="Account & security"
      onMenu={onMenu}
      footer={<Button label={panel === 'home' ? 'Back' : 'Back to Account & Security'} kind="ghost" onPress={panel === 'home' ? onBack : backToHome} />}
    >
      <Title>Account & Security</Title>
      {!acct ? <Body>Sign in to manage your account.</Body> : null}

      {acct && !unlocked ? (
        <>
          <Body>Use Face ID, your fingerprint, or your phone’s passcode to open Account & Security. You stay signed in.</Body>
          {lockMsg ? <Note kind="warn">{lockMsg}</Note> : null}
          <Button label="Unlock with Face ID or fingerprint" busy={unlocking} onPress={() => { void openSecurity(); }} />
          <Button label="Passkey not available? Use your passcode and a 2-step code" kind="ghost" onPress={() => setFallback(true)} />
          {fallback ? (
            <>
              <Field label="Your VeriChar passcode" value={fallbackPass} onChangeText={setFallbackPass} secureTextEntry autoComplete="current-password" textContentType="password" />
              <Field label="2-step code" value={fallbackCode} onChangeText={setFallbackCode} autoComplete="one-time-code" />
              <Row>
                {(['totp', 'email', 'sms', 'recovery'] as const).map((m) => (
                  <Button key={m} label={m === 'totp' ? 'Authenticator app' : m === 'email' ? 'Email code' : m === 'sms' ? 'Text message code' : 'Sign-in recovery code'} kind={fallbackMethod === m ? 'primary' : 'ghost'} onPress={() => setFallbackMethod(m)} />
                ))}
              </Row>
              {fallbackMethod === 'email' || fallbackMethod === 'sms' ? <Button label="Send me a code" kind="ghost" onPress={() => { void (async () => { try { const sent = await api.sendSecondFactor(fallbackMethod); setFallbackChallenge(sent.challengeId); setLockMsg('Code sent.'); } catch (e) { setLockMsg(say(e)); } })(); }} /> : null}
              <Button label="Continue with passcode and 2-step code" onPress={() => { void (async () => { try {
                if (!fallbackPass || !fallbackCode) { setLockMsg('Enter your passcode and a 2-step code.'); return; }
                const kdf = await api.getKdf();
                const authVerifier = await deriveAuthVerifier(fallbackPass, kdf.kdf);
                await api.verifyPasscode(authVerifier);
                await api.verifySecondFactor(fallbackMethod, fallbackCode.trim(), fallbackChallenge);
                setFallbackPass(''); setFallbackCode('');
                setUnlocked(true);
                await refresh();
              } catch (e) { setLockMsg(say(e)); } })(); }} />
              <Body muted>A passcode alone is not enough.</Body>
            </>
          ) : null}
        </>
      ) : null}

      {acct && unlocked && panel === 'home' ? (
        <>
          <Body muted>Signed in as a {role}. Testnet only.</Body>
          <Body muted>VeriChar sign-in until {t(acct.expiresAt)}</Body>
          {summary ? (
            <>
              <Body>Signed in as: {summary.signedInAs}</Body>
              <Body>Account type: {summary.accountType}</Body>
              <Body>Passcode: {summary.passcode}</Body>
              <Body>2-step verification: {summary.twoStep}</Body>
              <Body>Signing account: {summary.signing}</Body>
              {sec && linkedAddress(sec) ? <Body>Address: {linkedAddress(sec)}</Body> : null}
              <Body>App unlock: {summary.appUnlock}</Body>
            </>
          ) : <Body muted>Loading your account…</Body>}
          {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
          <Button label={sec?.passcode.set ? 'Change passcode' : 'Set passcode'} kind="ghost" onPress={() => { setMsg(null); setPanel('passcode'); }} />
          <Button label="Set up or manage 2-step verification" kind="ghost" onPress={() => { setMsg(null); setPanel('twostep'); }} />
          <Button label="Add a passkey" kind="ghost" onPress={() => { void addPasskey(); }} />
          <Button label="Key vault and Vault Recovery Kit" kind="ghost" onPress={() => { setMsg(null); setKit(null); setPanel('vault'); }} />
          {summary && !summary.signingLinked ? (
            <Button label="Connect signing account" kind="ghost" onPress={() => { setMsg(null); setPanel('link'); }} />
          ) : null}
          {role === 'charity' ? <Button label={isVaultOpen() ? 'Lock now' : 'Locked'} kind="ghost" disabled={!isVaultOpen()} onPress={() => { lockVault(); onBack(); }} /> : null}
          <Button label="Sign out and switch role" kind="danger" onPress={onSignOut} />
          {onDeleteAccount ? <Button label="Delete account" kind="ghost" hint="Erases your VeriChar account for good" onPress={onDeleteAccount} /> : null}
        </>
      ) : null}

      {acct && unlocked && panel === 'passcode' ? (
        <>
          <Title>{sec?.passcode.set ? 'Change your passcode' : 'Set your passcode'}</Title>
          {sec?.passcode.set ? <Field label="Current passcode" value={current} onChangeText={setCurrent} secureTextEntry autoComplete="current-password" textContentType="password" /> : null}
          <Field label={'New passcode (at least ' + MIN_PASSCODE_LENGTH + ' characters)'} value={next} onChangeText={setNext} secureTextEntry autoComplete="new-password" textContentType="newPassword" />
          <Field label="Type it again" value={again} onChangeText={setAgain} secureTextEntry autoComplete="new-password" textContentType="newPassword" />
          <Body muted>Made on this phone. VeriChar never sees your passcode.</Body>
          {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
          <Button label="Save passcode" busy={busy} onPress={() => { void savePasscode(); }} />
        </>
      ) : null}

      {acct && unlocked && panel === 'twostep' ? (
        codes ? (
          <>
            <Title>Save your sign-in recovery codes</Title>
            <Body>Each code works once if you lose your phone or 2-step. Keep them somewhere safe, away from this phone.</Body>
            <Body>{codes.join('\n')}</Body>
            <Check label="I saved these codes" value={saved} onChange={setSaved} />
            <Button label="Done" disabled={!saved} onPress={() => { setCodes(null); void refresh().then(() => { setPanel('home'); setMsg({ kind: 'ok', text: '2-step verification is on.' }); }); }} />
          </>
        ) : (
          <>
            <Title>2-step verification</Title>
            <Body>{summary ? 'Currently ' + summary.twoStep.toLowerCase() + '.' : 'Choose how you want to confirm it is you.'}</Body>
            <Row>
              {(['app', 'code'] as const).map((m) => (
                <View key={m} style={{ flexBasis: '45%', flexGrow: 1 }}>
                  <Button kind={enrollBy === m ? 'primary' : 'ghost'} label={m === 'app' ? 'Authenticator app' : 'Text or email'} onPress={() => { setEnrollBy(m); setEnroll(null); setCode(''); }} />
                </View>
              ))}
            </Row>
            {enrollBy === 'app' ? (
              enroll && enroll.kind === 'totp' ? (
                <>
                  <Button label="Open my authenticator app" kind="ghost" onPress={() => { void Linking.openURL(enroll.uri); }} />
                  <Body muted>{'Or type this setup key in the app: ' + enroll.key}</Body>
                  <Field label="6-digit code from the app" value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType="number-pad" maxLength={6} />
                </>
              ) : <Button label={sec?.secondFactor?.totp ? 'Replace authenticator app' : 'Set up an authenticator app'} onPress={() => { void startApp(); }} busy={busy} />
            ) : enroll && enroll.kind === 'code' ? (
              <>
                <Body>{'Code sent to ' + enroll.sentTo + '.'}</Body>
                <Field label="6-digit code" value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType="number-pad" maxLength={6} />
              </>
            ) : (
              <>
                <Field label="A different email or mobile number" value={other} onChangeText={setOther} autoCapitalize="none" autoCorrect={false} />
                <Body muted>Not the one you sign in with, so 2-step stays a real second check.</Body>
                <Button label="Send me a code" onPress={() => { void sendEnrollCode(); }} busy={busy} disabled={!other.trim()} />
              </>
            )}
            {enroll ? <Button label="Turn on 2-step" onPress={() => { void turnOn(); }} busy={busy} disabled={code.trim().length !== 6} /> : null}
            {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
          </>
        )
      ) : null}

      {acct && unlocked && panel === 'vault' ? (
        <>
          <Title>Zero-knowledge key vault</Title>
          <Body muted>Your release key is made and encrypted on this phone. VeriChar stores only the locked vault and can never open it.</Body>
          {!vaultPresent ? (
            <>
              <Field label="Your VeriChar passcode" value={vaultPass} onChangeText={setVaultPass} secureTextEntry autoComplete="current-password" textContentType="password" />
              <Button label="Create my vault" busy={busy} onPress={() => { void createVault(); }} />
            </>
          ) : !isVaultOpen() || !openVaultDek() ? (
            <>
              <Body>Your vault is locked.</Body>
              <Field label="Passcode" value={vaultPass} onChangeText={setVaultPass} secureTextEntry autoComplete="current-password" textContentType="password" />
              <Button label="Unlock with passcode" busy={busy} onPress={() => { void unlockVaultPass(); }} />
              <Button label="Unlock with passkey" kind="ghost" busy={busy} onPress={() => { void unlockVaultPasskey(); }} />
              <Field label="Recovery Key" value={recoveryKey} onChangeText={setRecoveryKey} autoCapitalize="characters" autoCorrect={false} placeholder="VC-RK1-…" />
              <Button label="Unlock with Recovery Kit" kind="ghost" busy={busy} onPress={() => { void unlockVaultRecovery(); }} />
            </>
          ) : (
            <>
              <Body>Your vault is unlocked on this phone.</Body>
              {kit ? (
                <>
                  <Note kind="warn">Save this Vault Recovery Kit offline now. VeriChar never holds a copy. It will not be shown again.</Note>
                  <Body>{kit.key}</Body>
                  <Button label="Share or save Vault Recovery Kit" onPress={() => { void Share.share({ title: 'VeriChar Vault Recovery Kit', message: kit.text }); }} />
                  <Button label="I saved my Vault Recovery Kit" kind="ghost" onPress={() => setKit(null)} />
                </>
              ) : <Button label="Create Vault Recovery Kit" busy={busy} onPress={() => { void createRecoveryKit(); }} />}
              <Button label="Lock" kind="ghost" onPress={() => { lockVault(); setKit(null); vaultChanged(); }} />
            </>
          )}
          {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
        </>
      ) : null}

      {acct && unlocked && panel === 'link' ? (
        <>
          <Title>Connect your signing account</Title>
          <Body>Add your payment details once, then confirm in Xaman. Xaman returns you straight to this app. Nothing is sent and there is no fee.</Body>
                    {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
          <Button label="Confirm in Xaman" busy={busy} onPress={() => { void link(); }} />
        </>
      ) : null}

      <Body muted>{FOOTER_LINE}</Body>
    </Workspace>
  );
}
