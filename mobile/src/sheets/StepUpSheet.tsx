/**
 * X2 "Confirm it's you" (UI spec C4). Always ends with a SERVER check (5-minute step-up):
 *  - typed passcode: derived on this phone (opens the vault too) -> POST /v1/account/passcode/verify
 *  - or a 2-step code (authenticator / email / text / recovery) -> POST /v1/account/2fa/verify
 *  - Face ID / fingerprint only unlocks the vault on this phone; it never satisfies the server alone (O-4).
 * Cancel never closes silently: the caller resets the slide.
 */
import { useContext, useState } from 'react';
import { usePrivateScreen } from '../platform/privacyScreen.ts';
import { AppLockedContext } from '../screens/LockScreen.tsx';
import { Modal, StyleSheet, View } from 'react-native';
import { ApiError, type ApiClient, type StepUpGrant } from '../api/client.ts';
import { appendPasskeyDiagnostic, fetchProtectedVault, isProtectedVault, promptDiagnostic, passkeysSupported, passkeyStepUpAndUnlockVault, stepUpWithPasskey, unlockVaultWithAccountPasskey, vaultPasskeySlots } from '../auth/passkeys.ts';
import { Body, Button, Check, Field, Note, Row, Title } from '../ui/kit.tsx';
import { theme } from '../ui/theme.ts';
import { say } from '../ui/copy.ts';
import { deriveAuthVerifier, isVaultOpen, openVaultWithPasscode, setOpen, wipe } from '../crypto/vault.ts';
import Vault from '../crypto/shared/keyVault.js';
import type { createHardwareSlot } from '../crypto/hardwareSlot.ts';
import { sessions } from '../state/sessions.ts';

type Method = 'totp' | 'email' | 'sms' | 'recovery';
export interface StepUpProps { grant?: StepUpGrant; visible: boolean; api: ApiClient; accountId: string | null; hardware: ReturnType<typeof createHardwareSlot> | null; onDone: () => void; onCancel: () => void }

function StepUpPrivacy() {
  usePrivateScreen('step-up-sheet');
  return null;
}

export function StepUpSheet(p: StepUpProps) {
  const locked = useContext(AppLockedContext);
  const [passcode, setPasscode] = useState('');
  const [mode, setMode] = useState<'passcode' | Method>('passcode');
  const [code, setCode] = useState('');
  const [challengeId, setChallengeId] = useState<string | undefined>();
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState('');
  const reset = () => { setRecoveryKey(''); setPasscode(''); setCode(''); setChallengeId(undefined); setMsg(null); setMode('passcode'); };
  /** The encrypted vault, or null only when the account has none. Any other failure stops the confirmation. */
  const fetchVaultOrNone = async () => {
    try { return await (p.grant ? p.api.getVault(p.grant) : p.api.getVault()); } catch (e) {
      if (e instanceof ApiError && e.status === 404 && e.code === 'vault_not_found') return null;
      throw e;
    }
  };
  const fresh = async () => (await p.api.getSession()).session.stepUpFresh;
  const finishOrGuide = async (afterPasscode: boolean) => {
    const sess = await p.api.getSession();
    if (sess.session.stepUpFresh) { reset(); p.onDone(); return; }
    if (sess.secondFactor?.enabled && !sess.session.secondFactorOk) {
      setMode('totp');
      setMsg(afterPasscode ? 'Passcode checked. Now enter a 2-step code to finish.' : 'Enter a 2-step code to finish.');
      return;
    }
    if (sess.passkeyRegistered && passkeysSupported()) {
      setMsg('Confirm with Face ID or fingerprint to finish.');
      return;
    }
    setMsg('Add a passkey in Account & Security to finish.');
  };

  async function withPasscode() {
    if (!passcode) return setMsg('Enter your passcode.');
    setBusy(true); setMsg('Checking on this phone…');
    try {
      const acct = sessions.account();
      let verifier: string;
      if (p.accountId && acct && !isVaultOpen()) {
        let v: Awaited<ReturnType<typeof fetchVaultOrNone>>;
        try { v = await fetchVaultOrNone(); } catch (e) {
          if (!isProtectedVault(e)) throw e;
          v = await p.api.getVaultMetadata();
          if (Vault.hasPasscodeSlot(v.vault)) {
            const result = await fetchProtectedVault(p.api, e, p.accountId, false, p.grant ?? null);
            if (!result.ok) { setMsg(appendPasskeyDiagnostic(result.message, result)); return; }
            v = result.value;
          }
        }
        const accountId = p.accountId;
        // The passcode is a sign-in factor only. It opens the vault solely on a legacy vault that still
        // has a passcode slot, one last time so the vault can be migrated in Account & Security.
        // On a migrated vault the passcode may still confirm step-up, but it never decrypts the vault.
        const legacy = Boolean(v && Vault.hasPasscodeSlot(v.vault));
        verifier = v && !isVaultOpen() && legacy ? await openVaultWithPasscode(v.vault, passcode, { accountId, sessionExpiresAt: acct.expiresAt }) : await deriveAuthVerifier(passcode, (await p.api.getKdf()).kdf);
      } else verifier = await deriveAuthVerifier(passcode, (await p.api.getKdf()).kdf);
      await (p.grant ? p.api.verifyPasscode(verifier, p.grant) : p.api.verifyPasscode(verifier));
      await finishOrGuide(true);
    } catch (e) { setMsg(say(e)); } finally { setPasscode(''); setBusy(false); }
  }
  async function biometric() {
    if (!p.accountId) return;
    if (!passkeysSupported()) { setMsg('Passkeys are not available on this device. Use your passcode, a 2-step code, or your Vault Recovery Kit.'); return; }
    setBusy(true);
    try {
      const acct = sessions.account();
      if (!acct) { setMsg('Sign in again to continue.'); return; }
      let v: Awaited<ReturnType<typeof fetchVaultOrNone>>;
      try { v = await fetchVaultOrNone(); } catch (e) {
        if (!isProtectedVault(e)) throw e;
        if (isVaultOpen()) {
          const stepped = await stepUpWithPasskey(p.api, p.grant);
          if (!stepped.ok) { setMsg(stepped.message); return; }
          await finishOrGuide(false);
          return;
        }
        const metadata = (e as ApiError).body as { vaultUnlock: import('../crypto/shared/keyVault.js').VaultRecord };
        if (!vaultPasskeySlots(metadata.vaultUnlock).length) {
          setMsg('No passkey opens this vault yet. Use your Vault Recovery Kit, then add a passkey in Account & Security.');
          return;
        }
        const result = await fetchProtectedVault(p.api, e, p.accountId, true, p.grant ?? null);
        if (!result.ok && result.reason === 'cancelled') {
          setMsg(appendPasskeyDiagnostic('The passkey prompt was cancelled. Try again, or use your Vault Recovery Kit.', result));
          return;
        }
        if (!result.ok || !result.value.opened) {
          setMsg(appendPasskeyDiagnostic('Face ID / fingerprint did not open your vault. Try again, or use your Vault Recovery Kit.', result.ok ? {} : result));
          return;
        }
        const opened = result.value.opened;
        try { setOpen(opened.payload, result.value.vault.publicKeys.keyId, acct.expiresAt, opened.dek); } finally { wipe(opened.dek); }
        reset(); p.onDone();
        return;
      }
      // No vault (e.g. donor) or vault is already open on this phone: run server passkey step-up directly.
      if (!v || isVaultOpen()) {
        const stepped = await stepUpWithPasskey(p.api, p.grant);
        if (!stepped.ok) { setMsg(stepped.message); return; }
        await finishOrGuide(false);
        return;
      }
      // One-tap: server passkey step-up + vault PRF unlock in the same Face ID / fingerprint prompt.
      const oneTap = await passkeyStepUpAndUnlockVault(p.api, v.vault, p.accountId, p.grant);
      if (oneTap.ok) {
        try { setOpen(oneTap.payload, v.vault.publicKeys.keyId, acct.expiresAt, oneTap.dek); } finally { wipe(oneTap.dek); }
        if (oneTap.steppedUp || (await fresh())) { reset(); p.onDone(); return; }
        setMsg('Unlocked on this phone. Now enter your passcode or a 2-step code to finish.');
        return;
      }
      if (oneTap.reason === 'cancelled') { setMsg(appendPasskeyDiagnostic('The passkey prompt was cancelled. Try again, or use your Vault Recovery Kit.', oneTap)); return; }
      // Fallback when the vault passkey is not yet registered on the server: local PRF unlock, then server check.
      let diagnosticSource: { diagnostic?: string } = oneTap;
      if (oneTap.reason === 'no_server_passkey') {
        const pk = await unlockVaultWithAccountPasskey(v.vault, p.accountId);
        if (pk.ok) {
          try { setOpen(pk.payload, v.vault.publicKeys.keyId, acct.expiresAt, pk.dek); } finally { wipe(pk.dek); }
          if (await fresh()) { reset(); p.onDone(); return; }
          setMsg('Unlocked on this phone. Now enter your passcode or a 2-step code to finish.');
          return;
        }
        if (!pk.ok) diagnosticSource = pk;
        if (pk.reason === 'cancelled' && vaultPasskeySlots(v.vault).length) { setMsg(appendPasskeyDiagnostic('The passkey prompt was cancelled. Try again, or use your Vault Recovery Kit.', pk)); return; }
      }
      setMsg(appendPasskeyDiagnostic(oneTap.reason === 'no_passkey_in_vault' ? 'No passkey opens this vault yet. Use your Vault Recovery Kit, then add a passkey in Account & Security.' : 'Face ID / fingerprint did not open your vault. Try again, or use your Vault Recovery Kit.', diagnosticSource));
    } catch (e) { setMsg(say(e) + promptDiagnostic(e)); } finally { setBusy(false); }
  }
  async function withRecovery() {
    if (!recoveryKey.trim() || !p.accountId) return setMsg('Enter your Recovery Key.');
    setBusy(true);
    try {
      const acct = sessions.account();
      if (!acct) { setMsg('No encrypted vault yet.'); return; }
      let v: Awaited<ReturnType<typeof fetchVaultOrNone>>;
      try { v = await fetchVaultOrNone(); } catch (e) {
        if (!isProtectedVault(e)) throw e;
        const result = await fetchProtectedVault(p.api, e, p.accountId, false, p.grant ?? null);
        if (!result.ok) { setMsg(appendPasskeyDiagnostic(result.message, result)); return; }
        v = result.value;
      }
      if (!v) { setMsg('No encrypted vault yet.'); return; }
      let u;
      try { u = await Vault.unlockWithRecoveryKey(v.vault, recoveryKey.trim(), { accountId: p.accountId }); } catch { setMsg('That Recovery Key did not unlock your vault. Check it and try again.'); return; }
      try { setOpen(u.payload, v.vault.publicKeys.keyId, acct.expiresAt, u.dek); } finally { wipe(u.dek); }
      await p.api.logoutAllSessions(true).catch(() => undefined);
      setRecoveryKey('');
      if (await fresh()) { reset(); p.onDone(); return; }
      setMsg('Unlocked with your Vault Recovery Kit. Now enter your passcode or a 2-step code to finish.');
    } catch (e) { setMsg(say(e)); } finally { setBusy(false); }
  }
  async function sendCode(m: 'email' | 'sms') {
    setBusy(true);
    try { const r = await p.api.sendSecondFactor(m); setChallengeId(r.challengeId); setMsg('Code sent to ' + r.sentTo + '.'); } catch (e) { setMsg(say(e)); } finally { setBusy(false); }
  }
  async function withCode() {
    if (mode === 'passcode') return;
    setBusy(true);
    try {
      await (p.grant ? p.api.verifySecondFactor(mode, code.trim(), challengeId, p.grant) : p.api.verifySecondFactor(mode, code.trim(), challengeId));
      await finishOrGuide(false);
    } catch (e) { setMsg(say(e)); } finally { setCode(''); setBusy(false); }
  }

  return (
    <>
    {p.visible ? <StepUpPrivacy /> : null}
    <Modal visible={p.visible && !locked} transparent animationType="slide" onRequestClose={() => { reset(); p.onCancel(); }}>
      <View style={st.scrim}>
        <View style={st.sheet} accessibilityViewIsModal>
          <Title>Confirm it's you</Title>
          {mode === 'passcode' ? (
            <>
              <Field label="Your VeriChar passcode" value={passcode} onChangeText={setPasscode} secureTextEntry autoComplete="current-password" textContentType="password" onSubmitEditing={() => { void withPasscode(); }} />
              <Button label="Confirm" onPress={() => { void withPasscode(); }} busy={busy} />
              {passkeysSupported() ? <Button label="Use Face ID or fingerprint" kind="ghost" onPress={() => { void biometric(); }} disabled={busy} /> : null}
              <Field label="Recovery Key" value={recoveryKey} onChangeText={setRecoveryKey} autoCapitalize="characters" autoCorrect={false} placeholder="VC-RK1-…" />
              <Button label="Unlock with Recovery Kit" kind="ghost" onPress={() => { void withRecovery(); }} disabled={busy || !recoveryKey.trim()} />
              <Button label="Use a 2-step code instead" kind="ghost" onPress={() => { setMsg(null); setMode('totp'); }} disabled={busy} />
            </>
          ) : (
            <>
              <Row>
                {(['totp', 'email', 'sms', 'recovery'] as const).map((m) => (
                  <View key={m} style={st.chip}><Button kind={mode === m ? 'primary' : 'ghost'} label={m === 'totp' ? 'App' : m === 'sms' ? 'Text' : m === 'email' ? 'Email' : 'Recovery'} onPress={() => { setMode(m); setChallengeId(undefined); }} /></View>
                ))}
              </Row>
              {mode === 'email' || mode === 'sms' ? <Button kind="ghost" label={challengeId ? 'Send a new code' : 'Send me a code'} onPress={() => { void sendCode(mode); }} disabled={busy} /> : null}
              <Field label={mode === 'recovery' ? 'Sign-in recovery code' : '6-digit code'} value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType={mode === 'recovery' ? 'default' : 'number-pad'} />
              <Button label="Confirm" onPress={() => { void withCode(); }} busy={busy} disabled={!code.trim()} />
              <Button label="Use my passcode instead" kind="ghost" onPress={() => { setMsg(null); setMode('passcode'); }} disabled={busy} />
            </>
          )}
          {msg ? <Note kind="info">{msg}</Note> : <Body muted>Your passcode is checked on this phone. VeriChar never sees it.</Body>}
          <Button label="Cancel" kind="ghost" onPress={() => { reset(); p.onCancel(); }} />
        </View>
      </View>
    </Modal>
    </>
  );
}
const st = StyleSheet.create({
  scrim: { flex: 1, justifyContent: 'flex-end', backgroundColor: 'rgba(0,0,0,.6)' },
  sheet: { backgroundColor: theme.panel, borderTopLeftRadius: theme.radius.card, borderTopRightRadius: theme.radius.card, borderColor: theme.line2, borderWidth: 1, padding: 18, gap: 10 },
  chip: { flexBasis: '22%', flexGrow: 1 },
});
