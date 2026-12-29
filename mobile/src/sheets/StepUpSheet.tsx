/**
 * X2 "Confirm it's you" (UI spec C4). Always ends with a SERVER check (5-minute step-up):
 *  - typed passcode: derived on this phone (opens the vault too) -> POST /v1/account/passcode/verify
 *  - or a 2-step code (authenticator / email / text / recovery) -> POST /v1/account/2fa/verify
 *  - Face ID / fingerprint only unlocks the vault on this phone; it never satisfies the server alone (O-4).
 * Cancel never closes silently: the caller resets the slide.
 */
import { useContext, useState } from 'react';
import { AppLockedContext } from '../screens/LockScreen.tsx';
import { Modal, StyleSheet, View } from 'react-native';
import { ApiError, type ApiClient } from '../api/client.ts';
import { unlockVaultWithAccountPasskey, vaultPasskeySlots } from '../auth/passkeys.ts';
import { Body, Button, Check, Field, Note, Row, Title } from '../ui/kit.tsx';
import { theme } from '../ui/theme.ts';
import { say } from '../ui/copy.ts';
import { deriveAuthVerifier, isVaultOpen, openVaultWithPasscode, setOpen, wipe } from '../crypto/vault.ts';
import Vault from '../crypto/shared/keyVault.js';
import type { createHardwareSlot } from '../crypto/hardwareSlot.ts';
import { sessions } from '../state/sessions.ts';

type Method = 'totp' | 'email' | 'sms' | 'recovery';
export interface StepUpProps { visible: boolean; api: ApiClient; accountId: string | null; hardware: ReturnType<typeof createHardwareSlot> | null; onDone: () => void; onCancel: () => void }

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
    try { return await p.api.getVault(); } catch (e) {
      if (e instanceof ApiError && e.status === 404 && e.code === 'vault_not_found') return null;
      throw e;
    }
  };
  const fresh = async () => (await p.api.getSession()).session.stepUpFresh;

  async function withPasscode() {
    if (!passcode) return setMsg('Enter your passcode.');
    setBusy(true); setMsg('Checking on this phone…');
    try {
      const acct = sessions.account();
      let verifier: string;
      if (p.accountId && acct && !isVaultOpen()) {
        const v = await fetchVaultOrNone();
        const accountId = p.accountId;
        // The passcode is a sign-in factor only. It opens the vault solely on a legacy vault that still
        // has a passcode slot, one last time so the vault can be migrated in Account & Security.
        // On a migrated vault the passcode may still confirm step-up, but it never decrypts the vault.
        const legacy = Boolean(v && Vault.hasPasscodeSlot(v.vault));
        verifier = v && !isVaultOpen() && legacy ? await openVaultWithPasscode(v.vault, passcode, { accountId, sessionExpiresAt: acct.expiresAt }) : await deriveAuthVerifier(passcode, (await p.api.getKdf()).kdf);
      } else verifier = await deriveAuthVerifier(passcode, (await p.api.getKdf()).kdf);
      await p.api.verifyPasscode(verifier);
      if (!(await fresh())) throw Object.assign(new Error(), { code: 'step_up_required' });
      reset(); p.onDone();
    } catch (e) { setMsg(say(e)); } finally { setPasscode(''); setBusy(false); }
  }
  async function biometric() {
    if (!p.accountId) return;
    setBusy(true);
    try {
      const acct = sessions.account();
      const v = await fetchVaultOrNone();
      if (!v || !acct) { setMsg('Face ID / fingerprint did not work. Use your passcode instead.'); return; }
      // Prefer the account passkey (WebAuthn PRF, same vault slot as the website). The phone-only
      // biometric slot stays as the fallback for vaults that have no account passkey.
      const pk = await unlockVaultWithAccountPasskey(v.vault, p.accountId);
      if (pk.ok) {
        try { setOpen(pk.payload, v.vault.publicKeys.keyId, acct.expiresAt, pk.dek); } finally { wipe(pk.dek); }
      } else {
        if (pk.reason === 'cancelled' && vaultPasskeySlots(v.vault).length) { setMsg('The passkey prompt was cancelled. Try again, or use your Vault Recovery Kit.'); return; }
        // The phone-only biometric slot is no longer used: it was seeded by a passcode unlock.
        setMsg(pk.reason === 'no_passkey_in_vault' ? 'No passkey opens this vault yet. Use your Vault Recovery Kit, then add a passkey in Account & Security.' : 'Face ID / fingerprint did not open your vault. Try again, or use your Vault Recovery Kit.');
        return;
      }
      if (await fresh()) { reset(); p.onDone(); return; }
      setMsg('Unlocked on this phone. Now enter your passcode or a 2-step code to finish.');
    } catch (e) { setMsg(say(e)); } finally { setBusy(false); }
  }
  async function withRecovery() {
    if (!recoveryKey.trim() || !p.accountId) return setMsg('Enter your Recovery Key.');
    setBusy(true);
    try {
      const acct = sessions.account();
      const v = await fetchVaultOrNone();
      if (!v || !acct) { setMsg('No encrypted vault yet.'); return; }
      let u;
      try { u = await Vault.unlockWithRecoveryKey(v.vault, recoveryKey.trim(), { accountId: p.accountId }); } catch { setMsg('That Recovery Key did not unlock your vault. Check it and try again.'); return; }
      try { setOpen(u.payload, v.vault.publicKeys.keyId, acct.expiresAt, u.dek); } finally { wipe(u.dek); }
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
      await p.api.verifySecondFactor(mode, code.trim(), challengeId);
      if (!(await fresh())) throw Object.assign(new Error(), { code: 'step_up_required' });
      reset(); p.onDone();
    } catch (e) { setMsg(say(e)); } finally { setCode(''); setBusy(false); }
  }

  return (
    <Modal visible={p.visible && !locked} transparent animationType="slide" onRequestClose={() => { reset(); p.onCancel(); }}>
      <View style={st.scrim}>
        <View style={st.sheet} accessibilityViewIsModal>
          <Title>Confirm it's you</Title>
          {mode === 'passcode' ? (
            <>
              <Field label="Your VeriChar passcode" value={passcode} onChangeText={setPasscode} secureTextEntry autoComplete="current-password" textContentType="password" onSubmitEditing={() => { void withPasscode(); }} />
              <Button label="Confirm" onPress={() => { void withPasscode(); }} busy={busy} />
              <Button label="Use Face ID or fingerprint" kind="ghost" onPress={() => { void biometric(); }} disabled={busy} />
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
  );
}
const st = StyleSheet.create({
  scrim: { flex: 1, justifyContent: 'flex-end', backgroundColor: 'rgba(0,0,0,.6)' },
  sheet: { backgroundColor: theme.panel, borderTopLeftRadius: theme.radius.card, borderTopRightRadius: theme.radius.card, borderColor: theme.line2, borderWidth: 1, padding: 18, gap: 10 },
  chip: { flexBasis: '22%', flexGrow: 1 },
});
