/**
 * Account & Security, inside the app. A signed-in person never leaves the app for the website account page and never signs in
 * a second time. Opening the controls asks for Face ID, fingerprint, or the phone passcode (securityUnlock.ts).
 * Passcode, 2-step, and the Xaman signing account are managed here with the existing account-session routes.
 * Account deletion stays on its own two-step screen (App Store 5.1.1(v)).
 */
import { useEffect, useRef, useState, type ReactNode } from 'react';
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
import { addAccountPasskey, appendPasskeyDiagnostic, confirmAlreadyRegisteredPasskey, fetchProtectedVault, isProtectedVault, isIosPasskeysUnavailable, passkeyPromptFailureMessage, passkeysSupported, stepUpWithPasskey, unlockVaultWithAccountPasskey } from '../auth/passkeys.ts';
import { linkedAddress } from '../auth/signInSteps.ts';
import { parseContact } from '../auth/signInSteps.ts';
import { saveAccountPasscode, securitySummary, type SecuritySnapshot } from '../flows/accountSecurity.ts';
import { linkAccount } from '../flows/linkAccount.ts';
import { useWalletReverify, walletFromRefusal } from '../flows/walletReverify.ts';
import { nextStep } from '../auth/signInSteps.ts';
import { recoveredLink, useSigner, useXamanRecovered } from '../flows/signer.tsx';
import { plain, say } from '../ui/copy.ts';
import { usePrivateScreen } from '../platform/privacyScreen.ts';

function PrivateSecretBlock({ id, children }: { id: string; children: ReactNode }) {
  usePrivateScreen(id);
  return <>{children}</>;
}

type Panel = 'home' | 'passcode' | 'twostep' | 'link' | 'vault' | 'reverify' | 'wallet';
type PasskeyAction = 'add' | 'setup' | 'migrate';
type Enroll = { kind: 'totp'; uri: string; key: string } | { kind: 'code'; challengeId: string; sentTo: string } | null;

class PasskeyVaultMessage extends Error {}

export function SettingsScreen({
  role, api, authenticate, onBack, onSignOut, onDeleteAccount, onMenu, onIdentity, onContinueSignIn,
}: {
  role: 'charity' | 'vendor' | 'donor';
  api: ApiClient;
  authenticate: (options: UnlockOptions) => Promise<{ success: boolean; error?: string }>;
  onBack: () => void;
  onSignOut: () => void;
  onDeleteAccount?: () => void;
  onMenu?: () => void;
  onIdentity?: (sec: SecurityStatus) => void;
  onContinueSignIn?: () => void;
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
  const [reverify, setReverify] = useState<{ challengeId: string; sentTo: string; from?: Panel } | null>(null);
  const walletFrom = useRef<Panel>('home');

  const [draft, setDraft] = useState('');
  const [fallback, setFallback] = useState(false);
  const [fallbackPass, setFallbackPass] = useState('');
  const [fallbackCode, setFallbackCode] = useState('');
  const [fallbackMethod, setFallbackMethod] = useState<'totp' | 'email' | 'sms' | 'recovery'>('totp');
  const [fallbackChallenge, setFallbackChallenge] = useState<string | undefined>();
  // The one passkey action waiting for the passcode + 2-step fallback. Cleared before it runs, and when the person leaves.
  const pendingAdd = useRef<{ action: PasskeyAction; accountId: string; role: string; api: ApiClient; generation: number | undefined } | null>(null);
  const fallbackBusy = useRef(false);
  const resumedAction = useRef(false);
  const latestProps = useRef({ role, api });
  latestProps.current = { role, api };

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
    return s;
  };

  /** Pick a 2-step method this account actually has, so the fallback does not start on an authenticator app that is not set up. */
  const chooseFallbackMethod = (light: { secondFactor?: { totp?: boolean; email?: boolean | string; sms?: boolean | string } }) => {
    const sf = light.secondFactor;
    if (!sf || sf.totp) return;
    if (sf.email) setFallbackMethod('email');
    else if (sf.sms) setFallbackMethod('sms');
  };

  const openSecurity = async () => {
    setUnlocking(true);
    setLockMsg(null);
    try {
      const light = await api.getSession();
      chooseFallbackMethod(light);
      if (light.passkeyRegistered) {
        // The server already lets this session open settings when the passkey step-up, or the passcode plus
        // 2-step check, is still fresh (for example right after signing in). Ask it before prompting.
        try {
          const s = await api.getSecurity();
          setSec(s);
          onIdentity?.(s);
          setUnlocking(false);
          setUnlocked(true);
          return;
        } catch (e) {
          if (!(e instanceof ApiError && e.code === 'passkey_step_up_required')) throw e;
        }
        let stepped: { ok: true } | { ok: false; message: string };
        try {
          stepped = await stepUpWithPasskey(api);
        } catch (e) {
          // A failed or closed passkey prompt rejects instead of returning. Show the passkey sentence and open the fallback.
          if (e instanceof ApiError) {
            const text = say(e);
            stepped = { ok: false, message: text === plain(undefined) ? 'Could not confirm with your passkey.' : text };
          } else {
            stepped = { ok: false, message: passkeyPromptFailureMessage(e) };
          }
        }
        setUnlocking(false);
        if (!stepped.ok) { setLockMsg(stepped.message); setFallback(true); return; }
      } else {
        const out = await unlockAccountSecurity(authenticate);
        if (!out.ok) { setUnlocking(false); setLockMsg(out.message); return; }
        // Accounts without a passkey still need a fresh passcode plus 2-step check on the server once that check is older than 5 minutes.
        try {
          const s = await api.getSecurity();
          setSec(s);
          onIdentity?.(s);
        } catch (e) {
          setUnlocking(false);
          if (e instanceof ApiError && e.code === 'passkey_step_up_required') { setFallback(true); return; }
          setLockMsg(say(e));
          return;
        }
        setUnlocking(false);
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

  const runBusy = useRef(false);
  const isReverifyRefusal = (e: unknown) => {
    const body = e instanceof ApiError ? (e.body as { error?: string; reverifySignIn?: boolean } | null) : null;
    return Boolean(body && body.error === 'step_up_required' && body.reverifySignIn === true);
  };
  const walletReverify = useWalletReverify(api, 'xaman-reverify-settings', async () => {
    const s = await api.getSession();
    setEnroll(null); setCode('');
    const next = nextStep(s);
    if ((next === 'passcode' || next === 'second') && onContinueSignIn) {
      // A new wallet sign-in checks the existing passcode (and 2-step) before setup continues.
      onContinueSignIn();
      return;
    }
    setPanel(walletFrom.current);
    await refresh();
  }, setMsg, {
    save: () => {
      const from = walletFrom.current;
      return from === 'reverify' || from === 'wallet' ? 'home' : from;
    },
    restore: (saved) => { walletFrom.current = saved; },
    showRestart: () => setPanel('wallet'),
  }, {
    focused: () => panel === 'wallet' && unlocked && Boolean(sessions.account()),
    show: () => setPanel('wallet'),
  });

  // First-time setup refused because this session is not fresh from sign-in: send the existing
  // sign-in code to the stored sign-in contact and ask for it here; finishing signs in again fresh.
  const beginReverify = async (force = false) => {
    try {
      const account = sec?.account?.id;
      const from: Panel = panel === 'reverify' ? (reverify?.from ?? 'home') : panel;
      let r;
      try { r = await api.contactReverify(account, force); }
      catch (e) {
        if (e instanceof ApiError) throw e;
        r = await api.contactReverify(account, force);
      }
      setReverify({ challengeId: r.challengeId, sentTo: r.sentTo, from }); setCode(''); setPanel('reverify');
      setMsg({ kind: 'ok', text: 'Code sent to ' + r.sentTo + '.' });
    } catch (e) {
      const account = walletFromRefusal(e, sec?.account?.id);
      if (account) {
        if (panel !== 'wallet') walletFrom.current = panel === 'reverify' ? (reverify?.from ?? 'home') : panel;
        walletReverify.setWallet(account);
        setPanel('wallet'); setMsg(null);
        return;
      }
      setMsg({ kind: 'err', text: say(e) });
    }
  };
  const finishReverify = () => run(async () => {
    if (!reverify) { setPanel('home'); return; }
    const generation = sessions.accountGeneration();
    let r;
    try {
      r = await api.contactReverifyFinish(reverify.challengeId, code.trim());
    } catch (e) {
      if (e instanceof ApiError && (e.status === 410 || e.code === 'too_many_attempts')) {
        await beginReverify(true);
        return;
      }
      if (e instanceof ApiError && e.status === 401) { onSignOut(); return; }
      throw e;
    }
    if (sessions.accountGeneration() !== generation) return;
    await sessions.set('account', { token: r.token, expiresAt: r.expiresAt });
    const from = reverify.from ?? 'home';
    setReverify(null); setCode(''); setEnroll(null);
    setPanel(from);
    try { await refresh(); }
    catch (e) {
      if (e instanceof ApiError && e.code === 'passkey_step_up_required') {
        setUnlocked(false);
        setPanel('home');
        await openSecurity();
        return;
      }
      // The verified session is saved; the next action reads from the server.
      setMsg({ kind: 'err', text: say(e) });
    }
  });
  const run = async (fn: () => Promise<void>) => {
    if (runBusy.current) return;
    runBusy.current = true;
    setBusy(true); setMsg(null);
    try { await fn(); } catch (e) { if (e instanceof PasskeyVaultMessage) setMsg({ kind: 'warn', text: e.message }); else if (isReverifyRefusal(e)) await beginReverify(); else setMsg({ kind: 'err', text: say(e) }); } finally { runBusy.current = false; setBusy(false); }
  };

  const savePasscode = () => run(async () => {
    const out = await saveAccountPasscode(api, { current, next, again, alreadySet: sec?.passcode.set === true });
    setCurrent(''); setNext(''); setAgain('');
    if (!out.ok && sec?.passcode.set !== true && out.code === 'step_up_required' && out.reverifySignIn === true) { await beginReverify(); return; }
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
    if (r.state === 'deferred') { setMsg(null); return; }
    setMsg({ kind: r.state === 'cancelled' ? 'warn' : 'err', text: r.state === 'cancelled' ? 'Linking cancelled. You can try again.' : plain(r.code) });
  });

  useXamanRecovered(async (event) => {
    if (event.request.kind !== 'link' || event.request.ctx.screen !== 'settings') return false;
    if (!recoveredLink(event)) {
      const error = event.discarded ? event.result as { code: string } : null;
      setMsg({ kind: 'err', text: plain(error?.code ?? ((event.result as { alreadyUsed?: boolean } | null)?.alreadyUsed ? 'challenge_expired' : 'network')) });
      return true;
    }
    setDraft('');
    await refresh();
    setPanel('home');
    setMsg({ kind: 'ok', text: 'Your signing account is connected.' });
    return true;
  });

  const accountId = sec?.account?.id ?? '';
  const vaultPresent = sec?.vault?.present === true;

  useEffect(() => {
    if (panel !== 'vault' || !vaultPresent) { setLegacyKnown(false); setKitOnServer('unknown'); return; }
    let cancelled = false;
    void (role === 'donor' ? Promise.resolve(null) : api.getVaultMetadata()).then((v) => {
      if (cancelled) return;
      setLegacyKnown(Boolean(v && Vault.hasPasscodeSlot(v.vault)));
      // The server record is the authority on whether a Vault Recovery Kit exists.
      setKitOnServer(v ? (hasRecoverySlot(v.vault) ? 'yes' : 'no') : 'unknown');
    }).catch(() => { if (!cancelled) { setLegacyKnown(false); setKitOnServer('unknown'); } });
    return () => { cancelled = true; };
  }, [panel, vaultPresent]);

  const fetchVaultOrNone = async (decryptPasskey = false) => {
    // Donors hold no secret after giving and do not need a key vault.
    if (role === 'donor') return null;
    try { return await api.getVault() as Awaited<ReturnType<typeof api.getVault>> & { opened?: { payload: import('../crypto/shared/keyVault.js').VaultPayload; dek: Uint8Array } }; } catch (e) {
      if (e instanceof ApiError && e.status === 404 && e.code === 'vault_not_found') return null;
      if (isProtectedVault(e) && accountId) {
        const result = await fetchProtectedVault(api, e, accountId, decryptPasskey, { action: 'vault_open' });
        if (result.ok) return result.value;
        throw new PasskeyVaultMessage(appendPasskeyDiagnostic(result.message, result));
      }
      throw e;
    }
  };
  // Vault setup and legacy migration (Brianne's rule, Dec 28 2026): the vault opens ONLY with a passkey
  // (WebAuthn PRF) or the Vault Recovery Kit. A new vault is saved only after a PRF passkey slot and a
  // confirmed Recovery Kit exist. Without PRF, setup stops with a message; it never falls back to the passcode.
  // A legacy vault that still has a passcode slot may be opened with the passcode ONE LAST TIME, only to
  // migrate: add a PRF passkey slot and a Recovery Kit if missing, then remove the passcode slot and re-save.
  const PRF_UNSUPPORTED = 'This phone cannot lock your vault with a passkey. Use a supported phone (Android, or iPhone with iOS 18 or later) or browser.';
  const last4 = (key: string) => key.replace(/[^A-Za-z0-9]/g, '').slice(-4).toUpperCase();
  const hasSlot = (record: { slots: { kind: string }[] } | null | undefined, kind: string) => Boolean(record && record.slots.some((x) => x.kind === kind));
  const hasRecoverySlot = (record: { slots: { kind: string }[] } | null | undefined) => hasSlot(record, 'recovery');
  type Draft = { record: import('../crypto/shared/keyVault.js').VaultRecord; dek: Uint8Array; payload: import('../crypto/shared/keyVault.js').VaultPayload; kitKey: string | null; kitText: string | null };
  const [draftVault, setDraftVault] = useState<Draft | null>(null);
  const [kitConfirm, setKitConfirm] = useState('');
  const [legacy, setLegacy] = useState(false);
  const [legacyKnown, setLegacyKnown] = useState(false);
  const [pendingRecord, setPendingRecord] = useState<import('../crypto/shared/keyVault.js').VaultRecord | null>(null);
  // 'unknown' until the server vault record has been read. Create is offered only when the server says there is no kit.
  const [kitOnServer, setKitOnServer] = useState<'yes' | 'no' | 'unknown'>('unknown');
  const [migrateKit, setMigrateKit] = useState<{ key: string; text: string; id: string } | null>(null);
  const createVault = () => run(async () => {
    if (!acct || !accountId) return;
    if (!passkeysSupported()) return setMsg({ kind: 'err', text: PRF_UNSUPPORTED });
    // Never start a new vault when the server already holds one, even if the status on screen is stale.
    const existing = await fetchVaultOrNone();
    if (existing) { await refresh(); vaultChanged(); return; }
    const k = await api.getKdf();
    try {
      const made = await Vault.createVaultForPasskey({ accountId, kdf: k.kdf });
      setDraftVault({ record: made.record, dek: made.dek, payload: made.payload, kitKey: null, kitText: null });
    } catch { return setMsg({ kind: 'err', text: 'Could not create the vault on this phone.' }); }
    setMsg({ kind: 'warn', text: 'Vault made on this phone. Now add a passkey, then create and confirm your Vault Recovery Kit.' });
  });
  const existingPasskeyConfirmed = async (out: import('../auth/passkeys.ts').PasskeyAlreadyRegistered) => {
    const generation = sessions.accountGeneration?.();
    const confirmed = await confirmAlreadyRegisteredPasskey(api, out, accountId);
    if (latestProps.current.api !== api || latestProps.current.role !== role || sessions.accountGeneration?.() !== generation) return null;
    if (confirmed) {
      try { await refresh(); } catch { /* The list was just read from the server; keep that confirmation. */ }
      if (latestProps.current.api !== api || latestProps.current.role !== role || sessions.accountGeneration?.() !== generation) return null;
    }
    return confirmed;
  };
  const setupPasskey = () => run(async () => {
    if (!draftVault) return;
    const out = await addWithStepUp(() => addAccountPasskey(api, { record: draftVault.record, vaultVersion: 1, dek: draftVault.dek, payload: draftVault.payload, accountId }, { deferSave: true }));
    if ('stepUpFailed' in out) return showStepUpFailure(out, 'setup');
    if (out.alreadyRegistered) {
      const confirmed = await existingPasskeyConfirmed(out);
      if (!confirmed) return setMsg({ kind: 'warn', text: out.message });
      if (!confirmed.vaultSlot || !out.record) return setMsg({ kind: 'err', text: PRF_UNSUPPORTED });
      setDraftVault({ ...draftVault, record: out.record });
      setMsg({ kind: 'ok', text: 'Passkey added. Now create your Vault Recovery Kit.' });
      return;
    }
    if (!out.ok) return setMsg({ kind: 'warn', text: out.message });
    if (!out.oneTap || !out.vaultSlot || !out.record) return setMsg({ kind: 'err', text: PRF_UNSUPPORTED });
    setDraftVault({ ...draftVault, record: out.record });
    setMsg({ kind: 'ok', text: 'Passkey added. Now create your Vault Recovery Kit.' });
  });
  const setupKit = () => run(async () => {
    if (!draftVault || !hasSlot(draftVault.record, 'webauthn_prf')) return;
    const out = await Vault.addRecoverySlot(draftVault.record, { dek: draftVault.dek, payload: draftVault.payload, accountId });
    const text = Vault.formatRecoveryKitText({ accountId, role, recoveryId: out.recoveryId, recoveryKey: out.recoveryKey, keyId: out.record.publicKeys.keyId });
    setDraftVault({ ...draftVault, record: out.record, kitKey: out.recoveryKey, kitText: text });
    setMsg({ kind: 'warn', text: 'Save your Vault Recovery Kit, then type its last 4 characters to confirm.' });
  });
  const setupConfirm = () => run(async () => {
    if (!draftVault || !draftVault.kitKey || !acct) return;
    if (!hasSlot(draftVault.record, 'webauthn_prf') || !hasSlot(draftVault.record, 'recovery')) return setMsg({ kind: 'err', text: 'Add a passkey and create your Vault Recovery Kit first.' });
    if (kitConfirm.replace(/[^A-Za-z0-9]/g, '').toUpperCase() !== last4(draftVault.kitKey)) return setMsg({ kind: 'err', text: 'Those are not the last 4 characters of your Recovery Key. Check your saved kit and try again.' });
    const record = await Vault.sealAsNewVault(draftVault.record, { dek: draftVault.dek, payload: draftVault.payload, accountId });
    await api.saveVault(record, null);
    try { setOpen(draftVault.payload, record.publicKeys.keyId, acct.expiresAt, draftVault.dek); } finally { Vault.wipe(draftVault.dek); }
    setDraftVault(null); setKitConfirm('');
    await refresh();
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Vault saved. It opens only with your fingerprint or passkey, or your Vault Recovery Kit. Only ciphertext and your public key were uploaded.' });
  });
  const mergeMigrationSlots = (
    serverRecord: import('../crypto/shared/keyVault.js').VaultRecord,
    localRecord: import('../crypto/shared/keyVault.js').VaultRecord,
  ): import('../crypto/shared/keyVault.js').VaultRecord => {
    const merged = JSON.parse(JSON.stringify(serverRecord)) as import('../crypto/shared/keyVault.js').VaultRecord;
    const slots = (Array.isArray(merged.slots) ? merged.slots.slice() : []) as Array<{ kind: string; credentialId?: string; recoveryId?: string }>;
    for (const s of ((localRecord.slots ?? []) as Array<{ kind: string; credentialId?: string; recoveryId?: string }>)) {
      if (!s || s.kind === 'passcode') continue;
      if (s.kind === 'webauthn_prf' && !slots.some((x) => x.kind === 'webauthn_prf' && x.credentialId === s.credentialId)) slots.push(s);
      // A vault holds one Recovery Kit. If the server record already has one, it stays; a local kit is never added beside it.
      if (s.kind === 'recovery' && !slots.some((x) => x.kind === 'recovery')) slots.push(s);
    }
    merged.slots = slots;
    return merged;
  };
  const recoverySlotId = (record: { slots?: Array<{ kind: string; id?: string }> } | null | undefined) =>
    (record?.slots ?? []).find((x) => x && x.kind === 'recovery')?.id ?? null;
  /** Re-read the server vault so the Recovery Kit buttons follow what is stored. */
  const refreshKitState = async () => {
    try {
      const v = await fetchVaultOrNone();
      setKitOnServer(v ? (hasRecoverySlot(v.vault) ? 'yes' : 'no') : 'unknown');
      return v;
    } catch { setKitOnServer('unknown'); return null; }
  };
  const finishMigration = async (): Promise<boolean> => {
    const dek = openVaultDek(); const payload = openVaultPayload();
    const v = await fetchVaultOrNone();
    if (!v || !dek || !payload || !Vault.hasPasscodeSlot(v.vault)) {
      setLegacy(false);
      // Another device finished the update first. Tell the person if the kit shown on this phone was not stored.
      if (v && !Vault.hasPasscodeSlot(v.vault) && migrateKit) {
        const stored = recoverySlotId(v.vault);
        if (stored && stored !== migrateKit.id) {
          setMigrateKit(null); setPendingRecord(null); setKitConfirm(''); setKit(null);
          setKitOnServer('yes');
          setMsg({ kind: 'warn', text: plain('recovery_kit_exists') });
        }
      }
      return true;
    }
    const base = pendingRecord && pendingRecord.slots.length >= v.vault.slots.length ? pendingRecord : v.vault;
    if (!hasSlot(base, 'webauthn_prf') || !hasSlot(base, 'recovery')) { setLegacy(true); setMsg({ kind: 'warn', text: 'Add a passkey and a Vault Recovery Kit to finish updating your vault.' }); return false; }
    if (migrateKit && kitConfirm.replace(/[^A-Za-z0-9]/g, '').toUpperCase() !== last4(migrateKit.key)) { setMsg({ kind: 'err', text: 'Those are not the last 4 characters of your Recovery Key. Check your saved kit and try again.' }); return false; }
    let nextRecord = await Vault.removePasscodeSlot(base, { dek, payload, accountId, targetVersion: v.vaultVersion + 1 });
    try {
      await api.saveVault(nextRecord, v.vaultVersion);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && (e.code === 'vault_version_conflict' || e.code === 'vault_version_must_increase')) {
        const fresh = await fetchVaultOrNone();
        if (!fresh) throw e;
        const merged = mergeMigrationSlots(fresh.vault, base);
        nextRecord = await Vault.removePasscodeSlot(merged, { dek, payload, accountId, targetVersion: fresh.vaultVersion + 1 });
        try {
          await api.saveVault(nextRecord, fresh.vaultVersion);
        } catch (e2) {
          if (e2 instanceof ApiError && e2.code === 'recovery_kit_exists') { setMigrateKit(null); setPendingRecord(null); await refreshKitState(); }
          throw e2;
        }
      } else {
        if (e instanceof ApiError && e.code === 'recovery_kit_exists') { setMigrateKit(null); setPendingRecord(null); await refreshKitState(); }
        throw e;
      }
    }
    // A kit made on this phone during the update is shown only once the server stored that same kit.
    const madeKit = migrateKit;
    const storedThisKit = Boolean(madeKit && recoverySlotId(nextRecord) === madeKit.id);
    setPendingRecord(null);
    setLegacy(false); setMigrateKit(null); setKitConfirm('');
    const otherKitWon = Boolean(madeKit && !storedThisKit);
    if (storedThisKit && madeKit) setKit({ key: madeKit.key, text: madeKit.text });
    else if (otherKitWon) setKit(null);
    setKitOnServer('yes');
    await refresh();
    if (otherKitWon) setMsg({ kind: 'warn', text: plain('recovery_kit_exists') });
    else setMsg({ kind: 'ok', text: 'Your vault is updated. It opens only with your fingerprint or passkey, or your Vault Recovery Kit.' });
    return true;
  };
  const afterVaultUnlock = async (record: { slots: { kind: string }[] }) => {
    if (!Vault.hasPasscodeSlot(record as never)) { setLegacy(false); return; }
    setLegacy(true);
    if (hasSlot(record, 'webauthn_prf') && hasSlot(record, 'recovery')) await finishMigration();
    else setMsg({ kind: 'warn', text: 'Unlocked. Update your vault now: it will open only with your fingerprint or passkey, or your Vault Recovery Kit.' });
  };
  const migratePasskey = () => run(async () => {
    const dek = openVaultDek(); const payload = openVaultPayload();
    const v = await fetchVaultOrNone();
    if (!v || !dek || !payload) return setMsg({ kind: 'warn', text: 'Unlock your vault first.' });
    const out = await addWithStepUp(() => addAccountPasskey(api, { record: pendingRecord ?? v.vault, vaultVersion: v.vaultVersion, dek, payload, accountId }, { deferSave: true }));
    if ('stepUpFailed' in out) return showStepUpFailure(out, 'migrate');
    if (out.alreadyRegistered) {
      const confirmed = await existingPasskeyConfirmed(out);
      if (!confirmed) return setMsg({ kind: 'warn', text: out.message });
      if (!confirmed.vaultSlot) return setMsg({ kind: 'err', text: PRF_UNSUPPORTED });
      if (out.record) setPendingRecord(out.record);
      setMsg({ kind: 'ok', text: 'Passkey added. Finish the update to save it.' });
      vaultChanged();
      return;
    }
    if (!out.ok) return setMsg({ kind: 'warn', text: out.message });
    if (!out.oneTap || !out.vaultSlot) return setMsg({ kind: 'err', text: PRF_UNSUPPORTED });
    // Keep the new slot locally until migration finishes; save it together with the migration.
    if (out.record) setPendingRecord(out.record);
    setMsg({ kind: 'ok', text: 'Passkey added. Finish the update to save it.' });
    vaultChanged();
  });
  const unlockVaultPass = () => run(async () => {
    if (!vaultPass) return setMsg({ kind: 'err', text: 'Enter your passcode.' });
    const v = await fetchVaultOrNone();
    const pass = vaultPass; setVaultPass('');
    if (!v || !acct) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    // Migration only: the passcode opens a legacy vault one last time, never a migrated one.
    if (!Vault.hasPasscodeSlot(v.vault)) return setMsg({ kind: 'err', text: 'Your vault opens only with your fingerprint or passkey, or your Vault Recovery Kit.' });
    try { await openVaultWithPasscode(v.vault, pass, { accountId, sessionExpiresAt: acct.expiresAt }); } catch { return setMsg({ kind: 'err', text: 'That passcode did not unlock your vault. Check it and try again.' }); }
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Unlocked on this phone.' });
    await afterVaultUnlock(v.vault);
  });
  const unlockVaultPasskey = () => run(async () => {
    const v = await fetchVaultOrNone(true);
    if (!v || !acct) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    const out: { ok: true; payload: import('../crypto/shared/keyVault.js').VaultPayload; dek: Uint8Array } | Exclude<Awaited<ReturnType<typeof unlockVaultWithAccountPasskey>>, { ok: true }> =
      v.opened ? { ok: true, ...v.opened } : await unlockVaultWithAccountPasskey(v.vault, accountId);
    if (!out.ok) {
      const text = out.reason === 'no_passkey_in_vault' ? 'No passkey opens this vault yet. Use your Vault Recovery Kit, or the passcode one last time if this vault still has one, then add a passkey.'
        : out.reason === 'cancelled' ? 'The passkey prompt was cancelled.'
        : 'That passkey could not unlock your vault. Use your Vault Recovery Kit instead.';
      return setMsg({ kind: out.reason === 'cancelled' ? 'warn' : 'err', text: appendPasskeyDiagnostic(text, out) });
    }
    try { setOpen(out.payload, v.vault.publicKeys.keyId, acct.expiresAt, out.dek); } finally { wipe(out.dek); }
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Unlocked with your passkey.' });
    await afterVaultUnlock(v.vault);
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
    await api.logoutAllSessions(true).catch(() => undefined);
    vaultChanged();
    setMsg({ kind: 'ok', text: 'Unlocked with your Recovery Kit on this phone.' });
    await afterVaultUnlock(v.vault);
  });
  const createRecoveryKit = () => run(async () => {
    const dek = openVaultDek(); const payload = openVaultPayload();
    if (!dek || !payload) return setMsg({ kind: 'warn', text: 'Unlock your vault first.' });
    const v = await fetchVaultOrNone();
    if (!v) return setMsg({ kind: 'err', text: 'No encrypted vault yet.' });
    const base = pendingRecord ?? v.vault;
    // addRecoverySlot replaces any existing recovery slot. Never do that silently: an existing kit stays as it is.
    if (hasRecoverySlot(v.vault) || hasRecoverySlot(pendingRecord) || migrateKit) {
      setKitOnServer(hasRecoverySlot(v.vault) ? 'yes' : kitOnServer);
      return;
    }
    const out = await Vault.addRecoverySlot(base, { dek, payload, accountId });
    if (Vault.hasPasscodeSlot(base)) {
      // Legacy vault: keep the new slot on the phone until the migration is finished and saved together.
      setPendingRecord(out.record);
      setMigrateKit({ key: out.recoveryKey, id: out.recoveryId, text: Vault.formatRecoveryKitText({ accountId, role, recoveryId: out.recoveryId, recoveryKey: out.recoveryKey, keyId: out.record.publicKeys.keyId }) });
      setLegacy(true);
      setMsg({ kind: 'warn', text: 'Save your Vault Recovery Kit, then type its last 4 characters to confirm.' });
      return;
    }
    try {
      await api.saveVault(out.record, v.vaultVersion);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'recovery_kit_exists') { await refreshKitState(); throw e; }
      if (e instanceof ApiError && e.status === 409 && (e.code === 'vault_version_conflict' || e.code === 'vault_version_must_increase')) {
        const fresh = await refreshKitState();
        if (fresh && hasRecoverySlot(fresh.vault)) { setMsg({ kind: 'warn', text: plain('recovery_kit_exists') }); return; }
        throw e;
      }
      throw e;
    }
    setKitOnServer('yes');
    setKit({
      key: out.recoveryKey,
      text: Vault.formatRecoveryKitText({ accountId, role, recoveryId: out.recoveryId, recoveryKey: out.recoveryKey, keyId: out.record.publicKeys.keyId }),
    });
    setMsg({ kind: 'ok', text: 'Recovery Kit created on this phone. Only the wrapped slot was uploaded; save the key offline.' });
  });
  // Adding a passkey needs a check from the last 5 minutes. When it has expired, run the existing step-up
  // (passkey prompt, or the passcode + 2-step fallback when this account has no passkey) and continue once.
  const needsStepUp = (out: { ok: boolean; code?: string }) => !out.ok && (out.code === 'step_up_required' || out.code === 'passkey_step_up_required');
  const confirmStepUp = async (): Promise<{ ok: true } | { ok: false; message: string; fallback: boolean }> => {
    let registered = true;
    try { registered = (await api.getSession()).passkeyRegistered; } catch { registered = true; }
    if (!registered) return { ok: false, message: plain('step_up_required'), fallback: true };
    try {
      const stepped = await stepUpWithPasskey(api);
      return stepped.ok ? { ok: true } : { ok: false, message: stepped.message, fallback: false };
    } catch (e) {
      if (e instanceof ApiError && e.code === 'no_passkey_registered') return { ok: false, message: plain('step_up_required'), fallback: true };
      if (e instanceof ApiError) { const text = say(e); return { ok: false, message: text === plain(undefined) ? 'Could not confirm with your passkey.' : text, fallback: false }; }
      return { ok: false, message: passkeyPromptFailureMessage(e), fallback: false };
    }
  };
  const addWithStepUp = async <T extends { ok: boolean; code?: string }>(add: () => Promise<T>): Promise<T | { stepUpFailed: string; fallback: boolean }> => {
    const resumed = resumedAction.current;
    let out = await add();
    if (!needsStepUp(out)) return out;
    // A continuation after the passcode + 2-step check tries once and stops with the existing message.
    if (resumed) return { stepUpFailed: plain(out.code) === plain(undefined) ? plain('step_up_required') : plain(out.code), fallback: false };
    const stepped = await confirmStepUp();
    if (!stepped.ok) return { stepUpFailed: stepped.message, fallback: stepped.fallback };
    out = await add();
    return out;
  };
  const showStepUpFailure = (r: { stepUpFailed: string; fallback: boolean }, action: PasskeyAction) => {
    if (r.fallback) {
      pendingAdd.current = { action, accountId, role, api, generation: sessions.accountGeneration?.() };
      setUnlocked(false); setFallback(true); setLockMsg(r.stepUpFailed); return;
    }
    setMsg({ kind: 'warn', text: r.stepUpFailed });
  };
  const addPasskey = () => run(async () => {
    const v = await fetchVaultOrNone();
    const dek = openVaultDek(); const payload = openVaultPayload();
    if (v && (!dek || !payload)) { setPanel('vault'); return setMsg({ kind: 'warn', text: 'Unlock your vault first, then add a passkey so it can open your vault.' }); }
    const legacyVault = Boolean(v && Vault.hasPasscodeSlot(v.vault));
    const out = await addWithStepUp(() => addAccountPasskey(api, v && dek && payload ? { record: pendingRecord ?? v.vault, vaultVersion: v.vaultVersion, dek, payload, accountId } : null, { deferSave: legacyVault }));
    if ('stepUpFailed' in out) return showStepUpFailure(out, 'add');
    if (out.alreadyRegistered) {
      const confirmed = await existingPasskeyConfirmed(out);
      if (!confirmed) return setMsg({ kind: 'warn', text: out.message });
      // Already on this phone: nothing changed, so no "did not open your vault" warning.
      return setMsg({ kind: 'ok', text: 'Passkey added.' });
    }
    if (!out.ok) return setMsg({ kind: 'warn', text: out.message });
    if (legacyVault && out.record) setPendingRecord(out.record);
    try { await refresh(); } catch (e) {
      if (!(e instanceof ApiError && e.code === 'passkey_step_up_required')) throw e;
    }
    if (v && !out.vaultSlot) return setMsg({ kind: 'warn', text: 'Passkey added, but this phone did not let it open your vault. Your Vault Recovery Kit still opens it.' });
    setMsg({ kind: 'ok', text: out.vaultSlot ? 'Passkey added. It can open your vault on every device where the passkey syncs.' : 'Passkey added.' });
  });

  type PendingAdd = NonNullable<typeof pendingAdd.current>;
  const sameAccount = (pending: PendingAdd, current?: SecuritySnapshot) =>
    pendingAdd.current === pending && Boolean(sessions.account()) &&
    latestProps.current.role === pending.role && latestProps.current.api === pending.api &&
    sessions.accountGeneration?.() === pending.generation &&
    (!current || current.account?.id === pending.accountId);

  const resumePendingAdd = async (pending: PendingAdd | null, current?: SecuritySnapshot) => {
    if (!pending || pendingAdd.current !== pending) return;
    const ok = sameAccount(pending, current);
    pendingAdd.current = null;
    if (!ok) return;
    resumedAction.current = true;
    try {
      if (pending.action === 'setup') await setupPasskey();
      else if (pending.action === 'migrate') await migratePasskey();
      else await addPasskey();
    } finally {
      resumedAction.current = false;
    }
  };

  const completeFallback = async () => {
    if (fallbackBusy.current) return;
    fallbackBusy.current = true;
    const pending = pendingAdd.current;
    try {
      if (!fallbackPass || !fallbackCode) { setLockMsg('Enter your passcode and a 2-step code.'); return; }
      const kdf = await api.getKdf();
      const authVerifier = await deriveAuthVerifier(fallbackPass, kdf.kdf);
      await api.verifyPasscode(authVerifier);
      await api.verifySecondFactor(fallbackMethod, fallbackCode.trim(), fallbackChallenge);
      setFallbackPass(''); setFallbackCode('');
      setUnlocked(true);
      let current: SecuritySnapshot;
      try {
        current = await refresh();
      } catch (e) {
        const transient = !(e instanceof ApiError) || e.status >= 500;
        if (!pending || !transient) {
          if (pending && pendingAdd.current === pending) {
            pendingAdd.current = null;
            setMsg({ kind: 'err', text: say(e) });
          }
          throw e;
        }
        // The step-up itself succeeded. Retry the read once; the add below still checks with the server.
        try {
          current = await refresh();
        } catch (again) {
          if (sec && (!(again instanceof ApiError) || again.status >= 500)) {
            // Keep the account already shown; the server still checks the step-up when the passkey is added.
            current = sec;
          } else {
            if (pendingAdd.current === pending) {
              pendingAdd.current = null;
              setMsg({ kind: 'err', text: say(again) });
            }
            throw again;
          }
        }
      }
      setLockMsg(null);
      await resumePendingAdd(pending, current);
    } catch (e) {
      setLockMsg(say(e));
      throw e;
    } finally {
      fallbackBusy.current = false;
    }
  };

  useEffect(() => () => { pendingAdd.current = null; }, []);

  const summary = sec ? securitySummary(sec, role) : null;
  const backToHome = () => { pendingAdd.current = null; setPanel('home'); setMsg(null); setEnroll(null); setCodes(null); setCode(''); };

  return (
    <Workspace
      plain
      subtitle="Account & security"
      onMenu={onMenu}
      footer={<Button label={panel === 'home' ? 'Back' : 'Back to Account & Security'} kind="ghost" onPress={() => { pendingAdd.current = null; if (panel === 'home') onBack(); else if (panel === 'wallet') walletReverify.back(backToHome); else backToHome(); }} />}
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
              <Button label="Continue with passcode and 2-step code" onPress={() => { void completeFallback().catch(() => {}); }} />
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
          {passkeysSupported() ? (
            <Button label="Add a passkey" kind="ghost" busy={busy} onPress={() => { void addPasskey(); }} />
          ) : isIosPasskeysUnavailable() ? (
            <Note kind="info">Passkeys in the iOS app are not enabled yet. Add your passkey on verichar.net in Safari, or use Android.</Note>
          ) : null}
          {role !== 'donor' ? (
            <Button label="Key vault and Vault Recovery Kit" kind="ghost" onPress={() => { setMsg(null); setKit(null); setPanel('vault'); }} />
          ) : null}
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
          <PrivateSecretBlock id="settings-recovery-codes">
            <Title>Save your sign-in recovery codes</Title>
            <Body>Each code works once if you lose your phone or 2-step. Keep them somewhere safe, away from this phone.</Body>
            <Body>{codes.join('\n')}</Body>
            <Check label="I saved these codes" value={saved} onChange={setSaved} />
            <Button label="Done" disabled={!saved} onPress={() => { setCodes(null); void refresh().then(() => { setPanel('home'); setMsg({ kind: 'ok', text: '2-step verification is on.' }); }); }} />
          </PrivateSecretBlock>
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
                <PrivateSecretBlock id="settings-totp-key">
                  <Button label="Open my authenticator app" kind="ghost" onPress={() => { if (typeof enroll.uri === 'string' && /^otpauth:\/\/totp\//i.test(enroll.uri)) void Linking.openURL(enroll.uri); }} />
                  <Body muted>{'Or type this setup key in the app: ' + enroll.key}</Body>
                  <Field label="6-digit code from the app" value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType="number-pad" maxLength={6} />
                </PrivateSecretBlock>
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

      {acct && unlocked && panel === 'wallet' && (walletReverify.wallet || walletReverify.pending) ? (
        <>
          <Title>Sign in with Xaman</Title>
          <Body>{walletReverify.wallet?.address}</Body>
          <Button label={walletReverify.pending ? 'Continue' : 'Sign in with Xaman'} onPress={() => { void run(() => walletReverify.start()); }} busy={busy} />
          {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
        </>
      ) : null}

      {acct && unlocked && panel === 'reverify' && reverify ? (
        <>
          <Title>Enter your code</Title>
          <Body>{'We sent a 6-digit code to ' + reverify.sentTo + '. It works once, for 10 minutes.'}</Body>
          <Field label="6-digit code" value={code} onChangeText={setCode} autoComplete="one-time-code" textContentType="oneTimeCode" keyboardType="number-pad" maxLength={6} />
          <Button label="Continue" onPress={() => { void finishReverify(); }} busy={busy} disabled={code.trim().length !== 6} />
          <Button label="Send a new code" kind="ghost" onPress={() => { void run(() => beginReverify(true)); }} busy={busy} />
          {msg ? <Note kind={msg.kind}>{msg.text}</Note> : null}
        </>
      ) : null}

      {acct && unlocked && panel === 'vault' ? (
        <>
          <Title>Zero-knowledge key vault</Title>
          <Body muted>Your release key is made and encrypted on this phone. VeriChar stores only the locked vault and can never open it.</Body>
          {!vaultPresent ? (
            !draftVault ? (
              passkeysSupported() ? (
                <>
                  <Body muted>To create your vault you add a passkey and save a Vault Recovery Kit. Nothing is saved until both are done.</Body>
                  <Button label="Create my vault" busy={busy} onPress={() => { void createVault(); }} />
                </>
              ) : (
                <Note kind="info">{isIosPasskeysUnavailable() ? 'Passkeys in the iOS app are not enabled yet. Set up your passkey and vault on verichar.net in Safari, or use Android.' : 'This device cannot create a passkey vault. Set up your vault on verichar.net in a supported browser.'}</Note>
              )
            ) : (
              <>
                <Body>{'Passkey: ' + (draftVault.record.slots.some((x) => x.kind === 'webauthn_prf') ? 'added' : 'not yet') + ' · Vault Recovery Kit: ' + (draftVault.kitKey ? 'created, confirm it below' : 'not yet')}</Body>
                {!draftVault.record.slots.some((x) => x.kind === 'webauthn_prf') ? <Button label="Add a passkey for your vault" busy={busy} onPress={() => { void setupPasskey(); }} /> : null}
                {draftVault.record.slots.some((x) => x.kind === 'webauthn_prf') && !draftVault.kitKey ? <Button label="Create Vault Recovery Kit" busy={busy} onPress={() => { void setupKit(); }} /> : null}
                {draftVault.kitKey ? (
                  <PrivateSecretBlock id="settings-recovery-kit">
                    <Note kind="warn">Save this Vault Recovery Kit offline now. VeriChar never holds a copy. It will not be shown again.</Note>
                    <Body>{draftVault.kitKey}</Body>
                    <Button label="Share or save Vault Recovery Kit" kind="ghost" onPress={() => { void Share.share({ title: 'VeriChar Vault Recovery Kit', message: draftVault.kitText ?? draftVault.kitKey ?? '' }); }} />
                    <Field label="Last 4 characters of your Recovery Key" value={kitConfirm} onChangeText={setKitConfirm} autoCapitalize="characters" autoCorrect={false} maxLength={8} />
                    <Button label="Confirm and save my vault" busy={busy} onPress={() => { void setupConfirm(); }} />
                  </PrivateSecretBlock>
                ) : null}
              </>
            )
          ) : !isVaultOpen() || !openVaultDek() ? (
            <>
              <Body>Your vault is locked. It opens with your fingerprint or passkey, or your Vault Recovery Kit.</Body>
              {isIosPasskeysUnavailable() ? null : <Button label="Unlock with passkey" busy={busy} onPress={() => { void unlockVaultPasskey(); }} />}
              <Field label="Recovery Key" value={recoveryKey} onChangeText={setRecoveryKey} autoCapitalize="characters" autoCorrect={false} placeholder="VC-RK1-…" />
              <Button label="Unlock with Recovery Kit" kind="ghost" busy={busy} onPress={() => { void unlockVaultRecovery(); }} />
              {legacyKnown ? (
                <>
                  <Field label="Passcode (one last time, to update this vault)" value={vaultPass} onChangeText={setVaultPass} secureTextEntry autoComplete="current-password" textContentType="password" />
                  <Button label="Unlock with passcode" kind="ghost" busy={busy} onPress={() => { void unlockVaultPass(); }} />
                </>
              ) : null}
            </>
          ) : (
            <>
              <Body>Your vault is unlocked on this phone.</Body>
              {legacy ? (
                <>
                  <Note kind="warn">Update your vault. It now opens only with your fingerprint or passkey, or your Vault Recovery Kit.</Note>
                  <Button label="Add a passkey for your vault" kind="ghost" busy={busy} onPress={() => { void migratePasskey(); }} />
                  {kitOnServer === 'no' && !hasRecoverySlot(pendingRecord) && !migrateKit ? <Button label="Create Vault Recovery Kit" kind="ghost" busy={busy} onPress={() => { void createRecoveryKit(); }} /> : null}
                  {migrateKit ? (
                    <PrivateSecretBlock id="settings-migrate-kit">
                      <Note kind="warn">Save this Vault Recovery Kit offline now. VeriChar never holds a copy. It will not be shown again.</Note>
                      <Body>{migrateKit.key}</Body>
                      <Button label="Share or save Vault Recovery Kit" kind="ghost" onPress={() => { void Share.share({ title: 'VeriChar Vault Recovery Kit', message: migrateKit.text }); }} />
                      <Field label="Last 4 characters of your Recovery Key" value={kitConfirm} onChangeText={setKitConfirm} autoCapitalize="characters" autoCorrect={false} maxLength={8} />
                    </PrivateSecretBlock>
                  ) : null}
                  <Button label="Finish update" busy={busy} onPress={() => { void run(async () => { await finishMigration(); }); }} />
                </>
              ) : null}
              {kit ? (
                <PrivateSecretBlock id="settings-kit">
                  <Note kind="warn">Save this Vault Recovery Kit offline now. VeriChar never holds a copy. It will not be shown again.</Note>
                  <Body>{kit.key}</Body>
                  <Button label="Share or save Vault Recovery Kit" onPress={() => { void Share.share({ title: 'VeriChar Vault Recovery Kit', message: kit.text }); }} />
                  <Button label="I saved my Vault Recovery Kit" kind="ghost" onPress={() => setKit(null)} />
                </PrivateSecretBlock>
              ) : !legacy && kitOnServer === 'no' ? <Button label="Create Vault Recovery Kit" busy={busy} onPress={() => { void createRecoveryKit(); }} /> : null}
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
