/**
 * VeriChar Companion root: fonts (web Instrument Sans) -> fail-closed Testnet boot gate ->
 * sign-in first with remembered identity (M2: email / phone code, passcode, 2-step; no Xaman up front) ->
 * charity (deliveries, itemized needs, confirm, hand-off) or vendor (link payout once, orders, proof).
 * Slide-over sidebar: Account, Type of account, and Signing.
 * Auto-lock: backgrounded > 60 s locks the vault and drops any open workspace (GPS / photo hashes are in memory only).
 * Notification taps (M5): kept as a pending intent and opened only from the signed-in home (notificationIntent.ts).
 */
import { useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import * as LocalAuthentication from 'expo-local-authentication';
import { AppState, StyleSheet, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import { useFonts } from 'expo-font';
import { InstrumentSans_400Regular } from '@expo-google-fonts/instrument-sans/400Regular';
import { InstrumentSans_500Medium } from '@expo-google-fonts/instrument-sans/500Medium';
import { InstrumentSans_600SemiBold } from '@expo-google-fonts/instrument-sans/600SemiBold';
import { InstrumentSans_700Bold } from '@expo-google-fonts/instrument-sans/700Bold';
import Constants from 'expo-constants';
import { productFrom } from './config/appProduct.ts';
import { VeriProApp } from './veripro/VeriProApp.tsx';
import { getRuntimeConfig } from './config/runtimeConfig.ts';
import { ApiError, createApiClient, type FetchLike, type SecurityStatus, type VendorGift } from './api/client.ts';
import { bootGate, BOOT_COPY, type BootResult } from './boot/bootGate.ts';
import { setSha256Provider, sha256Hex } from './security/proofHash.ts';
import { expoSha256 } from './security/expoSha256.ts';
import type { CompanionRole } from './security/scopeGuard.ts';
import { clearAllXamanRequests, clearPendingContactReverification, deleteItem, loadItem, loadPendingContactReverification, loadPendingWalletReverifications, saveItem, savePendingContactReverification } from './storage/sessionStore.ts';
import { sessions } from './state/sessions.ts';
import {
  clearRememberedProfile,
  loadRememberedProfile,
  profileFromSecurity,
  resolveAccountRole,
  saveRememberedProfile,
  workspaceRouteFor,
  type RememberedProfile,
} from './state/identity.ts';
import { lockVault } from './crypto/vault.ts';
import { createHardwareSlot } from './crypto/hardwareSlot.ts';
import { expoSecureSlotStore } from './crypto/secureSlotStore.ts';
import { deviceKey } from './crypto/deviceKeyStore.ts';
import { SignerProvider } from './flows/signer.tsx';
import { Body, Button, Title, Workspace } from './ui/kit.tsx';
import { Sidebar } from './ui/Sidebar.tsx';
import { DonorHome } from './screens/donor/DonorHome.tsx';
import { entryTheme, theme } from './ui/theme.ts';
import { AccountSignIn } from './screens/AccountSignIn.tsx';
import { SettingsScreen } from './screens/SettingsScreen.tsx';
import { DeleteAccountScreen } from './screens/DeleteAccountScreen.tsx';
import { CharityNeeds } from './screens/charity/CharityNeeds.tsx';
import { VendorEarnings } from './screens/vendor/VendorEarnings.tsx';
import { CharityRecords } from './screens/charity/CharityRecords.tsx';
import { AppLockedContext, LockScreen } from './screens/LockScreen.tsx';
import { createAppLock, renderLockGate } from './auth/appLock.ts';
import { subscribeCredentialPrompt } from './auth/credentialOperation.ts';
import { linkedAddress, nextStep, type StatusWithSession } from './auth/signInSteps.ts';
import { CharityQueue, type QueueItem } from './screens/charity/CharityQueue.tsx';
import { ConfirmWorkspace } from './screens/charity/ConfirmWorkspace.tsx';
import { Handoff } from './screens/charity/Handoff.tsx';
import { VendorOrders } from './screens/vendor/VendorOrders.tsx';
import { VendorShipping } from './screens/vendor/VendorShipping.tsx';
import { VendorProfile } from './screens/vendor/VendorProfile.tsx';
import { ProofWorkspace } from './screens/vendor/ProofWorkspace.tsx';
import { randomUUID } from 'expo-crypto';
import { COMPANION_APP_VERSION, createDevicePush } from './notifications/devicePush.ts';
import { nativePushTokenSource } from './notifications/nativeToken.ts';
import { nativePushTapSource } from './notifications/nativeTaps.ts';
import { decideIntent, pendingFromTap, type PendingIntent } from './notifications/notificationIntent.ts';

setSha256Provider(expoSha256);
const config = getRuntimeConfig(); // throws (app refuses to start) unless Testnet + https://api.verichar.net
const fetchImpl: FetchLike = (url, init) => fetch(url, init as RequestInit) as unknown as ReturnType<FetchLike>;
const hardware = createHardwareSlot(expoSecureSlotStore, sha256Hex);

type Route =
  | { at: 'signin' } | { at: 'settings' } | { at: 'delete-account' }
  | { at: 'charity-needs' } | { at: 'vendor-earnings' } | { at: 'charity-records' } | { at: 'donor-needs' } | { at: 'donor-gifts' } | { at: 'charity-queue' } | { at: 'charity-confirm'; item: QueueItem } | { at: 'charity-handoff'; item: QueueItem }
  | { at: 'vendor-orders' } | { at: 'vendor-shipping' } | { at: 'vendor-profile' } | { at: 'vendor-proof'; gift: VendorGift };

function CompanionApp() {
  const [fontsLoaded] = useFonts({ InstrumentSans_400Regular, InstrumentSans_500Medium, InstrumentSans_600SemiBold, InstrumentSans_700Bold });
  const [boot, setBoot] = useState<BootResult | null>(null);
  const [role, setRole] = useState<CompanionRole>('charity');
  const [profile, setProfile] = useState<RememberedProfile | null>(null);
  const [route, setRoute] = useState<Route>({ at: 'signin' });
  const [menuOpen, setMenuOpen] = useState(false);
  const [accountId, setAccountId] = useState<string | null>(null);
  const [bioOk, setBioOk] = useState(false);
  // A tapped push waits here until every sign-in step is done; focusId then picks the matching row once.
  const [pendingTap, setPendingTap] = useState<PendingIntent | null>(null);
  const [focusId, setFocusId] = useState<string | null>(null);
  const api = useMemo(() => createApiClient({ config, fetchImpl, getPendingWalletReverifications: loadPendingWalletReverifications, pendingContactReverification: { save: savePendingContactReverification, load: loadPendingContactReverification, clear: clearPendingContactReverification }, getAccountGeneration: sessions.accountGeneration, charityAccountFallback: true, signDeviceProof: deviceKey.signProof, onAccountSessionChecked: sessions.updateAccountExpiry, getAccountToken: () => sessions.account()?.token ?? null, onAccountTokenRotated: (s) => { const cur = sessions.account(); return sessions.set('account', { ...(cur || {}), token: s.token, expiresAt: s.expiresAt || cur?.expiresAt || new Date(Date.now() + 30 * 60_000).toISOString() }); }, getPortalToken: () => sessions.portal()?.token ?? null, getRole: () => role }), [role]);
  // Push (M3): register this phone only after a FULL sign-in; stop pushes before signing out. Never blocks either.
  const devicePush = useMemo(() => createDevicePush({
    api, source: nativePushTokenSource, appVersion: COMPANION_APP_VERSION, newUuid: randomUUID,
    installIds: { load: () => loadItem('vc.deviceInstallId'), save: (id) => saveItem('vc.deviceInstallId', id) },
  }), [api]);

  const profileStorage = { load: loadItem, save: saveItem, del: deleteItem };
  const home = (_r: CompanionRole): Route => ({ at: 'signin' });
  const workspaceRoute = (r: CompanionRole): Route => ({ at: workspaceRouteFor(r) });
  const [serverIdentity, setServerIdentity] = useState<SecurityStatus | null>(null);
  const lockActions = useRef<{ verify: () => Promise<void>; expired: () => Promise<void>; signOut: () => Promise<void> } | null>(null);
  const [appLock] = useState(() => createAppLock({
    authenticate: (options) => LocalAuthentication.authenticateAsync(options),
    currentSession: () => sessions.account()?.token ?? null,
    currentSessionGeneration: () => sessions.accountGeneration(),
    verifySession: async () => { if (!lockActions.current) throw new Error('not_ready'); await lockActions.current.verify(); },
    onExpired: async () => { await lockActions.current?.expired(); },
    onSignOut: async () => { await lockActions.current?.signOut(); },
  }));
  const lockState = useSyncExternalStore(appLock.subscribe, appLock.getState, appLock.getState);
  const locked = lockState.phase === 'starting' || lockState.phase === 'locked';

  const persistProfile = async (next: RememberedProfile) => {
    // Explicit role changes clear signing requests in selectRole. Signing in retains other accounts' hidden requests.
    setProfile(next);
    setRole(next.role);
    if (next.accountId) setAccountId(next.accountId);
    await saveRememberedProfile(next, profileStorage).catch(() => undefined);
  };

  const handleIdentity = (sec: SecurityStatus, enteredContact?: string) => {
    setServerIdentity(sec);
    const next = profileFromSecurity(sec, profile, role);
    if (enteredContact && !next.contact) next.contact = enteredContact;
    void persistProfile(next);
  };

  const selectRole = (nextRole: CompanionRole) => {
    if (nextRole === role) { setMenuOpen(false); return; }
    const clearingXaman = clearAllXamanRequests();
    void clearingXaman.catch(() => undefined);
    const next: RememberedProfile = {
      role: nextRole,
      contact: profile?.contact ?? null,
      accountId: sessions.account() ? null : (profile?.accountId ?? null),
      signingAddress: null,
    };
    if (sessions.account()) {
      // Sessions are scoped per role on the server; switch cleanly to sign-in for the new account type.
      lockVault();
      void Promise.allSettled([sessions.clear(), clearingXaman]).finally(() => {
        appLock.cleared();
        setServerIdentity(null);
        setAccountId(null);
        void persistProfile(next);
        setRoute({ at: 'signin' });
        setMenuOpen(false);
      });
      return;
    }
    void clearingXaman.catch(() => undefined).then(() => persistProfile(next));
    setRoute({ at: 'signin' });
    setMenuOpen(false);
  };

  const runBoot = async () => {
    setBoot(null);
    const b = await bootGate(config, fetchImpl);
    if (!b.ok) { setBoot(b); return; }
    await sessions.restore();
    appLock.restored();
    const remembered = await loadRememberedProfile(profileStorage);
    if (remembered) {
      setProfile(remembered);
      setRole(remembered.role);
      if (remembered.accountId) setAccountId(remembered.accountId);
    }
    setRoute(home(remembered?.role ?? 'charity'));
    setBoot(b);
  };
  useEffect(() => { void runBoot(); void hardware.available().then(setBioOk).catch(() => setBioOk(false)); }, []);
  useEffect(() => {
    if (boot?.ok && !locked && sessions.account() && !accountId) {
      void api.getSession().then((s) => handleIdentity(s)).catch(() => undefined);
    }
  }, [role, boot, api, accountId, locked]);
  useEffect(() => {
    const src = nativePushTapSource;
    if (!src) return undefined;
    const take = (content: unknown) => { const p = pendingFromTap(content, Date.now()); if (p) setPendingTap(p); };
    void src.initialTap().then((c) => { if (c) take(c); }).catch(() => undefined);
    return src.onTap(take);
  }, []);
  useEffect(() => {
    if (!pendingTap || !boot?.ok || locked || appLock.isBlocked()) return;
    const d = decideIntent(pendingTap, { role, at: route.at, nowMs: Date.now() });
    if (d.action === 'wait') return; // never skips sign-in: resolved again when the signed-in home is reached
    setPendingTap(null);
    if (d.action !== 'open') return;
    setFocusId(d.target.at === 'settings' ? null : d.target.resourceId);
    if (d.target.at !== route.at) setRoute({ at: d.target.at });
  }, [pendingTap, boot, role, route.at, locked, appLock]);
  useEffect(() => {
    const lockVaultAfterLeaving = () => {
      lockVault();
      setRoute((r) => (r.at === 'charity-confirm' || r.at === 'charity-handoff' ? { at: 'charity-queue' } : r.at === 'vendor-proof' ? { at: 'vendor-orders' } : r));
    };
    // Background time spent away after a passkey prompt closed while the app stayed in the background.
    let heldAwaySince: number | null = null;
    const sub = AppState.addEventListener('change', (s) => {
      const away = appLock.appState(s);
      if (s === 'background') setMenuOpen(false);
      if (s === 'background' && appLock.heldForCredentialPrompt()) heldAwaySince = Date.now();
      if (s === 'active') {
        const heldSince = heldAwaySince;
        heldAwaySince = null;
        if (away !== null && away > 60_000) lockVaultAfterLeaving();
        // Back from a passkey prompt after its grace (the app lock is locked by then): lock the vault too.
        else if (heldSince !== null && !appLock.heldForCredentialPrompt()) lockVaultAfterLeaving();
      }
    });
    const unsubPrompt = subscribeCredentialPrompt(() => {
      const held = heldAwaySince !== null;
      appLock.settlePromptHold();
      if (!held || appLock.getState().foreground !== false) return;
      if (!appLock.heldForCredentialPrompt()) {
        // The grace ended (or the prompt passed its cap) while the app stayed away: lock the vault with the app.
        heldAwaySince = null;
        lockVaultAfterLeaving();
        return;
      }
      // The prompt closed and the app is still away: start counting the 60 s vault lock from here.
      heldAwaySince = Date.now();
    });
    return () => { sub.remove(); unsubPrompt(); };
  }, [appLock]);

  const signOut = async () => {
    lockVault();
    setMenuOpen(false);
    const clearingXaman = clearAllXamanRequests();
    void clearingXaman.catch(() => undefined);
    try {
      if (sessions.account()) await devicePush.revokeOnSignOut().catch(() => undefined);
      await Promise.allSettled([sessions.account() ? api.logout() : null, sessions.portal() ? api.charityLogout() : null]);
    } finally {
      await sessions.clear();
      await clearRememberedProfile(profileStorage);
      await Promise.all([deleteItem('vc.xamanPending'), deleteItem('vc.xamanCheckLater'), deleteItem('vc.vendorAddress')]);
      setPendingTap(null); setFocusId(null);
      setAccountId(null); setProfile(null); setServerIdentity(null); setRole('charity'); setRoute({ at: 'signin' });
      appLock.cleared();
    }
  };

  // M4: after the server confirmed the deletion, forget everything this phone kept and go back to Sign in.
  const clearThisPhone = async () => {
    lockVault();
    setMenuOpen(false);
    if (accountId) await hardware.disable(accountId).catch(() => undefined);
    await deviceKey.clear().catch(() => undefined);
    devicePush.forget();
    if (sessions.portal()) await api.charityLogout().catch(() => undefined);
    await sessions.clear();
    await Promise.allSettled([deleteItem('vc.role'), deleteItem('vc.accountProfile'), deleteItem('vc.xamanPending'), deleteItem('vc.xamanCheckLater'), deleteItem('vc.deviceInstallId'), deleteItem('vc.vendorAddress')]);
    setPendingTap(null); setFocusId(null);
    setAccountId(null); setProfile(null); setServerIdentity(null); setRole('charity'); setRoute({ at: 'signin' });
    appLock.cleared();
  };

  const coldRestore = useRef(true);
  const [signInReset, setSignInReset] = useState(0);
  lockActions.current = {
    verify: async () => {
      const gen = sessions.accountGeneration();
      if (!sessions.account()) throw new ApiError(401, 'account_session_required');
      const sec = await api.refreshSession();
      if (!sessions.account() || sessions.accountGeneration() !== gen) throw new ApiError(401, 'account_session_required');
      handleIdentity(sec);
      const donorReady = sec.account?.role === 'donor' && sec.session?.passcodeOk === true && (sec.secondFactor?.enabled !== true || sec.session?.secondFactorOk === true);
      const full = donorReady || (sec.session?.passcodeOk === true && sec.session?.secondFactorOk === true && nextStep(sec) === 'done');
      if (!full) setRoute({ at: 'signin' });
      else if (coldRestore.current) setRoute(workspaceRoute(resolveAccountRole(sec, role)));
      coldRestore.current = false;
    },
    expired: async () => {
      lockVault();
      setMenuOpen(false);
      await sessions.clear({ keepXaman: true });
      setServerIdentity(null); setAccountId(null);
      setPendingTap(null); setFocusId(null);
      setRoute({ at: 'signin' });
      appLock.cleared();
    },
    signOut,
  };

  const openMenu = () => { if (!appLock.isBlocked()) setMenuOpen(true); };
  const signedIn = !!sessions.account();
  const signingAddress = signedIn && serverIdentity ? linkedAddress(serverIdentity) : null;

  const renderScreen = () => {
    let screen: ReactNode = null;
    if (!fontsLoaded || !boot) screen = <Workspace entry subtitle="Companion"><Title>Starting…</Title><Body muted>Checking that VeriChar is on Testnet.</Body></Workspace>;
    else if (!boot.ok) screen = <Workspace entry subtitle="Companion" footer={boot.reason === 'wrong_network' || boot.reason === 'config' ? undefined : <Button label="Try again" onPress={() => { void runBoot(); }} />}><Title>{boot.reason === 'wrong_network' ? 'Testnet only' : 'Not available right now'}</Title><Body>{BOOT_COPY[boot.reason]}</Body></Workspace>;
    else switch (route.at) {
      case 'signin':
        if (locked || appLock.isBlocked()) { screen = null; break; }
        screen = (
          <AccountSignIn
            key={role}
            api={api}
            role={role}
            onPickRole={selectRole}
            initialContact={profile?.contact ?? null}
            remembered={!!profile?.contact || !!profile?.accountId}
            rememberedWallet={profile && profile.role === role && profile.accountId && profile.signingAddress && !profile.contact
              ? { id: profile.accountId, role: profile.role, address: profile.signingAddress } : null}
            onAccount={setAccountId}
            onIdentity={handleIdentity}
            onReady={(sec) => {
              const status = sec as StatusWithSession | undefined;
              if (appLock.isBlocked()) return;
              const donorReady = status?.account?.role === 'donor' && status.session?.passcodeOk === true && (status.secondFactor?.enabled !== true || status.session?.secondFactorOk === true);
              if (!sessions.account() || !status?.session || (!donorReady && (status.session.passcodeOk !== true || status.session.secondFactorOk !== true))) return;
              if (!appLock.signedIn()) return;
              const effectiveRole = resolveAccountRole(sec, role);
              setServerIdentity(status);
              coldRestore.current = false;
              void devicePush.registerAfterSignIn();
              setRoute(workspaceRoute(effectiveRole));
            }}
            onMenu={openMenu}
            resetKey={signInReset}
            onSessionExpired={() => { void lockActions.current?.expired().catch(() => undefined); }}
          />
        );
        break;
      case 'settings':
        screen = (
          <SettingsScreen
            role={role}
            api={api}
            authenticate={(options) => LocalAuthentication.authenticateAsync(options)}
            onIdentity={handleIdentity}
            onBack={() => setRoute(signedIn ? workspaceRoute(role) : { at: 'signin' })}
            onSignOut={() => { void signOut(); }}
            onContinueSignIn={() => setRoute({ at: 'signin' })}
            onDeleteAccount={() => setRoute({ at: 'delete-account' })}
            onMenu={openMenu}
          />
        );
        break;
      case 'delete-account':
        screen = <DeleteAccountScreen deps={{ api, clearThisPhone }} onBack={() => setRoute({ at: 'settings' })} onDeleted={() => setRoute({ at: 'signin' })} />;
        break;
      case 'charity-needs':
        screen = signedIn && role === 'charity' ? <CharityNeeds api={api} onMenu={openMenu} /> : null;
        break;
      case 'donor-needs':
        screen = signedIn && role === 'donor' ? <DonorHome api={api} view="needs" onMenu={openMenu} /> : null;
        break;
      case 'donor-gifts':
        screen = signedIn && role === 'donor' ? <DonorHome api={api} view="gifts" onMenu={openMenu} /> : null;
        break;
      case 'charity-records':
        screen = signedIn && role === 'charity' ? <CharityRecords api={api} onMenu={openMenu} /> : null;
        break;
      case 'vendor-earnings':
        screen = signedIn && role === 'vendor' ? <VendorEarnings api={api} onMenu={openMenu} onTab={(t) => setRoute({ at: t })} /> : null;
        break;
      case 'charity-queue':
        screen = <CharityQueue api={api} focusId={focusId} onFocusHandled={() => setFocusId(null)} onOpen={(item) => setRoute({ at: 'charity-confirm', item })} onHandoff={(item) => setRoute({ at: 'charity-handoff', item })} onMenu={openMenu} />;
        break;
      case 'charity-confirm':
        screen = <ConfirmWorkspace api={api} item={route.item} onBack={() => setRoute({ at: 'charity-queue' })} onConfirmed={() => setRoute({ at: 'charity-handoff', item: route.item })} />;
        break;
      case 'charity-handoff':
        screen = <Handoff api={api} item={route.item} onDone={() => setRoute({ at: 'charity-queue' })} />;
        break;
      case 'vendor-orders':
        screen = <VendorOrders api={api} focusId={focusId} onFocusHandled={() => setFocusId(null)} onProof={(gift) => setRoute({ at: 'vendor-proof', gift })} onMenu={openMenu} onTab={(t) => setRoute({ at: t })} />;
        break;
      case 'vendor-shipping':
        screen = signedIn && role === 'vendor' ? <VendorShipping api={api} onMenu={openMenu} onTab={(t) => setRoute({ at: t })} /> : null;
        break;
      case 'vendor-profile':
        screen = signedIn && role === 'vendor' ? <VendorProfile api={api} onMenu={openMenu} onTab={(t) => setRoute({ at: t })} /> : null;
        break;
      case 'vendor-proof':
        screen = <ProofWorkspace api={api} gift={route.gift} onBack={() => setRoute({ at: 'vendor-orders' })} onSent={() => setRoute({ at: 'vendor-orders' })} />;
        break;
    }
    return screen;
  };

  return (
    <SafeAreaView style={[st.root, (!fontsLoaded || !boot?.ok || route.at === 'signin' || locked || appLock.isBlocked()) && st.entryRoot]} edges={['top', 'bottom', 'left', 'right']}>
      <StatusBar style="light" />
      <AppLockedContext.Provider value={locked}>
        <SignerProvider api={api} accountId={accountId} role={role} identityReady={!!boot} isAuthenticated={() => !!sessions.account()} recoverSession={{ isAuthenticated: () => !!sessions.account(), onSignInRequired: () => { void lockActions.current?.expired(); } }}
          menuOpen={menuOpen}
          onSettingsReverify={() => {
            if (appLock.isBlocked() || !sessions.account() || route.at === 'delete-account') return false;
            coldRestore.current = false;
            setRoute({ at: 'settings' });
            return true;
          }} hardware={bioOk ? hardware : null}>
          {/* Keep the same container while locked so an open workspace retains photos, files, and location. */}
          <View
            style={st.root}
            pointerEvents={(locked || appLock.isBlocked()) && !(boot && !boot.ok) ? 'none' : 'auto'}
            accessibilityElementsHidden={(locked || appLock.isBlocked()) && !(boot && !boot.ok)}
            importantForAccessibility={(locked || appLock.isBlocked()) && !(boot && !boot.ok) ? 'no-hide-descendants' : 'auto'}
          >
            {boot?.ok ? renderLockGate(appLock, route.at, renderScreen) : renderScreen()}
          </View>
          {boot?.ok && (locked || appLock.isBlocked()) ? (
            <View style={st.lockCover} pointerEvents="auto" accessibilityViewIsModal>
              {fontsLoaded && lockState.phase === 'locked' ? <LockScreen lock={appLock} state={lockState} /> : null}
            </View>
          ) : null}
        </SignerProvider>
      </AppLockedContext.Provider>
      <Sidebar
        open={menuOpen && !locked}
        onClose={() => setMenuOpen(false)}
        signedIn={signedIn}
        contact={profile?.contact ?? null}
        accountId={accountId ?? profile?.accountId ?? null}
        role={role}
        signingAddress={signingAddress}
        onSelectRole={selectRole}
        onOpenWorkspace={() => setRoute(workspaceRoute(role))}
        onOpenSignIn={() => {
          if (!sessions.account()) {
            void lockActions.current?.expired().catch(() => undefined);
            setSignInReset((k) => k + 1);
          }
          setRoute({ at: 'signin' });
        }}
        onOpenSettings={() => setRoute({ at: 'settings' })}
        onOpenNeeds={() => { if (!appLock.isBlocked() && sessions.account() && role === 'charity') setRoute({ at: 'charity-needs' }); }}
        onOpenEarnings={() => { if (!appLock.isBlocked() && sessions.account() && role === 'vendor') setRoute({ at: 'vendor-earnings' }); }}
        onOpenRecords={() => { if (!appLock.isBlocked() && sessions.account() && role === 'charity') setRoute({ at: 'charity-records' }); }}
        onOpenGifts={() => { if (!appLock.isBlocked() && sessions.account() && role === 'donor') setRoute({ at: 'donor-gifts' }); }}
        onOpenSigning={() => { if (!appLock.isBlocked()) setRoute(workspaceRoute(role)); }}
        onSignOut={() => { void signOut(); }}
      />
    </SafeAreaView>
  );
}
const st = StyleSheet.create({
  root: { flex: 1, backgroundColor: theme.bg },
  entryRoot: { backgroundColor: entryTheme.bg },
  lockCover: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: entryTheme.bg, opacity: 1, zIndex: 100, elevation: 100 },
});

export default function App() {
  const extra = Constants.expoConfig?.extra as { product?: unknown } | undefined;
  const content = productFrom(extra?.product, process.env.EXPO_PUBLIC_APP_PRODUCT) === 'veripro'
    ? <VeriProApp />
    : <CompanionApp />;
  return <SafeAreaProvider>{content}</SafeAreaProvider>;
}
