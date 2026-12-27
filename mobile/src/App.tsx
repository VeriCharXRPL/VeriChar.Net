/**
 * VeriChar Companion root: fonts (web Instrument Sans) -> fail-closed Testnet boot gate ->
 * sign-in first with remembered identity (M2: email / phone code, passcode, 2-step; no Xaman up front) ->
 * charity (connect charity in Xaman + one-time link, deliveries, confirm, hand-off) or vendor (link payout once, orders, proof).
 * Slide-over sidebar: Account, Type of account, and Signing.
 * Auto-lock: backgrounded > 60 s locks the vault and drops any open workspace (GPS / photo hashes are in memory only).
 * Notification taps (M5): kept as a pending intent and opened only from the signed-in home (notificationIntent.ts).
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { AppState, StyleSheet, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import { useFonts } from 'expo-font';
import { InstrumentSans_400Regular } from '@expo-google-fonts/instrument-sans/400Regular';
import { InstrumentSans_500Medium } from '@expo-google-fonts/instrument-sans/500Medium';
import { InstrumentSans_600SemiBold } from '@expo-google-fonts/instrument-sans/600SemiBold';
import Constants from 'expo-constants';
import { productFrom } from './config/appProduct.ts';
import { VeriProApp } from './veripro/VeriProApp.tsx';
import { getRuntimeConfig } from './config/runtimeConfig.ts';
import { createApiClient, type FetchLike, type SecurityStatus, type VendorGift } from './api/client.ts';
import { bootGate, BOOT_COPY, type BootResult } from './boot/bootGate.ts';
import { setSha256Provider, sha256Hex } from './security/proofHash.ts';
import { expoSha256 } from './security/expoSha256.ts';
import type { CompanionRole } from './security/scopeGuard.ts';
import { deleteItem, loadItem, saveItem } from './storage/sessionStore.ts';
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
import { SignerProvider } from './flows/signer.tsx';
import { Body, Button, Title, Workspace } from './ui/kit.tsx';
import { Sidebar } from './ui/Sidebar.tsx';
import { theme } from './ui/theme.ts';
import { AccountSignIn } from './screens/AccountSignIn.tsx';
import { SettingsScreen } from './screens/SettingsScreen.tsx';
import { DeleteAccountScreen } from './screens/DeleteAccountScreen.tsx';
import { CharitySignIn } from './screens/charity/CharitySignIn.tsx';
import { CharityQueue, type QueueItem } from './screens/charity/CharityQueue.tsx';
import { ConfirmWorkspace } from './screens/charity/ConfirmWorkspace.tsx';
import { Handoff } from './screens/charity/Handoff.tsx';
import { VendorOrders } from './screens/vendor/VendorOrders.tsx';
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
  | { at: 'charity-signin' } | { at: 'charity-queue' } | { at: 'charity-confirm'; item: QueueItem } | { at: 'charity-handoff'; item: QueueItem }
  | { at: 'vendor-orders' } | { at: 'vendor-proof'; gift: VendorGift };

function CompanionApp() {
  const [fontsLoaded] = useFonts({ InstrumentSans_400Regular, InstrumentSans_500Medium, InstrumentSans_600SemiBold });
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
  const bgAt = useRef<number | null>(null);
  const api = useMemo(() => createApiClient({ config, fetchImpl, getAccountToken: () => sessions.account()?.token ?? null, getPortalToken: () => sessions.portal()?.token ?? null, getRole: () => role }), [role]);
  // Push (M3): register this phone only after a FULL sign-in; stop pushes before signing out. Never blocks either.
  const devicePush = useMemo(() => createDevicePush({
    api, source: nativePushTokenSource, appVersion: COMPANION_APP_VERSION, newUuid: randomUUID,
    installIds: { load: () => loadItem('vc.deviceInstallId'), save: (id) => saveItem('vc.deviceInstallId', id) },
  }), [api]);

  const profileStorage = { load: loadItem, save: saveItem, del: deleteItem };
  const home = (_r: CompanionRole): Route => ({ at: 'signin' });
  const workspaceRoute = (r: CompanionRole): Route => ({ at: workspaceRouteFor(r, !!sessions.portal()) });

  const persistProfile = async (next: RememberedProfile) => {
    setProfile(next);
    setRole(next.role);
    if (next.accountId) setAccountId(next.accountId);
    await saveRememberedProfile(next, profileStorage).catch(() => undefined);
  };

  const handleIdentity = (sec: SecurityStatus, enteredContact?: string) => {
    const next = profileFromSecurity(sec, profile, role);
    if (enteredContact && !next.contact) next.contact = enteredContact;
    void persistProfile(next);
  };

  const selectRole = (nextRole: CompanionRole) => {
    if (nextRole === role) { setMenuOpen(false); return; }
    const next: RememberedProfile = {
      role: nextRole,
      contact: profile?.contact ?? null,
      accountId: sessions.account() ? null : (profile?.accountId ?? null),
      signingAddress: null,
    };
    if (sessions.account()) {
      // Sessions are scoped per role on the server; switch cleanly to sign-in for the new account type.
      lockVault();
      void sessions.clear().finally(() => {
        setAccountId(null);
        void persistProfile(next);
        setRoute({ at: 'signin' });
        setMenuOpen(false);
      });
      return;
    }
    void persistProfile(next);
    setRoute({ at: 'signin' });
    setMenuOpen(false);
  };

  const runBoot = async () => {
    setBoot(null);
    const b = await bootGate(config, fetchImpl);
    setBoot(b);
    if (!b.ok) return;
    await sessions.restore();
    const remembered = await loadRememberedProfile(profileStorage);
    if (remembered) {
      setProfile(remembered);
      setRole(remembered.role);
      if (remembered.accountId) setAccountId(remembered.accountId);
    }
    setRoute(home(remembered?.role ?? 'charity'));
  };
  useEffect(() => { void runBoot(); void hardware.available().then(setBioOk).catch(() => setBioOk(false)); }, []);
  useEffect(() => {
    if (boot?.ok && sessions.account() && !accountId) {
      void api.getSecurity().then((s) => handleIdentity(s)).catch(() => undefined);
    }
  }, [role, boot, api, accountId]);
  useEffect(() => {
    const src = nativePushTapSource;
    if (!src) return undefined;
    const take = (content: unknown) => { const p = pendingFromTap(content, Date.now()); if (p) setPendingTap(p); };
    void src.initialTap().then((c) => { if (c) take(c); }).catch(() => undefined);
    return src.onTap(take);
  }, []);
  useEffect(() => {
    if (!pendingTap || !boot?.ok) return;
    const d = decideIntent(pendingTap, { role, at: route.at, nowMs: Date.now() });
    if (d.action === 'wait') return; // never skips sign-in: resolved again when the signed-in home is reached
    setPendingTap(null);
    if (d.action !== 'open') return;
    setFocusId(d.target.at === 'settings' ? null : d.target.resourceId);
    if (d.target.at !== route.at) setRoute({ at: d.target.at });
  }, [pendingTap, boot, role, route.at]);
  useEffect(() => {
    const sub = AppState.addEventListener('change', (s) => {
      if (s !== 'active') { bgAt.current = Date.now(); return; }
      if (bgAt.current && Date.now() - bgAt.current > 60_000) {
        lockVault();
        setRoute((r) => (r.at === 'charity-confirm' || r.at === 'charity-handoff' ? { at: 'charity-queue' } : r.at === 'vendor-proof' ? { at: 'vendor-orders' } : r));
      }
      bgAt.current = null;
    });
    return () => sub.remove();
  }, []);

  const signOut = async () => {
    lockVault();
    setMenuOpen(false);
    if (sessions.account()) await devicePush.revokeOnSignOut();
    await Promise.allSettled([sessions.account() ? api.logout() : null, sessions.portal() ? api.charityLogout() : null]);
    await sessions.clear();
    await clearRememberedProfile(profileStorage);
    await deleteItem('vc.xamanPending');
    setPendingTap(null); setFocusId(null);
    setAccountId(null); setProfile(null); setRole('charity'); setRoute({ at: 'signin' });
  };

  // M4: after the server confirmed the deletion, forget everything this phone kept and go back to Sign in.
  const clearThisPhone = async () => {
    lockVault();
    setMenuOpen(false);
    if (accountId) await hardware.disable(accountId).catch(() => undefined);
    devicePush.forget();
    if (sessions.portal()) await api.charityLogout().catch(() => undefined);
    await sessions.clear();
    await Promise.allSettled([deleteItem('vc.role'), deleteItem('vc.accountProfile'), deleteItem('vc.xamanPending'), deleteItem('vc.deviceInstallId'), deleteItem('vc.vendorAddress')]);
    setPendingTap(null); setFocusId(null);
    setAccountId(null); setProfile(null); setRole('charity'); setRoute({ at: 'signin' });
  };

  const openMenu = () => setMenuOpen(true);
  const signedIn = !!sessions.account();
  const signingAddress = sessions.portal()?.address ?? profile?.signingAddress ?? null;

  let screen;
  if (!fontsLoaded || !boot) screen = <Workspace subtitle="Companion"><Title>Starting…</Title><Body muted>Checking that VeriChar is on Testnet.</Body></Workspace>;
  else if (!boot.ok) screen = <Workspace subtitle="Companion" footer={boot.reason === 'wrong_network' || boot.reason === 'config' ? undefined : <Button label="Try again" onPress={() => { void runBoot(); }} />}><Title>{boot.reason === 'wrong_network' ? 'Testnet only' : 'Not available right now'}</Title><Body>{BOOT_COPY[boot.reason]}</Body></Workspace>;
  else switch (route.at) {
    case 'signin':
      screen = (
        <AccountSignIn
          key={role}
          api={api}
          role={role}
          onPickRole={selectRole}
          initialContact={profile?.contact ?? null}
          remembered={!!profile?.contact || !!profile?.accountId}
          onAccount={setAccountId}
          onIdentity={handleIdentity}
          onReady={(sec) => {
            const effectiveRole = resolveAccountRole(sec, role);
            void devicePush.registerAfterSignIn();
            setRoute(workspaceRoute(effectiveRole));
          }}
          onSettings={() => setRoute({ at: 'settings' })}
          onMenu={openMenu}
        />
      );
      break;
    case 'settings':
      screen = (
        <SettingsScreen
          role={role}
          onBack={() => setRoute(signedIn ? workspaceRoute(role) : { at: 'signin' })}
          onSignOut={() => { void signOut(); }}
          onDeleteAccount={() => setRoute({ at: 'delete-account' })}
          onMenu={openMenu}
        />
      );
      break;
    case 'delete-account':
      screen = <DeleteAccountScreen deps={{ api, clearThisPhone }} onBack={() => setRoute({ at: 'settings' })} onDeleted={() => setRoute({ at: 'signin' })} />;
      break;
    case 'charity-signin':
      screen = (
        <CharitySignIn
          api={api}
          onReady={(addr) => {
            if (addr) {
              void persistProfile({
                role: 'charity',
                contact: profile?.contact ?? null,
                accountId: accountId ?? profile?.accountId ?? null,
                signingAddress: addr,
              });
            }
            setRoute({ at: 'charity-queue' });
          }}
          onSettings={() => setRoute({ at: 'settings' })}
          onMenu={openMenu}
        />
      );
      break;
    case 'charity-queue':
      screen = <CharityQueue api={api} focusId={focusId} onFocusHandled={() => setFocusId(null)} onOpen={(item) => setRoute({ at: 'charity-confirm', item })} onHandoff={(item) => setRoute({ at: 'charity-handoff', item })} onSettings={() => setRoute({ at: 'settings' })} onMenu={openMenu} />;
      break;
    case 'charity-confirm':
      screen = <ConfirmWorkspace api={api} item={route.item} onBack={() => setRoute({ at: 'charity-queue' })} onConfirmed={() => setRoute({ at: 'charity-handoff', item: route.item })} />;
      break;
    case 'charity-handoff':
      screen = <Handoff api={api} item={route.item} onDone={() => setRoute({ at: 'charity-queue' })} />;
      break;
    case 'vendor-orders':
      screen = <VendorOrders api={api} focusId={focusId} onFocusHandled={() => setFocusId(null)} onProof={(gift) => setRoute({ at: 'vendor-proof', gift })} onSettings={() => setRoute({ at: 'settings' })} onMenu={openMenu} />;
      break;
    case 'vendor-proof':
      screen = <ProofWorkspace api={api} gift={route.gift} onBack={() => setRoute({ at: 'vendor-orders' })} onSent={() => setRoute({ at: 'vendor-orders' })} />;
      break;
  }

  return (
    <SafeAreaView style={st.root} edges={['top', 'bottom', 'left', 'right']}>
      <StatusBar style="light" />
      <SignerProvider api={api} accountId={accountId} hardware={bioOk ? hardware : null}>
        <View style={st.root}>{screen}</View>
      </SignerProvider>
      <Sidebar
        open={menuOpen}
        onClose={() => setMenuOpen(false)}
        signedIn={signedIn}
        contact={profile?.contact ?? null}
        accountId={accountId ?? profile?.accountId ?? null}
        role={role}
        signingAddress={signingAddress}
        onSelectRole={selectRole}
        onOpenWorkspace={() => setRoute(workspaceRoute(role))}
        onOpenSignIn={() => setRoute({ at: 'signin' })}
        onOpenSettings={() => setRoute({ at: 'settings' })}
        onOpenSigning={() => setRoute(role === 'charity' ? { at: 'charity-signin' } : { at: 'vendor-orders' })}
        onSignOut={() => { void signOut(); }}
      />
    </SafeAreaView>
  );
}
const st = StyleSheet.create({ root: { flex: 1, backgroundColor: theme.bg } });

export default function App() {
  const extra = Constants.expoConfig?.extra as { product?: unknown } | undefined;
  const content = productFrom(extra?.product, process.env.EXPO_PUBLIC_APP_PRODUCT) === 'veripro'
    ? <VeriProApp />
    : <CompanionApp />;
  return <SafeAreaProvider>{content}</SafeAreaProvider>;
}
