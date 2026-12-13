/**
 * VeriChar Companion root: fonts (web Newsreader + Instrument Sans) -> fail-closed Testnet boot gate -> role ->
 * VeriChar sign-in (M2: email / phone code, passcode, 2-step; no Xaman) ->
 * charity (connect charity in Xaman + one-time link, deliveries, confirm, hand-off) or vendor (link payout once, orders, proof).
 * Auto-lock: backgrounded > 60 s locks the vault and drops any open workspace (GPS / photo hashes are in memory only).
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { AppState, SafeAreaView, StyleSheet, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import { useFonts } from 'expo-font';
import { Newsreader_500Medium } from '@expo-google-fonts/newsreader/500Medium';
import { InstrumentSans_400Regular } from '@expo-google-fonts/instrument-sans/400Regular';
import { InstrumentSans_500Medium } from '@expo-google-fonts/instrument-sans/500Medium';
import { InstrumentSans_600SemiBold } from '@expo-google-fonts/instrument-sans/600SemiBold';
import { getRuntimeConfig } from './config/runtimeConfig.ts';
import { createApiClient, type FetchLike, type VendorGift } from './api/client.ts';
import { bootGate, BOOT_COPY, type BootResult } from './boot/bootGate.ts';
import { setSha256Provider, sha256Hex } from './security/proofHash.ts';
import { expoSha256 } from './security/expoSha256.ts';
import type { CompanionRole } from './security/scopeGuard.ts';
import { deleteItem, loadItem, saveItem } from './storage/sessionStore.ts';
import { sessions } from './state/sessions.ts';
import { lockVault } from './crypto/vault.ts';
import { createHardwareSlot } from './crypto/hardwareSlot.ts';
import { expoSecureSlotStore } from './crypto/secureSlotStore.ts';
import { SignerProvider } from './flows/signer.tsx';
import { Body, Button, Title, Workspace } from './ui/kit.tsx';
import { theme } from './ui/theme.ts';
import { RoleScreen } from './screens/RoleScreen.tsx';
import { AccountSignIn } from './screens/AccountSignIn.tsx';
import { SettingsScreen } from './screens/SettingsScreen.tsx';
import { CharitySignIn } from './screens/charity/CharitySignIn.tsx';
import { CharityQueue, type QueueItem } from './screens/charity/CharityQueue.tsx';
import { ConfirmWorkspace } from './screens/charity/ConfirmWorkspace.tsx';
import { Handoff } from './screens/charity/Handoff.tsx';
import { VendorOrders } from './screens/vendor/VendorOrders.tsx';
import { ProofWorkspace } from './screens/vendor/ProofWorkspace.tsx';

setSha256Provider(expoSha256);
const config = getRuntimeConfig(); // throws (app refuses to start) unless Testnet + https://api.verichar.net
const fetchImpl: FetchLike = (url, init) => fetch(url, init as RequestInit) as unknown as ReturnType<FetchLike>;
const hardware = createHardwareSlot(expoSecureSlotStore, sha256Hex);

type Route =
  | { at: 'role' } | { at: 'settings' } | { at: 'signin' }
  | { at: 'charity-signin' } | { at: 'charity-queue' } | { at: 'charity-confirm'; item: QueueItem } | { at: 'charity-handoff'; item: QueueItem }
  | { at: 'vendor-orders' } | { at: 'vendor-proof'; gift: VendorGift };

export default function App() {
  const [fontsLoaded] = useFonts({ Newsreader_500Medium, InstrumentSans_400Regular, InstrumentSans_500Medium, InstrumentSans_600SemiBold });
  const [boot, setBoot] = useState<BootResult | null>(null);
  const [role, setRole] = useState<CompanionRole | null>(null);
  const [route, setRoute] = useState<Route>({ at: 'role' });
  const [accountId, setAccountId] = useState<string | null>(null);
  const [bioOk, setBioOk] = useState(false);
  const bgAt = useRef<number | null>(null);
  const api = useMemo(() => createApiClient({ config, fetchImpl, getAccountToken: () => sessions.account()?.token ?? null, getPortalToken: () => sessions.portal()?.token ?? null, getRole: () => role }), [role]);
  // Every start goes through VeriChar sign-in: it checks the server and moves straight on for a full session.
  const home = (_r: CompanionRole): Route => ({ at: 'signin' });
  const afterSignIn = (r: CompanionRole): Route => (r === 'charity' ? { at: 'charity-signin' } : { at: 'vendor-orders' });

  const runBoot = async () => {
    setBoot(null);
    const b = await bootGate(config, fetchImpl);
    setBoot(b);
    if (!b.ok) return;
    await sessions.restore();
    const saved = await loadItem('vc.role');
    if (saved === 'charity' || saved === 'vendor') { setRole(saved); setRoute(home(saved)); }
  };
  useEffect(() => { void runBoot(); void hardware.available().then(setBioOk).catch(() => setBioOk(false)); }, []);
  useEffect(() => {
    if (role && boot?.ok && sessions.account() && !accountId) void api.getSecurity().then((s) => setAccountId(s.account.id)).catch(() => undefined);
  }, [role, boot, api, accountId]);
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
    await Promise.allSettled([sessions.account() ? api.logout() : null, sessions.portal() ? api.charityLogout() : null]);
    await sessions.clear(); await deleteItem('vc.role'); await deleteItem('vc.xamanPending');
    setAccountId(null); setRole(null); setRoute({ at: 'role' });
  };

  let screen;
  if (!fontsLoaded || !boot) screen = <Workspace subtitle="Companion"><Title>Starting…</Title><Body muted>Checking that VeriChar is on Testnet.</Body></Workspace>;
  else if (!boot.ok) screen = <Workspace subtitle="Companion" footer={boot.reason === 'wrong_network' || boot.reason === 'config' ? undefined : <Button label="Try again" onPress={() => { void runBoot(); }} />}><Title>{boot.reason === 'wrong_network' ? 'Testnet only' : 'Not available right now'}</Title><Body>{BOOT_COPY[boot.reason]}</Body></Workspace>;
  else switch (route.at) {
    case 'role': screen = <RoleScreen onPick={(r) => { void saveItem('vc.role', r); setRole(r); setRoute(home(r)); }} />; break;
    case 'settings': screen = <SettingsScreen role={role ?? 'vendor'} onBack={() => setRoute(home(role ?? 'vendor'))} onSignOut={() => { void signOut(); }} />; break;
    case 'signin': screen = <AccountSignIn key={role ?? 'none'} api={api} role={role ?? 'vendor'} onAccount={setAccountId} onReady={() => setRoute(afterSignIn(role ?? 'vendor'))} onSettings={() => setRoute({ at: 'settings' })} />; break;
    case 'charity-signin': screen = <CharitySignIn api={api} onReady={() => setRoute({ at: 'charity-queue' })} onSettings={() => setRoute({ at: 'settings' })} />; break;
    case 'charity-queue': screen = <CharityQueue api={api} onOpen={(item) => setRoute({ at: 'charity-confirm', item })} onHandoff={(item) => setRoute({ at: 'charity-handoff', item })} onSettings={() => setRoute({ at: 'settings' })} />; break;
    case 'charity-confirm': screen = <ConfirmWorkspace api={api} item={route.item} onBack={() => setRoute({ at: 'charity-queue' })} onConfirmed={() => setRoute({ at: 'charity-handoff', item: route.item })} />; break;
    case 'charity-handoff': screen = <Handoff api={api} item={route.item} onDone={() => setRoute({ at: 'charity-queue' })} />; break;
    case 'vendor-orders': screen = <VendorOrders api={api} onProof={(gift) => setRoute({ at: 'vendor-proof', gift })} onSettings={() => setRoute({ at: 'settings' })} />; break;
    case 'vendor-proof': screen = <ProofWorkspace api={api} gift={route.gift} onBack={() => setRoute({ at: 'vendor-orders' })} onSent={() => setRoute({ at: 'vendor-orders' })} />; break;
  }
  return (
    <SafeAreaView style={st.root}>
      <StatusBar style="light" />
      <SignerProvider api={api} accountId={accountId} hardware={bioOk ? hardware : null}>
        <View style={st.root}>{screen}</View>
      </SignerProvider>
    </SafeAreaView>
  );
}
const st = StyleSheet.create({ root: { flex: 1, backgroundColor: theme.bg } });
